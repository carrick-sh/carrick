//! Open files, and the numbers that a process knows them by.
//!
//! Each change of a table is one hold of its lock, from looking up the old number to putting in the new one. Memory for
//! it is there before. So two CPUs never find the same number free, and `dup2` never sees half of another one.
use crate::{
    pipe::{PipeId, Reading, Writing},
    signal,
};
use carrick_arch::PAGE;
use carrick_kernel::{Look, Stream};
use carrick_linux_abi::{
    Access, Blocks, CloseOnExec, CloseRangeFlags, Device, Errno, Fd, FdRange, FileInfo, Gid, Inode,
    Limit, Links, Mode, PollEvent, PollEvents, Uid,
};
use carrick_mem::{Array, Map, NoMemory, Pooled, Ref, Sys, Vacant};
use carrick_sync::{At, Drain, Law, Level, Locked, ObjectL, Top, Until};
use carrick_wire::{StreamId, check, must, stop, wrong};
use core::{iter, mem, ops::ControlFlow, time::Duration};

/// What a descriptor stands for. `dup` and a fork share it with its flags, and whoever is in the middle of a call has it
/// too. It's closed when the last [`Ref`] goes.
pub(crate) struct OpenFile<S: Sys> {
    what: What<S>,
    /// What it was opened for. That never changes.
    access: Access,
    flags: Locked<FileFlags, ObjectL, S>,
}
pub(crate) enum What<S: Sys> {
    /// null(4)
    Null,
    Stream(Ref<Stream<S>>),
    /// pipe(7). Each of its two ends is one open file.
    Reading(Reading<S>),
    Writing(Writing<S>),
}
/// What `F_SETFL` can change: fcntl(2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileFlags {
    pub(crate) append: bool,
    pub(crate) nonblocking: bool,
}
impl Law for FileFlags {
    /// Any of them go together.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for OpenFile<S> {
    /// A stream has a last of its own.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        match &self.what {
            What::Null | What::Stream(_) => {}
            What::Reading(end) => end.close(at),
            What::Writing(end) => end.close(at),
        }
    }
}
impl<S: Sys> OpenFile<S> {
    pub(crate) fn new(what: What<S>, access: Access) -> OpenFile<S> {
        let flags = Locked::new(FileFlags::default());
        OpenFile {
            what,
            access,
            flags,
        }
    }
    pub(crate) fn what(&self) -> &What<S> {
        &self.what
    }
    pub(crate) fn access(&self) -> Access {
        self.access
    }
    pub(crate) fn flags<H: Level>(&self, at: &mut At<'_, H>) -> FileFlags {
        self.flags.with(at, |flags, _| *flags)
    }
    /// How long a read or a write of it may wait. `None` is not at all, for `O_NONBLOCK`.
    pub(crate) fn waits<H: Level>(&self, at: &mut At<'_, H>) -> Option<Until> {
        let waits = !self.flags(at).nonblocking || wrong!(NonblockingWaits);
        waits.then(|| {
            if wrong!(ASleeperIsDeaf) {
                return Until::default();
            }
            signal::until_a_signal()
        })
    }
    /// In one hold, so that whoever changes only one of them keeps what another thread sets.
    pub(crate) fn change_flags<H: Level>(
        &self,
        at: &mut At<'_, H>,
        change: impl FnOnce(&mut FileFlags),
    ) {
        self.flags.with(at, |flags, _| change(flags))
    }
}

impl<S: Sys> OpenFile<S> {
    /// For fstat(2).
    pub(crate) fn info(&self) -> FileInfo {
        match &self.what {
            What::Null => the_null_device(),
            What::Stream(stream) => an_output(stream.id()),
            What::Reading(end) => a_pipe(end.id()),
            What::Writing(end) => a_pipe(end.id()),
        }
    }
    /// What poll(2) finds now, whether or not anybody has asked for it.
    pub(crate) fn found<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        match &self.what {
            What::Null => PollEvent::IN
                .with(PollEvent::RDNORM)
                .with(PollEvent::OUT)
                .with(PollEvent::WRNORM),
            What::Stream(stream) => found_at(stream.look(at)),
            What::Reading(end) => end.look(at),
            What::Writing(end) => end.look(at),
        }
    }
}
/// Like a pipe's writing end. Without a reader, a full pipe of Linux isn't writable, and this one says that it is. Both say
/// ERR, and no write waits.
fn found_at(Look { room, broken }: Look) -> PollEvents {
    let mut found = PollEvents::NONE;
    if room {
        found = PollEvent::OUT.with(PollEvent::WRNORM)
    }
    if broken {
        found = found.with(PollEvent::ERR)
    }
    found
}
/// 1:3 in null(4), and everybody may read and write it.
fn the_null_device() -> FileInfo {
    FileInfo {
        device: Device(5),
        inode: Inode(1),
        mode: Mode(0o020_666),
        is: Device(0x103),
        ..an_output(StreamId(0))
    }
}
/// A pipe, as an output is under Docker: pipe(7). It is root's, and only root may use it. There's no clock yet for its
/// times, so they are all 1970.
fn an_output(id: StreamId) -> FileInfo {
    let never = Duration::ZERO.into();
    let id = if wrong!(EveryOutputIsOneFile) {
        0
    } else {
        id.0
    };
    FileInfo {
        device: Device(6),
        // Programs take 0 for no file at all.
        inode: Inode(u64::from(id).saturating_add(1)),
        mode: Mode(0o010_600),
        links: Links(1),
        user: Uid(0),
        group: Gid(0),
        is: Device(0),
        size: 0,
        at_once: 4096,
        blocks: Blocks(0),
        accessed: never,
        modified: never,
        changed: never,
    }
}

/// Both of its ends are the same file. It's on the same device as an output, and has a number that no stream has.
fn a_pipe(id: PipeId) -> FileInfo {
    const BEHIND_ALL_STREAMS: u64 = 1 << 33;
    FileInfo {
        inode: Inode(id.0.saturating_add(BEHIND_ALL_STREAMS)),
        ..an_output(StreamId(0))
    }
}

/// Close-on-exec belongs to the number, and not to the file.
pub(crate) struct Descriptor<S: Sys> {
    pub(crate) file: Ref<OpenFile<S>>,
    pub(crate) closes: CloseOnExec,
}
/// What a number that isn't free stands for.
enum Entry<S: Sys> {
    Open(Descriptor<S>),
    /// A call has it, and hasn't got its file yet. A program can't use the number, close it or cover it. But
    /// close_range(2) can mark it for `execve` already, and its file is marked then.
    Reserved(CloseOnExec),
}
type Room<S> = Vacant<Fd, Entry<S>, S>;
struct Table<S: Sys> {
    all: Map<Fd, Entry<S>, S>,
    /// Every number below this one is taken. So most searches for a free one begin at its end.
    taken_below: Fd,
}
impl<S: Sys> Law for Table<S> {
    /// Any files may be open, with any numbers.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Which numbers a new descriptor may have.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Numbers {
    pub(crate) from: Fd,
    /// The soft `RLIMIT_NOFILE`: getrlimit(2).
    pub(crate) below: Limit,
}
impl Numbers {
    /// Whether there are any, free or not.
    pub(crate) fn any(self) -> bool {
        is_below(self.from, self.below)
    }
}
fn is_below(fd: Fd, limit: Limit) -> bool {
    u64::from(fd.get()) < limit.0
}
fn after(fd: Fd) -> Option<Fd> {
    Fd::new(u64::from(fd.get()).saturating_add(1))
}

/// A process's descriptors.
///
/// What a call drops here ends at this CPU's next drain point, so before the program goes on.
pub(crate) struct Files<S: Sys> {
    table: Locked<Table<S>, ObjectL, S>,
}
impl<S: Sys> Files<S> {
    pub(crate) fn new() -> Files<S> {
        Files::of(Table::new())
    }
    fn of(table: Table<S>) -> Files<S> {
        let table = Locked::new(table);
        Files { table }
    }
    /// The file, for the whole of a call. Another thread may close the number meanwhile, or give it to another file. So
    /// ask once, and then don't use the number again.
    pub(crate) fn get<H: Level>(
        &self,
        at: &mut At<'_, H>,
        fd: Fd,
    ) -> Result<Ref<OpenFile<S>>, Errno> {
        self.table.with(at, |table, _| table.file(fd))
    }
    /// The lowest free number for a new file. EMFILE if there is none.
    ///
    /// A process's first three don't go by its limit: they are there before the program is, and execve(2) keeps
    /// descriptors above the limit too. So whoever starts one gives no limit here, and hears of nothing but
    /// ENOMEM.
    pub(crate) fn open(
        &self,
        at: &mut At<'_, Top>,
        file: Ref<OpenFile<S>>,
        numbers: Numbers,
        closes: CloseOnExec,
    ) -> Result<Fd, Errno> {
        self.add(at, numbers, |_| {
            Ok(Entry::Open(Descriptor { file, closes }))
        })
    }
    /// For a call that opens `N` new files at once, such as pipe2(2). It hears of EMFILE before it makes anything, and
    /// while `make` works the numbers are nobody else's. `make` may copy to the program, wait, and fail. Then they are
    /// free again, whatever the reason, so a call can't forget them. `at` finds the token in what `make` needs.
    ///
    /// Bare: a count of files.
    pub(crate) fn open_new<'a, C, E: From<Errno>, const N: usize>(
        &self,
        cx: &mut C,
        at: impl Fn(&mut C) -> &mut At<'a, Top>,
        numbers: Numbers,
        make: impl FnOnce(&mut C, [Fd; N]) -> Result<[Descriptor<S>; N], E>,
    ) -> Result<(), E> {
        let mut reserved = [None; N];
        let mut all = Ok(());
        for place in &mut reserved {
            match self.reserve(at(cx), numbers) {
                Ok(fd) => *place = Some(fd),
                Err(why) => {
                    all = Err(why.into());
                    break;
                }
            }
        }
        let made = match all {
            Ok(()) => make(cx, reserved.map(|fd| must(fd, "each has been reserved"))),
            Err(why) if wrong!(NoNumberIsHeardOfLate) => {
                make(cx, reserved.map(|fd| fd.unwrap_or(Fd::STDIN))).and(Err(why))
            }
            Err(why) => Err(why),
        };
        match made {
            Ok(mut files) => {
                let numbers = reserved.into_iter().flatten();
                if wrong!(AMarkComesAfterItsFile) {
                    let no = CloseOnExec(false);
                    let marks = files
                        .each_mut()
                        .map(|one| mem::replace(&mut one.closes, no));
                    self.fill(at(cx), numbers.clone().zip(files));
                    for (fd, closes) in numbers.zip(marks) {
                        self.set_closes_on_exec(at(cx), fd, closes)?
                    }
                    return Ok(());
                }
                let mut all = numbers.zip(files);
                if wrong!(FillsOneByOne) {
                    for one in all.by_ref() {
                        self.fill(at(cx), iter::once(one))
                    }
                }
                self.fill(at(cx), all);
                Ok(())
            }
            Err(why) => {
                if !wrong!(AReservedNumberIsLost) {
                    self.give_back(at(cx), reserved.into_iter().flatten())
                }
                Err(why)
            }
        }
    }
    fn reserve(&self, at: &mut At<'_, Top>, numbers: Numbers) -> Result<Fd, Errno> {
        self.add(at, numbers, |_| Ok(Entry::Reserved(CloseOnExec(false))))
    }
    /// All in one hold, so that no fork comes in between. It needs no memory, so it can't fail any more.
    fn fill(&self, at: &mut At<'_, Top>, all: impl Iterator<Item = (Fd, Descriptor<S>)>) {
        if wrong!(FillNeedsMemory) {
            drop(must(Room::<S>::new(at).ok(), "there is memory for a file"))
        }
        self.table
            .with(at, |table, _| all.for_each(|one| table.fill(one)))
    }
    fn give_back(&self, at: &mut At<'_, Top>, all: impl Iterator<Item = Fd>) {
        self.table.with(at, |table, _| {
            for fd in all {
                let reserved = matches!(table.take_out(fd), Some(Entry::Reserved(_)));
                check(reserved, "only its owner gives it back")
            }
        })
    }
    /// The lowest free number for a file that has one: dup(2), and `F_DUPFD` in fcntl(2). EBADF comes before EMFILE.
    pub(crate) fn dup(
        &self,
        at: &mut At<'_, Top>,
        old: Fd,
        numbers: Numbers,
        closes: CloseOnExec,
    ) -> Result<Fd, Errno> {
        let closes = if wrong!(DupKeepsCloseOnExec) {
            self.closes_on_exec(at, old)?
        } else {
            closes
        };
        self.add(at, numbers, |table| {
            let file = table.file(old)?;
            Ok(Entry::Open(Descriptor { file, closes }))
        })
    }
    fn add(
        &self,
        at: &mut At<'_, Top>,
        numbers: Numbers,
        entry: impl FnOnce(&Table<S>) -> Result<Entry<S>, Errno>,
    ) -> Result<Fd, Errno> {
        let early = if wrong!(NumberBeforeItsRoom) {
            self.table.with(at, |table, _| table.lowest_free(numbers))
        } else {
            None
        };
        // The program's own mistakes come before a lack of memory.
        let room = Room::new(at);
        self.table.with(at, |table, _| {
            let entry = entry(table)?;
            let free = early.or_else(|| table.lowest_free(numbers));
            let fd = free.ok_or(Errno::EMFILE)?;
            let room = room.map_err(no_memory)?;
            if wrong!(AReservationIsALook) && matches!(entry, Entry::Reserved(_)) {
                return Ok(fd);
            }
            let before = table.all.insert(room, fd, entry);
            check(before.is_none(), "a free number has no file");
            Ok(fd)
        })
    }
    /// Gives a file this very number too, and closes what had it: dup2(2) and dup3(2). The same number twice changes
    /// nothing, wherever the limit is. EBUSY if a call has reserved the number and has no file for it yet.
    pub(crate) fn dup_over(
        &self,
        at: &mut At<'_, Top>,
        old: Fd,
        new: Fd,
        below: Limit,
        closes: CloseOnExec,
    ) -> Result<Fd, Errno> {
        let early = if wrong!(DupOverInTwoSteps) {
            self.get(at, old).ok()
        } else {
            None
        };
        let room = Room::new(at);
        if wrong!(NoRoomClosesTheOld) && room.is_err() {
            self.close(at, new)?
        }
        let before = self.table.with(at, |table, _| {
            let file = early.map_or_else(|| table.file(old), Ok)?;
            if old == new {
                return Ok(None);
            }
            if !is_below(new, below) {
                return Err(Errno::EBADF);
            }
            let reserved = matches!(table.all.get(&new), Some(Entry::Reserved(_)));
            if reserved && !wrong!(DupCoversAReservedNumber) {
                return Err(Errno::EBUSY);
            }
            let room = room.map_err(no_memory)?;
            let entry = Entry::Open(Descriptor { file, closes });
            Ok(table.all.insert(room, new, entry))
        })?;
        drop(before);
        Ok(new)
    }
    /// close(2). Whoever is in the middle of a call with the file goes on with it.
    pub(crate) fn close<H: Level>(&self, at: &mut At<'_, H>, fd: Fd) -> Result<(), Errno> {
        let gone = self.table.with(at, |table, _| table.remove(fd));
        let gone = gone.ok_or(Errno::EBADF)?;
        if wrong!(CloseLeavesTheFile) {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            core::mem::forget(gone);
        }
        Ok(())
    }
    /// `F_GETFD`
    pub(crate) fn closes_on_exec<H: Level>(
        &self,
        at: &mut At<'_, H>,
        fd: Fd,
    ) -> Result<CloseOnExec, Errno> {
        self.table
            .with(at, |table, _| Ok(table.descriptor(fd)?.closes))
    }
    /// `F_SETFD`
    pub(crate) fn set_closes_on_exec<H: Level>(
        &self,
        at: &mut At<'_, H>,
        fd: Fd,
        closes: CloseOnExec,
    ) -> Result<(), Errno> {
        self.table.with(at, |table, _| {
            table.descriptor_mut(fd).ok_or(Errno::EBADF)?.closes = closes;
            Ok(())
        })
    }

    /// For close_range(2). Each descriptor is a hold of its own, as on Linux, so what another thread opens meanwhile may
    /// stay. Only marks them for `execve` if `only_on_exec`.
    pub(crate) fn close_range<H: Level>(
        &self,
        at: &mut At<'_, H>,
        FdRange { first, last }: FdRange,
        CloseRangeFlags { only_on_exec }: CloseRangeFlags,
    ) {
        self.walk(at, first, |table, fd| {
            if fd > last && !wrong!(RangeHasNoEnd) {
                return ControlFlow::Break(());
            }
            if !only_on_exec || wrong!(CloseRangeAlwaysCloses) {
                drop(table.remove(fd))
            } else {
                match table.all.get_mut(&fd) {
                    Some(Entry::Open(Descriptor { closes, .. })) => *closes = CloseOnExec(true),
                    Some(Entry::Reserved(closes)) if !wrong!(NobodyMarksAReservedNumber) => {
                        *closes = CloseOnExec(true)
                    }
                    Some(Entry::Reserved(_)) | None => {}
                }
            }
            ControlFlow::Continue(())
        })
    }
    /// For each number that isn't free, from `first` up, in a hold of its own.
    fn walk<H: Level>(
        &self,
        at: &mut At<'_, H>,
        first: Fd,
        mut each: impl FnMut(&mut Table<S>, Fd) -> ControlFlow<()>,
    ) {
        let mut from = Some(first);
        while let Some(start) = from {
            from = self.table.with(at, |table, _| {
                let (&fd, _) = table.all.starting_at(&start)?;
                each(table, fd).is_continue().then(|| after(fd))?
            })
        }
    }

    /// For a fork: the same files with the same numbers, as they were at one moment, with close-on-exec too. A number
    /// that is only reserved is free in the child. Take the copy before the child is committed, because it needs memory. If
    /// there is no child after all, drop it.
    pub(crate) fn copy_for_a_child(&self, at: &mut At<'_, Top>) -> Result<Files<S>, NoMemory> {
        let (mut torn, mut from) = (Table::new(), Some(Fd::STDIN));
        let mut rooms = Rooms::new();
        let mut in_steps = wrong!(CopyInSteps);
        if wrong!(CopyInManyHolds) {
            in_steps = true;
            let n = self.table.with(at, |table, _| table.each().count());
            rooms.add(at, n)?
        }
        if in_steps {
            loop {
                let next = self.table.with(at, |table, _| {
                    let (fd, Descriptor { file, closes }) = table.each_from(from).next()?;
                    let (file, closes) = (file.clone(), *closes);
                    Some((fd, Descriptor { file, closes }))
                });
                let Some((fd, descriptor)) = next else {
                    return Ok(Files::of(torn));
                };
                let room = rooms.take().map_or_else(|| Room::new(at), Ok)?;
                drop(torn.all.insert(room, fd, Entry::Open(descriptor)));
                from = after(fd)
            }
        }
        loop {
            // Another thread may have opened more since the last look. Each round has room for more than the one before,
            // and there are never more than the limit allows.
            match self.table.with(at, |table, _| table.copy(&mut rooms)) {
                Ok(copy) => return Ok(Files::of(copy)),
                Err(TooFewRooms { missing }) => rooms.add(at, missing)?,
            }
        }
    }
    /// For `execve`, once the new program can't fail any more: closes what has close-on-exec. It needs no memory. The
    /// process has one thread by then, so nobody sees it half done, and each descriptor is a hold of its own.
    pub(crate) fn close_for_exec<H: Level>(&self, at: &mut At<'_, H>) {
        self.walk(at, Fd::STDIN, |table, fd| {
            let closes = table.descriptor(fd).is_ok_and(|d| d.closes.0);
            if closes && !wrong!(ExecClosesNothing)
                || wrong!(OnlyThreeSurviveAnExec) && fd > Fd::STDERR
            {
                drop(table.remove(fd))
            }
            ControlFlow::Continue(())
        })
    }
    /// For a process's last thread: its files go before its parent hears of its end. It needs no memory.
    pub(crate) fn close_all<H: Level>(&self, at: &mut At<'_, H>) {
        let all = self
            .table
            .with(at, |table, _| mem::replace(table, Table::new()));
        drop(all)
    }
}
fn no_memory(NoMemory: NoMemory) -> Errno {
    Errno::ENOMEM
}
/// So many more are needed.
struct TooFewRooms {
    missing: usize,
}
/// Memory for the descriptors of a copy. An [`Array`] ends at 2 MiB, and a process may have more of them than fit there. So
/// this is a list of short ones.
struct Rooms<S: Sys> {
    parts: Array<Array<Room<S>, S>, S>,
}
impl<S: Sys> Rooms<S> {
    /// So that no part needs frames that lie side by side. The list of parts does, from 21,761 rooms on: 32 of them for
    /// 524,288. Without those, a fork says ENOMEM although there may be enough memory in small pieces.
    const PART: usize = PAGE / size_of::<Room<S>>();
    fn new() -> Rooms<S> {
        let parts = Array::new();
        Rooms { parts }
    }
    /// Bare: a count of rooms.
    fn len(&self) -> usize {
        self.parts.iter().map(|part| part.len()).sum()
    }
    /// Bare: a count of rooms.
    fn add(&mut self, at: &mut At<'_, Top>, mut n: usize) -> Result<(), NoMemory> {
        const PLACE: &str = "there is a place for it";
        while n > 0 {
            let some = n.min(Self::PART);
            let mut part = Array::new();
            part.reserve(at, some)?;
            for _ in 0..some {
                check(part.push(Room::new(at)?).is_ok(), PLACE);
            }
            self.parts.reserve(at, 1)?;
            check(self.parts.push(part).is_ok(), PLACE);
            n = n.saturating_sub(some)
        }
        Ok(())
    }
    fn take(&mut self) -> Option<Room<S>> {
        loop {
            if let Some(room) = self.parts.last_mut()?.pop() {
                return Some(room);
            }
            drop(self.parts.pop())
        }
    }
}
impl<S: Sys> Table<S> {
    const fn new() -> Table<S> {
        Table {
            all: Map::new(),
            taken_below: Fd::STDIN,
        }
    }
    /// If it's open.
    fn remove(&mut self, fd: Fd) -> Option<Entry<S>> {
        if self.descriptor(fd).is_err() && !wrong!(CloseTakesAReservedNumber) {
            return None;
        }
        self.take_out(fd)
    }
    fn fill(&mut self, (fd, descriptor): (Fd, Descriptor<S>)) {
        let entry = must(self.all.get_mut(&fd), "a reserved number stays");
        let Entry::Reserved(CloseOnExec(marked)) = *entry else {
            stop("only its owner fills a reserved number")
        };
        let Descriptor { file, closes } = descriptor;
        let closes = CloseOnExec(closes.0 || marked);
        *entry = Entry::Open(Descriptor { file, closes })
    }
    fn take_out(&mut self, fd: Fd) -> Option<Entry<S>> {
        let gone = self.all.remove(&fd)?;
        if !wrong!(CloseHidesTheNumber) {
            self.taken_below = self.taken_below.min(fd)
        }
        Some(gone)
    }
    fn file(&self, fd: Fd) -> Result<Ref<OpenFile<S>>, Errno> {
        Ok(self.descriptor(fd)?.file.clone())
    }
    fn descriptor(&self, fd: Fd) -> Result<&Descriptor<S>, Errno> {
        match self.all.get(&fd) {
            Some(Entry::Open(descriptor)) => Ok(descriptor),
            Some(Entry::Reserved(_)) | None => Err(Errno::EBADF),
        }
    }
    fn descriptor_mut(&mut self, fd: Fd) -> Option<&mut Descriptor<S>> {
        match self.all.get_mut(&fd)? {
            Entry::Open(descriptor) => Some(descriptor),
            Entry::Reserved(_) => None,
        }
    }
    /// Those that are open.
    fn each(&self) -> impl Iterator<Item = (Fd, &Descriptor<S>)> {
        self.each_from(Some(Fd::STDIN))
    }
    fn each_from(&self, from: Option<Fd>) -> impl Iterator<Item = (Fd, &Descriptor<S>)> {
        self.entries_from(from)
            .filter_map(|(fd, entry)| match entry {
                Entry::Open(descriptor) => Some((fd, descriptor)),
                Entry::Reserved(_) => None,
            })
    }
    fn entries_from(&self, mut from: Option<Fd>) -> impl Iterator<Item = (Fd, &Entry<S>)> {
        iter::from_fn(move || {
            let (&fd, entry) = self.all.starting_at(&from?)?;
            from = after(fd);
            Some((fd, entry))
        })
    }
    /// It walks up, one number after the other. If it starts where all are taken, it doesn't walk there again next time.
    fn lowest_free(&mut self, Numbers { from, below }: Numbers) -> Option<Fd> {
        let all_below = from <= self.taken_below || wrong!(GapIsForgotten);
        let mut next = Some(from.max(self.taken_below));
        if wrong!(NumberFromTheTop) {
            next = next.max(self.each().last().and_then(|(fd, _)| after(fd)))
        }
        while let Some(fd) = next.filter(|fd| is_below(*fd, below)) {
            if all_below {
                self.taken_below = fd
            }
            if self.all.get(&fd).is_none() {
                return Some(fd);
            }
            next = after(fd)
        }
        None
    }
    /// All of them or none, because half of a table is no copy.
    fn copy(&self, rooms: &mut Rooms<S>) -> Result<Table<S>, TooFewRooms> {
        let missing = self.each().count().saturating_sub(rooms.len());
        let enough = missing == 0 || wrong!(CopyForgetsTheNewest) && rooms.len() > 0;
        if !enough {
            return Err(TooFewRooms { missing });
        }
        let (mut all, mut taken_below) = (Map::new(), self.taken_below);
        for (fd, entry) in self.entries_from(Some(Fd::STDIN)) {
            let Entry::Open(Descriptor { file, closes }) = entry else {
                // Nobody has it in the copy.
                if !wrong!(ACopyHidesWhatWasReserved) {
                    taken_below = taken_below.min(fd)
                }
                continue;
            };
            let room = rooms.take();
            if wrong!(CopyForgetsTheNewest) && room.is_none() {
                break;
            }
            let room = must(room, "there is room for each of them");
            let (file, closes) = (file.clone(), *closes);
            let entry = Entry::Open(Descriptor { file, closes });
            let before = all.insert(room, fd, entry);
            check(before.is_none(), "each number is there once");
        }
        Ok(Table { all, taken_below })
    }
}

#[cfg(test)]
mod tests;
