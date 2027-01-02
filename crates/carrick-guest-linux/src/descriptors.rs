//! Open files, and the numbers that a process knows them by.
//!
//! Each change of a table is one hold of its lock, from looking up the old number to putting in the new one. Memory for
//! it is there before. So two CPUs never find the same number free, and `dup2` never sees half of another one.
//!
//! A loom model compiles this file too, by its path (`tests/model/open_files.rs`). So whatever is from its own crate comes
//! through the first `use`, and the model has something there that goes by the same name.
use super::{
    at_file::Writes,
    bell::Bell,
    counter::{Counter, Seen},
    devices::MemDevice,
    epoll::{Set, Watchers},
    fewer_in_the_model,
    flock::ItsLock,
    news::Watches,
    node::{Place, Shown},
    pidfd::Somebody,
    pipe::{Named, PipeId, Reading, Writing},
    signal,
    streams::Socket,
    tests_beside, wrong,
};
use carrick_kernel::{Found, Look, Stream};
use carrick_linux_abi::{
    Access, Blocks, CloseOnExec, CloseRangeFlags, Device, Errno, Fd, FdRange, FileInfo, Gid, Inode,
    Limit, Links, Mode, PollEvent, PollEvents, Position, Uid,
};
use carrick_mem::{Apart, Array, Map, Pool, Pooled, Ref, Row, Sys, TakeError, Vacant};
use carrick_sync::{
    At, Current, Drain, Ended, Gate, Killed, Law, Level, Locked, Mutex, ObjectL, PositionL, State,
    Top, Until,
};
use carrick_wire::{InARow, StreamId, check, must, stop};
use core::{iter, mem, ops::ControlFlow, time::Duration};

#[cfg(carrick_planted)]
use super::Attr;

/// What a descriptor stands for. `dup` and a fork share it with its flags, and whoever is in the middle of a call has it
/// too. It's closed when the last [`Ref`] goes.
pub(crate) struct OpenFile<S: Sys> {
    /// Nobody can run the file that it may write to. It's the first part, so it goes before the file does.
    _writes: Option<Writes<S>>,
    what: What<S>,
    /// What it was opened for. That never changes.
    access: Access,
    flags: Locked<FileFlags, ObjectL, S>,
    /// What else it was opened with. That never changes either.
    kept: Kept,
    /// What it has of its file's locks, from its first flock(2) on.
    lock: Locked<LockOf<S>, ObjectL, S>,
    /// The sets that watch it.
    watchers: Watchers<S>,
    /// Only in a planted build (`AStatusIsKept`): what `open` saw before any later wait.
    #[cfg(carrick_planted)]
    kept_attr: Option<Attr>,
}
pub(crate) enum What<S: Sys> {
    /// null(4) and its like. Whoever has opened one by its path has still the file that is there: `cp` looks whether `stat` and `fstat` mean
    /// the same one. Without a place it's the null device that a program begins with, if nobody has given it an input or wants its output.
    Device(MemDevice, Option<Place<S>>),
    /// The program's standard input, from the host.
    Input(Ref<Stream<S>>),
    /// Its standard output or its error output, to the host.
    Output(Ref<Stream<S>>),
    /// pipe(7). Each of its two ends is one open file.
    Reading(Reading<S>),
    Writing(Writing<S>),
    /// fifo(7): a pipe with a name. One open file may have both of its ends.
    Named(Named<S>),
    /// eventfd(2).
    Counter(Ref<Counter<S>>),
    /// timerfd_create(2). A clock has the timer too, and may still call as the file goes.
    Timer(Ref<Bell<S>>),
    /// epoll(7): a set of other files.
    Set(Set<S>),
    /// pidfd_open(2). Nobody reads or writes there.
    Somebody(Somebody<S>),
    /// signalfd(2). It has only a set: the signals are those of whoever reads.
    Signals(Watches<S>),
    /// socket(2). What poll(2) says of it is in its face, and this has the rest.
    Socket(Ref<Socket<S>>),
    /// A file in a tree (image or made-up), and its read state.
    File(Place<S>, Reads<S>),
    /// The same for a list of its names. Whoever lists has this place until the names are copied, and whoever seeks waits for that, as
    /// on Linux: [`in_turn`](crate::folders::in_turn).
    Folder(Place<S>, Mutex<List, PositionL, S>),
    /// Only a place in the tree: `O_PATH` in open(2). It can be a link too.
    Place(Place<S>),
}
/// Per-open read state for [`What::File`]: in-place (image) or generated text (made-up).
pub(crate) enum Reads<S: Sys> {
    InPlace(Mutex<Next, PositionL, S>),
    Text(Mutex<TextState<S>, PositionL, S>),
}
/// Buffered generated text and current read position for one open made-up file.
pub(crate) struct TextState<S: Sys> {
    pub(crate) shown: Shown<S>,
    pub(crate) pos: Next,
}
impl<S: Sys> Law for TextState<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Where the next read begins. After a `dup` and a fork there is still only one of these, because it belongs to the open file.
pub(crate) struct Next {
    at: Position,
    sets: Sets,
}
/// How often somebody has set a position. A read that puts one back asks whether its own set was the last. The place alone can't say that, because somebody
/// may have gone to the very same one since.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sets(u64);
impl Next {
    pub(crate) fn beginning() -> Next {
        Next {
            at: Position::START,
            sets: Sets(0),
        }
    }
    pub(crate) fn at(&self) -> Position {
        self.at
    }
    /// Each of these counts, also one to where it is already. What comes back stands for this one.
    pub(crate) fn set(&mut self, to: Position) -> Sets {
        self.at = to;
        self.sets.0 = self.sets.0.wrapping_add(1);
        self.sets
    }
    /// One that came to nothing goes back to where it was, and doesn't count: as if nobody had been there. Only for the last one, [`Next::is_as_of`].
    /// Its number is given again, and by then nobody asks for it any more.
    pub(crate) fn undo(&mut self, set: Sets, was: Position) {
        self.at = was;
        self.sets.0 = set.0.wrapping_sub(1);
    }
    /// Nobody has set it since then.
    pub(crate) fn is_as_of(&self, sets: Sets) -> bool {
        self.sets == sets
    }
}
impl Law for Next {
    /// It may be behind the end, wherever that is now.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// How far a folder's names have been read.
pub(crate) struct List {
    pub(crate) next: Next,
    /// The place behind the last name that it shows, as its first read has found it. Without that a program that renames each name that it gets would
    /// never be done, because a new name comes last.
    pub(crate) end: Option<Position>,
}
impl List {
    pub(crate) fn beginning() -> List {
        List {
            next: Next::beginning(),
            end: None,
        }
    }
}
impl Law for List {
    /// Its folder may have changed since, or be gone.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What `F_SETFL` can change: fcntl(2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FileFlags {
    pub(crate) append: bool,
    pub(crate) nonblocking: bool,
    /// At a pipe's writing end: what it writes are packets. For a file it changes nothing, because there is no cache that a read could go around.
    pub(crate) direct: bool,
    /// The same. No read changes a time.
    pub(crate) no_atime: bool,
}
/// What open(2) was given, and only `F_GETFL` still shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Kept {
    pub(crate) folder: bool,
    pub(crate) no_follow: bool,
    /// `O_DSYNC`, and `O_SYNC` has both.
    pub(crate) data_sync: bool,
    pub(crate) file_sync: bool,
    pub(crate) signals: bool,
}
impl Law for FileFlags {
    /// Any of them go together.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// An open file's [`ItsLock`], once it has one.
struct LockOf<S: Sys>(Option<ItsLock<S>>);
impl<S: Sys> Law for LockOf<S> {
    /// It comes once, and then it stays.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for OpenFile<S> {
    /// A stream has a last of its own.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        // First, so that no set hears of this file's own end.
        self.watchers.close(at);
        match &self.what {
            What::Device(..) | What::Input(_) | What::Output(_) => {}
            // A socket closes with the last of those who have it.
            What::Counter(_) | What::Somebody(_) | What::Signals(_) | What::Socket(_) => {}
            What::Timer(bell) => bell.close(at),
            What::File(..) | What::Folder(..) | What::Place(_) => {}
            What::Reading(end) => end.close(at),
            What::Writing(end) => end.close(at),
            What::Named(named) => named.close(at),
            What::Set(set) => set.close(at),
        }
    }
}
impl<S: Sys> OpenFile<S> {
    pub(crate) fn new(what: What<S>, access: Access) -> OpenFile<S> {
        OpenFile::opened(what, access, FileFlags::default(), Kept::default())
    }
    /// The first descriptor can have it now. Without memory it goes here as it would at its end, because others may know of it already: whoever waits
    /// for the other end of its pipe.
    pub(crate) fn has_a_place(
        self,
        at: &mut At<'_, Top>,
        all: &'static Pool<OpenFile<S>>,
    ) -> Result<Ref<OpenFile<S>>, TakeError> {
        let mut file = Some(self);
        let take = || must(file.take(), "it's made once");
        let made = Ref::made(at, all, take, |_| ());
        if let Some(mut file) = file
            && !wrong!(AFileWithoutRoomStaysOpen)
        {
            file.last(&mut at.lend())
        }
        made
    }
    /// By its path.
    pub(crate) fn opened(
        what: What<S>,
        access: Access,
        flags: FileFlags,
        kept: Kept,
    ) -> OpenFile<S> {
        let flags = Locked::new(flags);
        OpenFile {
            _writes: None,
            what,
            access,
            flags,
            kept,
            lock: Locked::new(LockOf(None)),
            watchers: Watchers::default(),
            #[cfg(carrick_planted)]
            kept_attr: None,
        }
    }
    /// Until its last user has gone.
    pub(crate) fn writes_to(&mut self, writes: Option<Writes<S>>) {
        self._writes = writes
    }
    #[cfg(carrick_planted)]
    pub(crate) fn with_kept_attr(mut self, attr: Attr) -> Self {
        self.kept_attr = Some(attr);
        self
    }
    #[cfg(carrick_planted)]
    pub(crate) fn kept_attr(&self) -> Option<Attr> {
        self.kept_attr
    }
    pub(crate) fn what(&self) -> &What<S> {
        &self.what
    }
    /// Where it is in a tree, for whoever is still opening it. A pipe with a name has kept its file already.
    pub(crate) fn place_mut(&mut self) -> Option<&mut Place<S>> {
        match &mut self.what {
            What::Device(_, place) => place.as_mut(),
            What::File(place, _) | What::Folder(place, _) | What::Place(place) => Some(place),
            What::Input(_)
            | What::Output(_)
            | What::Reading(_)
            | What::Writing(_)
            | What::Counter(_)
            | What::Timer(_)
            | What::Set(_)
            | What::Somebody(_)
            | What::Signals(_)
            | What::Named(_)
            | What::Socket(_) => None,
        }
    }
    pub(crate) fn watchers(&self) -> &Watchers<S> {
        &self.watchers
    }
    pub(crate) fn access(&self) -> Access {
        self.access
    }
    pub(crate) fn kept(&self) -> Kept {
        self.kept
    }
    pub(crate) fn flags<H: Level>(&self, at: &mut At<'_, H>) -> FileFlags {
        self.flags.with(at, |flags, _| *flags)
    }
    /// `None` if nobody has asked for a lock through it yet.
    pub(crate) fn lock<H: Level>(&self, at: &mut At<'_, H>) -> Option<ItsLock<S>> {
        self.lock.with(at, |lock, _| lock.0.clone())
    }
    /// It has this one from now on, if it has none. If another thread was faster, theirs counts.
    pub(crate) fn gets_a_lock<H: Level>(&self, at: &mut At<'_, H>, own: &ItsLock<S>) -> ItsLock<S> {
        self.lock.with(at, |lock, _| {
            if wrong!(ALockGoesWithItsCall) {
                return own.clone();
            }
            lock.0.get_or_insert_with(|| own.clone()).clone()
        })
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
    /// For fstat(2). What is in an image says itself what it is, so whoever wants to know that asks the node.
    pub(crate) fn info(&self) -> Result<FileInfo, NoInfo<'_, S>> {
        Ok(match &self.what {
            What::Device(_, None) => the_null_device(),
            What::Device(_, Some(_)) if wrong!(AnOpenNullIsAnotherFile) => the_null_device(),
            What::Input(stream) | What::Output(stream) => a_stream(stream.id()),
            What::Reading(end) => a_pipe(end.id()),
            What::Writing(end) => a_pipe(end.id()),
            What::Named(named) => return Err(NoInfo::Of(named.place())),
            What::File(place, _)
            | What::Folder(place, _)
            | What::Place(place)
            | What::Device(_, Some(place)) => return Err(NoInfo::Of(place)),
            What::Counter(_)
            | What::Timer(_)
            | What::Set(_)
            | What::Somebody(_)
            | What::Signals(_)
            | What::Socket(_) => {
                return Err(NoInfo::NobodyKnows);
            }
        })
    }
    /// What poll(2) finds now, whether or not anybody has asked for it. What a signalfd shows goes by who asks, and what a timer shows
    /// by how late it is, so their own files say that.
    pub(crate) fn found<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        match &self.what {
            // Only its bytes, and nothing about room *(Linux 6.12)*.
            What::Device(MemDevice::Random, _) if !wrong!(RandomIsPolledAsAnyFile) => {
                PollEvent::IN.with(PollEvent::RDNORM)
            }
            // Whoever reads or writes there never waits.
            What::Device(..) | What::File(..) | What::Folder(..) => PollEvent::IN
                .with(PollEvent::RDNORM)
                .with(PollEvent::OUT)
                .with(PollEvent::WRNORM),
            What::Place(_) => PollEvent::NVAL.into(),
            What::Input(from) => found_in(from.look_for_bytes(at)),
            What::Output(to) => found_at(to.look(at)),
            What::Reading(end) => end.takes().look(at),
            What::Writing(end) => end.puts().look(at),
            What::Named(named) => named.look(at),
            What::Counter(counter) => found_of(counter.look(at)),
            What::Set(set) => set.look(at),
            What::Somebody(one) => one.look(at),
            What::Socket(one) => one.look(at),
            What::Signals(_) | What::Timer(_) => PollEvents::NONE,
        }
    }
}
/// Why an open file doesn't say what it is.
pub(crate) enum NoInfo<'a, S: Sys> {
    /// It's in a tree, so the node says it.
    Of(&'a Place<S>),
    /// Nobody has asked real Linux yet.
    NobodyKnows,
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
/// It has neither RDNORM nor WRNORM, as on Linux.
fn found_of(Seen { something, room }: Seen) -> PollEvents {
    let mut found = PollEvents::NONE;
    if something {
        found = found.with(PollEvent::IN)
    }
    if room {
        found = found.with(PollEvent::OUT)
    }
    found
}
/// Like a pipe's reading end. The end shows once all the bytes before it are read, because the host isn't asked for more until then.
fn found_in(input: Found) -> PollEvents {
    match input {
        Found::Bytes { .. } => PollEvent::IN.with(PollEvent::RDNORM),
        Found::Nothing => PollEvents::NONE,
        Found::Over => PollEvents::NONE.with(PollEvent::HUP),
        Found::Broken(_) => PollEvents::NONE.with(PollEvent::ERR),
    }
}
/// 1:3 in null(4), and everybody may read and write it.
fn the_null_device() -> FileInfo {
    FileInfo {
        device: Device(5),
        inode: Inode(1),
        mode: Mode(0o020_666),
        is: Device::NULL,
        ..a_stream(StreamId(0))
    }
}
/// A pipe, as an input or an output is under Docker: pipe(7). It is root's, and only root may use it. There's no clock yet for its
/// times, so they are all 1970.
fn a_stream(id: StreamId) -> FileInfo {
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
        ..a_stream(StreamId(0))
    }
}

/// Close-on-exec belongs to the number, and not to the file.
pub(crate) struct Descriptor<S: Sys> {
    pub(crate) file: Ref<OpenFile<S>>,
    pub(crate) closes: CloseOnExec,
}
impl<S: Sys> Clone for Descriptor<S> {
    fn clone(&self) -> Self {
        let (file, closes) = (self.file.clone(), self.closes);
        Descriptor { file, closes }
    }
}
/// What a number in the table stands for.
enum Entry<S: Sys> {
    Open(Descriptor<S>),
    /// A call has it, and hasn't got its file yet. A program can't use the number, close it or cover it. But
    /// close_range(2) can mark it for `execve` already, and its file is marked then.
    Reserved(CloseOnExec),
    /// A low number that was closed keeps its place in the map until the table goes, so `dup`, `dup2`, `open`,
    /// and `fcntl(F_DUPFD*)` back into it need no memory.
    Closed,
}
impl<S: Sys> Clone for Entry<S> {
    fn clone(&self) -> Self {
        match self {
            Entry::Open(descriptor) => Entry::Open(descriptor.clone()),
            Entry::Reserved(closes) => Entry::Reserved(*closes),
            Entry::Closed => Entry::Closed,
        }
    }
}
/// Numbers below this keep their place in the table once closed: 64 places are enough for the
/// redirects and pipes of a shell, and fit in one [`LowSet`].
const KEPT_BELOW: u32 = 64;
fn is_low(fd: Fd) -> bool {
    fd.get() < KEPT_BELOW
}
/// Which of the descriptors below [`KEPT_BELOW`] belong to a set.
#[derive(Clone, Copy)]
struct LowSet(u64);
impl LowSet {
    const EMPTY: Self = Self(0);
    const ALL: Self = Self(u64::MAX);
    fn bit(fd: Fd) -> Option<Self> {
        is_low(fd).then(|| Self(1u64.wrapping_shl(fd.get())))
    }
    fn insert(&mut self, fd: Fd) {
        if let Some(bit) = Self::bit(fd) {
            self.0 |= bit.0;
        }
    }
    fn remove(&mut self, fd: Fd) {
        if let Some(bit) = Self::bit(fd) {
            self.0 &= !bit.0;
        }
    }
    fn complement(self) -> Self {
        Self(!self.0)
    }
    fn is_empty(self) -> bool {
        self.0 == 0
    }
    #[cfg(test)]
    fn has(self, fd: Fd) -> bool {
        Self::bit(fd).is_some_and(|bit| self.0 & bit.0 != 0)
    }
    /// The lowest descriptor in this set that is at least `from` (which must be below [`KEPT_BELOW`]).
    fn lowest_from(self, from: Fd) -> Option<Fd> {
        let above = self.0 & (!0u64).wrapping_shl(from.get());
        (above != 0).then(|| {
            must(
                Fd::new(u64::from(above.trailing_zeros())),
                "below KEPT_BELOW is a descriptor",
            )
        })
    }
    /// Removes and returns the lowest descriptor in this set.
    fn pop_lowest(&mut self) -> Option<Fd> {
        if self.0 == 0 {
            return None;
        }
        let n = self.0.trailing_zeros();
        self.0 &= self.0.wrapping_sub(1);
        Some(must(
            Fd::new(u64::from(n)),
            "below KEPT_BELOW is a descriptor",
        ))
    }
}
type Room<S> = Vacant<Fd, Entry<S>, S, Row<Fd>>;
type Taken<S> = Map<Fd, Entry<S>, S, Row<Fd>>;
/// Whoever changes it does that in [`insert`](Table::insert), [`take_out`](Table::take_out), [`fill`](Table::fill) or
/// [`marks`](Table::marks). They change the copies too.
struct Table<S: Sys> {
    all: Taken<S>,
    /// Descriptors below [`KEPT_BELOW`] that are free (absent from `all` or `Entry::Closed`).
    free_low: LowSet,
    /// Descriptors below [`KEPT_BELOW`] currently kept as `Entry::Closed` in `all`.
    kept_closed: LowSet,
    /// How many of them are only reserved.
    ///
    /// Bare: a count of numbers.
    reserved: usize,
    /// Forks that are in the middle of copying it.
    copies: Map<Nth, Half<S>, S>,
}
/// Which of the forks that copy one table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Nth(u32);
impl Nth {
    fn next(self) -> Nth {
        Nth(must(self.0.checked_add(1), "2^32 forks at once"))
    }
}
/// A child's table that isn't whole yet. Whatever it has is as it is in its parent's, and so are the numbers that are only
/// reserved. So whoever gives such a number its file needs no memory for the child's.
struct Half<S: Sys> {
    all: Taken<S>,
    /// It has every number below this one that its parent has.
    done_below: Fd,
}
/// So many numbers are copied in one hold of the lock. Meanwhile the process's other threads can't look up a
/// file.
const AT_ONCE: usize = fewer_in_the_model!(64);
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

/// Whether an `O_PATH` descriptor ([`What::Place`]) is accepted when marking close-on-exec.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlaceToo {
    Yes,
    No,
}

/// At most so many forks copy one table at once. Each active copy is updated inside one `ObjectL`
/// hold on every mutation ([`Table::each_copy`]), and [`Table::starts_a_copy`] probes active copies.
/// Bounding active copies keeps every hold well below `STEPS_IN_ONE_HOLD` even when many sibling
/// threads fork concurrently.
const MOST_COPIES: usize = 8;

/// How many forks currently hold a copy slot for one [`Files`].
struct CopySlots(usize);
#[derive(Clone, Copy, Debug)]
struct WantCopy;
impl State for CopySlots {
    type Shared = ();
    type Want = WantCopy;
    type Got = ();
    const NAME: &'static str = "descriptor copy slots";
    const FIFO: bool = true;
    fn ready(&self, _: &(), _: &WantCopy) -> bool {
        self.0 < MOST_COPIES || wrong!(UnlimitedCopies)
    }
    fn take(&mut self, _: &(), _: &WantCopy) {
        self.0 = self.0.saturating_add(1);
    }
}
impl CopySlots {
    fn release(&mut self) {
        check(self.0 > 0, "a copy slot released twice");
        self.0 = self.0.saturating_sub(1);
    }
}

/// A process's descriptors.
///
/// What a call drops here ends at this CPU's next drain point, so before the program goes on.
pub(crate) struct Files<S: Sys> {
    table: Locked<Table<S>, ObjectL, S>,
    copy_slots: Gate<CopySlots, ObjectL, S>,
}
impl<S: Sys> Files<S> {
    pub(crate) fn new() -> Files<S> {
        Files::of(Table::new())
    }
    fn of(table: Table<S>) -> Files<S> {
        let table = Locked::new(table);
        let copy_slots = Gate::new(CopySlots(0));
        Files { table, copy_slots }
    }
    fn release_copy_slot(&self, at: &mut At<'_, Top>) {
        self.copy_slots.with(at, |slots, _| slots.release());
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
    /// The highest number that means a file, or that had meant one and is kept. `None` if there is none.
    pub(crate) fn highest<H: Level>(&self, at: &mut At<'_, H>) -> Option<Fd> {
        self.table
            .with(at, |table, _| table.all.up_to(&Fd::LAST).map(|(&fd, _)| fd))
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
    ) -> Result<Fd, NoChange> {
        self.add(at, numbers, |_| {
            let file = file.clone();
            Ok(Entry::Open(Descriptor { file, closes }))
        })
    }
    /// For a call that opens `N` new files at once, such as pipe2(2). It hears of EMFILE before it makes anything, and
    /// while `make` works the numbers are nobody else's. `make` may copy to the program, wait, and fail. Then they are
    /// free again, whatever the reason, so a call can't forget them. `at` finds the token in what `make` needs.
    ///
    /// Bare: a count of files.
    pub(crate) fn open_new<'a, C, E: From<NoChange>, const N: usize>(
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
                        self.set_closes_on_exec(at(cx), fd, closes)
                            .map_err(NoChange::from)?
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
    fn reserve(&self, at: &mut At<'_, Top>, numbers: Numbers) -> Result<Fd, NoChange> {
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
    ) -> Result<Fd, NoChange> {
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
        entry: impl Fn(&Table<S>) -> Result<Entry<S>, Errno>,
    ) -> Result<Fd, NoChange> {
        let early = if wrong!(NumberBeforeItsRoom) {
            self.table.with(at, |table, _| table.lowest_free(numbers))
        } else {
            None
        };
        self.change_from(at, 0, |table, rooms| {
            let entry = entry(table)?;
            let free = early.or_else(|| table.lowest_free(numbers));
            let fd = free.ok_or(Errno::EMFILE)?;
            if wrong!(AReservationIsALook) && matches!(entry, Entry::Reserved(_)) {
                return Ok(fd);
            }
            let before = table.insert(rooms, fd, entry)?;
            check(
                matches!(before, None | Some(Entry::Closed)),
                "a free number has no file",
            );
            Ok(fd)
        })
    }
    /// A change that may need memory, in one hold of the lock. The program's own mistakes come before a lack of memory.
    ///
    /// A new number may have to go into the copies of forks as well. Then nothing has changed yet, and `change` is asked
    /// again with memory for these too. Starts with `initial` rooms before the first hold of the lock.
    ///
    /// Bare: a count of rooms.
    fn change_from<R>(
        &self,
        at: &mut At<'_, Top>,
        initial: usize,
        change: impl Fn(&mut Table<S>, &mut Rooms<S>) -> Result<R, Refused>,
    ) -> Result<R, NoChange> {
        let (mut rooms, mut missing) = (Rooms::new(), initial);
        loop {
            let memory = rooms.add(at, missing);
            missing = match self.table.with(at, |table, _| change(table, &mut rooms)) {
                Ok(done) => return Ok(done),
                Err(Refused::Mistake(why)) => return Err(why.into()),
                Err(Refused::TooFewRooms(TooFewRooms { missing })) => missing,
            };
            memory?
        }
    }
    /// Gives a file this very number too, and closes what had it: dup2(2) and dup3(2). The same number twice changes
    /// nothing, wherever the limit is. Overwriting an open number reuses its place and needs no memory. EBUSY if a call has
    /// reserved the number and has no file for it yet.
    pub(crate) fn dup_over(
        &self,
        at: &mut At<'_, Top>,
        old: Fd,
        new: Fd,
        below: Limit,
        closes: CloseOnExec,
    ) -> Result<Fd, NoChange> {
        let early = if wrong!(DupOverInTwoSteps) {
            self.get(at, old).ok()
        } else {
            None
        };
        if wrong!(NoRoomClosesTheOld) && old != new && Room::<S>::new(at).is_err() {
            let _closed = self.close(at, new);
            return Err(Errno::ENOMEM.into());
        }
        let before = self.change_from(at, 0, |table, rooms| {
            let file = early.clone().map_or_else(|| table.file(old), Ok)?;
            if old == new {
                return Ok(None);
            }
            if !is_below(new, below) {
                return Err(Errno::EBADF.into());
            }
            let reserved = matches!(table.all.get(&new), Some(Entry::Reserved(_)));
            if reserved && !wrong!(DupCoversAReservedNumber) {
                return Err(Errno::EBUSY.into());
            }
            Ok(table.insert(rooms, new, Entry::Open(Descriptor { file, closes }))?)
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
        self.mark_closes_on_exec(at, fd, closes, PlaceToo::Yes)
    }
    /// `FIOCLEX` and `FIONCLEX`: refuses an `O_PATH` descriptor in the same hold so another thread
    /// cannot swap one into `fd` between checking and marking.
    pub(crate) fn set_closes_on_exec_of_file<H: Level>(
        &self,
        at: &mut At<'_, H>,
        fd: Fd,
        closes: CloseOnExec,
    ) -> Result<(), Errno> {
        self.mark_closes_on_exec(at, fd, closes, PlaceToo::No)
    }
    fn mark_closes_on_exec<H: Level>(
        &self,
        at: &mut At<'_, H>,
        fd: Fd,
        closes: CloseOnExec,
        place: PlaceToo,
    ) -> Result<(), Errno> {
        self.table.with(at, |table, _| {
            let descriptor = table.descriptor(fd)?;
            if place == PlaceToo::No && matches!(descriptor.file.what(), What::Place(_)) {
                return Err(Errno::EBADF);
            }
            table.marks(fd, closes);
            Ok(())
        })
    }

    /// For close_range(2). Each descriptor is a hold of its own, as on Linux, so what another thread opens meanwhile may
    /// stay. Only marks them for `execve` if `only_on_exec`. What is left of the range is for the next stretch.
    pub(crate) fn close_range<H: Level>(
        &self,
        at: &mut At<'_, H>,
        FdRange { first, last }: FdRange,
        CloseRangeFlags { only_on_exec }: CloseRangeFlags,
    ) -> Option<FdRange> {
        let first = self.walk(at, first, |table, fd| {
            if fd > last && !wrong!(RangeHasNoEnd) {
                return ControlFlow::Break(());
            }
            if !only_on_exec || wrong!(CloseRangeAlwaysCloses) {
                drop(table.remove(fd))
            } else if table.descriptor(fd).is_ok() || !wrong!(NobodyMarksAReservedNumber) {
                table.marks(fd, CloseOnExec(true))
            }
            ControlFlow::Continue(())
        })?;
        if wrong!(ALaterStretchHasNoEnd) {
            return FdRange::new(first.get().into(), u32::MAX.into());
        }
        Some(FdRange { first, last })
    }
    /// So many descriptors are closed in one stretch, in less than 50 µs. A process may have 524,288 of them, and all in one
    /// stretch took more than 130 ms.
    const IN_ONE_STRETCH: usize = 128;
    /// For each number that isn't free, from `first` up, in a hold of its own. After one stretch it says where the next one
    /// begins, and until then its caller has to [`breathe`](carrick_kernel::Cx::breathe).
    fn walk<H: Level>(
        &self,
        at: &mut At<'_, H>,
        first: Fd,
        mut each: impl FnMut(&mut Table<S>, Fd) -> ControlFlow<()>,
    ) -> Option<Fd> {
        let mut from = first;
        let mut done = 0;
        while done < Self::IN_ONE_STRETCH || wrong!(ClosingIsOneStretch) {
            from = self.table.with(at, |table, _| {
                let (fd, _) = if wrong!(AClosedLowNumberCostsAnExec) {
                    table
                        .all
                        .starting_at(&from)
                        .map(|(&fd, entry)| (fd, entry))?
                } else {
                    table.next_taken(from)?
                };
                each(table, fd).is_continue().then(|| fd.after())?
            })?;
            done = done.saturating_add(1)
        }
        if wrong!(ALaterStretchSkipsOne) {
            return from.after();
        }
        Some(from)
    }

    /// For `execve`, once the new program can't fail any more: closes what has close-on-exec, from this number up,
    /// and gives back every closed low descriptor place kept since the last exec. It needs no memory. The process
    /// has one thread by then, so nobody sees it half done, and each descriptor is a hold of its own. Says where
    /// the next stretch begins.
    ///
    /// So no fork is half way through the table either. If one ever is, it hears of these as of any other close.
    pub(crate) fn close_for_exec<H: Level>(&self, at: &mut At<'_, H>, first: Fd) -> Option<Fd> {
        let next = self.walk(at, first, |table, fd| {
            let closes = table.descriptor(fd).is_ok_and(|d| d.closes.0);
            if closes && !wrong!(ExecClosesNothing)
                || wrong!(OnlyThreeSurviveAnExec) && fd > Fd::STDERR
            {
                drop(if wrong!(NoCopyHearsOfAnExec) {
                    table.mark_free(fd);
                    table.all.remove(&fd)
                } else {
                    table.remove_for_exec(fd)
                })
            }
            ControlFlow::Continue(())
        });
        if next.is_none() && !wrong!(AClosedLowNumberSurvivesAnExec) {
            self.table.with(at, |table, _| table.drop_closed_low());
        }
        next
    }
    /// For a process's last thread: its files go before its parent hears of its end. It needs no memory. One short hold takes
    /// them all out, and then they are closed without the lock, from the highest number down, as on Linux. A file that has
    /// several ends with the last of them, so here its lowest one counts. On Linux its highest one does.
    pub(crate) fn close_all<H: Level>(&self, at: &mut At<'_, H>) -> Closing<S> {
        let table = self
            .table
            .with(at, |table, _| mem::replace(table, Table::new()));
        Closing(table.all.apart())
    }
}
/// What a process had open at its end. What is left goes with this.
pub(crate) struct Closing<S: Sys>(Apart<Fd, Entry<S>, S, Row<Fd>>);
impl<S: Sys> Closing<S> {
    /// Closes one stretch of them. If there may be more, the caller has to [pause](carrick_kernel::LastOut::pauses) before the
    /// next one.
    pub(crate) fn goes_on(&mut self) -> bool {
        let most = Files::<S>::IN_ONE_STRETCH;
        self.0.by_ref().take(most).map(drop).count() == most
    }
}
/// Why a call has changed no number.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NoChange {
    /// The program hears of it.
    Refused(Errno),
    /// Its thread was killed while it waited for memory. That's no lack of memory, and nobody hears of ENOMEM.
    Killed(Killed),
}
impl NoChange {
    /// For a process that has no program yet. It gives no limit and no number of its own, so all that it can be refused is memory.
    pub(crate) fn at_the_start(self) -> TakeError {
        match self {
            NoChange::Refused(_) => TakeError::NoMemory,
            NoChange::Killed(why) => why.into(),
        }
    }
}
impl From<Errno> for NoChange {
    fn from(why: Errno) -> Self {
        NoChange::Refused(why)
    }
}
impl From<TakeError> for NoChange {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => Errno::ENOMEM.into(),
            TakeError::Killed(why) => NoChange::Killed(why),
        }
    }
}
/// Why nothing has changed.
enum Refused {
    /// The program's own.
    Mistake(Errno),
    TooFewRooms(TooFewRooms),
}
impl From<Errno> for Refused {
    fn from(why: Errno) -> Self {
        Refused::Mistake(why)
    }
}
impl From<TooFewRooms> for Refused {
    fn from(few: TooFewRooms) -> Self {
        Refused::TooFewRooms(few)
    }
}
/// So many more are needed.
struct TooFewRooms {
    missing: usize,
}
/// Memory for new descriptors. Most often it's for one, and that needs no list.
struct Rooms<S: Sys> {
    one: Option<Room<S>>,
    more: Array<Room<S>, S>,
}
impl<S: Sys> Rooms<S> {
    fn new() -> Rooms<S> {
        let (one, more) = (None, Array::new());
        Rooms { one, more }
    }
    /// Are there so many?
    ///
    /// Bare: a count of rooms.
    fn has(&self, n: usize) -> Result<(), TooFewRooms> {
        let there = self.more.len().saturating_add(self.one.is_some().into());
        match n.saturating_sub(there) {
            0 => Ok(()),
            missing => Err(TooFewRooms { missing }),
        }
    }
    /// Bare: a count of rooms.
    fn add(&mut self, at: &mut At<'_, Top>, mut n: usize) -> Result<(), TakeError> {
        if n > 0 && self.one.is_none() {
            self.one = Some(Room::new(at)?);
            n = n.saturating_sub(1)
        }
        self.more.reserve(at, n)?;
        for _ in 0..n {
            let there = self.more.push(Room::new(at)?);
            check(there.is_ok(), "there is a place for it")
        }
        Ok(())
    }
    fn take(&mut self) -> Option<Room<S>> {
        self.more.pop().or_else(|| self.one.take())
    }
}
/// A fork that copies a table, in as many holds of the lock as that needs. The child gets the same files with the same numbers,
/// as they were at one moment, with close-on-exec too. A number that is only reserved is free in the child. Take the copy
/// before the child is committed, because it needs memory. If there is no child after all, call [`breaks_off`](Copying::breaks_off).
///
/// That moment is the last hold of the lock. What others change before it goes into the copy as well: see [`Half`].
#[must_use = "advance with goes_on until done, or call breaks_off to release the copy slot"]
pub(crate) struct Copying<'a, S: Sys> {
    from: &'a Files<S>,
    nth: Nth,
    rooms: Rooms<S>,
    /// For the next hold.
    ///
    /// Bare: a count of rooms.
    missing: usize,
    has_slot: bool,
}
impl<S: Sys> Drop for Copying<'_, S> {
    fn drop(&mut self) {
        if wrong!(AFailedForkLeavesItsCopy) {
            return;
        }
        if wrong!(BrokenCopyKeepsCopySlot) {
            return;
        }
        check(
            !self.has_slot,
            "a descriptor copy was dropped without releasing its slot",
        )
    }
}
impl<'a, S: Sys> Copying<'a, S> {
    /// Waits for one of [`MOST_COPIES`] copy slots and registers the copy so every subsequent change
    /// of the table updates it too.
    pub(crate) fn new(
        from: &'a Files<S>,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        fatal: signal::Fatal,
    ) -> Result<Result<Self, TakeError>, Ended> {
        Self::begin(from, at, me, fatal.until())
    }
    #[cfg(test)]
    pub(crate) fn new_with_until(
        from: &'a Files<S>,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Result<Self, TakeError>, Ended> {
        Self::begin(from, at, me, until)
    }
    fn begin(
        from: &'a Files<S>,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<Result<Self, TakeError>, Ended> {
        from.copy_slots.wait(at, me, WantCopy, until)?;
        let room = match Vacant::new(at) {
            Ok(room) => room,
            Err(why) => {
                if !wrong!(NoMemoryKeepsCopySlot) {
                    from.release_copy_slot(at);
                }
                return Ok(Err(why));
            }
        };
        let rooms = Rooms::new();
        let (nth, missing) = (from.table).with(at, |table, _| {
            (table.starts_a_copy(room), table.next_piece(Fd::STDIN))
        });
        Ok(Ok(Copying {
            from,
            nth,
            rooms,
            missing,
            has_slot: true,
        }))
    }
    /// One hold, with its memory before. `None` if there is more to copy: then go on, or [break off](Copying::breaks_off).
    /// After an error or a copy there is nothing more to do.
    pub(crate) fn goes_on(&mut self, at: &mut At<'_, Top>) -> Result<Option<Files<S>>, TakeError> {
        if let Err(none) = self.rooms.add(at, self.missing) {
            self.breaks_off(at);
            return Err(none);
        }
        let table = &self.from.table;
        match table.with(at, |table, _| table.copies_on(self.nth, &mut self.rooms)) {
            Ok(mut copy) => {
                self.release_slot(at);
                // It's nobody else's now, so this holds up nobody.
                copy.sync_free_low();
                copy.forget_reserved();
                Ok(Some(Files::of(copy)))
            }
            Err(TooFewRooms { missing }) => {
                self.missing = missing;
                Ok(None)
            }
        }
    }
    /// There is no child after all, so nobody has to change its copy any more.
    pub(crate) fn breaks_off(&mut self, at: &mut At<'_, Top>) {
        if wrong!(AFailedForkLeavesItsCopy) {
            return;
        }
        let half = (self.from.table).with(at, |table, _| {
            let half = table.copies.remove(&self.nth);
            // Its entries go outside the lock.
            half.filter(|_| !wrong!(AFailedCopyGoesUnderTheLock))
        });
        drop(half);
        if !wrong!(BrokenCopyKeepsCopySlot) {
            self.release_slot(at);
        }
    }
    fn release_slot(&mut self, at: &mut At<'_, Top>) {
        if mem::take(&mut self.has_slot) {
            self.from.release_copy_slot(at);
        }
    }
}
impl<S: Sys> Table<S> {
    const fn new() -> Table<S> {
        Table {
            all: Map::new(),
            free_low: LowSet::ALL,
            kept_closed: LowSet::EMPTY,
            reserved: 0,
            copies: Map::new(),
        }
    }
    fn mark_taken(&mut self, fd: Fd) {
        self.free_low.remove(fd);
        self.kept_closed.remove(fd);
    }
    fn mark_free(&mut self, fd: Fd) {
        self.free_low.insert(fd);
        self.kept_closed.remove(fd);
    }
    fn mark_kept_closed(&mut self, fd: Fd) {
        self.free_low.insert(fd);
        self.kept_closed.insert(fd);
    }
    /// Each copy that has this number if this table has it.
    ///
    /// [`Files::copy_slots`] bounds active copies to [`MOST_COPIES`] (8), so every table mutation
    /// stays well below `STEPS_IN_ONE_HOLD` even when many sibling threads fork at once.
    fn each_copy(&mut self, fd: Fd, mut with: impl FnMut(&mut Taken<S>)) {
        if wrong!(CopyInSteps) {
            return;
        }
        let mut from = Nth(0);
        while let Some((&nth, _)) = self.copies.starting_at(&from) {
            let half = must(self.copies.get_mut(&nth), "it was there just now");
            if fd < half.done_below {
                with(&mut half.all)
            }
            from = nth.next()
        }
    }
    /// Gives back what had the number. Without enough memory for the copies too, nothing changes. Overwriting a number that is
    /// already there reuses its place in the map and needs no room.
    fn insert(
        &mut self,
        rooms: &mut Rooms<S>,
        fd: Fd,
        entry: Entry<S>,
    ) -> Result<Option<Entry<S>>, TooFewRooms> {
        const ENOUGH: &str = "there is room for each of them";
        let in_place = !wrong!(DupOverNeedsMemory);
        let mut all = usize::from(!(in_place && self.all.get(&fd).is_some()));
        self.each_copy(fd, |copy| {
            if !(in_place && copy.get(&fd).is_some()) {
                all = all.saturating_add(1)
            }
        });
        rooms.has(all)?;
        self.each_copy(fd, |copy| {
            let next = entry.clone();
            if in_place && let Some(slot) = copy.get_mut(&fd) {
                *slot = next;
            } else {
                drop(copy.insert(must(rooms.take(), ENOUGH), fd, next))
            }
        });
        if let Entry::Reserved(_) = entry {
            self.reserved = self.reserved.saturating_add(1)
        }
        self.mark_taken(fd);
        if in_place && let Some(slot) = self.all.get_mut(&fd) {
            Ok(Some(mem::replace(slot, entry)))
        } else {
            Ok(self.all.insert(must(rooms.take(), ENOUGH), fd, entry))
        }
    }
    /// For `execve`: whether it closes this one, once there is a file.
    fn marks(&mut self, fd: Fd, to: CloseOnExec) {
        let mark = |all: &mut Taken<S>| match all.get_mut(&fd) {
            Some(Entry::Open(Descriptor { closes, .. }) | Entry::Reserved(closes)) => *closes = to,
            Some(Entry::Closed) | None => {}
        };
        mark(&mut self.all);
        if !wrong!(ACopyMissesTheMark) {
            self.each_copy(fd, mark)
        }
    }
    /// If it's open.
    fn remove(&mut self, fd: Fd) -> Option<Entry<S>> {
        if self.descriptor(fd).is_err() && !wrong!(CloseTakesAReservedNumber) {
            return None;
        }
        self.take_out(fd)
    }
    /// Removes an open descriptor at `execve` without keeping a closed low slot behind.
    fn remove_for_exec(&mut self, fd: Fd) -> Option<Entry<S>> {
        if wrong!(AClosedLowNumberSurvivesAnExec) {
            return self.remove(fd);
        }
        if self.descriptor(fd).is_err() {
            return None;
        }
        let gone = self.all.remove(&fd)?;
        if !wrong!(ACopyKeepsWhatWasClosed) {
            self.each_copy(fd, |copy| drop(copy.remove(&fd)))
        }
        self.mark_free(fd);
        Some(gone)
    }
    /// Gives back every closed low descriptor slot kept in `all` (at most `KEPT_BELOW` = 64).
    fn drop_closed_low(&mut self) {
        let mut kept = self.kept_closed;
        if kept.is_empty() {
            return;
        }
        self.kept_closed = LowSet::EMPTY;
        while let Some(fd) = kept.pop_lowest() {
            let gone = self.all.remove(&fd);
            check(
                matches!(gone, Some(Entry::Closed)),
                "kept_closed marks only Entry::Closed",
            );
        }
    }
    fn fill(&mut self, (fd, descriptor): (Fd, Descriptor<S>)) {
        const STAYS: &str = "a reserved number stays";
        let Entry::Reserved(CloseOnExec(marked)) = *must(self.all.get(&fd), STAYS) else {
            stop("only its owner fills a reserved number")
        };
        let Descriptor { file, closes } = descriptor;
        let closes = CloseOnExec(closes.0 || marked);
        let new = Entry::Open(Descriptor { file, closes });
        self.each_copy(fd, |copy| *must(copy.get_mut(&fd), STAYS) = new.clone());
        *must(self.all.get_mut(&fd), STAYS) = new;
        self.reserved = self.reserved.saturating_sub(1)
    }
    fn take_out(&mut self, fd: Fd) -> Option<Entry<S>> {
        let (gone, kept) = if is_low(fd) && !wrong!(AClosedLowNumberLosesItsPlace) {
            let slot = self.all.get_mut(&fd)?;
            if matches!(slot, Entry::Closed) {
                return None;
            }
            (mem::replace(slot, Entry::Closed), true)
        } else {
            let gone = self.all.remove(&fd)?;
            if matches!(gone, Entry::Closed) {
                return None;
            }
            (gone, false)
        };
        if !wrong!(ACopyKeepsWhatWasClosed) {
            // In-flight fork copies keep only open or reserved entries so closed low slots cost nothing at fork.
            self.each_copy(fd, |copy| drop(copy.remove(&fd)))
        }
        if kept {
            self.mark_kept_closed(fd);
        } else {
            self.mark_free(fd);
        }
        if let Entry::Reserved(_) = gone {
            self.reserved = self.reserved.saturating_sub(1)
        }
        Some(gone)
    }
    fn file(&self, fd: Fd) -> Result<Ref<OpenFile<S>>, Errno> {
        Ok(self.descriptor(fd)?.file.clone())
    }
    fn descriptor(&self, fd: Fd) -> Result<&Descriptor<S>, Errno> {
        match self.all.get(&fd) {
            Some(Entry::Open(descriptor)) => Ok(descriptor),
            Some(Entry::Reserved(_) | Entry::Closed) | None => Err(Errno::EBADF),
        }
    }
    /// The lowest open or reserved descriptor from `from` up, skipping closed low slots in O(1).
    fn next_taken(&self, from: Fd) -> Option<(Fd, &Entry<S>)> {
        Self::next_taken_in(&self.all, self.free_low, from)
    }
    fn next_taken_in(all: &Taken<S>, free_low: LowSet, from: Fd) -> Option<(Fd, &Entry<S>)> {
        if is_low(from) {
            if let Some(fd) = free_low.complement().lowest_from(from) {
                let entry = must(all.get(&fd), "a taken low descriptor is in the map");
                return Some((fd, entry));
            }
            let first = must(Fd::new(u64::from(KEPT_BELOW)), "KEPT_BELOW is a descriptor");
            return all.starting_at(&first).map(|(&fd, entry)| (fd, entry));
        }
        all.starting_at(&from).map(|(&fd, entry)| (fd, entry))
    }
    /// Those that are open.
    fn each(&self) -> impl Iterator<Item = (Fd, &Descriptor<S>)> {
        self.entries_from(Fd::STDIN)
            .filter_map(|(fd, entry)| match entry {
                Entry::Open(descriptor) => Some((fd, descriptor)),
                Entry::Reserved(_) | Entry::Closed => None,
            })
    }
    fn entries_from(&self, from: Fd) -> impl Iterator<Item = (Fd, &Entry<S>)> {
        let mut from = Some(from);
        iter::from_fn(move || {
            let (fd, entry) = self.next_taken(from?)?;
            from = fd.after();
            Some((fd, entry))
        })
    }
    /// It goes one way down, however many are taken.
    fn lowest_free(&self, Numbers { from, below }: Numbers) -> Option<Fd> {
        let from = if wrong!(NumberFromTheTop) {
            let last = self.each().last();
            last.and_then(|(fd, _)| fd.after()).max(Some(from))?
        } else {
            from
        };
        if is_low(from) {
            if let Some(fd) = self.free_low.lowest_from(from) {
                return is_below(fd, below).then_some(fd);
            }
            let first = must(Fd::new(u64::from(KEPT_BELOW)), "64 is a descriptor");
            return self
                .all
                .lowest_free(first)
                .filter(|fd| is_below(*fd, below));
        }
        self.all.lowest_free(from).filter(|fd| is_below(*fd, below))
    }
    /// How many are copied in the next hold, if that begins here.
    ///
    /// Bare: a count of numbers.
    fn next_piece(&self, from: Fd) -> usize {
        let at_most = if wrong!(CopyInOneHold) {
            usize::MAX
        } else {
            AT_ONCE.saturating_mul(if wrong!(CopyInLongPieces) { 3 } else { 1 })
        };
        if wrong!(AClosedLowNumberCostsAFork) {
            let mut from = Some(from);
            return iter::from_fn(move || {
                let (&fd, _) = self.all.starting_at(&from?)?;
                from = fd.after();
                Some(fd)
            })
            .take(at_most)
            .count();
        }
        self.entries_from(from).take(at_most).count()
    }
    fn starts_a_copy(&mut self, room: Vacant<Nth, Half<S>, S>) -> Nth {
        // The lowest that no other fork has. So they never run out, however long there is always one.
        let mut nth = Nth(0);
        while self.copies.get(&nth).is_some()
            || wrong!(NoCopysNumberIsFreeAgain) && self.copies.starting_at(&nth).is_some()
        {
            nth = nth.next()
        }
        let (all, done_below) = (Map::new(), Fd::STDIN);
        let before = self.copies.insert(room, nth, Half { all, done_below });
        check(before.is_none(), "two forks with one copy");
        nth
    }
    /// Copies as many as there is room for. Once it has all of them, the copy is the child's, and nobody changes it any more.
    fn copies_on(&mut self, nth: Nth, rooms: &mut Rooms<S>) -> Result<Table<S>, TooFewRooms> {
        let half = must(self.copies.get_mut(&nth), "a fork has lost its copy");
        let mut from = Some(half.done_below);
        let free_low = self.free_low;
        let next_for_copy = |from: Option<Fd>| {
            let from = from?;
            if wrong!(AClosedLowNumberCostsAFork) {
                self.all.starting_at(&from).map(|(&fd, entry)| (fd, entry))
            } else {
                Self::next_taken_in(&self.all, free_low, from)
            }
        };
        while let Some((fd, entry)) = next_for_copy(from) {
            let Some(room) = rooms.take() else {
                if wrong!(CopyForgetsTheNewest) && half.all.get(&Fd::STDIN).is_some() {
                    break;
                }
                half.done_below = fd;
                let missing = self.next_piece(fd);
                return Err(TooFewRooms { missing });
            };
            from = fd.after();
            if wrong!(ACopyPassesOverWhatIsReserved) && matches!(entry, Entry::Reserved(_)) {
                continue;
            }
            let before = half.all.insert(room, fd, entry.clone());
            check(before.is_none(), "each number is there once")
        }
        let whole = must(self.copies.remove(&nth), "a fork has lost its copy");
        let mut copy = Table {
            all: whole.all,
            free_low: self.free_low,
            kept_closed: LowSet::EMPTY,
            reserved: self.reserved,
            copies: Map::new(),
        };
        if wrong!(ReservedNumbersGoUnderTheLock) {
            copy.forget_reserved()
        }
        Ok(copy)
    }
    /// Builds `free_low` from the open and reserved low entries actually present in `all`.
    fn sync_free_low(&mut self) {
        let mut free_low = LowSet::ALL;
        let mut from = Some(Fd::STDIN);
        while let Some((&fd, entry)) = from.and_then(|from| self.all.starting_at(&from)) {
            if !is_low(fd) {
                break;
            }
            if !matches!(entry, Entry::Closed) {
                free_low.remove(fd);
            }
            from = fd.after();
        }
        self.free_low = free_low;
    }
    /// In a child nobody will ever give them a file.
    fn forget_reserved(&mut self) {
        let mut from = Some(Fd::STDIN);
        while self.reserved > 0 && !wrong!(ACopyHidesWhatWasReserved) {
            let next = from.and_then(|from| self.next_taken(from));
            let (fd, entry) = must(next, "there are more reserved numbers");
            if let Entry::Reserved(_) = entry {
                // A freshly forked child keeps no closed slots from its parent.
                drop(self.all.remove(&fd));
                self.mark_free(fd);
                self.reserved = self.reserved.saturating_sub(1);
            }
            from = fd.after()
        }
    }
}

tests_beside!();
