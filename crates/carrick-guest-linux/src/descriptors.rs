//! Open files, and the numbers that a process knows them by.
//!
//! Each change of a table is one hold of its lock, from looking up the old number to putting in the new one. Memory for
//! it is there before. So two CPUs never find the same number free, and `dup2` never sees half of another one.
use carrick_kernel::Stream;
use carrick_linux_abi::{Access, CloseOnExec, Errno, Fd, Limit};
use carrick_mem::{Array, Map, NoMemory, Pooled, Ref, Sys, Vacant};
use carrick_sync::{At, Drain, Law, Level, Locked, ObjectL, Top};
use carrick_wire::{check, must, wrong};
use core::iter;

/// What a descriptor stands for. `dup` and a fork share it with its flags, and whoever is in the middle of a call has it
/// too. It's closed when the last [`Ref`] goes.
pub(crate) struct OpenFile<S: Sys> {
    what: What<S>,
    /// What it was opened for. That never changes.
    access: Access,
    flags: Locked<FileFlags, ObjectL, S>,
}
/// The two ends of a pipe come here with 2.5.
pub(crate) enum What<S: Sys> {
    /// null(4)
    Null,
    #[cfg_attr(
        test,
        expect(dead_code, reason = "a stream needs a host, and these tests have none")
    )]
    Stream(Ref<Stream<S>>),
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
    /// What it stands for has a last of its own.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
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
    pub(crate) fn set_flags<H: Level>(&self, at: &mut At<'_, H>, new: FileFlags) {
        self.flags.with(at, |flags, _| *flags = new)
    }
}

/// Close-on-exec belongs to the number, and not to the file.
struct Descriptor<S: Sys> {
    file: Ref<OpenFile<S>>,
    closes: CloseOnExec,
}
type Room<S> = Vacant<Fd, Descriptor<S>, S>;
struct Table<S: Sys> {
    open: Map<Fd, Descriptor<S>, S>,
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
        Files::of(Map::new())
    }
    fn of(open: Map<Fd, Descriptor<S>, S>) -> Files<S> {
        let table = Locked::new(Table { open });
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
    pub(crate) fn open(
        &self,
        at: &mut At<'_, Top>,
        file: Ref<OpenFile<S>>,
        numbers: Numbers,
        closes: CloseOnExec,
    ) -> Result<Fd, Errno> {
        self.add(at, numbers, closes, |_| Ok(file))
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
        self.add(at, numbers, closes, |table| table.file(old))
    }
    fn add(
        &self,
        at: &mut At<'_, Top>,
        numbers: Numbers,
        closes: CloseOnExec,
        file: impl FnOnce(&Table<S>) -> Result<Ref<OpenFile<S>>, Errno>,
    ) -> Result<Fd, Errno> {
        let early = if wrong!(NumberBeforeItsRoom) {
            self.table.with(at, |table, _| table.lowest_free(numbers))
        } else {
            None
        };
        // The program's own mistakes come before a lack of memory.
        let room = Room::new(at);
        self.table.with(at, |table, _| {
            let file = file(table)?;
            let free = early.or_else(|| table.lowest_free(numbers));
            let fd = free.ok_or(Errno::EMFILE)?;
            let room = room.map_err(no_memory)?;
            let before = table.open.insert(room, fd, Descriptor { file, closes });
            check(before.is_none(), "a free number has no file");
            Ok(fd)
        })
    }
    /// Gives a file this very number too, and closes what had it: dup2(2) and dup3(2). The same number twice changes
    /// nothing, wherever the limit is.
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
            let room = room.map_err(no_memory)?;
            Ok(table.open.insert(room, new, Descriptor { file, closes }))
        })?;
        drop(before);
        Ok(new)
    }
    /// close(2). Whoever is in the middle of a call with the file goes on with it.
    pub(crate) fn close<H: Level>(&self, at: &mut At<'_, H>, fd: Fd) -> Result<(), Errno> {
        let gone = self.table.with(at, |table, _| table.open.remove(&fd));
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
        self.table.with(at, |table, _| {
            let descriptor = table.open.get(&fd).ok_or(Errno::EBADF)?;
            Ok(descriptor.closes)
        })
    }
    /// `F_SETFD`
    pub(crate) fn set_closes_on_exec<H: Level>(
        &self,
        at: &mut At<'_, H>,
        fd: Fd,
        closes: CloseOnExec,
    ) -> Result<(), Errno> {
        self.table.with(at, |table, _| {
            let descriptor = table.open.get_mut(&fd).ok_or(Errno::EBADF)?;
            descriptor.closes = closes;
            Ok(())
        })
    }

    /// For a fork: the same files with the same numbers, as they were at one moment, with close-on-exec too. Take it before
    /// the child is committed, because it needs memory. If there is no child after all, drop it.
    pub(crate) fn copy_for_a_child(&self, at: &mut At<'_, Top>) -> Result<Files<S>, NoMemory> {
        let mut rooms = Array::new();
        loop {
            // Another thread may have opened more since the last look. Each round has room for more than the one before,
            // and there are never more than the limit allows.
            let missing = match self.table.with(at, |table, _| table.copy(&mut rooms)) {
                Ok(copy) => return Ok(Files::of(copy)),
                Err(TooFewRooms { missing }) => missing,
            };
            rooms.reserve(at, missing)?;
            for _ in 0..missing {
                let pushed = rooms.push(Room::new(at)?);
                check(pushed.is_ok(), "there is a place for each room");
            }
        }
    }
    /// For `execve`, once the new program can't fail any more: closes what has close-on-exec. It needs no memory.
    pub(crate) fn close_for_exec<H: Level>(&self, at: &mut At<'_, H>) {
        self.table.with(at, |table, _| {
            let mut from = Some(Fd::STDIN);
            while let Some((&fd, descriptor)) = from.and_then(|fd| table.open.starting_at(&fd)) {
                from = after(fd);
                if descriptor.closes.0 && !wrong!(ExecClosesNothing) {
                    drop(table.open.remove(&fd))
                }
            }
        })
    }
    /// For a process's last thread: its files go before its parent hears of its end. It needs no memory.
    pub(crate) fn close_all<H: Level>(&self, at: &mut At<'_, H>) {
        let all = self
            .table
            .with(at, |table, _| core::mem::take(&mut table.open));
        drop(all)
    }
}
fn no_memory(NoMemory: NoMemory) -> Errno {
    Errno::ENOMEM
}
/// So many more are needed.
///
/// Bare: a count of descriptors.
struct TooFewRooms {
    missing: usize,
}
impl<S: Sys> Table<S> {
    fn file(&self, fd: Fd) -> Result<Ref<OpenFile<S>>, Errno> {
        let descriptor = self.open.get(&fd).ok_or(Errno::EBADF)?;
        Ok(descriptor.file.clone())
    }
    fn each(&self) -> impl Iterator<Item = (Fd, &Descriptor<S>)> {
        let mut from = Some(Fd::STDIN);
        iter::from_fn(move || {
            let (&fd, descriptor) = self.open.starting_at(&from?)?;
            from = after(fd);
            Some((fd, descriptor))
        })
    }
    /// It walks up, one number after the other. With the usual limit, that is at most 1024 of them.
    fn lowest_free(&self, Numbers { from, below }: Numbers) -> Option<Fd> {
        let mut next = Some(from);
        if wrong!(NumberFromTheTop) {
            next = next.max(self.each().last().and_then(|(fd, _)| after(fd)))
        }
        while let Some(fd) = next.filter(|fd| is_below(*fd, below)) {
            if self.open.get(&fd).is_none() {
                return Some(fd);
            }
            next = after(fd)
        }
        None
    }
    /// All of them or none, because half of a table is no copy.
    fn copy(
        &self,
        rooms: &mut Array<Room<S>, S>,
    ) -> Result<Map<Fd, Descriptor<S>, S>, TooFewRooms> {
        let missing = self.each().count().saturating_sub(rooms.len());
        let enough = missing == 0 || wrong!(CopyForgetsTheNewest) && !rooms.is_empty();
        if !enough {
            return Err(TooFewRooms { missing });
        }
        let mut copy = Map::new();
        for (fd, Descriptor { file, closes }) in self.each() {
            if wrong!(CopyForgetsTheNewest) && rooms.is_empty() {
                break;
            }
            let room = must(rooms.pop(), "there is room for each of them");
            let (file, closes) = (file.clone(), *closes);
            let before = copy.insert(room, fd, Descriptor { file, closes });
            check(before.is_none(), "each number is there once");
        }
        Ok(copy)
    }
}

#[cfg(test)]
mod tests;
