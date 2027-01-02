//! What clone(2) and `clone3` are to make. Each reads its own arguments, because some mean something else in each, and both come to one
//! form: [`Flags::asked`] alone says what flags mean together.
use crate::{Errno, FromAnyArg, Signal, Tid, Word, call::only_here::OnlyHere};
use carrick_arch::UserVa;
use carrick_wire::{index, low_half, record, wrong};

/// What clone(2) is to make, as a program says it. Linux doesn't look at the upper half of the register: it made a child with bit 32
/// set, and with bit 63 (6.12, x86-64). [`asked`](CloneFlags::asked) says what they mean together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloneFlags(u32);
/// What somebody asks `clone` for, once its flags fit together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asked {
    pub makes: Makes,
    /// Its number goes into its parent's memory: `CLONE_PARENT_SETTID`.
    pub tells_the_parent: bool,
    /// Its number goes into its own memory, before its first instruction: `CLONE_CHILD_SETTID`.
    pub tells_the_child: bool,
    /// When it ends, a 0 goes where its number is, for whoever else has that memory: `CLONE_CHILD_CLEARTID`, and set_tid_address(2).
    pub clears_the_number: bool,
    /// It begins with a thread pointer of its own: `CLONE_SETTLS`.
    pub sets_the_thread_pointer: bool,
    /// It has no handlers, though its parent has some: `CLONE_CLEAR_SIGHAND`. Only `clone3` can say so.
    pub loses_its_handlers: bool,
    /// Its maker gets a descriptor that stands for it: `CLONE_PIDFD`.
    pub gives_a_descriptor: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Makes {
    /// Another thread of the caller's process. It sends no signal when it ends, whatever the lowest byte says *(record: `clone-threads`)*.
    Thread,
    Process {
        /// It's in its parent's memory: `CLONE_VM`.
        shares_memory: bool,
        /// It has its parent's folder, root and umask, and each sees what the other makes of them: `CLONE_FS`.
        shares_its_folder: bool,
        /// The two have one table of files, and each sees what the other opens and closes: `CLONE_FILES`.
        shares_its_files: bool,
        /// Its parent waits until it lets go of that: `CLONE_VFORK`.
        waits: bool,
        /// What it sends its parent when it ends. `None` for 0, and for a number that no signal has: Linux makes that child too, up to
        /// 7.0. 7.3 answers EINVAL. `fork` asks for SIGCHLD.
        at_its_end: Option<Signal>,
    },
}
/// Why nothing comes of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAsked {
    /// Two of these don't go together, or one means nothing: EINVAL.
    Refused,
    /// It's to be in a group of processes that a descriptor stands for: `CLONE_INTO_CGROUP`. There are no such groups here, so none does:
    /// EBADF.
    NoSuchCgroup,
    /// Linux makes something of it, and nobody here has written that.
    Unwritten,
}
impl CloneFlags {
    /// `CSIGNAL`: the byte with the signal.
    const SIGNAL: u32 = 0xff;
    /// What they mean for `clone`: the lowest byte is a signal, and any number will do.
    pub fn asked(self) -> Result<Asked, NotAsked> {
        let flags = Flags(self.0 & !(Self::SIGNAL | Flags::DETACHED));
        // There is one place for a parent's number and for the descriptor.
        let has_no_place = flags.has(Flags::PIDFD)
            && (flags.has(Flags::PARENT_SETTID) || self.0 & Flags::DETACHED != 0);
        if has_no_place && !wrong!(NoTwoFlagsAreRefused) {
            return Err(NotAsked::Refused);
        }
        flags.asked(Signal::new(self.0 & Self::SIGNAL))
    }
}
/// The flags that mean the same for both calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flags(u32);
impl Flags {
    const VM: u32 = 0x100;
    const FS: u32 = 0x200;
    const FILES: u32 = 0x400;
    const SIGHAND: u32 = 0x800;
    const PIDFD: u32 = 0x1000;
    const VFORK: u32 = 0x4000;
    const PARENT: u32 = 0x8000;
    const THREAD: u32 = 0x1_0000;
    const NEWNS: u32 = 0x2_0000;
    const SETTLS: u32 = 0x8_0000;
    const PARENT_SETTID: u32 = 0x10_0000;
    const CHILD_CLEARTID: u32 = 0x20_0000;
    const DETACHED: u32 = 0x40_0000;
    const CHILD_SETTID: u32 = 0x100_0000;
    /// These change nothing here *(record: `clone`)*. `CLONE_PTRACE` and `CLONE_UNTRACED` are about a debugger, and there is none. For
    /// `CLONE_SYSVSEM` there are no such semaphores. `CLONE_IO` is about the order in which a disk does its work. `CLONE_DETACHED` is an
    /// old one that musl still gives each thread. It says nothing to `clone`, and `clone3` refuses it.
    const SAYS_NOTHING: u32 = 0x2000 | 0x4_0000 | 0x80_0000 | 0x8000_0000;
    const OF_A_THREAD: u32 = Self::VM | Self::FS | Self::FILES | Self::SIGHAND | Self::THREAD;
    const THE_NUMBERS: u32 = Self::PARENT_SETTID | Self::CHILD_SETTID | Self::CHILD_CLEARTID;
    /// What all of them mean together, for a child that sends `at_its_end`. The pairs that don't go together are the record `clone`'s and
    /// `clone3-order`'s.
    ///
    /// A thread has its process's memory, folder, files and handlers. Linux also makes one that has only the first and the last of
    /// these, and nobody has written that. Nor a process that shares its handlers, or that somebody else is the parent of, or
    /// that has a namespace of its own.
    fn asked(self, at_its_end: Option<Signal>) -> Result<Asked, NotAsked> {
        let is_lonely = self.has(Self::SIGHAND) && !self.has(Self::VM)
            || self.has(Self::THREAD) && !self.has(Self::SIGHAND);
        let has_two_folders = self.has(Self::NEWNS) && self.has(Self::FS);
        if (is_lonely || has_two_folders) && !wrong!(NoTwoFlagsAreRefused) {
            return Err(NotAsked::Refused);
        }
        let shares =
            self.0 & !(Self::SAYS_NOTHING | Self::THE_NUMBERS | Self::SETTLS | Self::PIDFD);
        let makes = if shares == Self::OF_A_THREAD {
            Makes::Thread
        } else if shares & !(Self::VM | Self::FS | Self::FILES | Self::VFORK) == 0 {
            Makes::Process {
                shares_memory: self.has(Self::VM),
                shares_its_folder: self.has(Self::FS),
                shares_its_files: self.has(Self::FILES),
                waits: self.has(Self::VFORK),
                at_its_end,
            }
        } else {
            return Err(NotAsked::Unwritten);
        };
        Ok(Asked {
            makes,
            tells_the_parent: self.has(Self::PARENT_SETTID),
            tells_the_child: self.has(Self::CHILD_SETTID),
            clears_the_number: self.has(Self::CHILD_CLEARTID),
            sets_the_thread_pointer: self.has(Self::SETTLS),
            loses_its_handlers: false,
            gives_a_descriptor: self.has(Self::PIDFD),
        })
    }
    /// Whether one of these is set.
    ///
    /// Bare: some of the flags above.
    const fn has(self, flags: u32) -> bool {
        self.0 & flags != 0
    }
}
impl OnlyHere for CloneFlags {}
impl FromAnyArg for CloneFlags {
    fn from_any_arg(raw: u64) -> CloneFlags {
        let none = raw != low_half(raw).into() && wrong!(UpperHalfOfTheFlags);
        CloneFlags(if none { 0 } else { low_half(raw) })
    }
}
/// Where the stack of a new process or thread is: clone(2). It grows down from there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildStack(u64);
impl ChildStack {
    /// `None` is a null pointer, and then it's where the parent's is.
    ///
    /// Bare: what goes into a register. Nobody has looked whether anything is there.
    pub const fn top(self) -> Option<u64> {
        match self.0 {
            0 => None,
            top => Some(top),
        }
    }
}
impl OnlyHere for ChildStack {}
impl FromAnyArg for ChildStack {
    fn from_any_arg(raw: u64) -> ChildStack {
        ChildStack(raw)
    }
}

record! {
    /// What `clone3` is asked. The first three lengths that it has had are 64, 80 and 88 bytes, and whatever a program leaves out is 0.
    pub struct CloneRecord {
        flags: Word,
        /// Where a descriptor would go that stands for the child: `CLONE_PIDFD`.
        pub pidfd: Word,
        /// The places of its number, in its own memory and in its parent's.
        pub child_tid: Word,
        pub parent_tid: Word,
        exit_signal: Word,
        /// Its lowest address. `clone` has the highest one instead.
        stack: Word,
        stack_size: Word,
        /// Its thread pointer.
        pub tls: Word,
        /// The numbers that it's to have, one for each namespace.
        set_tid: Word,
        set_tid_size: Word,
        cgroup: Word,
    }
    /// A number that a program chooses for a new process.
    pub struct ChosenTid { number: u32 }
}
impl ChosenTid {
    /// Whether anybody can have it. If not, that is EINVAL *(record: `clone3-order`)*.
    pub fn is_possible(self) -> bool {
        Tid::new(self.number).is_some()
    }
}
/// How long a program says that its [`CloneRecord`] is. Linux says so before it looks at the place *(record: `clone3`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloneRecordLen(usize);
impl CloneRecordLen {
    const SHORTEST: u64 = 64;
    const LONGEST: u64 = 4096;
    /// Shorter than the first one that there was is EINVAL. Longer than a page is E2BIG.
    pub fn new(Word(raw): Word) -> Result<CloneRecordLen, Errno> {
        match raw {
            ..Self::SHORTEST => Err(Errno::EINVAL),
            Self::SHORTEST..=Self::LONGEST => Ok(CloneRecordLen(index(raw))),
            _ => Err(Errno::E2BIG),
        }
    }
    /// Bare: a count of bytes.
    pub const fn bytes(self) -> usize {
        self.0
    }
}
/// Where the [`ChosenTid`]s are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChosenTids {
    pub at: Word,
    /// Bare: how many, from 1 to [`MOST`](ChosenTids::MOST).
    pub count: usize,
}
impl ChosenTids {
    /// As deep as PID namespaces go: pid_namespaces(7).
    pub const MOST: usize = 32;
}
impl CloneRecord {
    const CLEAR_SIGHAND: u64 = 1 << 32;
    const INTO_CGROUP: u64 = 1 << 33;
    /// What a signal is made of in `clone`. The highest bit is `CLONE_NEWTIME` here.
    const NO_SIGNAL: u64 = 0x7f;
    /// What comes before anybody looks at the numbers that it asks for, and where those are. Which of two mistakes comes first is the
    /// record `clone3-order`.
    pub fn chosen_tids(&self, len: CloneRecordLen) -> Result<Option<ChosenTids>, Errno> {
        let count = usize::try_from(self.set_tid_size.0).ok();
        let count = count.filter(|&count| count <= ChosenTids::MOST);
        let list = match (count, self.set_tid) {
            (Some(0), Word::ZERO) => Ok(None),
            (None | Some(0), _) | (_, Word::ZERO) => Err(Errno::EINVAL),
            (Some(count), at) => Ok(Some(ChosenTids { at, count })),
        };
        let has_no_room = len.0 < size_of::<CloneRecord>();
        let is_no_descriptor = self.cgroup.0 > i32::MAX as u64;
        if self.flags.0 & Self::INTO_CGROUP != 0
            && (has_no_room || is_no_descriptor)
            && !wrong!(AnyNumberIsACgroup)
        {
            return Err(Errno::EINVAL);
        }
        self.at_its_end()?;
        list
    }
    /// `None` is no signal at all. Unlike in `clone`, a number that no signal has is EINVAL.
    fn at_its_end(&self) -> Result<Option<Signal>, Errno> {
        let Word(number) = self.exit_signal;
        if number == 0 {
            return Ok(None);
        }
        let signal = u32::try_from(number).ok().and_then(Signal::new);
        signal.map(Some).ok_or(Errno::EINVAL)
    }
    /// All the rest, and `chosen` says whether it asks for numbers.
    pub fn asked(&self, chosen: Option<ChosenTids>) -> Result<(Asked, ChildStack), NotAsked> {
        let refused = |_: Errno| NotAsked::Refused;
        let at_its_end = self.at_its_end().map_err(refused)?;
        let Word(raw) = self.flags;
        let high = Self::CLEAR_SIGHAND | Self::INTO_CGROUP;
        let flags = Flags(low_half(raw));
        let is_unknown = raw & !(high | u64::from(u32::MAX)) != 0
            || raw & Self::NO_SIGNAL != 0
            || flags.has(Flags::DETACHED);
        let loses_its_handlers = raw & Self::CLEAR_SIGHAND != 0;
        // A thread tells nobody when it ends, and a sibling tells its parent what this one does.
        let tells_nobody = at_its_end.is_some() && flags.has(Flags::THREAD | Flags::PARENT);
        // One would be written over the other *(record: `clone3-pidfd`)*.
        let has_one_place = flags.has(Flags::PIDFD)
            && flags.has(Flags::PARENT_SETTID)
            && self.pidfd == self.parent_tid;
        let has_one_place = has_one_place && !wrong!(OnePlaceForBothWillDo);
        let keeps_and_loses = loses_its_handlers && flags.has(Flags::SIGHAND);
        if (is_unknown || tells_nobody || keeps_and_loses || has_one_place)
            && !wrong!(CloneThreeTakesAnything)
        {
            return Err(NotAsked::Refused);
        }
        let stack = self.top().ok_or(NotAsked::Refused)?;
        let asked = flags.asked(at_its_end)?;
        if chosen.is_some() {
            return Err(NotAsked::Unwritten);
        }
        if raw & Self::INTO_CGROUP != 0 {
            return Err(NotAsked::NoSuchCgroup);
        }
        let asked = Asked {
            loses_its_handlers,
            ..asked
        };
        Ok((asked, stack))
    }
    /// Behind its last byte. `None` if there can be no such stack: it has a place and no length, or the other way round, or some of it isn't
    /// in the user half.
    fn top(&self) -> Option<ChildStack> {
        let (Word(at), Word(len)) = (self.stack, self.stack_size);
        if at == 0 && len == 0 {
            return Some(ChildStack(0));
        }
        if at == 0 || len == 0 {
            return None;
        }
        let last = at.checked_add(len)?.checked_sub(1)?;
        UserVa::new(at).and(UserVa::new(last))?;
        if wrong!(TheStackBeginsAtItsLowestAddress) {
            return Some(ChildStack(at));
        }
        last.checked_add(1).map(ChildStack)
    }
}
