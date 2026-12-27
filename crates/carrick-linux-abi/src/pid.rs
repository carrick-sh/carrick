//! Who is who: processes, threads and groups. credentials(7).
use crate::{Errno, Fd, FromAnyArg, FromArg, Signal, Word, call::only_here::OnlyHere};
use carrick_wire::{InARow, low_half, record, wrong};

/// The number of a process. A thread's is a [`Tid`], although Linux takes both from one row.
///
/// No argument is read as one of these. `kill` and `wait4` take a [`Whom`], and the others a [`Tid`]:
/// ```compile_fail,E0599
/// use carrick_linux_abi::{FromArg, Pid};
/// let _ = Pid::from_arg(1);
/// ```
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(u32);
impl Pid {
    /// The first process of a container. Orphans go to it: pid_namespaces(7).
    pub const FIRST: Pid = Pid(1);
    /// No process or thread has a higher number: proc_sys_kernel(5), `pid_max`.
    pub const HIGHEST: Pid = Pid(4_194_303);
    /// `None` for 0, and for whatever is negative in C's `pid_t`.
    ///
    /// Bare: what the type is made of.
    pub const fn new(number: u32) -> Option<Pid> {
        if number == 0 || number > i32::MAX as u32 {
            return None;
        }
        Some(Pid(number))
    }
    /// Bare: the number itself.
    pub const fn get(self) -> u32 {
        self.0
    }
}
impl InARow for Pid {
    fn after(self) -> Option<Pid> {
        Pid::new(self.0.saturating_add(1))
    }
}

/// The number of a thread: gettid(2). While each process has only one, it's always that of the process, so no test would
/// notice if somebody took one for the other. That is why it has a type of its own.
///
/// `tkill`, `prlimit64` and `get_robust_list` find any thread by it. `wait4` finds only children, and says ECHILD to
/// the number of another thread.
///
/// Linux makes one of the other in one place, [`first_of`](Tid::first_of). There is no way back. Which process a thread
/// belongs to is something to look up:
/// ```compile_fail,E0277
/// use carrick_linux_abi::{Pid, Tid};
/// fn f(thread: Tid) -> Pid { thread.into() }
/// ```
/// ```compile_fail,E0308
/// use carrick_linux_abi::{Tid, Whom};
/// fn f(thread: Tid) -> Whom { Whom::One(thread) }
/// ```
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tid(u32);
impl Tid {
    /// The first thread of the first process.
    pub const FIRST: Tid = Tid(1);
    /// A process has the number of its first thread.
    pub const fn first_of(process: Pid) -> Tid {
        Tid(process.0)
    }
    /// `None` for 0, and for whatever is negative in C's `pid_t`.
    ///
    /// Bare: what the type is made of.
    pub const fn new(number: u32) -> Option<Tid> {
        match Pid::new(number) {
            Some(Pid(number)) => Some(Tid(number)),
            None => None,
        }
    }
    /// Bare: the number itself.
    pub const fn get(self) -> u32 {
        self.0
    }
}
impl InARow for Tid {
    fn after(self) -> Option<Tid> {
        Tid::new(self.0.saturating_add(1))
    }
}
record! {
    /// A new thread's number in its parent's memory, where `clone` leaves it for `CLONE_PARENT_SETTID`.
    pub struct ParentTid(u32);
    /// The same number in the child's own memory, for `CLONE_CHILD_SETTID`. It's another type, because `clone` has a
    /// place for each, and nothing else would tell them apart.
    pub struct ChildTid(u32);
}
impl ChildTid {
    /// For `CLONE_CHILD_CLEARTID`.
    pub const GONE: ChildTid = ChildTid(0);
}
impl From<Tid> for ParentTid {
    fn from(thread: Tid) -> ParentTid {
        ParentTid(thread.0)
    }
}
impl From<Tid> for ChildTid {
    fn from(thread: Tid) -> ChildTid {
        ChildTid(thread.0)
    }
}

/// A process group. It has the number of the process that made it, even when that one is gone: setpgid(2).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Group(Pid);
impl Group {
    pub const fn made_by(process: Pid) -> Group {
        Group(process)
    }
    pub const fn maker(self) -> Pid {
        self.0
    }
}
/// A session: some groups, and usually one terminal. It has the number of the process that made it, even when that one is
/// gone: setsid(2).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Session(Pid);
impl Session {
    pub const fn made_by(process: Pid) -> Session {
        Session(process)
    }
    pub const fn maker(self) -> Pid {
        self.0
    }
}
/// Whom setpgid(2) moves, and to which group.
///
/// Its two arguments are read together, because 0 for the group means the first one's number. So `setpgid(-1, 0)` asks for a group
/// with a negative number, which is EINVAL, and `setpgid(-1, 1)` for a process that nobody can be, which is ESRCH. A bad group
/// comes first (Linux 6.12, x86-64).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToGroup {
    /// `None` is the caller.
    pub who: Option<Tid>,
    /// `None` is a group of its own.
    pub group: Option<Group>,
}
impl ToGroup {
    pub fn new(who: Word, group: Word) -> Result<ToGroup, Errno> {
        let [who, group] = [who, group].map(|word| low_half(word.0).cast_signed());
        let asked = if group == 0 && !wrong!(NobodysOwnGroup) {
            who
        } else {
            group
        };
        match (who, asked) {
            (_, ..0) => Err(Errno::EINVAL),
            (..0, _) => Err(Errno::ESRCH),
            _ => Ok(ToGroup {
                who: Tid::new(who.cast_unsigned()),
                group: Pid::new(group.cast_unsigned()).map(Group::made_by),
            }),
        }
    }
}

/// Whom kill(2) and wait4(2) mean by their first argument. waitid(2) has two for it, and other rules: [`WaitsFor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whom {
    /// `wait4` means a child by it. `kill` also takes the number of a thread that isn't its process's first, and then
    /// means the whole process. Nobody has such a thread before slice 4.
    One(Pid),
    /// Everybody in the caller's own group.
    OwnGroup,
    /// Every process that the caller may reach, or every child.
    Everybody,
    Group(Group),
}
impl OnlyHere for Whom {}
impl FromArg for Whom {
    /// `None` is only the smallest `int`, which has no positive counterpart. wait(2) says ESRCH then, and so does
    /// `kill`, although its page doesn't.
    fn from_arg(raw: u64) -> Option<Whom> {
        let number = low_half(raw).cast_signed();
        let pid = Pid::new(number.unsigned_abs());
        match number {
            0 => Some(Whom::OwnGroup),
            1.. => pid.map(Whom::One),
            -1 if !wrong!(EverybodyIsGroupOne) => Some(Whom::Everybody),
            _ => pid.map(Group::made_by).map(Whom::Group),
        }
    }
}
/// The first argument of waitid(2), `idtype`: what the second one is the number of. Any other is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitKind {
    /// `P_ALL`. Nobody looks at the number.
    All,
    /// `P_PID`
    Child,
    /// `P_PGID`
    Group,
    /// `P_PIDFD`
    Pidfd,
}
impl OnlyHere for WaitKind {}
impl FromArg for WaitKind {
    fn from_arg(raw: u64) -> Option<WaitKind> {
        match low_half(raw) {
            0 => Some(WaitKind::All),
            1 => Some(WaitKind::Child),
            2 => Some(WaitKind::Group),
            3 => Some(WaitKind::Pidfd),
            _ => None,
        }
    }
}
/// Whom waitid(2) means by its first two arguments, a [`WaitKind`] and a number.
///
/// The two can't change places on their way here:
/// ```compile_fail,E0308
/// use carrick_linux_abi::*;
/// fn f(kind: WaitKind, id: Word) -> Option<WaitsFor> { WaitsFor::new(id, kind) }
/// ```
/// ```compile_fail,E0308
/// use carrick_linux_abi::*;
/// fn f(id: Word) -> Option<WaitsFor> { WaitsFor::new(id, id) }
/// ```
///
/// They aren't read like `wait4`'s one: 0 is the caller's group only with `P_PGID`, and a negative number is never a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitsFor {
    /// `P_ALL`, `P_PID` or `P_PGID`.
    Children(Whom),
    /// `P_PIDFD`: the process that this descriptor stands for. If it stands for none, that is EBADF.
    Pidfd(Fd),
}
impl WaitsFor {
    /// `None` is EINVAL.
    pub fn new(kind: WaitKind, id: Word) -> Option<WaitsFor> {
        let number = low_half(id.0);
        let group = |maker| Whom::Group(Group::made_by(maker));
        let children = match kind {
            WaitKind::All => Some(Whom::Everybody),
            WaitKind::Child if number == 0 && wrong!(ZeroIsAChild) => Some(Whom::OwnGroup),
            WaitKind::Child => Pid::new(number).map(Whom::One),
            WaitKind::Group if number == 0 => Some(Whom::OwnGroup),
            WaitKind::Group => Pid::new(number).map(group),
            WaitKind::Pidfd => return Fd::from_arg(id.0).map(WaitsFor::Pidfd),
        };
        children.map(WaitsFor::Children)
    }
}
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
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Makes {
    /// Another thread of the caller's process. It sends no signal when it ends, whatever the lowest byte says *(record: `clone-threads`)*.
    Thread,
    Process {
        /// It's in its parent's memory: `CLONE_VM`.
        shares_memory: bool,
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
    /// Two of these flags don't go together: EINVAL.
    Refused,
    /// Linux makes something of it, and nobody here has written that.
    Unwritten,
}
impl CloneFlags {
    /// `CSIGNAL`: the byte with the signal.
    const SIGNAL: u32 = 0xff;
    const VM: u32 = 0x100;
    const FS: u32 = 0x200;
    const FILES: u32 = 0x400;
    const SIGHAND: u32 = 0x800;
    const PIDFD: u32 = 0x1000;
    const VFORK: u32 = 0x4000;
    const THREAD: u32 = 0x1_0000;
    const SETTLS: u32 = 0x8_0000;
    const PARENT_SETTID: u32 = 0x10_0000;
    const CHILD_CLEARTID: u32 = 0x20_0000;
    const DETACHED: u32 = 0x40_0000;
    const CHILD_SETTID: u32 = 0x100_0000;
    /// These change nothing here *(record: `clone`)*. `CLONE_PTRACE` and `CLONE_UNTRACED` are about a debugger, and there is none. For
    /// `CLONE_SYSVSEM` there are no such semaphores. `CLONE_IO` is about the order in which a disk does its work, and `CLONE_DETACHED`
    /// is an old one that musl still gives each thread.
    const SAYS_NOTHING: u32 = 0x2000 | 0x4_0000 | Self::DETACHED | 0x80_0000 | 0x8000_0000;
    const OF_A_THREAD: u32 = Self::VM | Self::FS | Self::FILES | Self::SIGHAND | Self::THREAD;
    const THE_NUMBERS: u32 = Self::PARENT_SETTID | Self::CHILD_SETTID | Self::CHILD_CLEARTID;
    /// What all of them mean together, for every call that makes something. The pairs that don't go together are the record `clone`'s.
    ///
    /// A thread has its process's memory, folder, files and handlers. Linux also makes one that has only the first and the last of
    /// these, and nobody has written that. Nor a process that shares anything but its memory, or that somebody else is the parent of.
    pub fn asked(self) -> Result<Asked, NotAsked> {
        let is_lonely = self.has(Self::SIGHAND) && !self.has(Self::VM)
            || self.has(Self::THREAD) && !self.has(Self::SIGHAND);
        // `clone` has one place for a parent's number and for the descriptor.
        let has_no_place = self.has(Self::PIDFD) && self.has(Self::DETACHED | Self::PARENT_SETTID);
        if (is_lonely || has_no_place) && !wrong!(NoTwoFlagsAreRefused) {
            return Err(NotAsked::Refused);
        }
        let beside = Self::SIGNAL | Self::SAYS_NOTHING | Self::THE_NUMBERS;
        let shares = self.0 & !(beside | Self::SETTLS);
        let makes = if shares == Self::OF_A_THREAD {
            Makes::Thread
        } else if shares & !(Self::VM | Self::VFORK) == 0 {
            Makes::Process {
                shares_memory: self.has(Self::VM),
                waits: self.has(Self::VFORK),
                at_its_end: Signal::new(self.0 & Self::SIGNAL),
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
/// How a wait is to go: wait(2). `wait4` gets one of these, and any flag that isn't its own is EINVAL. `waitid` has others:
/// [`WaitidOptions`].
///
/// `__WNOTHREAD` changes nothing before slice 4, because until then each process has one thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitOptions(u32);
impl WaitOptions {
    const WNOHANG: u32 = 1;
    const WSTOPPED: u32 = 2;
    const WEXITED: u32 = 4;
    const WCONTINUED: u32 = 8;
    const WNOWAIT: u32 = 0x0100_0000;
    const WNOTHREAD: u32 = 0x2000_0000;
    const WALL: u32 = 0x4000_0000;
    const WCLONE: u32 = 0x8000_0000;
    const OF_BOTH: u32 = WaitOptions::WNOHANG
        | WaitOptions::WSTOPPED
        | WaitOptions::WCONTINUED
        | WaitOptions::WNOTHREAD
        | WaitOptions::WALL
        | WaitOptions::WCLONE;
    /// Bare: one of the flags above.
    const fn has(self, flag: u32) -> bool {
        self.0 & flag != 0
    }
    /// If nothing is there to tell yet, it says so and doesn't wait.
    pub const fn at_once(self) -> bool {
        self.has(WaitOptions::WNOHANG)
    }
    /// The child stays, and somebody can wait for it again.
    pub const fn only_looks(self) -> bool {
        self.has(WaitOptions::WNOWAIT)
    }
    /// For a child that has ended. Without it only a child that lives is meant, which may stop or go on. `wait4` always asks for
    /// the end too.
    pub const fn for_ends(self) -> bool {
        self.has(WaitOptions::WEXITED)
    }
    pub const fn sees(self) -> Sees {
        if self.has(WaitOptions::WALL) {
            Sees::All
        } else if self.has(WaitOptions::WCLONE) {
            Sees::Clones
        } else {
            Sees::Ordinary
        }
    }
}
/// Which children a wait sees at all: wait(2), `__WALL` and `__WCLONE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sees {
    /// Those that send SIGCHLD when they end.
    Ordinary,
    /// The others.
    Clones,
    All,
}
impl OnlyHere for WaitOptions {}
impl FromArg for WaitOptions {
    fn from_arg(raw: u64) -> Option<WaitOptions> {
        let flags = low_half(raw);
        (flags & !WaitOptions::OF_BOTH == 0).then_some(WaitOptions(flags | WaitOptions::WEXITED))
    }
}
/// What `waitid` allows. It has to say what it waits for: an end, a stop, or that a child goes on. Otherwise it's EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitidOptions(pub WaitOptions);
impl OnlyHere for WaitidOptions {}
impl FromArg for WaitidOptions {
    fn from_arg(raw: u64) -> Option<WaitidOptions> {
        const KNOWN: u32 = WaitOptions::OF_BOTH | WaitOptions::WEXITED | WaitOptions::WNOWAIT;
        const WHAT: u32 = WaitOptions::WEXITED | WaitOptions::WSTOPPED | WaitOptions::WCONTINUED;
        let flags = low_half(raw);
        let good = flags & !KNOWN == 0 && (flags & WHAT != 0 || wrong!(AWaitForNothing));
        good.then_some(WaitidOptions(WaitOptions(flags)))
    }
}
/// `tkill` answers EINVAL if it's none.
impl OnlyHere for Tid {}
impl FromArg for Tid {
    fn from_arg(raw: u64) -> Option<Tid> {
        Tid::new(low_half(raw))
    }
}
/// 0 is the caller: prlimit(2), get_robust_list(2), getpgid(2), getsid(2). All answer ESRCH to a negative number.
impl OnlyHere for Option<Tid> {}
impl FromArg for Option<Tid> {
    fn from_arg(raw: u64) -> Option<Option<Tid>> {
        match low_half(raw) {
            0 => Some(None),
            number => Tid::new(number).map(Some),
        }
    }
}
