//! Who is who: processes, threads and groups. credentials(7).
use crate::{Errno, Fd, FromArg, Word, call::only_here::OnlyHere};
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
    /// The same number, for a call that means a process by any of its threads: kill(2).
    pub const fn as_any_of_a_process(self) -> Pid {
        Pid(self.0)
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
/// How a wait is to go: wait(2). `wait4` gets one of these, and any flag that isn't its own is EINVAL. `waitid` has others:
/// [`WaitidOptions`].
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
    /// The same, and it doesn't wait.
    #[must_use]
    pub const fn but_at_once(self) -> WaitOptions {
        WaitOptions(self.0 | WaitOptions::WNOHANG)
    }
    /// If nothing is there to tell yet, it says so and doesn't wait.
    pub const fn at_once(self) -> bool {
        self.has(WaitOptions::WNOHANG)
    }
    /// The child stays, and somebody can wait for it again.
    pub const fn only_looks(self) -> bool {
        self.has(WaitOptions::WNOWAIT)
    }
    /// Only for the children of the thread that waits: `__WNOTHREAD`.
    pub const fn only_its_threads(self) -> bool {
        self.has(WaitOptions::WNOTHREAD)
    }
    /// For a child that has ended. Without it only a child that lives is meant, which may stop or go on. `wait4` always asks for
    /// the end too.
    pub const fn for_ends(self) -> bool {
        self.has(WaitOptions::WEXITED)
    }
    /// For a child that stands still: `WUNTRACED`, `WSTOPPED`.
    pub const fn for_stops(self) -> bool {
        self.has(WaitOptions::WSTOPPED)
    }
    /// For a child that goes on: `WCONTINUED`.
    pub const fn for_continues(self) -> bool {
        self.has(WaitOptions::WCONTINUED)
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
