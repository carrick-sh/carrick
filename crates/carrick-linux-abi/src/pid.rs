//! Who is who: processes, threads and groups. credentials(7).
use crate::{FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

/// The number of a process, or of a thread. Linux takes both from one row, and a process has the number of its first
/// thread: gettid(2).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(u32);
impl Pid {
    /// The first process of a container. Orphans go to it: pid_namespaces(7).
    pub const FIRST: Pid = Pid(1);
    /// `None` for 0, and for whatever is negative in C's `pid_t`.
    pub const fn new(number: u32) -> Option<Pid> {
        if number == 0 || number > i32::MAX as u32 {
            return None;
        }
        Some(Pid(number))
    }
    pub const fn get(self) -> u32 {
        self.0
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

/// Whom kill(2) and wait4(2) mean by their first argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whom {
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
/// `tkill` answers EINVAL if it's none.
impl OnlyHere for Pid {}
impl FromArg for Pid {
    fn from_arg(raw: u64) -> Option<Pid> {
        Pid::new(low_half(raw))
    }
}
/// 0 is the caller: prlimit(2), get_robust_list(2). Both answer ESRCH to a negative number.
impl OnlyHere for Option<Pid> {}
impl FromArg for Option<Pid> {
    fn from_arg(raw: u64) -> Option<Option<Pid>> {
        match low_half(raw) {
            0 => Some(None),
            number => Pid::new(number).map(Some),
        }
    }
}
