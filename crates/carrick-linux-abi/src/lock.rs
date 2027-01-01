//! What a program asks for with flock(2).
use crate::{FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

/// With whom an open file wants to have a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    /// `LOCK_SH`: with anybody who wants the same.
    Shared,
    /// `LOCK_EX`: with nobody.
    Alone,
}
/// `LOCK_SH`, `LOCK_EX` or `LOCK_UN`, and exactly one of them. `LOCK_NB` may stand beside it. Anything else is EINVAL *(record: `file_locks`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockAsks {
    Takes { kind: LockKind, may_wait: bool },
    LetsGo,
}
impl OnlyHere for LockAsks {}
impl FromArg for LockAsks {
    fn from_arg(raw: u64) -> Option<LockAsks> {
        const SHARED: u32 = 1;
        const ALONE: u32 = 2;
        const AT_ONCE: u32 = 4;
        const LETS_GO: u32 = 8;
        let asked = low_half(raw);
        let may_wait = asked & AT_ONCE == 0 || wrong!(ALockAlwaysWaits);
        let kind = match asked & !AT_ONCE {
            SHARED => LockKind::Shared,
            ALONE => LockKind::Alone,
            LETS_GO => return Some(LockAsks::LetsGo),
            _ => return None,
        };
        Some(LockAsks::Takes { kind, may_wait })
    }
}
