//! The number of an eventfd(2), and the flags of eventfd2(2).
use crate::{CloseOnExec, FromAnyArg, FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, record, wrong};

record! {
    /// What a program adds to the number of an eventfd, and what it gets from there. As a program wrote it, it may be any number, and
    /// [`is_one`](EventCount::is_one) says whether it can be added.
    pub struct EventCount(u64);
}
impl EventCount {
    pub const NONE: EventCount = EventCount(0);
    pub const ONE: EventCount = EventCount(1);
    /// The largest that anybody can have there. One more means something else on Linux.
    pub const MOST: EventCount = EventCount(u64::MAX - 1);
    /// Whether anybody can add it.
    pub fn is_one(self) -> bool {
        self.0 <= Self::MOST.0 || wrong!(AllOnesCanBeAdded)
    }
    /// Both together. `None` if that is more than the [most](EventCount::MOST).
    #[must_use]
    pub fn and(self, more: EventCount) -> Option<EventCount> {
        let sum = EventCount(self.0.checked_add(more.0)?);
        (sum.0 <= Self::MOST.0).then_some(sum)
    }
    /// What is left of it.
    #[must_use]
    pub fn without(self, taken: EventCount) -> EventCount {
        EventCount(self.0.saturating_sub(taken.0))
    }
}
/// What is in a new one: an `unsigned int`, whatever the upper half says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstCount(u32);
impl OnlyHere for FirstCount {}
impl FromAnyArg for FirstCount {
    fn from_any_arg(raw: u64) -> FirstCount {
        FirstCount(low_half(raw))
    }
}
impl From<FirstCount> for EventCount {
    fn from(first: FirstCount) -> EventCount {
        EventCount(first.0.into())
    }
}
/// What eventfd2(2) takes: `EFD_SEMAPHORE`, `EFD_NONBLOCK` and `EFD_CLOEXEC`, which have the same numbers on both CPUs. Anything else is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventFdFlags(u32);
impl EventFdFlags {
    pub const NONE: EventFdFlags = EventFdFlags(0);
    const SEMAPHORE: u32 = 1;
    const NONBLOCK: u32 = 0x800;
    const CLOEXEC: u32 = 0x8_0000;
    /// Each read gets 1.
    pub fn gives_one_by_one(self) -> bool {
        self.0 & Self::SEMAPHORE != 0
    }
    pub fn never_waits(self) -> bool {
        self.0 & Self::NONBLOCK != 0
    }
    pub fn closes(self) -> CloseOnExec {
        CloseOnExec(self.0 & Self::CLOEXEC != 0)
    }
}
impl OnlyHere for EventFdFlags {}
impl FromArg for EventFdFlags {
    fn from_arg(raw: u64) -> Option<EventFdFlags> {
        let flags = low_half(raw);
        let known = Self::SEMAPHORE | Self::NONBLOCK | Self::CLOEXEC;
        (flags & !known == 0 || wrong!(EventfdTakesAnyFlag)).then_some(EventFdFlags(flags))
    }
}
