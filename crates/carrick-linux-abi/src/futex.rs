//! What a program asks futex(2) for.
use crate::{Answer, FromAnyArg, FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, record, wrong};
use core::num::NonZeroU32;

/// The second argument. Linux looks only at its low half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexOperation {
    pub what: FutexCommand,
    pub among: FutexAmong,
    /// `FUTEX_CLOCK_REALTIME`: the time that it brings is one of the wall clock.
    pub by_the_wall: bool,
}
/// Who can meet at a number. The two never meet each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FutexAmong {
    /// `FUTEX_PRIVATE_FLAG`: only the threads of one process.
    OneProcess,
    /// Whoever has the same memory.
    Everybody,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FutexCommand {
    Wait,
    Wake,
    Requeue,
    CompareRequeue,
    WakeOp,
    WaitBits,
    WakeBits,
    /// A lock that knows its owner (`FUTEX_LOCK_PI` and its family). Nobody has written those.
    OfAnOwner,
    /// Linux has none with that number either.
    Nothing,
}
impl FutexOperation {
    /// Whether Linux has such a one. Only a wait until a time may name the wall clock.
    pub fn is_there(self) -> bool {
        match self.what {
            FutexCommand::Nothing => false,
            FutexCommand::WaitBits | FutexCommand::OfAnOwner => true,
            FutexCommand::Wait
            | FutexCommand::Wake
            | FutexCommand::Requeue
            | FutexCommand::CompareRequeue
            | FutexCommand::WakeOp
            | FutexCommand::WakeBits => !self.by_the_wall || wrong!(EveryOperationHasAClock),
        }
    }
}
impl OnlyHere for FutexOperation {}
impl FromAnyArg for FutexOperation {
    fn from_any_arg(raw: u64) -> FutexOperation {
        const PRIVATE: u32 = 128;
        const CLOCK_REALTIME: u32 = 256;
        let raw = low_half(raw);
        FutexOperation {
            what: match raw & !(PRIVATE | CLOCK_REALTIME) {
                0 => FutexCommand::Wait,
                1 => FutexCommand::Wake,
                3 => FutexCommand::Requeue,
                4 => FutexCommand::CompareRequeue,
                5 => FutexCommand::WakeOp,
                9 => FutexCommand::WaitBits,
                10 => FutexCommand::WakeBits,
                6..=8 | 11..=13 => FutexCommand::OfAnOwner,
                _ => FutexCommand::Nothing,
            },
            among: if raw & PRIVATE == 0 {
                FutexAmong::Everybody
            } else {
                FutexAmong::OneProcess
            },
            by_the_wall: raw & CLOCK_REALTIME != 0,
        }
    }
}

record! {
    /// What futex(2) is about: a number in a program's memory, at a multiple of its own size.
    pub struct FutexNumber(pub u32);
}
impl OnlyHere for FutexNumber {}
/// The one that a sleeper expects there.
impl FromAnyArg for FutexNumber {
    fn from_any_arg(raw: u64) -> FutexNumber {
        FutexNumber(low_half(raw))
    }
}

/// How many are to be woken, or moved. It's an `int`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexCount(i32);
impl FutexCount {
    /// For whoever only wakes: at least one, whatever the number says.
    ///
    /// Bare: a count of sleepers.
    pub fn at_least_one(self) -> u32 {
        let count = u32::try_from(self.0).unwrap_or(0);
        if wrong!(ZeroWakesNobody) {
            return count;
        }
        count.max(1)
    }
    /// For whoever also moves some. `None` if it's negative, and that is EINVAL.
    ///
    /// Bare: a count of sleepers.
    pub fn exactly(self) -> Option<u32> {
        u32::try_from(self.0).ok()
    }
}
impl OnlyHere for FutexCount {}
impl FromAnyArg for FutexCount {
    fn from_any_arg(raw: u64) -> FutexCount {
        FutexCount(low_half(raw).cast_signed())
    }
}

/// A sleeper has some, and so has whoever wakes it. They meet if one of them is the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexBits(NonZeroU32);
impl FutexBits {
    /// `FUTEX_BITSET_MATCH_ANY`, and what an operation without bits has.
    pub const ANY: FutexBits = FutexBits(NonZeroU32::MAX);
    pub fn meet(self, others: FutexBits) -> bool {
        self.0.get() & others.0.get() != 0 || wrong!(BitsDontMatter)
    }
}
impl OnlyHere for FutexBits {}
impl FromArg for FutexBits {
    /// `None` if there is none, and that is EINVAL.
    fn from_arg(raw: u64) -> Option<FutexBits> {
        NonZeroU32::new(low_half(raw)).map(FutexBits)
    }
}

/// So many have been woken, and moved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FutexFound(pub u32);
impl From<FutexFound> for Answer {
    fn from(found: FutexFound) -> Answer {
        Answer::number(found.0)
    }
}

/// What `FUTEX_WAKE_OP` does to the second number, and whether those who sleep there are to be woken too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexChange {
    does: Does,
    /// Bare: one side of a sum that a program asks for.
    by: u32,
    /// `None` if Linux has no such comparison. It hears of that only once it has changed the number.
    asks: Option<Asks>,
    /// Bare: one side of a comparison that a program asks for.
    than: i32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    Set,
    Add,
    Or,
    AndNot,
    Xor,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asks {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}
impl FutexChange {
    /// What the number is from now on.
    pub fn of(self, FutexNumber(old): FutexNumber) -> FutexNumber {
        FutexNumber(match self.does {
            Does::Set => self.by,
            Does::Add => old.wrapping_add(self.by),
            Does::Or => old | self.by,
            Does::AndNot => old & !self.by,
            Does::Xor => old ^ self.by,
        })
    }
    /// Whether what the number was wakes those who sleep there. `None` if Linux has no such comparison, and that is ENOSYS.
    pub fn wakes_too(self, FutexNumber(old): FutexNumber) -> Option<bool> {
        let (old, than) = (old.cast_signed(), self.than);
        Some(match self.asks? {
            Asks::Equal => old == than,
            Asks::NotEqual => old != than,
            Asks::Less => old < than,
            Asks::LessOrEqual => old <= than,
            Asks::Greater => old > than,
            Asks::GreaterOrEqual => old >= than,
        })
    }
}
impl OnlyHere for FutexChange {}
impl FromArg for FutexChange {
    /// `None` if Linux has no such change, and that is ENOSYS.
    ///
    /// Four bits say what it does, four what it asks, and two times 12 bits are signed numbers.
    fn from_arg(raw: u64) -> Option<FutexChange> {
        /// `FUTEX_OP_ARG_SHIFT`: the number says which bit is meant.
        const ONE_BIT: u32 = 8;
        let raw = low_half(raw);
        let signed = |raw: u32| {
            if wrong!(TwelveBitsHaveNoSign) {
                return (raw & 0xfff).cast_signed();
            }
            (raw << 20).cast_signed() >> 20
        };
        let does = raw >> 28;
        let by = signed(raw >> 12).cast_unsigned();
        Some(FutexChange {
            by: if does & ONE_BIT != 0 {
                1u32.wrapping_shl(by)
            } else {
                by
            },
            does: match does & !ONE_BIT {
                0 => Does::Set,
                1 => Does::Add,
                2 => Does::Or,
                3 => Does::AndNot,
                4 => Does::Xor,
                _ => return None,
            },
            asks: match raw >> 24 & 0xf {
                0 => Some(Asks::Equal),
                1 => Some(Asks::NotEqual),
                2 => Some(Asks::Less),
                3 => Some(Asks::LessOrEqual),
                4 => Some(Asks::Greater),
                5 => Some(Asks::GreaterOrEqual),
                _ => None,
            },
            than: signed(raw),
        })
    }
}
