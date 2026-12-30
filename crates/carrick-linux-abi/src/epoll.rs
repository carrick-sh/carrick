//! epoll(7): what `epoll_create1`, `epoll_ctl` and `epoll_wait` are asked, and the event that a program and the kernel hand each other.
//!
//! Real Linux has said each number and each refusal here: `epoll`, `epoll-old`, `epoll-wait`.
use crate::{
    CloseOnExec, Cpu, Errno, FromAnyArg, FromArg, OpenFlag, OpenFlags, PollEvent, PollEvents, Word,
    X86_64, call::only_here::OnlyHere, records::flags,
};
use carrick_wire::{Record, check, low_half, record, wrong};

/// What `epoll_create1` takes: `EPOLL_CLOEXEC`, which is `O_CLOEXEC`. Any other bit is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpollFlags(CloseOnExec);
impl EpollFlags {
    /// Whether an `execve` closes the set's number.
    pub const fn closes(self) -> CloseOnExec {
        self.0
    }
}
impl OnlyHere for EpollFlags {}
impl FromArg for EpollFlags {
    fn from_arg(raw: u64) -> Option<Self> {
        let flags = OpenFlags::<X86_64>::from_any_arg(raw);
        let known = flags.is_only(&[OpenFlag::CLOEXEC]) || wrong!(ASetTakesAnyFlag);
        known.then_some(EpollFlags(CloseOnExec(flags.has(OpenFlag::CLOEXEC))))
    }
}
/// What `epoll_create` takes: "the size argument is ignored, but must be greater than zero". It's a C `int`, and otherwise EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpollSize(());
impl OnlyHere for EpollSize {}
impl FromArg for EpollSize {
    fn from_arg(raw: u64) -> Option<Self> {
        (an_int(raw) > 0 || wrong!(ASetHasRoomForNone)).then_some(EpollSize(()))
    }
}
/// For how many events a program has room: a C `int`, greater than zero. Otherwise it's EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpollRoom(u32);
impl EpollRoom {
    /// Bare: a count of events.
    pub const fn count(self) -> u32 {
        self.0
    }
}
impl OnlyHere for EpollRoom {}
impl FromArg for EpollRoom {
    fn from_arg(raw: u64) -> Option<Self> {
        let count = u32::try_from(an_int(raw)).ok()?;
        (count > 0 || wrong!(ASetHasRoomForNone)).then_some(EpollRoom(count))
    }
}
/// Bare: a register, and a C `int` is its low half.
const fn an_int(raw: u64) -> i32 {
    low_half(raw).cast_signed()
}
/// What `epoll_ctl` does. It's a C `int` too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpollChange {
    /// `EPOLL_CTL_ADD`. EEXIST if it's there.
    Add,
    /// `EPOLL_CTL_DEL`. The event may be anywhere, and nobody looks at it.
    Delete,
    /// `EPOLL_CTL_MOD`.
    Modify,
}
impl EpollChange {
    /// Whether the call reads an event. Linux reads it even for a change that it doesn't know, and says EFAULT before EINVAL.
    pub const fn reads_an_event(change: Option<EpollChange>) -> bool {
        !matches!(change, Some(EpollChange::Delete))
    }
}
impl OnlyHere for EpollChange {}
impl FromArg for EpollChange {
    fn from_arg(raw: u64) -> Option<Self> {
        let raw = if wrong!(AChangeIsAWholeRegister) {
            u32::try_from(raw).ok()?
        } else {
            low_half(raw)
        };
        Some(match raw {
            1 => EpollChange::Add,
            2 => EpollChange::Delete,
            3 => EpollChange::Modify,
            _ => return None,
        })
    }
}

flags! {
    /// What a set is asked for a file, and what it says of one: epoll_ctl(2).
    pub struct EpollEvents(u32) of EpollEvent {
        /// What poll(2) has too has the same numbers here.
        IN = 1,
        PRI = 2,
        OUT = 4,
        /// These two come whether or not anybody asked.
        ERR = 8,
        HUP = 0x10,
        RDNORM = 0x40,
        RDBAND = 0x80,
        WRNORM = 0x100,
        WRBAND = 0x200,
        RDHUP = 0x2000,
        /// How a file is watched, and never an answer.
        EXCLUSIVE = 0x1000_0000,
        /// So long as nobody has heard all, the machine doesn't go to sleep. That needs a privilege, and without it Linux leaves it out.
        WAKEUP = 0x2000_0000,
        ONESHOT = 0x4000_0000,
        ET = 0x8000_0000,
    }
}
/// When a set tells of a file again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TellsAgain {
    /// As long as there is something.
    Always,
    /// `EPOLLET`: only of news.
    OfNews,
    /// `EPOLLONESHOT`, with or without `EPOLLET`: once somebody has asked anew.
    OnceAsked,
}
/// What `epoll_ctl` asks for a file, once it's clear that it may.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpollAsks {
    /// These count, and [`ERR`](PollEvent::ERR) and [`HUP`](PollEvent::HUP) are among them.
    pub counts: PollEvents,
    pub again: TellsAgain,
    /// `EPOLLEXCLUSIVE`. Nobody can change what is asked for such a file.
    pub exclusive: bool,
}
impl EpollEvents {
    /// What `change` asks with these. EINVAL if `EPOLLEXCLUSIVE` stands beside what it doesn't go with, or isn't new.
    pub fn asks(self, change: EpollChange) -> Result<EpollAsks, Errno> {
        let exclusive = self.has(EpollEvent::EXCLUSIVE);
        let beside = EpollEvent::EXCLUSIVE
            .with(EpollEvent::IN)
            .with(EpollEvent::OUT)
            .with(EpollEvent::ERR)
            .with(EpollEvent::HUP)
            .with(EpollEvent::WAKEUP)
            .with(EpollEvent::ET);
        let may = change == EpollChange::Add && self.only(beside) == self;
        if exclusive && !may && !wrong!(ExclusiveGoesWithAll) {
            return Err(Errno::EINVAL);
        }
        let again = if self.has(EpollEvent::ONESHOT) && !wrong!(OneShotIsLikeTheOthers) {
            TellsAgain::OnceAsked
        } else if self.has(EpollEvent::ET) {
            TellsAgain::OfNews
        } else {
            TellsAgain::Always
        };
        Ok(EpollAsks {
            counts: self.of_a_poll().with(PollEvent::ERR).with(PollEvent::HUP),
            again,
            exclusive,
        })
    }
    /// Those that poll(2) has too. They have the same numbers.
    fn of_a_poll(self) -> PollEvents {
        BOTH.into_iter()
            .filter(|(here, _)| self.has(*here))
            .fold(PollEvents::NONE, |all, (_, there)| all.with(there))
    }
}
const BOTH: [(EpollEvent, PollEvent); 10] = [
    (EpollEvent::IN, PollEvent::IN),
    (EpollEvent::PRI, PollEvent::PRI),
    (EpollEvent::OUT, PollEvent::OUT),
    (EpollEvent::ERR, PollEvent::ERR),
    (EpollEvent::HUP, PollEvent::HUP),
    (EpollEvent::RDNORM, PollEvent::RDNORM),
    (EpollEvent::RDBAND, PollEvent::RDBAND),
    (EpollEvent::WRNORM, PollEvent::WRNORM),
    (EpollEvent::WRBAND, PollEvent::WRBAND),
    (EpollEvent::RDHUP, PollEvent::RDHUP),
];
/// What a look at a file has found.
impl From<PollEvents> for EpollEvents {
    fn from(found: PollEvents) -> Self {
        BOTH.into_iter()
            .filter(|(_, there)| found.has(*there))
            .fold(EpollEvents::NONE, |all, (here, _)| all.with(here))
    }
}

/// `struct epoll_event`: what is asked for a file or has come, and a number of the program's own that comes back with it.
pub trait EventRecord: Record {
    fn new(events: EpollEvents, data: Word) -> Self;
    fn events(&self) -> EpollEvents;
    fn data(&self) -> Word;
}
record! {
    /// On x86-64 there is nothing between the two, so that a program for 32 bits has the same.
    ///
    /// Bare: `low` and `high` are the halves of the program's own number.
    pub struct EventX86 {
        events: EpollEvents,
        low: u32,
        high: u32,
    }
    /// Everywhere else the number stands where a C compiler puts it.
    ///
    /// Bare: `gap` is what the compiler leaves between the two, and says nothing.
    pub struct EventArm {
        events: EpollEvents,
        gap: u32,
        data: Word,
    }
}
const _: () = check(
    size_of::<EventX86>() == 12 && size_of::<EventArm>() == 16,
    "an event has another length on each CPU",
);
impl EventRecord for EventX86 {
    fn new(events: EpollEvents, data: Word) -> Self {
        let [low, high] = [low_half(data.0), low_half(data.0 >> 32)];
        let [low, high] = if wrong!(TheHalvesAreMixedUp) {
            [high, low]
        } else {
            [low, high]
        };
        EventX86 { events, low, high }
    }
    fn events(&self) -> EpollEvents {
        self.events
    }
    fn data(&self) -> Word {
        Word(u64::from(self.high) << 32 | u64::from(self.low))
    }
}
impl EventRecord for EventArm {
    fn new(events: EpollEvents, data: Word) -> Self {
        EventArm {
            events,
            gap: 0,
            data,
        }
    }
    fn events(&self) -> EpollEvents {
        self.events
    }
    fn data(&self) -> Word {
        self.data
    }
}
/// The one that a program for this CPU has.
pub type Event<C> = <C as Cpu>::Event;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Aarch64;
    use carrick_wire::bytes_of;

    #[test]
    fn a_set_takes_what_linux_takes() {
        const CLOEXEC: u64 = 0o2000000;
        let closes = |raw| EpollFlags::from_arg(raw).map(|flags| flags.closes().0);
        assert_eq!([0, CLOEXEC].map(closes), [Some(false), Some(true)]);
        for bit in (0..32).filter(|bit| 1 << bit != CLOEXEC) {
            assert_eq!(closes(1 << bit), None, "bit {bit}")
        }
        // As `epoll-old` has it.
        for (raw, may) in [
            (1, true),
            (0, false),
            (u64::MAX, false),
            ((1 << 31) - 1, true),
            (1 << 31, false),
            (1 << 32, false),
            ((1 << 32) + 1, true),
        ] {
            assert_eq!(EpollSize::from_arg(raw).is_some(), may, "a size of {raw}");
            assert_eq!(EpollRoom::from_arg(raw).is_some(), may, "room for {raw}")
        }
    }
    #[test]
    fn a_change_is_an_int() {
        let all = [
            (1, Some(EpollChange::Add)),
            (2, Some(EpollChange::Delete)),
            (3, Some(EpollChange::Modify)),
            (0, None),
            (4, None),
            (u64::MAX, None),
        ];
        for (raw, change) in all {
            assert_eq!(EpollChange::from_arg(raw), change, "{raw}");
            let more = (raw & 0xffff_ffff) + (1 << 32);
            assert_eq!(EpollChange::from_arg(more), change, "{raw} and 2^32 more")
        }
    }
    #[test]
    fn exclusive_goes_with_few() {
        use EpollEvent as E;
        let asks = |events: EpollEvents, change| {
            (events.with(E::EXCLUSIVE).asks(change)).map(|asks| (asks.exclusive, asks.again))
        };
        // As `epoll` has it.
        let all = E::IN.with(E::OUT).with(E::ERR).with(E::HUP).with(E::ET);
        assert_eq!(asks(all, EpollChange::Add), Ok((true, TellsAgain::OfNews)));
        assert_eq!(
            asks(EpollEvents::NONE, EpollChange::Add),
            Ok((true, TellsAgain::Always))
        );
        assert_eq!(
            asks(E::IN.with(E::WAKEUP), EpollChange::Add),
            Ok((true, TellsAgain::Always)),
            "epoll_ctl(2) has EPOLLWAKEUP among those that it goes with"
        );
        for one in [E::PRI, E::RDHUP, E::ONESHOT] {
            assert_eq!(
                asks(one.into(), EpollChange::Add),
                Err(Errno::EINVAL),
                "{one:?}"
            )
        }
        assert_eq!(asks(E::IN.into(), EpollChange::Modify), Err(Errno::EINVAL))
    }
    #[test]
    fn a_file_is_asked_for_what_poll_has() {
        use EpollEvent as E;
        let asks = |events: EpollEvents| events.asks(EpollChange::Modify);
        let counts = |events| asks(events).map(|asks| asks.counts);
        let always = PollEvent::ERR.with(PollEvent::HUP);
        assert_eq!(counts(EpollEvents::NONE), Ok(always));
        assert_eq!(
            counts(E::IN.with(E::RDHUP)),
            Ok(always.with(PollEvent::IN).with(PollEvent::RDHUP))
        );
        for (events, again) in [
            (E::IN.into(), TellsAgain::Always),
            (E::IN.with(E::ET), TellsAgain::OfNews),
            (E::IN.with(E::ONESHOT), TellsAgain::OnceAsked),
            (E::ET.with(E::ONESHOT), TellsAgain::OnceAsked),
        ] {
            assert_eq!(asks(events).map(|asks| asks.again), Ok(again), "{events:?}")
        }
        // Whatever a look finds is told as what was asked for.
        for (here, there) in BOTH {
            assert_eq!(EpollEvents::from(PollEvents::from(there)), here.into());
            assert_eq!(
                counts(here.into()).map(|all| all.has(there)),
                Ok(true),
                "{here:?}"
            )
        }
    }
    #[test]
    fn an_event_is_as_long_as_the_cpus() {
        let data = Word(0x0807_0605_0403_0201);
        let events = EpollEvent::IN.with(EpollEvent::ET);
        let x86 = Event::<X86_64>::new(events, data);
        assert_eq!(bytes_of(&x86), [1, 0, 0, 0x80, 1, 2, 3, 4, 5, 6, 7, 8]);
        let arm = Event::<Aarch64>::new(events, data);
        assert_eq!(
            bytes_of(&arm),
            [1, 0, 0, 0x80, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!([x86.data(), arm.data()], [data; 2]);
        assert_eq!([x86.events(), arm.events()], [events; 2])
    }
}
