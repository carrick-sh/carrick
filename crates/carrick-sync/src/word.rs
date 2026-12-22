//! The thread's word (`core.md` 3.3): the only record of how a wait ends.
use crate::{AtomU64, Platform, Slot, bug, check};
use core::ptr;
use core::sync::atomic::Ordering::{self, AcqRel, Acquire, Relaxed, Release};

/// The core's own alert. Never cleared. The other seven bits belong to the personality.
pub const KILL: u8 = 1;

/// Why a wait ended without its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    Killed,
    /// These accepted alerts were posted. They stay posted until `take_attention`.
    Attention(u8),
    TimedOut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Running,
    Arming,
    Parked,
    Woken,
}
/// Who ended the wait. The design keeps a 16-bit index here. Nothing needs it: the node that won
/// holds the result, so the index is found while leaving the queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Gate,
    Clock,
    Alert,
}

#[derive(Clone, Copy)]
struct Bits(u64);
impl Bits {
    fn phase(self) -> Phase {
        [Phase::Running, Phase::Arming, Phase::Parked, Phase::Woken][(self.0 & 3) as usize]
    }
    fn source(self) -> Source {
        [Source::Gate, Source::Clock, Source::Alert, Source::Alert][(self.0 >> 2 & 3) as usize]
    }
    fn alerts(self) -> u8 {
        (self.0 >> 8) as u8
    }
    fn accept(self) -> u8 {
        (self.0 >> 16) as u8
    }
    fn to(self, p: Phase) -> Self {
        Bits(self.0 & !3 | p as u64)
    }
    fn woken(self, s: Source) -> Self {
        Bits(self.0 & !0xf | (s as u64) << 2 | Phase::Woken as u64)
    }
    fn waiting(self) -> bool {
        matches!(self.phase(), Phase::Arming | Phase::Parked)
    }
}

pub(crate) enum Claim<P: Platform> {
    /// We decide this wait. If the thread was asleep, we must queue it.
    Won(Option<Runnable<P>>),
    Lost,
}

/// What `post` found.
pub enum Posted<P: Platform> {
    /// It was asleep and now isn't. Queue it.
    Queue(Runnable<P>),
    /// Asleep in a wait that doesn't accept this. It will see the alert later.
    Noted,
    /// Awake. The design interrupts its CPU here, in case it is in user mode.
    Awake,
}

pub struct Thread<P: Platform> {
    word: P::U64,
    /// Links threads that one lock hold has claimed, until they are queued.
    next: P::Cell<*const Thread<P>>,
    pub seat: P::Seat,
}
// SAFETY: `next` belongs to whoever claimed the thread. The rest is atomic or the platform's.
unsafe impl<P: Platform> Sync for Thread<P> {}
unsafe impl<P: Platform> Send for Thread<P> {}

impl<P: Platform> Default for Thread<P> {
    fn default() -> Self {
        Thread { word: P::U64::new(0), next: P::Cell::new(ptr::null()), seat: P::Seat::default() }
    }
}

impl<P: Platform> Thread<P> {
    fn update<R>(&self, ok: Ordering, mut f: impl FnMut(Bits) -> Result<Bits, R>) -> Result<Bits, R> {
        let mut old = self.word.load(Relaxed);
        loop {
            let new = f(Bits(old))?;
            match self.word.cas(old, new.0, ok, Relaxed) {
                Ok(_) => return Ok(Bits(old)),
                Err(now) => old = now,
            }
        }
    }

    /// For steps that hand over nothing by themselves. The design says `AcqRel` for all of them.
    fn rest() -> Ordering {
        if P::bug() == bug::REST_RELAXED { Relaxed } else { AcqRel }
    }

    /// Running -> Arming. Refused if an accepted alert is already posted.
    pub(crate) fn arm(&self, accept: u8) -> Result<(), u8> {
        let hit = |b: Bits| b.alerts() & accept;
        if P::bug() == bug::ARM_CHECKS_FIRST && hit(Bits(self.word.load(Relaxed))) != 0 {
            return Err(hit(Bits(self.word.load(Relaxed))));
        }
        self.update(Self::rest(), |b| {
            check(b.phase() == Phase::Running, "I6: armed while already in a wait");
            if hit(b) != 0 && P::bug() != bug::ARM_CHECKS_FIRST {
                return Err(hit(b));
            }
            Ok(Bits(b.to(Phase::Arming).0 & !(0xff << 16) | (accept as u64) << 16))
        })?;
        P::note("arms");
        Ok(())
    }

    /// Arming -> Parked, once the CPU is off the thread's stack. False: something has claimed it.
    fn park(&self) -> bool {
        if P::bug() == bug::PARK_STORES {
            let b = Bits(self.word.load(Relaxed));
            self.word.store(b.to(Phase::Parked).0, Release);
            return true;
        }
        // Release: whoever claims the thread, and the CPU that runs it next, must see its registers.
        let order = if P::bug() == bug::PARK_RELAXED { Relaxed } else { AcqRel };
        let parked = self.update(order, |b| {
            if b.phase() == Phase::Woken {
                return Err(());
            }
            let missed = P::bug() != bug::ARM_CHECKS_FIRST && b.alerts() & b.accept() != 0;
            check(!missed, "I7: going to sleep with an accepted alert posted");
            Ok(b.to(Phase::Parked))
        });
        P::note(if parked.is_ok() { "parks" } else { "can't park, already claimed" });
        parked.is_ok()
    }

    /// Arming or Parked -> Woken. One caller wins.
    pub(crate) fn claim(&self, by: Source) -> Claim<P> {
        if P::bug() == bug::TIMEOUT_ALWAYS_WINS && by == Source::Clock {
            let b = Bits(self.word.load(Relaxed));
            self.word.store(b.woken(by).0, Release);
            return Claim::Won((b.phase() == Phase::Parked).then(|| Runnable(self)));
        }
        let order = if P::bug() == bug::CLAIM_RELAXED { Relaxed } else { AcqRel };
        match self.update(order, |b| if b.waiting() { Ok(b.woken(by)) } else { Err(()) }) {
            Ok(old) => {
                P::note(match by {
                    Source::Gate => "a gate claims a thread",
                    Source::Clock => "the clock claims a thread",
                    Source::Alert => unreachable!(),
                });
                Claim::Won((old.phase() == Phase::Parked).then(|| Runnable(self)))
            }
            Err(()) => {
                P::note("a claim loses");
                Claim::Lost
            }
        }
    }

    /// Tell a thread something, whatever it is doing.
    #[must_use]
    pub fn post(&self, bit: u8) -> Posted<P> {
        let hit = |b: Bits| b.waiting() && b.accept() & bit != 0 && !(P::bug() == bug::POST_IGNORES_ARMING && b.phase() == Phase::Arming);
        let order = if P::bug() == bug::POST_RELAXED { Relaxed } else { AcqRel };
        let old = self.update(order, |b| {
            let new = Bits(b.0 | (bit as u64) << 8);
            Ok::<_, ()>(if hit(b) { new.woken(Source::Alert) } else { new })
        });
        let Ok(old) = old else { unreachable!() };
        P::note(if hit(old) { "an alert claims a thread" } else { "an alert is noted" });
        match (old.phase(), hit(old)) {
            (Phase::Parked, true) => Posted::Queue(Runnable(self)),
            (Phase::Parked, false) => Posted::Noted,
            _ => Posted::Awake,
        }
    }

    /// `post`, and queue the thread if that woke it.
    pub fn alert(&self, bit: u8) {
        if let Posted::Queue(r) = self.post(bit) {
            r.queue()
        }
    }

    pub fn alerts(&self) -> u8 {
        Bits(self.word.load(if P::bug() == bug::REST_RELAXED { Relaxed } else { Acquire })).alerts()
    }

    /// Clear the personality's alerts, and return them. Do this *before* looking at what they mean.
    pub fn take_attention(&self) -> u8 {
        let old = self.update(Self::rest(), |b| Ok::<_, ()>(Bits(b.0 & !((!KILL as u64) << 8))));
        old.map_or(0, Bits::alerts) & !KILL
    }

    pub(crate) fn waiting(&self) -> bool {
        Bits(self.word.load(Relaxed)).waiting()
    }
    pub(crate) fn running(&self) -> bool {
        Bits(self.word.load(Relaxed)).phase() == Phase::Running
    }

    pub(crate) fn sleep(&self) {
        P::linger(|| !self.waiting());
        P::switch_away(&self.seat, || self.park());
    }

    /// Woken -> Running. Says who won, and the alerts that were accepted.
    pub(crate) fn disarm(&self) -> (Source, u8) {
        let old = self.update(Self::rest(), |b| {
            check(b.phase() == Phase::Woken, "I1: a wait ended that nothing claimed");
            Ok::<_, ()>(b.to(Phase::Running))
        });
        let Ok(old) = old else { unreachable!() };
        (old.source(), old.alerts() & old.accept())
    }
}

/// A thread that must be put on a run queue. It can't be dropped.
#[must_use]
pub struct Runnable<P: Platform>(*const Thread<P>);
impl<P: Platform> Runnable<P> {
    pub fn queue(self) {
        P::note("queues a thread");
        // SAFETY: a thread that is claimed but not queued can't run, so it can't go away.
        P::queue(unsafe { &(*self.0).seat });
        core::mem::forget(self);
    }
}
impl<P: Platform> Drop for Runnable<P> {
    fn drop(&mut self) {
        panic!("I5: a claimed thread was never queued")
    }
}

/// Threads that one lock hold has claimed, in order.
pub(crate) struct Batch<P: Platform> {
    first: *const Thread<P>,
    last: *const Thread<P>,
}
impl<P: Platform> Batch<P> {
    pub fn new() -> Self {
        Batch { first: ptr::null(), last: ptr::null() }
    }
    pub fn push(&mut self, r: Runnable<P>) {
        let t = r.0;
        core::mem::forget(r);
        // SAFETY: claimed and not queued, so its link is ours. The same holds in `queue`.
        unsafe {
            (*t).next.with(|n| *n = ptr::null());
            match self.first.is_null() {
                true => self.first = t,
                false => (*self.last).next.with(|n| *n = t),
            }
        }
        self.last = t;
    }
    pub fn queue(&mut self) {
        while !self.first.is_null() {
            let t = self.first;
            // Read the link first. Once queued, the thread may run, and wait again.
            if P::bug() != bug::BATCH_READS_LATE {
                self.first = unsafe { (*t).next.with(|n| *n) };
            }
            Runnable(t).queue();
            if P::bug() == bug::BATCH_READS_LATE {
                self.first = unsafe { (*t).next.with(|n| *n) };
            }
        }
    }
}
