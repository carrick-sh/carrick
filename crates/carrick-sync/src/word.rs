//! The thread's word: the only record of whether it sleeps, and of how its wait ends.
use crate::{
    At, AtomU64, ChangeL, Drain, Errand, Level, MaySleep, Owed, Platform, Slot, Spin, State, Ticks,
    check,
    drain::{Next, Sleeps, nothing_is_left, nothing_woken, queue_woken},
    list::Place,
    order, wrong,
};
use core::{
    cell::Cell,
    fmt,
    marker::PhantomData,
    ptr::{self, NonNull},
    sync::atomic::Ordering::{self, AcqRel, Acquire, Relaxed, Release},
};

/// One thing a thread can be told, whatever it is doing. The personality gives it its meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert(u8);
impl Alert {
    /// 1 to 7. The other two are the kill's, which only [`Word::kill`] and [`Word::kill_at_once`] post.
    pub const fn new(n: u8) -> Alert {
        check(n >= 1 && n <= 7, "an alert is 1 to 7");
        Alert(1 << n)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Alerts(u16);
impl Alerts {
    pub const NONE: Alerts = Alerts(0);
    pub(crate) const KILL: Alerts = Alerts(1);
    /// It doesn't even stay for what a killed thread still does: [`Word::kill_at_once`].
    pub(crate) const AT_ONCE: Alerts = Alerts(1 << 8);
    /// These two mean that the thread must end.
    const KILLS: Alerts = Self::KILL.or(Self::AT_ONCE);
    pub const fn with(self, a: Alert) -> Alerts {
        Alerts(self.0 | a.0 as u16)
    }
    pub const fn without(self, a: Alert) -> Alerts {
        Alerts(self.0 & !(a.0 as u16))
    }
    pub const fn has(self, a: Alert) -> bool {
        self.0 & a.0 as u16 != 0
    }
    pub(crate) const fn or(self, other: Alerts) -> Alerts {
        Alerts(self.0 | other.0)
    }
    pub(crate) const fn both(self, other: Alerts) -> Alerts {
        Alerts(self.0 & other.0)
    }
    pub(crate) const fn any(self) -> bool {
        self.0 != 0
    }
}

/// This thread must end. Only a wait or [`Word::alive`] makes one: pass it up to the kernel.
#[derive(Debug, PartialEq, Eq)]
pub struct Killed(());
#[cfg(carrick_planted)]
impl Killed {
    /// Under a mistake: nobody has killed it.
    pub fn for_nothing() -> Self {
        Killed(())
    }
}
/// These alerts were accepted by the wait, and posted. They stay until `take_attention`.
#[derive(Debug)]
pub struct Attention(Alerts);
impl Attention {
    pub fn alerts(&self) -> Alerts {
        self.0
    }
}

/// Why a wait ended without its result. It never converts to an error code (NOT-YET): a
/// personality matches on it, and says what each case means for the call at hand.
#[must_use]
#[derive(Debug)]
pub enum Ended {
    Killed(Killed),
    Attention(Attention),
    TimedOut,
}
impl Ended {
    /// By these alerts. A kill comes first.
    pub(crate) fn by(alerts: Alerts) -> Ended {
        let attention = Alerts(alerts.0 & !Alerts::KILLS.0);
        if wrong!(AttentionBeforeKill) && attention.any() {
            return Ended::Attention(Attention(attention));
        }
        if alerts.both(Alerts::KILLS).any() {
            Ended::Killed(Killed(()))
        } else {
            Ended::Attention(Attention(alerts))
        }
    }
}

/// What the idle check finds out about a waiter.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waits {
    /// It isn't waiting.
    No,
    /// Nothing that it waits for has come.
    Rightly,
    /// It should have gone on, and nobody saw to it.
    Overlooked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Not in a wait: in the kernel, or in user mode.
    Running,
    /// In a wait, and still on its CPU.
    Arming,
    /// Asleep.
    Parked,
    /// Its wait has been decided.
    Woken,
}
/// Who decided it. Whichever place won holds the result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Gate,
    Clock,
    Alert,
}

/// The phase (2 bits), the source (2), 4 unused, the alerts (16), and those that this wait accepts (16).
#[derive(Clone, Copy)]
struct Bits(u64);
impl Bits {
    fn phase(self) -> Phase {
        match self.0 & 3 {
            0 => Phase::Running,
            1 => Phase::Arming,
            2 => Phase::Parked,
            _ => Phase::Woken,
        }
    }
    fn source(self) -> Source {
        match self.0 >> 2 & 3 {
            0 => Source::Gate,
            1 => Source::Clock,
            _ => Source::Alert,
        }
    }
    fn alerts(self) -> Alerts {
        Alerts((self.0 >> 8 & 0xffff) as u16)
    }
    fn accept(self) -> Alerts {
        Alerts((self.0 >> 24 & 0xffff) as u16)
    }
    /// Posted, and accepted.
    fn due(self) -> Alerts {
        self.alerts().both(self.accept())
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

/// Adds to the idle check's report.
pub(crate) fn say(out: &mut dyn fmt::Write, what: impl fmt::Display) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "if the report has no room for the text, the check's answer still counts"
    )]
    let _ = write!(out, "{what}");
}

/// A place that a thread waits in, with its types forgotten.
pub(crate) trait Look {
    /// # Safety
    /// Every CPU is idle, and somebody waits here.
    unsafe fn look(&self, at: &mut At<'_, Drain>, out: &mut dyn fmt::Write) -> Waits;
    /// The place that the same wait joined before this one.
    ///
    /// # Safety
    /// As above.
    unsafe fn also(&self) -> Option<NonNull<dyn Look>>;
    /// Leaves its queue, and keeps what it has got. True if there is something.
    ///
    /// # Safety
    /// It's pinned, and the caller is its thread.
    unsafe fn leave(&self, at: &mut At<'_, ChangeL>) -> bool;
    /// From now on no wait has this place, and any may join it. Says which one the wait had joined before.
    ///
    /// # Safety
    /// The caller is its thread, and it's in no queue.
    unsafe fn is_free(&self) -> Option<NonNull<dyn Look>>;
}

/// What `carrick-sync` keeps for each thread.
#[repr(C)]
pub struct Word<P: Platform> {
    /// Queues the thread. It belongs to whoever has claimed the thread, until then. It is first, so
    /// that a pointer to it is a pointer to the word.
    errand: Errand,
    word: P::U64,
    /// Where the thread waits now: the last place that it has joined, and each leads to the one before. Only the thread changes it, and only
    /// the idle check reads it besides.
    places: P::Cell<Option<NonNull<dyn Look>>>,
    seat: P::Seat,
}
// SAFETY: `errand` belongs to whoever claimed the thread, and `places` to the thread. The rest is
// atomic, or `Sync` itself.
unsafe impl<P: Platform> Send for Word<P> {}
// SAFETY: as above.
unsafe impl<P: Platform> Sync for Word<P> {}

impl<P: Platform> Word<P> {
    /// How far the seat lies behind the beginning, for a [`ThreadMap`](carrick_wire::ThreadMap).
    ///
    /// Bare: a count of bytes.
    pub const SEAT: usize = core::mem::offset_of!(Self, seat);
    pub fn new(seat: P::Seat) -> Self {
        Word {
            errand: Errand {
                next: Cell::new(None),
                run: Self::queue,
            },
            word: P::U64::new(0),
            places: P::Cell::new(None),
            seat,
        }
    }
    pub fn seat(&self) -> &P::Seat {
        &self.seat
    }
    /// Ends the thread's wait if it accepts this, and otherwise interrupts its CPU. The caller has
    /// nothing left to do. Whoever sees the alert sees what the caller did before.
    pub fn post<H: Level>(&self, at: &mut At<'_, H>, alert: Alert) {
        self.tell(at, Alerts::NONE.with(alert))
    }
    /// Never taken back: the thread can't return to user mode.
    pub fn kill<H: Level>(&self, at: &mut At<'_, H>) {
        self.tell(at, Alerts::KILL)
    }
    /// The same, and it doesn't stay for anything either. A thread that somebody has killed may still wait for what its end needs, and
    /// hears no second kill there. This ends such a wait too: [`Hears::OnlyAtOnce`](crate::Hears::OnlyAtOnce).
    pub fn kill_at_once<H: Level>(&self, at: &mut At<'_, H>) {
        self.tell(
            at,
            if wrong!(AtOnceIsOnlyAKill) {
                Alerts::KILL
            } else {
                Alerts::KILLS
            },
        )
    }
    pub fn alive(&self) -> Result<(), Killed> {
        let alerts = Bits(self.word.load(order!(Acquire, AliveRelaxed))).alerts();
        if alerts.both(Alerts::KILL).any() {
            Err(Killed(()))
        } else {
            Ok(())
        }
    }
    /// Clears the alerts and returns them. Do it before looking at what they mean. If there are none, this
    /// only looks.
    pub fn take_attention(&self) -> Alerts {
        const ALL: u64 = 0xfe << 8;
        let order = order!(Acquire, AttentionRelaxed);
        let (Ok(old) | Err(old)) = Self::update(&self.word, order, |b| {
            (b.0 & ALL != 0).then_some(Bits(b.0 & !ALL))
        });
        Alerts(old.alerts().0 & !Alerts::KILLS.0)
    }
    /// Clears one alert bit (leaving all other alerts untouched) and returns whether it was set.
    pub fn take_alert(&self, alert: Alert) -> bool {
        let mask = u64::from(alert.0) << 8;
        let order = order!(Acquire, AttentionRelaxed);
        let (Ok(old) | Err(old)) = Self::update(&self.word, order, |b| {
            (b.0 & mask != 0).then_some(Bits(b.0 & !mask))
        });
        old.0 & mask != 0
    }
    /// Is anybody at fault that this thread sleeps? Says in `out` what it waits for. A sleeping
    /// thread's gates can't move or go away, so this may follow its word to them.
    ///
    /// # Safety
    /// Every CPU is idle, and stays so. The caller has seen what each did before.
    pub unsafe fn check(&self, at: &mut At<'_, Drain>, out: &mut dyn fmt::Write) -> Waits {
        let b = Bits(self.word.load(Acquire));
        match b.phase() {
            Phase::Running => return Waits::No,
            Phase::Arming | Phase::Woken if wrong!(AClaimedThreadIsForgotten) => return Waits::No,
            Phase::Arming | Phase::Woken => {
                say(out, "nothing: its wait is over, and it never ran again");
                return Waits::Overlooked;
            }
            Phase::Parked if b.due().any() && !wrong!(AToldThreadIsForgotten) => {
                say(out, "nothing: it was told something that ends its wait");
                return Waits::Overlooked;
            }
            Phase::Parked => {}
        }
        let mut all = Waits::Rightly;
        // SAFETY: it sleeps, so its places are where it left them.
        let mut next = self.places.with(|p| unsafe { *p });
        while let Some(place) = next {
            // SAFETY: as above, and the caller's.
            unsafe {
                let here = place.as_ref().look(at, out);
                if here == Waits::Overlooked || wrong!(TheLastPlaceDecides) {
                    all = here
                }
                next = place.as_ref().also().filter(|_| !wrong!(OnePlaceIsNamed));
            }
            if next.is_some() {
                say(out, ", or ");
            }
        }
        all
    }

    /// The old bits, as `Err` if `f` refuses them.
    fn update(word: &P::U64, ok: Ordering, f: impl Fn(Bits) -> Option<Bits>) -> Result<Bits, Bits> {
        let mut old = word.load(Relaxed);
        loop {
            let Some(new) = f(Bits(old)) else {
                return Err(Bits(old));
            };
            match word.cas(old, new.0, ok, Relaxed) {
                Ok(_) => return Ok(Bits(old)),
                Err(now) => old = now,
            }
        }
    }

    /// Running -> Arming, as a wait begins. Refused if an accepted alert is already posted.
    pub(crate) fn arm(&self, accept: Alerts) -> Result<(), Alerts> {
        check(
            self.last().is_none(),
            "I6: a thread begins a wait, and still has a place of an earlier one",
        );
        self.arm_again(accept)
    }
    /// The same for a wait that goes on in the places that it has.
    pub(crate) fn arm_again(&self, accept: Alerts) -> Result<(), Alerts> {
        #[cfg(carrick_planted)]
        if wrong!(ArmChecksFirst) {
            let due = Bits(self.word.load(Relaxed)).alerts().both(accept);
            if due.any() {
                return Err(due);
            }
        }
        let armed = Self::update(&self.word, Relaxed, |b| {
            check(
                b.phase() == Phase::Running,
                "I6: a thread began a wait inside another",
            );
            let refused = b.alerts().both(accept).any() && !wrong!(ArmChecksFirst);
            let accepts = Bits(b.0 & !(0xffff << 24) | (accept.0 as u64) << 24);
            (!refused).then(|| accepts.to(Phase::Arming))
        });
        note!("arms");
        armed
            .map(|_| ())
            // Acquire: what the poster did before. The alerts stay until this thread takes them.
            .map_err(|_| {
                let order = order!(Acquire, ArmRefusesRelaxed);
                Bits(self.word.load(order)).alerts().both(accept)
            })
    }

    /// While it is Arming, more may end its wait than [`arm`](Word::arm) has said. That may be there already.
    #[cfg(carrick_planted)]
    pub(crate) fn accept_too(&self, accept: Alerts) {
        let (Ok(_) | Err(_)) = Self::update(&self.word, Acquire, |b| {
            let more = Bits(b.0 | (accept.0 as u64) << 24);
            (b.phase() == Phase::Arming).then(|| {
                if more.due().any() {
                    more.woken(Source::Alert)
                } else {
                    more
                }
            })
        });
    }
    /// Arming -> Parked, once the CPU has left the thread's stack. False if it was claimed first.
    ///
    /// Another CPU may then run the thread to its end, and free this word, before we have returned. So
    /// this gets a pointer. What a reference argument points at has to stay until the call returns, all
    /// but the bytes in cells, and not even the padding between two of them is in a cell.
    ///
    /// # Safety
    /// `this` is the word of a thread that is Arming, and its registers are saved.
    unsafe fn park(this: *const Self) -> bool {
        // SAFETY: the thread is there until it is Parked. After that, nobody uses this again.
        let word = unsafe { &(*this).word };
        #[cfg(carrick_planted)]
        if wrong!(ParkStores) {
            let b = Bits(word.load(Relaxed));
            word.store(b.to(Phase::Parked).0, Release);
            return true;
        }
        // Release: whoever claims the thread, and so the CPU that runs it next, must see its saved
        // registers.
        let parked = Self::update(word, order!(Release, ParkRelaxed), |b| {
            if b.phase() == Phase::Woken {
                return None;
            }
            check(
                !b.due().any() || wrong!(ArmChecksFirst),
                "I7: going to sleep with an accepted alert posted",
            );
            Some(b.to(Phase::Parked))
        });
        note!(if parked.is_ok() {
            "parks"
        } else {
            "can't park, already claimed"
        });
        parked.is_ok()
    }

    /// Arming or Parked -> Woken. One caller wins, and this wait ends as it says. If the thread was
    /// asleep, it is queued once this CPU holds no spinlock.
    pub(crate) fn claim(&self, by: Source) -> bool {
        #[cfg(carrick_planted)]
        if wrong!(TimeoutAlwaysWins) && by == Source::Clock {
            let b = Bits(self.word.load(Relaxed));
            self.word.store(b.woken(by).0, Release);
            if b.phase() == Phase::Parked {
                self.woken()
            }
            return true;
        }
        // Acquire: `park`'s saved registers.
        match Self::update(&self.word, order!(Acquire, ClaimRelaxed), |b| {
            b.waiting().then(|| b.woken(by))
        }) {
            Ok(old) => {
                note!(match by {
                    Source::Clock => "the clock claims a thread",
                    Source::Gate | Source::Alert => "a gate claims a thread",
                });
                if old.phase() == Phase::Parked {
                    self.woken()
                }
                true
            }
            Err(_) => {
                note!("a claim loses");
                false
            }
        }
    }

    fn tell<H: Level>(&self, at: &mut At<'_, H>, alert: Alerts) {
        let hits = |b: Bits| {
            let deaf = wrong!(PostIgnoresArming) && b.phase() == Phase::Arming;
            b.waiting() && b.accept().both(alert).any() && !deaf
        };
        // Acquire: `park`'s saved registers. Release: whoever sees the alert sees what we did
        // before.
        let order = if wrong!(PostRelaxed) {
            Relaxed
        } else {
            order!(AcqRel, PostWithoutRelease)
        };
        let (Ok(old) | Err(old)) = Self::update(&self.word, order, |b| {
            let told = Bits(b.0 | (alert.0 as u64) << 8);
            Some(if hits(b) {
                told.woken(Source::Alert)
            } else {
                told
            })
        });
        note!(if hits(old) {
            "an alert claims a thread"
        } else {
            "an alert is noted"
        });
        match old.phase() {
            Phase::Parked if hits(old) => {
                self.woken();
                queue_woken::<H, P>(at)
            }
            Phase::Running if !wrong!(NoNudge) => P::nudge(&self.seat),
            // It is in the kernel. It looks at its alerts before it leaves, or sleeps again.
            Phase::Running | Phase::Arming | Phase::Parked | Phase::Woken => {}
        }
    }

    /// Only for the test of the idle check: an alert that ends the wait, and nobody acts on it. [`tell`](Word::tell)
    /// would.
    #[cfg(test)]
    pub(crate) fn only_note(&self, alert: Alert) {
        let noted = |b: Bits| Some(Bits(b.0 | u64::from(alert.0) << 8));
        check(
            Self::update(&self.word, Relaxed, noted).is_ok(),
            "it always may",
        );
    }
    /// This thread has never run, and now it may. It's queued as a woken one is: once this CPU holds no spinlock.
    ///
    /// # Safety
    /// This is the only call for this thread, and [`Platform::queue`] may have its seat. It can't end before it has run.
    pub unsafe fn begin<H: Level>(&self, at: &mut At<'_, H>) {
        note!("starts a thread");
        self.woken();
        queue_woken::<H, P>(at)
    }
    /// It was asleep, and we have claimed it. Or it's new.
    fn woken(&self) {
        // SAFETY: only one claim wins, and nobody can claim a new thread. So it is on no list. A thread that isn't
        // queued doesn't run, so it can't end. The pointer is to the whole word. Pushing doesn't sleep.
        unsafe { P::drain_list(|list| list.push_woken(NonNull::from(self).cast())) }
    }
    /// # Safety
    /// The errand of a thread that was claimed asleep, or is new, and wasn't queued since.
    unsafe fn queue(errand: NonNull<Errand>, at: &mut At<'_, Drain>) {
        note!("queues a thread");
        // SAFETY: `woken` pushed a pointer to the whole word. It is valid until the thread runs. The
        // claim that won pushed it once, after a `park` that said yes. Or `begin` did, before its first turn.
        unsafe { P::queue(&raw const (*errand.cast::<Self>().as_ptr()).seat, at) }
    }

    /// This thread is about to wait in this place too. If its wait has the place already, the kernel stops, whether it still stands in the
    /// queue or has been granted meanwhile. So this comes before anything else is done with the place.
    ///
    /// # Safety
    /// The place stays where it is until [`left`](Word::left).
    pub(crate) unsafe fn joins<T: State, L: Spin>(&self, place: &Place<T, L, P>) {
        let look: NonNull<dyn Look> = NonNull::from(place);
        // SAFETY: only this thread changes its places.
        let before = self.places.with(|p| unsafe { (*p).replace(look) });
        place.is_joined(before)
    }
    /// The place that this wait has joined last, of those that it hasn't left.
    pub(crate) fn last(&self) -> Option<NonNull<dyn Look>> {
        // SAFETY: only this thread changes it.
        self.places.with(|p| unsafe { *p })
    }
    /// This thread has left the queue of the place that it has joined last, or never stood in it. So the place may go away.
    ///
    /// # Safety
    /// That's true, and the place is there.
    pub(crate) unsafe fn left(&self, place: NonNull<dyn Look>) {
        // SAFETY: the caller's.
        let before = unsafe { place.as_ref().is_free() };
        if before.is_none() && wrong!(OldPlacesStay) {
            return;
        }
        check(
            self.last()
                .is_some_and(|last| ptr::addr_eq(last.as_ptr(), place.as_ptr())),
            "I6: a wait leaves its places in another order than it joined them",
        );
        // SAFETY: as in `last`.
        self.places.with(|p| unsafe { *p = before })
    }

    pub(crate) fn sleep<H: MaySleep>(&self, at: &mut At<'_, H>, sleeps: Sleeps<H>) {
        #[cfg(carrick_planted)]
        let still_waited = self.waiting();
        nothing_is_left::<H, P>(at, sleeps, &|| self.after_a_part());
        #[cfg(carrick_planted)]
        if still_waited && wrong!(ADoorForgetsTheWake) {
            // It doesn't matter what the old one was.
            let (Ok(_) | Err(_)) = Self::update(&self.word, Relaxed, |b| Some(b.to(Phase::Arming)));
        }
        nothing_woken::<P>();
        let this: *const Self = self;
        // SAFETY: a `Current` led here, so the word is the running thread's. Whoever claims it after
        // `park` queues it. `move`: the closure must not point at this stack.
        unsafe { P::switch_away(&self.seat, at, move || Self::park(this)) };
    }

    /// This thread finishes something before it sleeps. Is its wait over meanwhile?
    fn after_a_part(&self) -> Next {
        let now = Bits(self.word.load(Relaxed));
        let is_killed = now.alerts().both(Alerts::KILLS).any() && !wrong!(AKilledOneStops);
        if now.waiting() || is_killed {
            Next::APart
        } else {
            Next::ItsCall
        }
    }
    /// Woken -> Running. Says who won, and the alerts that were due.
    pub(crate) fn disarm(&self) -> (Source, Alerts) {
        // Acquire: what the poster of the alerts did before.
        let (Ok(old) | Err(old)) = Self::update(&self.word, order!(Acquire, DisarmRelaxed), |b| {
            check(
                b.phase() == Phase::Woken,
                "I1: a wait ended that nothing claimed",
            );
            Some(b.to(Phase::Running))
        });
        (old.source(), old.due())
    }
    /// In a wait that nothing has decided yet.
    pub(crate) fn waiting(&self) -> bool {
        Bits(self.word.load(Relaxed)).waiting()
    }
    /// Whether this thread is currently arming or parked in a wait.
    ///
    /// Single `Relaxed` load with no lock: a concurrent wake or park may be seen one step late,
    /// which is fine for an external observer. A thread that has been woken and has no CPU yet is
    /// in `Phase::Woken` and reports `false` (runnable).
    pub fn is_waiting(&self) -> bool {
        self.waiting()
    }
    /// As [`is_waiting`](Self::is_waiting), with the alerts that end this wait, or `None` if it isn't in one. Both come from the same load, so
    /// they always belong together.
    pub fn hears_in_its_wait(&self) -> Option<Alerts> {
        let now = Bits(self.word.load(Relaxed));
        now.waiting().then(|| now.accept())
    }
}

/// Proof that this thread is the one running. It can't leave the thread.
pub struct Current<'a, P: Platform> {
    word: &'a Word<P>,
    /// Where it notes that a moment has come. `None` for a thread without a program.
    owed: Option<&'a Owed<P>>,
    here: PhantomData<*mut ()>,
}
impl<'a, P: Platform> Current<'a, P> {
    /// # Safety
    /// `word` belongs to the thread that calls this.
    pub unsafe fn new(word: &'a Word<P>) -> Self {
        Current {
            word,
            owed: None,
            here: PhantomData,
        }
    }
    /// The same thread. If a wait of it ends because its time is over, it says so there first.
    pub fn owing(self, owed: &'a Owed<P>) -> Self {
        Current {
            owed: Some(owed),
            ..self
        }
    }
    pub fn word(&self) -> &'a Word<P> {
        self.word
    }
    pub(crate) fn has_come(&self, moment: Ticks) {
        if let Some(owed) = self.owed {
            owed.has_come(moment)
        }
    }
}
