//! Locks. Each is a closure, so `?` can't skip the release.
use crate::{
    At, AtomU64, Current, Ended, Gate, LayoutL, Level, MaySleep, MayWaitForever, ObjectL, Platform,
    Prompt, RawLock, Slot, Spin, State, Unsorted, Until, check,
    drain::queue_woken,
    gate::{Beside, Goes, Line},
    level::spins,
    order, wrong,
};
use core::{
    cell::Cell,
    convert::Infallible,
    marker::PhantomData,
    ptr,
    sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release},
};

/// What must hold whenever a lock opens. A lock with nothing to restore says so.
pub trait Law {
    fn settle<L: Level>(&mut self, at: &mut At<'_, L>);
}

/// A monotonic creation number so loom replays always lock pairs in the same order, even when
/// heap addresses shift between replays while other tests allocate beside them.
#[cfg(test)]
static NEXT_LOCK_KEY: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A spinlock and what it guards.
pub struct Locked<T, L: Spin, P: Platform> {
    raw: P::Lock<L>,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
    #[cfg(test)]
    key: u64,
}
// SAFETY: `value` is reached only while `raw` is held.
unsafe impl<T: Send, L: Spin, P: Platform> Send for Locked<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send, L: Spin, P: Platform> Sync for Locked<T, L, P> {}

impl<T, L: Spin, P: Platform> Locked<T, L, P> {
    /// How far the value lies behind the beginning, for a [`ThreadMap`](carrick_wire::ThreadMap).
    ///
    /// Bare: a count of bytes.
    pub const VALUE: usize = core::mem::offset_of!(Self, value);
}
impl<T: Law, L: Spin, P: Platform> Locked<T, L, P> {
    pub fn with<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        self.hold(at, |v, at| {
            let r = f(v, at);
            v.settle(at);
            r
        })
    }
}
impl<T, L: Spin, P: Platform> Locked<T, L, P> {
    pub fn new(value: T) -> Self {
        Locked {
            raw: P::Lock::new(),
            value: P::Cell::new(value),
            level: PhantomData,
            #[cfg(test)]
            key: NEXT_LOCK_KEY.fetch_add(1, Relaxed),
        }
    }
    /// `with`, for this crate's own values, which keep their law themselves.
    pub(crate) fn hold<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        // SAFETY: the reference is good until this returns.
        unsafe { Self::hold_and_part(self, at, f) }
    }
    /// `hold`, for a lock that may be freed as soon as it opens. So this gets a pointer, as
    /// [`crate::Word`]'s `park` does: beside the lock and the value there may be padding.
    ///
    /// # Safety
    /// `this` is valid until the lock opens.
    pub(crate) unsafe fn hold_and_part<H: Level, R>(
        this: *const Self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        let mut inner = at.take::<L>();
        // SAFETY: the caller's. All of both is in cells, and nobody uses them once the lock is open.
        let (raw, value) = unsafe { (&(*this).raw, &(*this).value) };
        let r = shut::<H, L, P, R>(raw, || {
            // SAFETY: we hold `raw`.
            value.with(|v| f(unsafe { &mut *v }, &mut inner))
        });
        queue_woken::<H, P>(at);
        r
    }
    /// Two locks of one level, in the order of their addresses. If they are the same one, `f` gets
    /// it once.
    ///
    /// Under `cfg(test)`, locks are ordered by creation number instead: loom needs every replay of
    /// a scenario to make the same choices, and addresses can shift between replays while other
    /// tests allocate beside them. Shipping code keeps ordering by address, where a gate cannot
    /// move while its lock is held.
    pub(crate) fn hold_pair<H: Level, R>(
        &self,
        other: &Self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, Option<&mut T>, &mut At<'_, L>) -> R,
    ) -> R {
        if ptr::eq(self, other) && !wrong!(LocksOneGateTwice) {
            return self.hold(at, |a, at| f(a, None, at));
        }
        let mut inner = at.take::<L>();
        let in_order = if wrong!(LocksPairInCallOrder) {
            true
        } else {
            self.before(other)
        };
        let (first, second) = if in_order {
            (self, other)
        } else {
            (other, self)
        };
        let r = shut::<H, L, P, R>(&first.raw, || {
            shut::<L, L, P, R>(&second.raw, || {
                self.value.with(|a| {
                    other.value.with(|b| {
                        // SAFETY: we hold both locks, and they guard two different values.
                        let (a, b) = unsafe { (&mut *a, &mut *b) };
                        f(a, Some(b), &mut inner)
                    })
                })
            })
        });
        queue_woken::<H, P>(at);
        r
    }
    /// Orders two distinct locks consistently. See [`Self::hold_pair`].
    pub(crate) fn before(&self, other: &Self) -> bool {
        #[cfg(test)]
        {
            self.key < other.key
        }
        #[cfg(not(test))]
        {
            ptr::from_ref(self) < ptr::from_ref(other)
        }
    }
    /// For whoever holds a later lock than this one, where both are the one lock. So nobody can change the value just now, and
    /// the order of the locks doesn't matter: nothing is taken.
    ///
    /// # Safety
    /// The caller isn't in a hold of this lock, whose holder may change the value.
    pub(crate) unsafe fn look_beside<H: Spin, R>(
        &self,
        _: &At<'_, H>,
        f: impl FnOnce(&T) -> R,
    ) -> R {
        const {
            check(
                P::Lock::<L>::ONE && P::Lock::<H>::ONE,
                "whoever holds another lock doesn't hold this one",
            )
        };
        // SAFETY: we hold the one lock, and the rest is the caller's.
        self.value.read(|v| f(unsafe { &*v }))
    }
    /// Another CPU stands in line at this very lock, whichever that is. For whoever holds it.
    pub(crate) fn others_want_it(&self, _: &At<'_, L>) -> bool {
        self.raw.has_a_line()
    }
    /// For a destructor, which has the value to itself.
    pub fn last_look<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: we have the only reference.
        self.value.with(|v| f(unsafe { &mut *v }))
    }
}
/// Runs `f` with the lock held. If it's the one lock, and `H` says that we hold a spinlock, then we hold
/// this one already: [`At::take`] lets nobody come here from a lock that is [apart](crate::is_apart).
fn shut<H: Level, L: Spin, P: Platform, R>(raw: &P::Lock<L>, f: impl FnOnce() -> R) -> R {
    let is_held = P::Lock::<L>::ONE || wrong!(ALockHeldIsEveryLock);
    if is_held && spins::<H>() && !wrong!(LocksTheOneLockTwice) {
        f()
    } else {
        // SAFETY: the callers' tokens allow this lock. All that `f` has is a token at `L`, which can't
        // sleep, or take an earlier lock.
        unsafe { raw.hold(f) }
    }
}

/// A lock whose holder may sleep. First come, first served.
pub struct Mutex<T, L: crate::level::MayAllocate, P: Platform> {
    turn: Gate<Turn, ObjectL, P>,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
}
// SAFETY: `value` is reached only by whoever has the turn.
unsafe impl<T: Send, L: crate::level::MayAllocate, P: Platform> Send for Mutex<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send, L: crate::level::MayAllocate, P: Platform> Sync for Mutex<T, L, P> {}

impl<T, L: crate::level::MayAllocate, P: Platform> Mutex<T, L, P> {
    pub fn new(value: T) -> Self {
        Mutex {
            turn: Gate::new(Turn::default()),
            value: P::Cell::new(value),
            level: PhantomData,
        }
    }
    pub fn with<H: MayWaitForever, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        until: Until,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> Result<R, Ended> {
        self.takes_its_turn(at, me, until)?;
        let mut inner = at.take::<L>();
        // SAFETY: the turn is ours alone.
        let r = self.value.with(|v| f(unsafe { &mut *v }, &mut inner));
        self.turn.with(at, |t, _| t.give_back());
        Ok(r)
    }
    /// Whoever comes back from this without an error has to give the turn back.
    fn takes_its_turn<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        until: Until,
    ) -> Result<(), Ended> {
        let goes = Goes::here::<P>();
        if goes == Goes::Late || self.turn.try_briefly(at, &()).is_none() {
            let until = Until {
                deadline: if wrong!(MutexForgetsTheDeadline) {
                    None
                } else {
                    until.deadline
                },
                accept: if wrong!(MutexIsDeaf) {
                    crate::Alerts::NONE
                } else {
                    until.accept
                },
            };
            let veto = |_: &mut Turn, _: &mut At<'_, ObjectL>| Ok::<_, Infallible>(());
            let Ok(turn) = (self.turn).wait_until(at, me, (), until, goes, veto);
            turn?;
        }
        Ok(())
    }
    /// For a destructor, which has the value to itself.
    pub fn last_look<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: we have the only reference.
        self.value.with(|v| f(unsafe { &mut *v }))
    }
}

/// Only at `StreamL`, for bytes that go from one pipe into another.
impl<T, P: Platform> Mutex<T, crate::StreamL, P> {
    /// The turns of two at once, in the order of their addresses, whoever asks for them and however it names them. They aren't the same one.
    ///
    /// Nobody else has two turns of this level: a token of it takes none. If the wait for the second one ends, the first is given back, and `f` hasn't
    /// run.
    pub fn with_both<H: MayWaitForever, R>(
        &self,
        other: &Self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        until: Until,
        f: impl FnOnce(&mut T, &mut T, &mut At<'_, crate::StreamL>) -> R,
    ) -> Result<R, Ended> {
        check(!ptr::eq(self, other), "two turns of the same thing");
        let (first, second) = if wrong!(TurnsPairInCallOrder) || self.turn.before(&other.turn) {
            (self, other)
        } else {
            (other, self)
        };
        first.takes_its_turn(at, me, until)?;
        let mut inner = at.take::<crate::StreamL>();
        let both = second.takes_its_turn(&mut inner, me, until).map(|()| {
            let r = self.value.with(|a| {
                other.value.with(|b| {
                    // SAFETY: both turns are ours alone, and they are for two different values.
                    let (a, b) = unsafe { (&mut *a, &mut *b) };
                    f(a, b, &mut inner)
                })
            });
            second.turn.with(&mut inner, |t, _| t.give_back());
            r
        });
        if both.is_ok() || !wrong!(TheFirstTurnIsKept) {
            first.turn.with(at, |t, _| t.give_back())
        }
        both
    }
}

/// Only at `ChangeL`, whose holder may allocate and flush but never waits for the host or a program.
impl<T, P: Platform> Mutex<T, crate::ChangeL, P> {
    /// Takes the turn without ending on a kill. Used only by a leaving thread (or `execve` with a
    /// `Sole`) waiting for an in-progress memory change to finish.
    pub fn with_prompt<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        f: impl FnOnce(&mut T, &mut At<'_, crate::ChangeL>) -> R,
    ) -> R {
        let goes = Goes::here::<P>();
        if goes == Goes::Late || self.turn.try_briefly(at, &()).is_none() {
            self.turn.wait_promptly(at, me, (), goes, |_| ());
        }
        let mut inner = at.take::<crate::ChangeL>();
        // SAFETY: the turn is ours alone.
        let r = self.value.with(|v| f(unsafe { &mut *v }, &mut inner));
        self.turn.with(at, |t, _| t.give_back());
        r
    }
}

/// One atomic word that is the sole record of an [`RwMutex`]'s holders and waiters:
/// - bit 63: `WRITER` (a writer holds the lock)
/// - bit 62: `PARKED` (a gate hold is in progress or at least one thread is queued)
/// - bits 0..61: active reader count
///
/// Ownership rule: while `PARKED` is set, only whoever holds the gate's lock lets anybody in;
/// everybody else may only leave. `PARKED` is cleared only under the gate's lock when the queue
/// is empty. Every update is a single atomic RMW (never a plain store).
pub(crate) struct RwWord<P: Platform>(P::U64);

const RW_WRITER: u64 = 1 << 63;
const RW_PARKED: u64 = 1 << 62;
const RW_READERS: u64 = RW_PARKED - 1;

impl<P: Platform> Beside for RwWord<P> {
    type Seen = ();
    type Order = Unsorted;
    fn now(&self) {}
}
impl<P: Platform> Default for RwWord<P> {
    fn default() -> Self {
        RwWord(P::U64::new(0))
    }
}

/// Marker for [`RwMutex`]'s gate: all lock state lives in [`RwWord`].
/// `last_seen` records what this gate last observed under its lock, so debug `audit` can still
/// check `I2` without racing against a fast-path reader release in flight.
struct RwTurn<P: Platform> {
    last_seen: Cell<u64>,
    platform: PhantomData<fn() -> P>,
}

impl<P: Platform> Default for RwTurn<P> {
    fn default() -> Self {
        RwTurn {
            last_seen: Cell::new(0),
            platform: PhantomData,
        }
    }
}

impl<P: Platform> RwTurn<P> {
    fn is_ready(s: u64, want: &Share) -> bool {
        match want {
            Share::Read => (s & RW_WRITER) == 0,
            Share::Write => (s & (RW_WRITER | RW_READERS)) == 0,
        }
    }
    fn note_word(&self, s: u64) {
        self.last_seen.set(s);
    }
    fn note_writer_cleared(&self) {
        self.last_seen.set(self.last_seen.get() & !RW_WRITER);
    }
}

impl<P: Platform> State for RwTurn<P> {
    type Shared = RwWord<P>;
    type Want = Share;
    type Got = ();
    const NAME: &'static str = "a reader-writer lock";
    const FIFO: bool = true;
    const EXTERNAL_RELEASE: bool = true;

    fn ready(&self, word: &RwWord<P>, want: &Share) -> bool {
        let ord = if wrong!(ReadyReadsRelaxed) {
            Relaxed
        } else {
            Acquire
        };
        let s = word.0.load(ord);
        self.last_seen.set(s);
        Self::is_ready(s, want)
    }

    fn ready_for_audit(&self, _word: &RwWord<P>, want: &Share) -> bool {
        Self::is_ready(self.last_seen.get(), want)
    }

    fn take(&mut self, word: &RwWord<P>, want: &Share) {
        let add = match want {
            Share::Read => 1,
            Share::Write => RW_WRITER,
        };
        if wrong!(GrantLoadsAndStores) {
            let s = word.0.load(Acquire);
            word.0.store(s + add, Release);
            self.last_seen.set(s + add);
        } else {
            let ord = if wrong!(ReadyReadsRelaxed) {
                Relaxed
            } else {
                AcqRel
            };
            let prev = word.0.add(add, ord);
            self.last_seen.set(prev.wrapping_add(add));
        }
    }

    fn enter_hold(&self, word: &RwWord<P>) {
        if !wrong!(HoldLooksWithoutParked) {
            word.0.set_bits(RW_PARKED, Release);
        }
    }

    fn leave_hold(&self, word: &RwWord<P>, line: Line) {
        let clear = (line == Line::Empty && !wrong!(ParkedNeverCleared))
            || (line == Line::Waiting && wrong!(ParkedClearedWithWaiters));
        if clear {
            word.0.clear_bits(RW_PARKED, Release);
        }
    }
}
impl<P: Platform> Prompt for RwTurn<P> {}

#[inline]
fn fast_check<P: Platform>() {
    if cfg!(debug_assertions) && !wrong!(FastPathSkipsChecker) {
        P::fast_path_check();
    }
}

/// A lock whose holder is prompt, so taking it can't fail. First come, first served.
/// Uncontended holds take one atomic word (`RwWord`) and zero spinlock holds.
pub struct RwMutex<T, L: MaySleep, P: Platform> {
    turn: Gate<RwTurn<P>, ObjectL, P>,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
}
// SAFETY: `value` is reached only by whoever has a turn, and shared turns only read it.
unsafe impl<T: Send, L: MaySleep, P: Platform> Send for RwMutex<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync, L: MaySleep, P: Platform> Sync for RwMutex<T, L, P> {}

impl<T, L: MaySleep, P: Platform> Drop for RwMutex<T, L, P> {
    fn drop(&mut self) {
        if ![
            wrong!(ParkedNeverCleared),
            wrong!(GrantLoadsAndStores),
            wrong!(UpgradeForgetsToWake),
        ]
        .contains(&true)
        {
            check(
                self.turn.shared().0.load(Acquire) == 0,
                "O4: a reader-writer lock went away while held or parked",
            );
        }
    }
}

/// Whether [`RwMutex::read_or_write`] upgraded to a write turn without releasing the lock.
///
/// Only `Kept(seen)` carries the value observed under the read turn; `Again` drops it so the caller
/// must re-read the state from scratch under the write turn.
pub enum Upgrade<E> {
    /// Upgraded in place while sole reader; what `read` saw still holds.
    Kept(E),
    /// Another reader held the lock, so the read turn was released before acquiring the write turn.
    Again,
}
/// Only at `LayoutL`, the one level whose holder may sleep but can't wait for ever.
impl<T, P: Platform> RwMutex<T, LayoutL, P> {
    /// For a destructor, which has the value to itself.
    pub fn last_look<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: we have the only reference.
        self.value.with(|v| f(unsafe { &mut *v }))
    }
    pub fn new(value: T) -> Self {
        RwMutex {
            turn: Gate::new(RwTurn::default()),
            value: P::Cell::new(value),
            level: PhantomData,
        }
    }

    /// Attempts an uncontended acquire on `RwWord` without taking the gate's spinlock.
    fn fast_acquire(&self, share: Share) -> bool {
        fast_check::<P>();
        let word = &self.turn.shared().0;
        match share {
            Share::Write => word.cas(0, RW_WRITER, Acquire, Relaxed).is_ok(),
            Share::Read => {
                let mut s = word.load(Relaxed);
                loop {
                    let busy = if wrong!(FastReadIgnoresParked) {
                        (s & RW_WRITER) != 0
                    } else {
                        (s & (RW_WRITER | RW_PARKED)) != 0
                    };
                    if busy {
                        return false;
                    }
                    match word.cas(s, s + 1, Acquire, Relaxed) {
                        Ok(_) => return true,
                        Err(now) => s = now,
                    }
                }
            }
        }
    }

    fn acquire<H: MaySleep>(&self, at: &mut At<'_, H>, me: &Current<'_, P>, share: Share) {
        let goes = Goes::here::<P>();
        if goes != Goes::Late && self.fast_acquire(share) {
            return;
        }
        if goes == Goes::Late || self.turn.try_briefly(at, &share).is_none() {
            self.turn.wait_promptly(at, me, share, goes, |_| ());
        }
    }

    fn release_read<H: MaySleep>(&self, at: &mut At<'_, H>) {
        fast_check::<P>();
        let ord = if wrong!(ReadReleaseRelaxed) {
            Relaxed
        } else {
            Release
        };
        let prev = self.turn.shared().0.sub(1, ord);
        if !wrong!(ReadReleaseIgnoresParked) && prev == (RW_PARKED | 1) {
            self.turn.hold(at, |_, _| {});
        }
    }

    fn release_write<H: MaySleep>(&self, at: &mut At<'_, H>) {
        fast_check::<P>();
        let word = &self.turn.shared().0;
        if wrong!(FastWriteReleaseClearsParked) {
            word.store(0, Release);
            return;
        }
        if word.cas(RW_WRITER, 0, Release, Relaxed).is_err() {
            if wrong!(WriterSlowReleaseForgetsSettle) {
                self.turn.hold_raw(at, |w, _| {
                    word.clear_bits(RW_WRITER, AcqRel);
                    w.state.note_writer_cleared();
                });
            } else {
                self.turn.hold(at, |w, _| {
                    word.clear_bits(RW_WRITER, AcqRel);
                    w.state.note_writer_cleared();
                });
            }
        }
    }

    /// Acquires a shared read turn (waiting as a reader if a writer holds or waits), and runs `read`.
    /// If `read` returns `Ok(r)`, releases the read turn and returns `r`.
    /// If `read` returns `Err(e)`, decides in one hold of the gate: if sole reader, upgrades in place
    /// (`Upgrade::Kept(e)`); otherwise releases the read turn, settles any waiters, joins the line as
    /// a writer, and calls `write` with `Upgrade::Again`. Never waits while holding a read turn.
    pub fn read_or_write<H: MaySleep, C, R, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        ctx: &mut C,
        read: impl FnOnce(&T, &mut At<'_, LayoutL>, &mut C) -> Result<R, E>,
        write: impl FnOnce(&mut T, &mut At<'_, LayoutL>, &mut C, Upgrade<E>) -> R,
    ) -> R {
        self.acquire(at, me, Share::Read);
        // SAFETY: the read turn is ours, and whoever else has one only reads.
        let done = self
            .value
            .read(|v| read(unsafe { &*v }, &mut at.take::<LayoutL>(), ctx));
        let e = match done {
            Ok(r) => {
                self.release_read(at);
                return r;
            }
            Err(e) => e,
        };
        let word = &self.turn.shared().0;
        fast_check::<P>();
        let upgraded = if !wrong!(UpgradeLooksWithoutParked)
            && word.cas(1, RW_WRITER, AcqRel, Relaxed).is_ok()
        {
            true
        } else {
            self.turn.hold_raw(at, |w, at| {
                if wrong!(UpgradeLooksWithoutParked) {
                    word.clear_bits(RW_PARKED, AcqRel);
                    if word.load(Acquire) == 1 {
                        word.add(RW_WRITER - 1, AcqRel);
                        return true;
                    }
                    word.set_bits(RW_PARKED, AcqRel);
                }
                if word
                    .cas(RW_PARKED | 1, RW_PARKED | RW_WRITER, AcqRel, Relaxed)
                    .is_ok()
                {
                    w.state.note_word(RW_PARKED | RW_WRITER);
                    return true;
                }
                if wrong!(UpgradesWithTwoReaders) && (word.load(Acquire) & RW_WRITER) == 0 {
                    word.sub(1, Release);
                    word.set_bits(RW_WRITER, AcqRel);
                    return true;
                }
                let prev = word.sub(1, Release);
                w.state.note_word(prev.saturating_sub(1));
                if !wrong!(UpgradeGivesUpBlind) {
                    w.settle(self.turn.shared(), at);
                }
                false
            })
        };
        let how = if upgraded {
            Upgrade::Kept(e)
        } else {
            drop(e);
            self.acquire(at, me, Share::Write);
            Upgrade::Again
        };
        // SAFETY: the write turn is ours alone (except under planted `UpgradesWithTwoReaders`).
        let r = self
            .value
            .with(|v| write(unsafe { &mut *v }, &mut at.take::<LayoutL>(), ctx, how));
        if !(upgraded && wrong!(UpgradeForgetsToWake)) {
            self.release_write(at);
        }
        r
    }
    /// Takes a shared turn only if it is available at once (no writer holds or waits ahead of it).
    pub fn try_read<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&T, &mut At<'_, LayoutL>) -> R,
    ) -> Option<R> {
        if Goes::here::<P>() == Goes::Late {
            return None;
        }
        if !self.fast_acquire(Share::Read) {
            return None;
        }
        let r = self.value.read(|v| {
            // SAFETY: the turn is ours, and whoever else has one only reads.
            f(unsafe { &*v }, &mut at.take::<LayoutL>())
        });
        self.release_read(at);
        Some(r)
    }
    /// Takes an exclusive turn via `Gate::try_now` only if it is available at once.
    #[cfg(test)]
    pub(crate) fn try_write<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, LayoutL>) -> R,
    ) -> Option<R> {
        self.turn.try_now(at, &Share::Write)?;
        let r = self.value.with(|v| {
            // SAFETY: the turn is ours alone.
            f(unsafe { &mut *v }, &mut at.take::<LayoutL>())
        });
        self.release_write(at);
        Some(r)
    }
    /// Models `try_briefly` looking at the gate while a fast reader may be leaving.
    #[cfg(test)]
    pub(crate) fn looks_in_vain<H: MaySleep>(&self, at: &mut At<'_, H>) {
        self.turn.hold_raw(at, |_, _| {});
    }
    /// Current raw word value, for tests checking `state == 0` at rest.
    #[cfg(test)]
    pub(crate) fn word_at_rest(&self) -> u64 {
        self.turn.shared().0.load(Acquire)
    }
    pub fn read<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        f: impl FnOnce(&T, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        self.acquire(at, me, Share::Read);
        // SAFETY: the turn is ours, and whoever else has one only reads.
        let r = self
            .value
            .read(|v| f(unsafe { &*v }, &mut at.take::<LayoutL>()));
        self.release_read(at);
        r
    }
    pub fn write<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        f: impl FnOnce(&mut T, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        self.acquire(at, me, Share::Write);
        // SAFETY: the turn is ours alone.
        let r = self
            .value
            .with(|v| f(unsafe { &mut *v }, &mut at.take::<LayoutL>()));
        self.release_write(at);
        r
    }
}

/// Who holds a [`Mutex`].
#[derive(Default)]
struct Turn {
    held: bool,
}
#[derive(Clone, Copy, Debug)]
enum Share {
    Read,
    Write,
}
impl State for Turn {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a sleeping lock";
    const FIFO: bool = true;
    fn ready(&self, _: &(), _: &()) -> bool {
        !self.held
    }
    fn take(&mut self, _: &(), _: &()) {
        self.held = true;
    }
}
impl Turn {
    fn give_back(&mut self) {
        self.held = false;
    }
}
impl Prompt for Turn {}

/// Nobody is inside.
const OPEN: u64 = 0;
/// Somebody is.
const HELD: u64 = 1;
/// Nobody is inside, and whoever is next in line goes first.
const LEFT: u64 = 2;
/// Of somebody who isn't in line. Everybody in line comes before that.
const NO_NUMBER: u64 = u64::MAX;

/// Test and set, with a line for whoever waits long. **Whoever has waited longest goes first. If they don't take an
/// open lock within 50 looks, it's anybody's, once.**
///
/// Without a line, a CPU that opens the lock and wants it again at once is always the first to see it open, and
/// the others may wait for milliseconds. With nothing but a line, everybody waits when the host stops the CPU that
/// is next.
///
/// | From | To | Who |
/// |---|---|---|
/// | `OPEN` | `HELD` | anybody |
/// | `HELD` | `OPEN` | whoever holds it, if nobody has said a number |
/// | `HELD` | `LEFT` | whoever holds it, if somebody has |
/// | `LEFT` | `HELD` | whoever has that number, or a lower one. Or anybody who has found the lock left [`PATIENCE`](Self::PATIENCE) times on end |
///
/// - **In line** is whoever has looked `PATIENCE` times. It takes a number, and says it if nobody has said a lower
///   one. Two may say theirs at once, and then the lower one is lost. It's said again at the next look.
/// - **Whoever gets in from the line, or finds the lock left,** takes back what was said. It may be its own number,
///   or that of a CPU that the host has stopped. All the others say theirs again.
/// - **Whoever is new, and finds it open,** leaves the number there. Somebody has said it while the lock opened.
///
/// What follows from that is in `core.md`, 5.2.
///
/// **Only who has waited longest counts.** Three earlier versions went by something else, and each shut a CPU out
/// (#4521):
///
/// - One let a CPU say that it waits only after a look at a lock that was held. But two CPUs can fall into step:
///   each look of the one finds the lock open, and until its attempt the other one has had it again. On an M4 that
///   went on for up to 165,000 times.
/// - One left the lock to whoever had said so, and everybody did at once. With three others who took it without a
///   pause, one of them always had a word there already, so the fourth was new for ever: they had the lock up to
///   11,000 times meanwhile.
/// - One left it to all who had looked 50 times. If the others hold it for longer than that, each of them has
///   looked 50 times when it opens, and the one further away sees it last. They had it up to 3,586 times.
///
/// `W` says where its three words lie: [`Together`] or [`Apart`].
pub struct SpinLock<P: Platform, W: Words = Together> {
    state: W::Of<P::U64>,
    /// The lowest number that somebody in line has said, or 0. Only a hint, so it guards nothing. It has a word of
    /// its own, or whoever opens the lock would have to look and write in one step, and pay for that each time. In
    /// two steps, what others have written between them would be lost.
    next: W::Of<P::U64>,
    /// The last number that somebody took. The first one is 1.
    taken: W::Of<P::U64>,
}

/// CPUs pass memory to each other in lines of so many bytes. Apple's have 128. x86-64 has 64, and often fetches two at once.
pub const LINE: usize = 128;
/// Where the words of a [`SpinLock`] lie.
pub trait Words {
    /// One of them, with what lies around it.
    type Of<T>;
    fn of<T>(make: impl Fn() -> T) -> Self::Of<T>;
    fn word<T>(place: &Self::Of<T>) -> &T;
    /// For a mistake: another word on the same line, if this one has room for it.
    #[cfg(carrick_planted)]
    fn beside<T>(_: &Self::Of<T>) -> Option<&T> {
        None
    }
}
/// One behind the other. For a lock that few CPUs want at a time, of which there are many.
pub struct Together;
/// Each on a line of its own, and nothing else is there. For a lock that all CPUs want all the time. Those who wait look at one word and
/// write to another, and with both on one line each write takes the line from all who look, and from whoever opens the lock (#5401).
pub struct Apart;
impl Words for Together {
    type Of<T> = T;
    #[inline]
    fn of<T>(make: impl Fn() -> T) -> T {
        make()
    }
    #[inline]
    fn word<T>(place: &T) -> &T {
        place
    }
}
/// A word that has a line for itself.
#[repr(align(128))]
pub struct OnItsLine<T> {
    word: T,
    #[cfg(carrick_planted)]
    beside: T,
}
const _: () = check(
    size_of::<OnItsLine<u64>>() == LINE && align_of::<OnItsLine<u64>>() == LINE,
    "a word doesn't have exactly one line",
);
impl Words for Apart {
    type Of<T> = OnItsLine<T>;
    #[inline]
    fn of<T>(make: impl Fn() -> T) -> OnItsLine<T> {
        OnItsLine {
            word: make(),
            #[cfg(carrick_planted)]
            beside: make(),
        }
    }
    #[inline]
    fn word<T>(place: &OnItsLine<T>) -> &T {
        &place.word
    }
    #[cfg(carrick_planted)]
    fn beside<T>(place: &OnItsLine<T>) -> Option<&T> {
        Some(&place.beside)
    }
}
impl<P: Platform, W: Words> SpinLock<P, W> {
    /// After so many looks a CPU gets in line, and nobody waits longer than that for one who is next and doesn't
    /// come. A running CPU that is next needs one look of its own, and the cache line has to go there and back:
    /// less than a microsecond, even between two sockets. A look is a pause of 7 to 50 ns. With fewer, somebody who
    /// is only slow would lose its turn. With more, the others have the lock more often before a CPU is in line.
    pub const PATIENCE: u32 = if cfg!(test) { 1 } else { 50 };

    pub fn new() -> Self {
        SpinLock {
            state: W::of(|| P::U64::new(OPEN)),
            next: W::of(|| P::U64::new(0)),
            taken: W::of(|| P::U64::new(0)),
        }
    }
    #[inline]
    fn state(&self) -> &P::U64 {
        W::word(&self.state)
    }
    #[inline]
    fn next(&self) -> &P::U64 {
        #[cfg(carrick_planted)]
        if wrong!(NextLiesBesideTheState)
            && let Some(beside) = W::beside(&self.state)
        {
            return beside;
        }
        W::word(&self.next)
    }
    #[inline]
    fn taken(&self) -> &P::U64 {
        #[cfg(carrick_planted)]
        if let Some(beside) = [
            (wrong!(TakenLiesBesideTheState), &self.state),
            (wrong!(TakenLiesBesideNext), &self.next),
        ]
        .into_iter()
        .find_map(|(planted, place)| W::beside(place).filter(|_| planted))
        {
            return beside;
        }
        W::word(&self.taken)
    }
    /// Each of its words has a [`LINE`] for itself: no other word of it is there, and nothing of its neighbours.
    pub fn has_its_lines(&self) -> bool {
        let words = [self.state(), self.next(), self.taken()];
        let [state, next, taken] = words.map(|word| ptr::from_ref(word).addr() / LINE);
        // So it also ends with a line: how long a type is, is a multiple of this.
        let begins_with_a_line = align_of::<Self>() >= LINE || wrong!(ALockMayBeginAnywhere);
        begins_with_a_line && state != next && next != taken && taken != state
    }
    /// `relax` is told how long it has been spinning.
    ///
    /// # Safety
    /// As for [`RawLock::hold`].
    pub unsafe fn hold_with<R>(&self, relax: impl Fn(u32), f: impl FnOnce() -> R) -> R {
        if self.state().cas(OPEN, HELD, Acquire, Relaxed).is_err() {
            self.wait(relax)
        }
        self.open_after(f)
    }
    /// For whoever holds it.
    #[inline]
    fn open_after<R>(&self, f: impl FnOnce() -> R) -> R {
        let r = f();
        if self.next().load(Relaxed) == 0 {
            self.state().store(OPEN, order!(Release, UnlockRelaxed))
        } else {
            self.leave_it()
        }
        if wrong!(TouchesAnOpenLock) {
            self.next().store(0, Relaxed)
        }
        r
    }
    /// `None` if somebody has it, or has just left it for whoever is next in line. For what can as well be left to that one.
    ///
    /// # Safety
    /// As for [`RawLock::hold`].
    pub unsafe fn try_hold<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        self.state().cas(OPEN, HELD, Acquire, Relaxed).ok()?;
        Some(self.open_after(f))
    }
    /// A function of its own keeps this a branch, so that nobody else waits for what the look says.
    #[cold]
    fn leave_it(&self) {
        self.state().store(LEFT, order!(Release, UnlockRelaxed))
    }
    /// Returns with the lock held.
    #[cold]
    fn wait(&self, relax: impl Fn(u32)) {
        let (mut looks, mut number) = (0_u32, NO_NUMBER);
        // Only as a planted mistake.
        let mut silent = wrong!(NobodySaysANumber);
        // So many times on end it was left, and not to us.
        let mut left = 0;
        let takes_back = loop {
            let next = self.next().load(Relaxed);
            let now = self.state().load(Relaxed);
            let last_to_go = if wrong!(WhoeverIsNextHoldsBack) {
                next.saturating_sub(1)
            } else {
                next
            };
            let is_first = if wrong!(AnybodyInLineGoesFirst) {
                number != NO_NUMBER
            } else {
                number <= last_to_go
            };
            let goes = is_first || left >= Self::PATIENCE || wrong!(NobodyHoldsBack);
            let may_take = now == OPEN || now == LEFT && goes;
            if may_take && self.state().cas(now, HELD, Acquire, Relaxed).is_ok() {
                break now == LEFT || number != NO_NUMBER || wrong!(TakesBackAnothersNumber);
            }
            left = if now == LEFT {
                left + 1
            } else if wrong!(LooksFromBeforeCount) {
                left
            } else {
                0
            };
            // It doesn't matter what this look has found.
            let has_none = number == NO_NUMBER || wrong!(ANewNumberAtEachLook);
            let gets_in_line = looks >= Self::PATIENCE && has_none;
            if gets_in_line && (now == HELD || !wrong!(InLineOnlyIfItIsHeld)) {
                let last = self.taken().load(Relaxed);
                // If somebody else has just taken that one, we try again after the next look.
                if self.taken().cas(last, last + 1, Relaxed, Relaxed).is_ok() {
                    number = last + 1
                }
            }
            // Again and again, because whoever gets in from the line takes back what was said, for all of us.
            let is_lower = number < next && !wrong!(AHigherNumberStays);
            let is_next = number != NO_NUMBER && (next == 0 || is_lower);
            if is_next && !silent {
                self.next().store(number, Relaxed);
                if wrong!(SaysItOnlyOnce) {
                    silent = true
                }
            }
            relax(looks);
            looks = looks.saturating_add(1);
        };
        if takes_back && !wrong!(NobodyTakesANumberBack) {
            self.next().store(0, Relaxed)
        }
    }
    /// Somebody in line has said its number. For whoever holds the lock: once that one lets go, somebody else goes
    /// first, even if it wants the lock again at once.
    pub fn has_a_line(&self) -> bool {
        self.next().load(Relaxed) != 0 || wrong!(AHolderIsALine)
    }
    /// Nobody is inside, and no number is left behind.
    #[cfg(test)]
    pub(crate) fn is_as_new(&self) -> bool {
        self.state().load(Relaxed) == OPEN && self.next().load(Relaxed) == 0
    }
}
impl<P: Platform, W: Words> Default for SpinLock<P, W> {
    fn default() -> Self {
        Self::new()
    }
}
