//! Locks. Each is a closure, so `?` can't skip the release.
use crate::{
    At, AtomU64, Current, Ended, Gate, LayoutL, Level, MaySleep, MayWaitForever, ObjectL, Platform,
    Prompt, RawLock, Slot, Spin, State, Until, check, drain::queue_woken, gate::Goes, level::spins,
    order, wrong,
};
use core::{
    convert::Infallible,
    marker::PhantomData,
    ptr,
    sync::atomic::Ordering::{Acquire, Relaxed, Release},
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
    raw: P::Lock,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
    #[cfg(test)]
    key: u64,
}
// SAFETY: `value` is reached only while `raw` is held.
unsafe impl<T: Send, L: Spin, P: Platform> Send for Locked<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send, L: Spin, P: Platform> Sync for Locked<T, L, P> {}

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
    fn before(&self, other: &Self) -> bool {
        #[cfg(test)]
        {
            self.key < other.key
        }
        #[cfg(not(test))]
        {
            ptr::from_ref(self) < ptr::from_ref(other)
        }
    }
    /// For whoever holds a later lock than this one, where all spinlocks are one. So nobody can change the value just now, and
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
                P::Lock::ONE,
                "whoever holds another lock doesn't hold this one",
            )
        };
        // SAFETY: we hold the one lock, and the rest is the caller's.
        self.value.read(|v| f(unsafe { &*v }))
    }
    /// For a destructor, which has the value to itself.
    pub(crate) fn last_look<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: we have the only reference.
        self.value.with(|v| f(unsafe { &mut *v }))
    }
}
/// Runs `f` with the lock held. If all spinlocks are one, and `H` says that we hold one, then we hold
/// this one already.
fn shut<H: Level, L: Spin, P: Platform, R>(raw: &P::Lock, f: impl FnOnce() -> R) -> R {
    if P::Lock::ONE && spins::<H>() && !wrong!(LocksTheOneLockTwice) {
        let t1 = P::now_ticks();
        let r = f();
        let t2 = P::now_ticks();
        P::record_lock(L::RANK, false, 0, t2.saturating_sub(t1));
        r
    } else {
        let t0 = P::now_ticks();
        let mut t1 = 0u64;
        // SAFETY: the callers' tokens allow this lock. All that `f` has is a token at `L`, which can't
        // sleep, or take an earlier lock.
        let r = unsafe {
            raw.hold(|| {
                t1 = P::now_ticks();
                f()
            })
        };
        let t2 = P::now_ticks();
        P::record_lock(L::RANK, false, t1.saturating_sub(t0), t2.saturating_sub(t1));
        r
    }
}

/// A lock whose holder may sleep for ever. First come, first served.
pub struct Mutex<T, L: MayWaitForever, P: Platform> {
    turn: Gate<Turn, ObjectL, P>,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
}
// SAFETY: `value` is reached only by whoever has the turn.
unsafe impl<T: Send, L: MayWaitForever, P: Platform> Send for Mutex<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send, L: MayWaitForever, P: Platform> Sync for Mutex<T, L, P> {}

impl<T, L: MayWaitForever, P: Platform> Mutex<T, L, P> {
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
        let t0 = P::now_ticks();
        let goes = Goes::here::<P>();
        if goes == Goes::Late || self.turn.try_briefly(at, &Share::Write).is_none() {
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
            let Ok(turn) = (self.turn).wait_until(at, me, Share::Write, until, goes, veto);
            turn?;
        }
        let t1 = P::now_ticks();
        let mut inner = at.take::<L>();
        // SAFETY: the turn is ours alone.
        let r = self.value.with(|v| f(unsafe { &mut *v }, &mut inner));
        self.turn.with(at, |t, _| t.give_back(Share::Write));
        let t2 = P::now_ticks();
        P::record_lock(L::RANK, false, t1.saturating_sub(t0), t2.saturating_sub(t1));
        Ok(r)
    }
}

/// A lock whose holder is prompt, so taking it can't fail. First come, first served.
pub struct RwMutex<T, L: MaySleep, P: Platform> {
    turn: Gate<Turn, ObjectL, P>,
    value: P::Cell<T>,
    level: PhantomData<fn() -> L>,
}
// SAFETY: `value` is reached only by whoever has a turn, and shared turns only read it.
unsafe impl<T: Send, L: MaySleep, P: Platform> Send for RwMutex<T, L, P> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync, L: MaySleep, P: Platform> Sync for RwMutex<T, L, P> {}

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
    pub fn new(value: T) -> Self {
        RwMutex {
            turn: Gate::new(Turn::default()),
            value: P::Cell::new(value),
            level: PhantomData,
        }
    }
    /// Acquires a shared read turn (waiting as a reader if a writer holds or waits), and runs `read`.
    /// If `read` returns `Ok(r)`, releases the read turn and returns `r`.
    /// If `read` returns `Err(e)`, decides in one hold of the gate: if sole reader, upgrades in place
    /// (`Upgrade::Kept(e)`); otherwise releases the read turn, joins the line as a writer, and calls
    /// `write` with `Upgrade::Again`. Never waits while holding a read turn.
    pub fn read_or_write<H: MaySleep, C, R, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        ctx: &mut C,
        read: impl FnOnce(&T, &mut At<'_, LayoutL>, &mut C) -> Result<R, E>,
        write: impl FnOnce(&mut T, &mut At<'_, LayoutL>, &mut C, Upgrade<E>) -> R,
    ) -> R {
        let t0 = P::now_ticks();
        let goes = Goes::here::<P>();
        if goes == Goes::Late || self.turn.try_briefly(at, &Share::Read).is_none() {
            self.turn.wait_promptly(at, me, Share::Read, goes, |_| ());
        }
        let t1 = P::now_ticks();
        // SAFETY: the read turn is ours, and whoever else has one only reads.
        let done = self
            .value
            .read(|v| read(unsafe { &*v }, &mut at.take::<LayoutL>(), ctx));
        let e = match done {
            Ok(r) => {
                self.turn.with(at, |t, _| t.give_back(Share::Read));
                let t2 = P::now_ticks();
                P::record_lock(
                    LayoutL::RANK,
                    true,
                    t1.saturating_sub(t0),
                    t2.saturating_sub(t1),
                );
                return r;
            }
            Err(e) => e,
        };
        let upgraded = self.turn.with(at, |t, _| {
            if (t.readers == 1 || wrong!(UpgradesWithTwoReaders)) && !t.writer {
                t.readers = t.readers.saturating_sub(1);
                t.writer = true;
                true
            } else {
                t.give_back(Share::Read);
                false
            }
        });
        let t2 = P::now_ticks();
        P::record_lock(
            LayoutL::RANK,
            true,
            t1.saturating_sub(t0),
            t2.saturating_sub(t1),
        );
        let tw0 = t2;
        let how = if upgraded {
            Upgrade::Kept(e)
        } else {
            drop(e);
            let goes = Goes::here::<P>();
            if goes == Goes::Late || self.turn.try_briefly(at, &Share::Write).is_none() {
                self.turn.wait_promptly(at, me, Share::Write, goes, |_| ());
            }
            Upgrade::Again
        };
        let tw1 = P::now_ticks();
        // SAFETY: the write turn is ours alone (except under planted `UpgradesWithTwoReaders`).
        let r = self
            .value
            .with(|v| write(unsafe { &mut *v }, &mut at.take::<LayoutL>(), ctx, how));
        if !(upgraded && wrong!(UpgradeForgetsToWake)) {
            self.turn.with(at, |t, _| t.give_back(Share::Write));
        }
        let tw2 = P::now_ticks();
        P::record_lock(
            LayoutL::RANK,
            false,
            tw1.saturating_sub(tw0),
            tw2.saturating_sub(tw1),
        );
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
        let t0 = P::now_ticks();
        self.turn.try_now(at, &Share::Read)?;
        let t1 = P::now_ticks();
        let r = self.value.read(|v| {
            // SAFETY: the turn is ours, and whoever else has one only reads.
            f(unsafe { &*v }, &mut at.take::<LayoutL>())
        });
        self.turn.with(at, |t, _| t.give_back(Share::Read));
        let t2 = P::now_ticks();
        P::record_lock(
            LayoutL::RANK,
            true,
            t1.saturating_sub(t0),
            t2.saturating_sub(t1),
        );
        Some(r)
    }
    pub fn read<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        f: impl FnOnce(&T, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        self.with_turn(at, me, Share::Read, |at| {
            // SAFETY: the turn is ours, and whoever else has one only reads.
            self.value.read(|v| f(unsafe { &*v }, at))
        })
    }
    pub fn write<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        f: impl FnOnce(&mut T, &mut At<'_, LayoutL>) -> R,
    ) -> R {
        self.with_turn(at, me, Share::Write, |at| {
            // SAFETY: the turn is ours alone.
            self.value.with(|v| f(unsafe { &mut *v }, at))
        })
    }
    fn with_turn<H: MaySleep, R>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        share: Share,
        f: impl FnOnce(&mut At<'_, LayoutL>) -> R,
    ) -> R {
        let t0 = P::now_ticks();
        let goes = Goes::here::<P>();
        if goes == Goes::Late || self.turn.try_briefly(at, &share).is_none() {
            self.turn.wait_promptly(at, me, share, goes, |_| ());
        }
        let t1 = P::now_ticks();
        let r = f(&mut at.take::<LayoutL>());
        self.turn.with(at, |t, _| t.give_back(share));
        let t2 = P::now_ticks();
        P::record_lock(
            LayoutL::RANK,
            matches!(share, Share::Read),
            t1.saturating_sub(t0),
            t2.saturating_sub(t1),
        );
        r
    }
}

/// Who holds a sleeping lock.
#[derive(Default)]
struct Turn {
    readers: u32,
    writer: bool,
}
#[derive(Clone, Copy, Debug)]
enum Share {
    Read,
    Write,
}
impl State for Turn {
    type Want = Share;
    type Got = ();
    const NAME: &'static str = "a sleeping lock";
    const FIFO: bool = true;
    fn ready(&self, want: &Share) -> bool {
        match want {
            Share::Read => !self.writer,
            Share::Write => !self.writer && self.readers == 0,
        }
    }
    fn take(&mut self, want: &Share) {
        match want {
            Share::Read => self.readers += 1,
            Share::Write => self.writer = true,
        }
    }
}
impl Turn {
    fn give_back(&mut self, share: Share) {
        match share {
            Share::Read => self.readers -= 1,
            Share::Write => self.writer = false,
        }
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
pub struct SpinLock<P: Platform> {
    state: P::U64,
    /// The lowest number that somebody in line has said, or 0. Only a hint, so it guards nothing. It has a word of
    /// its own, or whoever opens the lock would have to look and write in one step, and pay for that each time. In
    /// two steps, what others have written between them would be lost.
    next: P::U64,
    /// The last number that somebody took. The first one is 1.
    taken: P::U64,
}
impl<P: Platform> SpinLock<P> {
    /// After so many looks a CPU gets in line, and nobody waits longer than that for one who is next and doesn't
    /// come. A running CPU that is next needs one look of its own, and the cache line has to go there and back:
    /// less than a microsecond, even between two sockets. A look is a pause of 7 to 50 ns. With fewer, somebody who
    /// is only slow would lose its turn. With more, the others have the lock more often before a CPU is in line.
    pub const PATIENCE: u32 = if cfg!(test) { 1 } else { 50 };

    pub fn new() -> Self {
        SpinLock {
            state: P::U64::new(OPEN),
            next: P::U64::new(0),
            taken: P::U64::new(0),
        }
    }
    /// `relax` is told how long it has been spinning.
    ///
    /// # Safety
    /// As for [`RawLock::hold`].
    pub unsafe fn hold_with<R>(&self, relax: impl Fn(u32), f: impl FnOnce() -> R) -> R {
        if self.state.cas(OPEN, HELD, Acquire, Relaxed).is_err() {
            self.wait(relax)
        }
        let r = f();
        if self.next.load(Relaxed) == 0 {
            self.state.store(OPEN, order!(Release, UnlockRelaxed))
        } else {
            self.leave_it()
        }
        if wrong!(TouchesAnOpenLock) {
            self.next.store(0, Relaxed)
        }
        r
    }
    /// A function of its own keeps this a branch, so that nobody else waits for what the look says.
    #[cold]
    fn leave_it(&self) {
        self.state.store(LEFT, order!(Release, UnlockRelaxed))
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
            let next = self.next.load(Relaxed);
            let now = self.state.load(Relaxed);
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
            if may_take && self.state.cas(now, HELD, Acquire, Relaxed).is_ok() {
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
                let last = self.taken.load(Relaxed);
                // If somebody else has just taken that one, we try again after the next look.
                if self.taken.cas(last, last + 1, Relaxed, Relaxed).is_ok() {
                    number = last + 1
                }
            }
            // Again and again, because whoever gets in from the line takes back what was said, for all of us.
            let is_lower = number < next && !wrong!(AHigherNumberStays);
            let is_next = number != NO_NUMBER && (next == 0 || is_lower);
            if is_next && !silent {
                self.next.store(number, Relaxed);
                if wrong!(SaysItOnlyOnce) {
                    silent = true
                }
            }
            relax(looks);
            looks = looks.saturating_add(1);
        };
        if takes_back && !wrong!(NobodyTakesANumberBack) {
            self.next.store(0, Relaxed)
        }
    }
    /// Somebody in line has said its number. For whoever holds the lock: once that one lets go, somebody else goes
    /// first, even if it wants the lock again at once.
    pub fn has_a_line(&self) -> bool {
        self.next.load(Relaxed) != 0
    }
    /// Nobody is inside, and no number is left behind.
    #[cfg(test)]
    pub(crate) fn is_as_new(&self) -> bool {
        self.state.load(Relaxed) == OPEN && self.next.load(Relaxed) == 0
    }
}
impl<P: Platform> Default for SpinLock<P> {
    fn default() -> Self {
        Self::new()
    }
}
