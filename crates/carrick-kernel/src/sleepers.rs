//! Those who sleep by a key until somebody wakes them, for as long as something holds that whoever sleeps can check, such as a number in a
//! program's memory. What a key is, and what is checked, only the caller knows. Each personality that needs this makes a table of its own, so
//! two of them never share a queue.
//!
//! **No wake is lost.** Whoever wakes has made its change before that. A sleeper looks for it in the same hold of the gate's lock that puts it
//! into the queue. So if it still finds the old state, the wake comes after this hold, and finds the sleeper.
//!
//! **Few are woken in one hold.** A wake or a move that reaches more than [`WOKEN_AT_ONCE`](Sys::WOKEN_AT_ONCE) sleepers runs in portions,
//! keeping the gate's turn until it is done. Whoever wants to move sleepers or start another multi-portion operation on that gate waits in line
//! for the turn (taking two turns in gate-address order), while new sleepers and timeouts keep going. *How many are passed isn't limited yet:*
//! a hold may look at everybody in the queue, also at those with another key (#5337).
//!
//! The scenarios in `model/by_key.rs` try it in every order.
use carrick_mem::Sys;
use carrick_sync::{
    At, Current, Ended, Gate, Level, MaySleep, MayWaitForever, ObjectL, Prompt, RearmEnd, State,
    Until,
};
use carrick_wire::{Ticks, check, must, wrong};
use core::{
    array,
    cell::Cell,
    fmt::Debug,
    hash::{Hash, Hasher},
    ops::ControlFlow,
    ptr,
};

/// What a sleeper and a wake say beside the key. They meet only if both agree. `()` always meets.
pub trait SleepMark: Copy + Debug + Send + 'static {
    /// It meets every other.
    const ALL: Self;
    fn meets(self, other: Self) -> bool;
}
impl SleepMark for () {
    const ALL: () = ();
    fn meets(self, (): ()) -> bool {
        true
    }
}
/// By what somebody sleeps.
pub trait SleepKey: Copy + PartialEq + Hash + Debug + Send + 'static {}
impl<K: Copy + PartialEq + Hash + Debug + Send + 'static> SleepKey for K {}

/// Random bits. So nobody can choose a key that comes to another program's gate, and hold that one up with a thousand sleepers.
#[derive(Clone, Copy)]
pub struct Secret([u64; 2]);
impl Secret {
    /// Bare: random bits.
    pub const fn new(bits: [u64; 2]) -> Secret {
        Secret(bits)
    }
}
/// A count of sleepers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HowMany(pub u32);
impl HowMany {
    pub const ONE: HowMany = HowMany(1);
    pub const ALL: HowMany = HowMany(u32::MAX);
}
/// Monotonic generation of a gate's queue, so a wake or move that runs in portions never meets a sleeper that arrived after it began.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Epoch(u64);
impl Epoch {
    const ZERO: Epoch = Epoch(0);
    const MAX: Epoch = Epoch(u64::MAX);
    fn next(self) -> Epoch {
        Epoch(self.0.saturating_add(1))
    }
}
/// Who sleeps, or is to be woken.
#[derive(Clone, Copy, Debug)]
pub struct Whom<K, M = ()> {
    pub key: K,
    pub mark: M,
}
/// What a sleeper waits for: a wake for its key, with a mark that meets its own.
#[derive(Clone, Copy, Debug)]
struct Sleeps<K, M> {
    key: K,
    mark: M,
    born: Epoch,
    #[cfg(carrick_planted)]
    rearmable: bool,
}
/// Who waits in a gate's queue: a sleeping thread, or a caller waiting for the gate's turn.
#[derive(Clone, Copy, Debug)]
enum Waiter<K, M> {
    Sleeps(Sleeps<K, M>),
    Turn,
}
/// What one gate holds. Between two holds of its lock there is never a wake: it's a moment, and whoever comes later sleeps.
struct Bucket<K, M> {
    wake: Option<Wake<K, M>>,
    epoch: Epoch,
    /// Held across portions of a wake or move that didn't finish in one hold.
    turn_held: bool,
    /// Callers waiting in this gate's queue for `turn_held` to clear. When 0 and idle, `is_over` is true so `settle` skips the queue.
    ///
    /// Bare: a count of waiters.
    turn_waiters: u32,
}
struct Wake<K, M> {
    whom: Whom<K, M>,
    cutoff: Epoch,
    /// Bare: a count of sleepers.
    left: u32,
    /// Bare: a count of sleepers.
    woken: u32,
}
impl<K, M> Bucket<K, M> {
    const NOTHING: Bucket<K, M> = Bucket {
        wake: None,
        epoch: Epoch::ZERO,
        turn_held: false,
        turn_waiters: 0,
    };
    fn next_epoch(&mut self) -> Epoch {
        self.epoch = self.epoch.next();
        self.epoch
    }
    /// Bare: `most` is a count of sleepers.
    fn begins(&mut self, whom: Whom<K, M>, most: u32, cutoff: Epoch) {
        let left = if wrong!(WakesOneTooMany) {
            most.saturating_add(1)
        } else {
            most
        };
        let woken = 0;
        self.wake = Some(Wake {
            whom,
            cutoff,
            left,
            woken,
        })
    }
    /// Bare: a count of sleepers.
    fn ends(&mut self) -> u32 {
        let woken = self.wake.as_ref().map_or(0, |wake| wake.woken);
        if wrong!(AWakeLeavesItsMark) {
            if let Some(wake) = &mut self.wake {
                wake.cutoff = Epoch(u64::MAX);
            }
        } else {
            self.wake = None
        }
        woken
    }
}
impl<K: SleepKey, M: SleepMark> State for Bucket<K, M> {
    type Shared = ();
    type Want = Waiter<K, M>;
    type Got = ();
    const NAME: &'static str = "a sleep by a key";
    fn ready(&self, _: &(), it: &Waiter<K, M>) -> bool {
        match it {
            Waiter::Turn => !self.turn_held && self.wake.is_none(),
            Waiter::Sleeps(it) => self.wake.as_ref().is_some_and(|wake| {
                wake.left > 0
                    && it.born < wake.cutoff
                    && wake.whom.key == it.key
                    && wake.whom.mark.meets(it.mark)
            }),
        }
    }
    fn take(&mut self, _: &(), it: &Waiter<K, M>) {
        match it {
            Waiter::Turn => {
                self.turn_held = true;
                self.turn_waiters = self.turn_waiters.saturating_sub(1);
            }
            Waiter::Sleeps(sleeps) => {
                if let Some(wake) = &mut self.wake {
                    wake.left = wake.left.saturating_sub(1);
                    #[cfg(carrick_planted)]
                    let skip_count = sleeps.rearmable && wrong!(WakeDoesntCountRearmable);
                    #[cfg(not(carrick_planted))]
                    let (skip_count, _) = (false, sleeps);
                    if !skip_count {
                        wake.woken = wake.woken.saturating_add(1)
                    }
                }
            }
        }
    }
    fn is_over(&self) -> bool {
        match &self.wake {
            Some(wake) => wake.left == 0,
            None => self.turn_held || (self.turn_waiters == 0 && !wrong!(AnIdleGateIsNeverOver)),
        }
    }
}
impl<K: SleepKey, M: SleepMark> Prompt for Bucket<K, M> {}
/// A gate for all keys that come to it.
type Door<K, M, S> = Gate<Bucket<K, M>, ObjectL, S>;

/// Two gates in the order of their addresses, or one if they are the same.
type OneOrTwo<K, M, S> = (&'static Door<K, M, S>, Option<&'static Door<K, M, S>>);
fn order_gates<K: SleepKey, M: SleepMark, S: Sys>(
    a: &'static Door<K, M, S>,
    b: &'static Door<K, M, S>,
) -> OneOrTwo<K, M, S> {
    if ptr::eq(a, b) {
        (a, None)
    } else if wrong!(ATurnPairTakesCallOrder) || ptr::from_ref(a).addr() < ptr::from_ref(b).addr() {
        (a, Some(b))
    } else {
        (b, Some(a))
    }
}
fn take_turn<K: SleepKey, M: SleepMark, S: Sys, H: MaySleep>(
    gate: &'static Door<K, M, S>,
    at: &mut At<'_, H>,
    me: &Current<'_, S>,
) {
    gate.wait_prompt_after(at, me, Waiter::Turn, |bucket| {
        bucket.turn_waiters = bucket.turn_waiters.saturating_add(1);
    })
}
fn release_turn<K: SleepKey, M: SleepMark, S: Sys, H: Level>(
    gate: &'static Door<K, M, S>,
    at: &mut At<'_, H>,
) {
    gate.with(at, |bucket, _| bucket.turn_held = false)
}
fn take_two_turns<K: SleepKey, M: SleepMark, S: Sys, H: MaySleep>(
    a: &'static Door<K, M, S>,
    b: &'static Door<K, M, S>,
    at: &mut At<'_, H>,
    me: &Current<'_, S>,
) {
    let (first, second) = order_gates(a, b);
    take_turn(first, at, me);
    if let Some(second) = second {
        take_turn(second, at, me)
    }
}
fn release_two_turns<K: SleepKey, M: SleepMark, S: Sys, H: Level>(
    a: &'static Door<K, M, S>,
    b: &'static Door<K, M, S>,
    at: &mut At<'_, H>,
) {
    let (first, second) = order_gates(a, b);
    release_turn(first, at);
    if let Some(second) = second {
        release_turn(second, at)
    }
}

/// How many gates there are. Two keys rarely come to the same one, and it does no harm but for a longer look.
const GATES: usize = 64;
/// So many are made at once, on a kernel stack. All of them wouldn't fit there, and neither would four.
const IN_A_RACK: usize = 2;
pub const RACKS: usize = GATES / IN_A_RACK;
/// Some of a table's gates. Whoever makes a table keeps them for ever.
pub struct Rack<K: SleepKey, M: SleepMark, S: Sys>([Door<K, M, S>; IN_A_RACK]);
impl<K: SleepKey, M: SleepMark, S: Sys> Rack<K, M, S> {
    pub fn empty() -> Self {
        Rack(array::from_fn(|_| Gate::new(Bucket::NOTHING)))
    }
}
/// All who sleep by a key of one kind, in every container of the machine.
pub struct Sleepers<K: SleepKey, M: SleepMark, S: Sys> {
    racks: [&'static Rack<K, M, S>; RACKS],
    secret: Secret,
}
impl<K: SleepKey, M: SleepMark, S: Sys> Sleepers<K, M, S> {
    /// It asks for [`RACKS`] racks.
    ///
    /// # Errors
    /// If there is no rack.
    pub fn new<E>(
        secret: Secret,
        mut rack: impl FnMut() -> Result<&'static Rack<K, M, S>, E>,
    ) -> Result<Self, E> {
        const {
            check(
                S::WOKEN_AT_ONCE > 0,
                "a wake that may wake nobody in one hold never ends",
            )
        };
        let first = rack()?;
        let mut all = Sleepers {
            racks: [first; RACKS],
            secret,
        };
        for next in &mut all.racks[1..] {
            *next = rack()?
        }
        Ok(all)
    }
    fn of(&self, key: &K) -> &'static Door<K, M, S> {
        #[expect(
            deprecated,
            reason = "`std` has another name for it, and `core` has none"
        )]
        let mut hash = {
            let Secret([one, other]) = self.secret;
            core::hash::SipHasher::new_with_keys(one, other)
        };
        key.hash(&mut hash);
        let nr = hash.finish().checked_rem(GATES as u64);
        let nr = nr.and_then(|nr| usize::try_from(nr).ok());
        let gate = nr.and_then(|nr| self.racks.get(nr / IN_A_RACK)?.0.get(nr % IN_A_RACK));
        must(gate, "less than there are gates")
    }
    /// Sleeps until somebody wakes it, unless `look` says no. Then nobody has slept, and its reason comes back.
    ///
    /// `look` runs in the hold that puts the thread into the queue. An end by an alert comes back too: this never sleeps again by itself.
    ///
    /// # Errors
    /// What `look` says.
    pub fn sleep<H: MayWaitForever, N>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        whom: Whom<K, M>,
        until: Until,
        look: impl FnOnce() -> Result<(), N>,
    ) -> Result<Result<(), Ended>, N> {
        let door = self.of(&whom.key);
        let sleeps = |bucket: &mut Bucket<K, M>| {
            Waiter::Sleeps(Sleeps {
                key: whom.key,
                mark: whom.mark,
                born: bucket.epoch,
                #[cfg(carrick_planted)]
                rearmable: false,
            })
        };
        if wrong!(LooksBeforeTheLock) {
            look()?;
            return door.wait_with(at, me, until, |bucket, _| Ok(sleeps(bucket)));
        }
        door.wait_with(at, me, until, |bucket, _| {
            look()?;
            Ok(sleeps(bucket))
        })
    }
    /// As [`Self::sleep`], but if a time or an alert ends the sleep, `rearm` may say until when it goes on. The thread keeps its place
    /// meanwhile, wherever somebody has moved it.
    ///
    /// # Errors
    /// What `look` says.
    pub fn sleep_rearm<H: MayWaitForever, N>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        whom: Whom<K, M>,
        until: Until,
        look: impl FnOnce() -> Result<(), N>,
        rearm: impl FnMut(&mut At<'_, H>, Ended) -> ControlFlow<Ended, Option<Ticks>>,
    ) -> Result<Result<(), RearmEnd>, N> {
        let sleeps = |bucket: &mut Bucket<K, M>, _: &mut At<'_, ObjectL>| {
            look()?;
            Ok(Waiter::Sleeps(Sleeps {
                key: whom.key,
                mark: whom.mark,
                born: bucket.epoch,
                #[cfg(carrick_planted)]
                rearmable: true,
            }))
        };
        (self.of(&whom.key)).wait_with_rearm(at, me, until, sleeps, rearm)
    }
    /// Wakes at most one sleeper, usable at any lock level (for a thread's farewell). Says how many it was: none or one.
    pub fn wake_one<H: Level>(&self, at: &mut At<'_, H>, whom: Whom<K, M>) -> HowMany {
        let door = self.of(&whom.key);
        HowMany(door.pulse(
            at,
            |bucket| {
                let cut = bucket.next_epoch();
                bucket.begins(whom, 1, cut)
            },
            Bucket::ends,
        ))
    }
    /// Wakes at most so many of those who sleep like this, and says how many. Runs in portions of [`WOKEN_AT_ONCE`](Sys::WOKEN_AT_ONCE),
    /// keeping the gate's turn across portions so no concurrent move can slip in between.
    pub fn wake<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        whom: Whom<K, M>,
        HowMany(most): HowMany,
    ) -> HowMany {
        let door = self.of(&whom.key);
        if wrong!(AWakeGoesOneByOne) {
            let mut total = 0u32;
            for _ in 0..most {
                let one = door.pulse(
                    at,
                    |bucket| bucket.begins(whom, 1, Epoch::MAX),
                    Bucket::ends,
                );
                if one == 0 {
                    break;
                }
                total = total.saturating_add(one);
            }
            return HowMany(total);
        }
        let portion = most.min(S::WOKEN_AT_ONCE);
        // Fast path: if nobody holds the turn, run the first portion in one hold and only take the turn if more remains.
        let mut busy = false;
        let mut cut = Epoch::ZERO;
        let mut held = false;
        let first = door.pulse(
            at,
            |bucket| {
                if bucket.turn_held {
                    busy = true;
                    return;
                }
                cut = bucket.next_epoch();
                bucket.begins(whom, portion, cut)
            },
            |bucket| {
                if bucket.turn_held {
                    return 0;
                }
                let woken = bucket.ends();
                if most > woken && woken == portion {
                    bucket.turn_held = true;
                    held = true;
                }
                woken
            },
        );
        let first = if busy {
            take_turn(door, at, me);
            held = true;
            door.pulse(
                at,
                |bucket| {
                    cut = bucket.next_epoch();
                    bucket.begins(whom, portion, cut)
                },
                Bucket::ends,
            )
        } else {
            first
        };
        let mut total = first;
        let mut left = most.saturating_sub(first);
        if held {
            if left > 0 && first == portion {
                while left > 0 {
                    if wrong!(AKilledWakerStopsBetweenPortions) && me.word().alive().is_err() {
                        break;
                    }
                    let step = left.min(S::WOKEN_AT_ONCE);
                    let more =
                        door.pulse(at, |bucket| bucket.begins(whom, step, cut), Bucket::ends);
                    total = total.saturating_add(more);
                    left = left.saturating_sub(more);
                    if more < step {
                        break;
                    }
                }
            }
            release_turn(door, at);
        }
        HowMany(total)
    }
    /// Wakes some, and moves others to another key without waking them. Runs in portions of [`WOKEN_AT_ONCE`](Sys::WOKEN_AT_ONCE), keeping
    /// both gates' turns across portions so concurrent wakes and moves see one step. Says how many it was, all together.
    ///
    /// # Errors
    /// What `look` says. Then nobody has been woken or moved.
    pub fn requeue<H: MaySleep, N>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        how: &Moves<K>,
        look: impl FnOnce() -> Result<(), N>,
    ) -> Result<HowMany, N> {
        enum Stop<N> {
            Busy,
            No(N),
        }
        let (HowMany(wakes), HowMany(moves)) = (how.wakes, how.moves);
        let [from, to] = [self.of(&how.from), self.of(&how.to)];
        let whom = Whom {
            key: how.from,
            mark: M::ALL,
        };
        let early = wrong!(ComparesOutsideTheLock);
        let mut look = Some(look);
        if early && let Some(look) = look.take() {
            look()?
        }
        let first_wakes = wakes.min(S::WOKEN_AT_ONCE);
        let first_moves = if wakes <= S::WOKEN_AT_ONCE {
            moves.min(S::WOKEN_AT_ONCE)
        } else {
            0
        };
        let needs_more = |woken: u32, moved: u32| {
            let wakes_left = wakes.saturating_sub(woken);
            let moves_left = moves.saturating_sub(moved);
            (wakes_left > 0 && woken == first_wakes)
                || (moves_left > 0 && (first_moves == 0 || moved == first_moves))
        };
        let cutoff = Cell::new(Epoch::ZERO);
        let held = Cell::new(false);
        let pick_fn = |it: &Waiter<K, M>, dest: &Bucket<K, M>| match it {
            Waiter::Turn => None,
            Waiter::Sleeps(it) => {
                let mark = if wrong!(AMovedOneLosesItsBits) {
                    M::ALL
                } else {
                    it.mark
                };
                let cut = cutoff.get();
                (it.key == how.from && it.born < cut).then_some(Waiter::Sleeps(Sleeps {
                    key: how.to,
                    mark,
                    born: dest.epoch,
                    #[cfg(carrick_planted)]
                    rearmable: it.rearmable,
                }))
            }
        };
        let attempt = from.pulse_and_requeue_with(
            to,
            at,
            first_moves,
            |a, b| {
                let taken = a.turn_held || b.is_some_and(|b| b.turn_held);
                if taken && !wrong!(AMoveSkipsTheTurn) {
                    return Err(Stop::Busy);
                }
                if let Some(look) = look.take() {
                    look().map_err(Stop::No)?
                }
                let cut = a.next_epoch();
                cutoff.set(cut);
                a.begins(whom, first_wakes, cut);
                Ok(())
            },
            pick_fn,
            Bucket::ends,
            |a, b, &woken, moved| {
                if needs_more(woken, moved) {
                    a.turn_held = true;
                    if let Some(b) = b
                        && !wrong!(AMoveSkipsTheSecondTurn)
                    {
                        b.turn_held = true;
                    }
                    held.set(true);
                }
            },
        );
        let (woken, moved) = match attempt {
            Ok(pair) => pair,
            Err(Stop::No(why)) => return Err(why),
            Err(Stop::Busy) => {
                take_two_turns(from, to, at, me);
                held.set(true);
                match from.pulse_and_requeue_with(
                    to,
                    at,
                    first_moves,
                    |a, _| {
                        if let Some(look) = look.take() {
                            look()?
                        }
                        let cut = a.next_epoch();
                        cutoff.set(cut);
                        a.begins(whom, first_wakes, cut);
                        Ok::<_, N>(())
                    },
                    pick_fn,
                    Bucket::ends,
                    |_, _, _, _| (),
                ) {
                    Ok(pair) => pair,
                    Err(why) => {
                        release_two_turns(from, to, at);
                        return Err(why);
                    }
                }
            }
        };
        let mut total = woken.saturating_add(moved);
        let mut wakes_left = wakes.saturating_sub(woken);
        let mut moves_left = moves.saturating_sub(moved);
        let cut = cutoff.get();
        if held.get() {
            if wakes_left > 0 && woken == first_wakes {
                while wakes_left > 0 {
                    let step = wakes_left.min(S::WOKEN_AT_ONCE);
                    let more =
                        from.pulse(at, |bucket| bucket.begins(whom, step, cut), Bucket::ends);
                    total = total.saturating_add(more);
                    wakes_left = wakes_left.saturating_sub(more);
                    if more < step {
                        break;
                    }
                }
            }
            if moves_left > 0 && (first_moves == 0 || moved == first_moves) {
                while moves_left > 0 {
                    let step = moves_left.min(S::WOKEN_AT_ONCE);
                    let Ok((_, more)) = from.pulse_and_requeue_with(
                        to,
                        at,
                        step,
                        |_, _| Ok::<_, core::convert::Infallible>(()),
                        pick_fn,
                        Bucket::ends,
                        |_, _, _, _| (),
                    );
                    total = total.saturating_add(more);
                    moves_left = moves_left.saturating_sub(more);
                    if more < step {
                        break;
                    }
                }
            }
            release_two_turns(from, to, at);
        }
        Ok(HowMany(total))
    }
    /// Runs `change` and wakes by both keys in one hold of both gates (and keeps both turns across portions if more
    /// than [`WOKEN_AT_ONCE`](Sys::WOKEN_AT_ONCE) sleepers are woken). `change` says whether the second key is meant too. Says how many
    /// were woken, all together.
    ///
    /// # Errors
    /// What `change` says. Then nobody has been woken.
    pub fn wake_at_two<H: MaySleep, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        how: &WakeTwo<K>,
        change: impl FnOnce() -> Result<bool, E>,
    ) -> Result<HowMany, E> {
        let (HowMany(wakes_first), HowMany(wakes_second)) = (how.wakes_first, how.wakes_second);
        enum Stop<E> {
            Busy,
            Err(E),
        }
        let first_whom = Whom {
            key: how.first,
            mark: M::ALL,
        };
        let second_whom = Whom {
            key: how.second,
            mark: M::ALL,
        };
        if wrong!(AWakeOpUsesTwoHolds) {
            let wakes_too = change()?;
            let one = self.wake(at, me, first_whom, how.wakes_first);
            let two = if wakes_too {
                self.wake(at, me, second_whom, how.wakes_second)
            } else {
                HowMany(0)
            };
            return Ok(HowMany(one.0.saturating_add(two.0)));
        }
        let [first, second] = [self.of(&how.first), self.of(&how.second)];
        let portion_first = wakes_first.min(S::WOKEN_AT_ONCE);
        let portion_second = wakes_second.min(S::WOKEN_AT_ONCE);
        let mut change = Some(change);
        let mut cut_first = Epoch::ZERO;
        let mut cut_second = Epoch::ZERO;
        let mut held = false;
        let attempt = first.pulse_pair(
            second,
            at,
            |a, b| {
                let taken = a.turn_held || b.is_some_and(|b| b.turn_held);
                if taken && !wrong!(AWakeOpSkipsTheTurn) {
                    return Err(Stop::Busy);
                }
                let run = must(change.take(), "change runs once");
                run().map_err(Stop::Err)
            },
            |bucket, _| {
                cut_first = bucket.next_epoch();
                bucket.begins(first_whom, portion_first, cut_first)
            },
            Bucket::ends,
            |bucket, wakes_too| {
                if wakes_too {
                    cut_second = bucket.next_epoch();
                    bucket.begins(second_whom, portion_second, cut_second);
                }
                wakes_too
            },
            Bucket::ends,
            |a, b, &one, two| {
                let more_first = wakes_first > one && one == portion_first;
                let more_second =
                    two.is_some_and(|two| wakes_second > two && two == portion_second);
                if more_first || more_second {
                    a.turn_held = true;
                    if let Some(b) = b {
                        b.turn_held = true;
                    }
                    held = true;
                }
            },
        );
        let (one, two) = match attempt {
            Ok(pair) => pair,
            Err(Stop::Err(why)) => return Err(why),
            Err(Stop::Busy) => {
                take_two_turns(first, second, at, me);
                held = true;
                match first.pulse_pair(
                    second,
                    at,
                    |_, _| {
                        let run = must(change.take(), "change runs once");
                        run()
                    },
                    |bucket, _| {
                        cut_first = bucket.next_epoch();
                        bucket.begins(first_whom, portion_first, cut_first)
                    },
                    Bucket::ends,
                    |bucket, wakes_too| {
                        if wakes_too {
                            cut_second = bucket.next_epoch();
                            bucket.begins(second_whom, portion_second, cut_second);
                        }
                        wakes_too
                    },
                    Bucket::ends,
                    |_, _, _, _| (),
                ) {
                    Ok(pair) => pair,
                    Err(why) => {
                        release_two_turns(first, second, at);
                        return Err(why);
                    }
                }
            }
        };
        let wakes_too = two.is_some();
        let two = two.unwrap_or(0);
        let mut total = one.saturating_add(two);
        let mut left_first = wakes_first.saturating_sub(one);
        let mut left_second = if wakes_too {
            wakes_second.saturating_sub(two)
        } else {
            0
        };
        if held {
            let mut more_first = left_first > 0 && one == portion_first;
            let mut more_second = left_second > 0 && two == portion_second;
            while more_first || more_second {
                let pf = if more_first {
                    left_first.min(S::WOKEN_AT_ONCE)
                } else {
                    0
                };
                let ps = if more_second {
                    left_second.min(S::WOKEN_AT_ONCE)
                } else {
                    0
                };
                let Ok((w1, w2)) = first.pulse_pair(
                    second,
                    at,
                    |_, _| Ok::<_, core::convert::Infallible>(()),
                    |bucket, _| {
                        if pf > 0 {
                            bucket.begins(first_whom, pf, cut_first)
                        }
                    },
                    Bucket::ends,
                    |bucket, ()| {
                        if ps > 0 {
                            bucket.begins(second_whom, ps, cut_second);
                            true
                        } else {
                            false
                        }
                    },
                    Bucket::ends,
                    |_, _, _, _| (),
                );
                let w2 = w2.unwrap_or(0);
                total = total.saturating_add(w1).saturating_add(w2);
                left_first = left_first.saturating_sub(w1);
                left_second = left_second.saturating_sub(w2);
                more_first = left_first > 0 && pf > 0 && w1 == pf;
                more_second = left_second > 0 && ps > 0 && w2 == ps;
            }
            release_two_turns(first, second, at);
        }
        Ok(HowMany(total))
    }
}

/// What a move does.
pub struct Moves<K> {
    pub from: K,
    pub to: K,
    /// So many are woken first.
    pub wakes: HowMany,
    /// And then so many go.
    pub moves: HowMany,
}
/// Whom a [wake at two](Sleepers::wake_at_two) wakes.
pub struct WakeTwo<K> {
    pub first: K,
    pub second: K,
    pub wakes_first: HowMany,
    pub wakes_second: HowMany,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A gate where nobody waits for a turn says that it's over, so a new sleeper walks past nobody.
    #[test]
    fn an_idle_gate_is_over() {
        let bucket = Bucket::<u32, ()>::NOTHING;
        assert!(bucket.is_over(), "an idle gate is over");
    }
}
