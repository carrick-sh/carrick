//! Those who sleep at a number in a program's memory, and how somebody wakes them. Nothing here knows where that number is.
//!
//! **No wake is lost.** Whoever wakes has stored the new number before that. A sleeper looks at the number in the same hold of the gate's
//! lock that puts it into the queue. So if it still finds the old one, the wake comes after this hold, and finds the sleeper.
//!
//! **No long hold.** A wake or a move that reaches more than [`AT_ONCE`] sleepers runs in portions of [`AT_ONCE`], keeping the gate's turn
//! until it is done. Whoever wants to move sleepers or start another multi-portion operation on that gate waits in line for the turn (taking
//! two turns in gate-address order), while new sleepers and timeouts keep going.
//!
//! The model in `carrick-kernel` compiles this file, and tries it in every order: `futexes.rs`.
use super::{fewer_in_the_model, wrong};
use carrick_arch::Refused;
use carrick_linux_abi::{FutexBits, FutexNumber};
use carrick_sync::{
    At, Current, Ended, Gate, Level, MaySleep, MayWaitForever, ObjectL, Platform, Prompt, State,
    Until,
};
use carrick_wire::must;
use core::{
    array,
    cell::Cell,
    fmt::Debug,
    hash::{Hash, Hasher},
    ptr,
};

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
/// How many sleepers one hold of a gate wakes or moves at once.
const AT_ONCE: u32 = fewer_in_the_model!(64);

/// Which number and bits a caller names.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Want<K> {
    pub(crate) key: K,
    pub(crate) bits: FutexBits,
}
/// What a sleeper waits for: a wake for its number, with one of its bits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sleeps<K> {
    pub(crate) key: K,
    pub(crate) bits: FutexBits,
    born: Epoch,
    #[cfg(carrick_planted)]
    rearmable: bool,
}
/// Who waits in a gate's queue: a sleeping program thread, or a caller waiting for the gate's turn.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Waiter<K> {
    Sleeps(Sleeps<K>),
    Turn,
}
/// What one gate holds. Between two holds of its lock there is never a wake: it's a moment, and whoever comes later sleeps.
pub(crate) struct Bucket<K> {
    wake: Option<Wake<K>>,
    epoch: Epoch,
    /// Held across portions of a wake or move that didn't finish in one hold.
    turn_held: bool,
    /// Callers waiting in this gate's queue for `turn_held` to clear. When 0 and idle, `is_over` is true so `settle` skips the queue.
    ///
    /// Bare: a count of waiters.
    turn_waiters: u32,
}
struct Wake<K> {
    whom: Want<K>,
    cutoff: Epoch,
    /// Bare: a count of sleepers.
    left: u32,
    /// Bare: a count of sleepers.
    woken: u32,
}
impl<K> Bucket<K> {
    pub(crate) const NOTHING: Bucket<K> = Bucket {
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
    fn begins(&mut self, whom: Want<K>, most: u32, cutoff: Epoch) {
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
impl<K: Copy + PartialEq + Debug + Send + 'static> State for Bucket<K> {
    type Shared = ();
    type Want = Waiter<K>;
    type Got = ();
    const NAME: &'static str = "a futex";
    fn ready(&self, _: &(), it: &Waiter<K>) -> bool {
        match it {
            Waiter::Turn => !self.turn_held && self.wake.is_none(),
            Waiter::Sleeps(it) => self.wake.as_ref().is_some_and(|wake| {
                wake.left > 0
                    && it.born < wake.cutoff
                    && wake.whom.key == it.key
                    && wake.whom.bits.meet(it.bits)
            }),
        }
    }
    fn take(&mut self, _: &(), it: &Waiter<K>) {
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
            None => self.turn_held || (self.turn_waiters == 0 && !wrong!(AnIdleFutexIsNeverOver)),
        }
    }
}
impl<K: Copy + PartialEq + Debug + Send + 'static> Prompt for Bucket<K> {}
/// A gate for all numbers that come to it.
pub(crate) type Futex<K, P> = Gate<Bucket<K>, ObjectL, P>;

fn order_gates<K: Copy + PartialEq + Debug + Send + 'static, P: Platform>(
    a: &'static Futex<K, P>,
    b: &'static Futex<K, P>,
) -> (&'static Futex<K, P>, Option<&'static Futex<K, P>>) {
    if ptr::eq(a, b) {
        (a, None)
    } else if wrong!(ATurnPairTakesCallOrder) || ptr::from_ref(a).addr() < ptr::from_ref(b).addr() {
        (a, Some(b))
    } else {
        (b, Some(a))
    }
}
fn take_turn<K: Copy + PartialEq + Debug + Send + 'static, P: Platform, H: MaySleep>(
    gate: &'static Futex<K, P>,
    at: &mut At<'_, H>,
    me: &Current<'_, P>,
) {
    gate.wait_prompt_after(at, me, Waiter::Turn, |bucket| {
        bucket.turn_waiters = bucket.turn_waiters.saturating_add(1);
    })
}
fn release_turn<K: Copy + PartialEq + Debug + Send + 'static, P: Platform, H: Level>(
    gate: &'static Futex<K, P>,
    at: &mut At<'_, H>,
) {
    gate.with(at, |bucket, _| bucket.turn_held = false)
}
fn take_two_turns<K: Copy + PartialEq + Debug + Send + 'static, P: Platform, H: MaySleep>(
    a: &'static Futex<K, P>,
    b: &'static Futex<K, P>,
    at: &mut At<'_, H>,
    me: &Current<'_, P>,
) {
    let (first, second) = order_gates(a, b);
    take_turn(first, at, me);
    if let Some(second) = second {
        take_turn(second, at, me)
    }
}
fn release_two_turns<K: Copy + PartialEq + Debug + Send + 'static, P: Platform, H: Level>(
    a: &'static Futex<K, P>,
    b: &'static Futex<K, P>,
    at: &mut At<'_, H>,
) {
    let (first, second) = order_gates(a, b);
    release_turn(first, at);
    if let Some(second) = second {
        release_turn(second, at)
    }
}

/// How many gates there are. Two numbers rarely come to the same one, and it does no harm but for a longer look.
const GATES: usize = 64;
/// So many are made at once, on a kernel stack. All of them wouldn't fit there, and neither would four.
const IN_A_RACK: usize = 2;
pub(crate) const RACKS: usize = GATES / IN_A_RACK;
pub(crate) type Rack<K, P> = [Futex<K, P>; IN_A_RACK];
pub(crate) fn empty_rack<K: Copy + PartialEq + Debug + Send + 'static, P: Platform>() -> Rack<K, P>
{
    array::from_fn(|_| Futex::new(Bucket::NOTHING))
}
/// All who sleep at a number, in every container of the machine.
pub(crate) struct Table<K: Copy + PartialEq + Debug + Send + 'static, P: Platform> {
    racks: [&'static Rack<K, P>; RACKS],
    /// So nobody can choose a number that comes to another program's gate, and hold that one up with a thousand sleepers.
    ///
    /// Bare: random bits.
    secret: [u64; 2],
}
impl<K: Copy + PartialEq + Hash + Debug + Send + 'static, P: Platform> Table<K, P> {
    /// Bare: `secret` is random bits.
    pub(crate) fn new<E>(
        secret: [u64; 2],
        mut rack: impl FnMut() -> Result<&'static Rack<K, P>, E>,
    ) -> Result<Self, E> {
        let first = rack()?;
        let mut all = Table {
            racks: [first; RACKS],
            secret,
        };
        for next in &mut all.racks[1..] {
            *next = rack()?
        }
        Ok(all)
    }
    /// Bare: `secret` is random bits.
    pub(crate) fn with_secret(mut self, secret: [u64; 2]) -> Self {
        self.secret = secret;
        self
    }
    fn of(&self, key: &K) -> &'static Futex<K, P> {
        #[expect(
            deprecated,
            reason = "`std` has another name for it, and `core` has none"
        )]
        let mut hash = {
            let [one, other] = self.secret;
            core::hash::SipHasher::new_with_keys(one, other)
        };
        key.hash(&mut hash);
        let nr = hash.finish().checked_rem(GATES as u64);
        let nr = nr.and_then(|nr| usize::try_from(nr).ok());
        let gate = nr.and_then(|nr| self.racks.get(nr / IN_A_RACK)?.get(nr % IN_A_RACK));
        must(gate, "less than there are gates")
    }
    /// Sleeps until somebody wakes it, unless `look` finds another number than `expected`.
    pub(crate) fn sleep<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        whom: Want<K>,
        until: Until,
        expected: FutexNumber,
        look: impl FnOnce() -> Result<FutexNumber, Refused>,
    ) -> Result<Result<(), Ended>, Awake> {
        let futex = self.of(&whom.key);
        let looks = || match look()? {
            now if now == expected => Ok(()),
            _ => Err(Awake::AnotherNumber),
        };
        if wrong!(LooksBeforeTheLock) {
            looks()?;
            return futex.wait_with(at, me, until, |bucket, _| {
                Ok(Waiter::Sleeps(Sleeps {
                    key: whom.key,
                    bits: whom.bits,
                    born: bucket.epoch,
                    #[cfg(carrick_planted)]
                    rearmable: false,
                }))
            });
        }
        futex.wait_with(at, me, until, |bucket, _| {
            looks()?;
            Ok(Waiter::Sleeps(Sleeps {
                key: whom.key,
                bits: whom.bits,
                born: bucket.epoch,
                #[cfg(carrick_planted)]
                rearmable: false,
            }))
        })
    }
    /// As [`Self::sleep`], but lets `rearm` update the deadline on clock or alert wakeups while
    /// keeping the waiter linked in its current futex bucket (including after `FUTEX_REQUEUE`).
    #[expect(clippy::too_many_arguments, reason = "futex wait with re-arm callback")]
    pub(crate) fn sleep_rearm<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        whom: Want<K>,
        until: Until,
        expected: FutexNumber,
        prev_look: RetryLook,
        look: impl FnOnce() -> Result<FutexNumber, Refused>,
        rearm: impl FnMut(
            &mut At<'_, H>,
            Ended,
        ) -> core::ops::ControlFlow<Ended, Option<carrick_wire::Ticks>>,
    ) -> Result<WaitEnd, Awake> {
        let futex = self.of(&whom.key);
        let looks = || match look()? {
            now if now == expected => Ok(()),
            _ => Err(Awake::AnotherNumber),
        };
        futex
            .wait_with_rearm(
                at,
                me,
                until,
                |bucket, _| {
                    looks()?;
                    Ok(Waiter::Sleeps(Sleeps {
                        key: whom.key,
                        bits: whom.bits,
                        born: bucket.epoch,
                        #[cfg(carrick_planted)]
                        rearmable: true,
                    }))
                },
                rearm,
            )
            .map(|res| finish_rearm(res, prev_look))
    }
    /// Wakes at most one sleeper, usable at any lock level (for a thread's farewell).
    ///
    /// Bare: a count of sleepers (0 or 1).
    pub(crate) fn wake_one<H: Level>(&self, at: &mut At<'_, H>, whom: Want<K>) -> u32 {
        let futex = self.of(&whom.key);
        futex.pulse(
            at,
            |bucket| {
                let cut = bucket.next_epoch();
                bucket.begins(whom, 1, cut)
            },
            Bucket::ends,
        )
    }
    /// Wakes at most so many of those who sleep like this, and says how many. Runs in portions of [`AT_ONCE`], keeping the gate's turn
    /// across portions so no concurrent move can slip in between.
    ///
    /// Bare: counts of sleepers.
    pub(crate) fn wake<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        whom: Want<K>,
        most: u32,
    ) -> u32 {
        let futex = self.of(&whom.key);
        if wrong!(AWakeGoesOneByOne) {
            let mut total = 0u32;
            for _ in 0..most {
                let one = futex.pulse(
                    at,
                    |bucket| bucket.begins(whom, 1, Epoch::MAX),
                    Bucket::ends,
                );
                if one == 0 {
                    break;
                }
                total = total.saturating_add(one);
            }
            return total;
        }
        let portion = most.min(AT_ONCE);
        // Fast path: if nobody holds the turn, run the first portion in one hold and only take the turn if more remains.
        let mut busy = false;
        let mut cut = Epoch::ZERO;
        let mut held = false;
        let first = futex.pulse(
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
            take_turn(futex, at, me);
            held = true;
            futex.pulse(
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
                    let step = left.min(AT_ONCE);
                    let more =
                        futex.pulse(at, |bucket| bucket.begins(whom, step, cut), Bucket::ends);
                    total = total.saturating_add(more);
                    left = left.saturating_sub(more);
                    if more < step {
                        break;
                    }
                }
            }
            release_turn(futex, at);
        }
        total
    }
    /// Wakes some, and moves others to another number without waking them. Runs in portions of [`AT_ONCE`], keeping both gates' turns
    /// across portions so concurrent wakes and moves see one step.
    ///
    /// Bare: how many it was, all together.
    pub(crate) fn requeue<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        how: &Moves<K>,
        look: impl FnOnce() -> Result<(), Awake>,
    ) -> Result<u32, Awake> {
        enum Stop {
            Busy,
            Awake(Awake),
        }
        let [from, to] = [self.of(&how.from), self.of(&how.to)];
        let whom = Want {
            key: how.from,
            bits: FutexBits::ANY,
        };
        let early = wrong!(ComparesOutsideTheLock);
        let mut look = Some(look);
        if early && let Some(look) = look.take() {
            look()?
        }
        let first_wakes = how.wakes.min(AT_ONCE);
        let first_moves = if how.wakes <= AT_ONCE {
            how.moves.min(AT_ONCE)
        } else {
            0
        };
        let needs_more = |woken: u32, moved: u32| {
            let wakes_left = how.wakes.saturating_sub(woken);
            let moves_left = how.moves.saturating_sub(moved);
            (wakes_left > 0 && woken == first_wakes)
                || (moves_left > 0 && (first_moves == 0 || moved == first_moves))
        };
        let cutoff = Cell::new(Epoch::ZERO);
        let held = Cell::new(false);
        let pick_fn = |it: &Waiter<K>, dest: &Bucket<K>| match it {
            Waiter::Turn => None,
            Waiter::Sleeps(it) => {
                let bits = if wrong!(AMovedOneLosesItsBits) {
                    FutexBits::ANY
                } else {
                    it.bits
                };
                let cut = cutoff.get();
                (it.key == how.from && it.born < cut).then_some(Waiter::Sleeps(Sleeps {
                    key: how.to,
                    bits,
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
                    look().map_err(Stop::Awake)?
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
            Err(Stop::Awake(why)) => return Err(why),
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
                        Ok::<_, Awake>(())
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
        let mut wakes_left = how.wakes.saturating_sub(woken);
        let mut moves_left = how.moves.saturating_sub(moved);
        let cut = cutoff.get();
        if held.get() {
            if wakes_left > 0 && woken == first_wakes {
                while wakes_left > 0 {
                    let step = wakes_left.min(AT_ONCE);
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
                    let step = moves_left.min(AT_ONCE);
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
        Ok(total)
    }
    /// `FUTEX_WAKE_OP`: runs `change` and wakes at both numbers in one hold of both gates (and keeps both turns across portions if more
    /// than [`AT_ONCE`] sleepers are woken).
    ///
    /// Bare: how many sleepers were woken.
    pub(crate) fn wake_op<H: MaySleep, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        how: &WakeTwo<K>,
        change: impl FnOnce() -> Result<bool, E>,
    ) -> Result<u32, E> {
        enum Stop<E> {
            Busy,
            Err(E),
        }
        let first_whom = Want {
            key: how.first,
            bits: FutexBits::ANY,
        };
        let second_whom = Want {
            key: how.second,
            bits: FutexBits::ANY,
        };
        if wrong!(AWakeOpUsesTwoHolds) {
            let wakes_too = change()?;
            let one = self.wake(at, me, first_whom, how.wakes_first);
            let two = if wakes_too {
                self.wake(at, me, second_whom, how.wakes_second)
            } else {
                0
            };
            return Ok(one.saturating_add(two));
        }
        let [first, second] = [self.of(&how.first), self.of(&how.second)];
        let portion_first = how.wakes_first.min(AT_ONCE);
        let portion_second = how.wakes_second.min(AT_ONCE);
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
                let more_first = how.wakes_first > one && one == portion_first;
                let more_second =
                    two.is_some_and(|two| how.wakes_second > two && two == portion_second);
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
        let mut left_first = how.wakes_first.saturating_sub(one);
        let mut left_second = if wakes_too {
            how.wakes_second.saturating_sub(two)
        } else {
            0
        };
        if held {
            let mut more_first = left_first > 0 && one == portion_first;
            let mut more_second = left_second > 0 && two == portion_second;
            while more_first || more_second {
                let pf = if more_first {
                    left_first.min(AT_ONCE)
                } else {
                    0
                };
                let ps = if more_second {
                    left_second.min(AT_ONCE)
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
        Ok(total)
    }
}

/// Whether a retry after an alert may skip re-reading the futex word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetryLook {
    /// Read the futex word again (first try, or alert arrived before queueing).
    Read,
    /// Assume the expected value without re-reading (woken after queueing).
    Skip,
}
/// How a futex sleep ended.
#[derive(Debug)]
pub(crate) enum WaitEnd {
    Woken,
    TimedOut,
    Ended { why: Ended, retry: RetryLook },
}
/// Converts a plain (non-rearmable) futex wait result into [`WaitEnd`].
/// Every non-woken end is mapped to `AfterQueue`, including a pre-queue alert: that is safe for
/// plain waits because a signal's alert remains set and is handled on the next try (unlike a
/// wall-clock alert, which `rearm` consumes and clears).
pub(crate) fn finish_plain(res: Result<(), Ended>, prev_look: RetryLook) -> WaitEnd {
    finish_rearm(res.map_err(carrick_sync::RearmEnd::AfterQueue), prev_look)
}
fn finish_rearm(res: Result<(), carrick_sync::RearmEnd>, prev_look: RetryLook) -> WaitEnd {
    match res {
        Ok(()) => WaitEnd::Woken,
        Err(
            carrick_sync::RearmEnd::BeforeQueue(Ended::TimedOut)
            | carrick_sync::RearmEnd::AfterQueue(Ended::TimedOut),
        ) => WaitEnd::TimedOut,
        Err(carrick_sync::RearmEnd::BeforeQueue(why)) => {
            // A before-queue alert (such as a wall-clock alert arriving between enrolling on
            // `WallWaiters` and entering the futex bucket) never queued this thread, so the
            // retry must re-read the futex word rather than assuming it is unchanged.
            let retry = if wrong!(WallAlertBeforeQueueSkipsLook)
                && prev_look == RetryLook::Read
                && matches!(why, Ended::Attention(_))
            {
                RetryLook::Skip
            } else {
                RetryLook::Read
            };
            WaitEnd::Ended { why, retry }
        }
        Err(carrick_sync::RearmEnd::AfterQueue(why)) => {
            let retry = if prev_look == RetryLook::Read && matches!(why, Ended::Attention(_)) {
                RetryLook::Skip
            } else {
                RetryLook::Read
            };
            WaitEnd::Ended { why, retry }
        }
    }
}

/// Why nobody slept.
#[derive(Debug)]
pub(crate) enum Awake {
    /// Another number is there, not the one that was expected.
    AnotherNumber,
    /// The CPU has refused it. Whether anything is wrong, only the space can say, and not under this lock.
    Refused,
}
impl From<Refused> for Awake {
    fn from(_: Refused) -> Awake {
        Awake::Refused
    }
}
/// What a move does.
pub(crate) struct Moves<K> {
    pub(crate) from: K,
    pub(crate) to: K,
    /// So many are woken first.
    ///
    /// Bare: a count of sleepers.
    pub(crate) wakes: u32,
    /// And then so many go.
    ///
    /// Bare: a count of sleepers.
    pub(crate) moves: u32,
}
/// What `FUTEX_WAKE_OP` wakes.
pub(crate) struct WakeTwo<K> {
    pub(crate) first: K,
    pub(crate) second: K,
    /// Bare: a count of sleepers.
    pub(crate) wakes_first: u32,
    /// Bare: a count of sleepers.
    pub(crate) wakes_second: u32,
}
