//! Those who sleep by a key until somebody wakes them, for as long as something holds that whoever sleeps can check, such as a number in a
//! program's memory. What a key is, and what is checked, only the caller knows. Each personality that needs this makes a table of its own, so
//! two of them never share a queue.
//!
//! **No wake is lost.** Whoever wakes has made its change before that. A sleeper looks for it in the same hold of the gate's lock that puts it
//! into the queue. So if it still finds the old state, the wake comes after this hold, and finds the sleeper.
//!
//! **A hold looks at a few.** Whoever wakes or moves sleepers walks along the queue, also past those with another key. One hold of the lock
//! looks at [`LOOKS_AT_ONCE`](Sys::LOOKS_AT_ONCE) of them at most, and the next one goes on where it has stopped. Whoever needs more than one
//! hold takes the gate's turn in the first one and keeps it until its walk is at its end, also if it is killed meanwhile. Whoever wants to walk
//! there too waits in line for the turn, before the sleepers, so nobody looks at those to let it go on. Who needs two turns takes them in the
//! order of the gates' addresses. New sleepers, times and kills never wait for a turn.
//!
//! **A walk is a moment.** It finds those who slept when it began, and nobody who comes later. So it ends, however fast others come.
//!
//! The scenarios in `model/by_key.rs` try it in every order.
use crate::ByTheWall;
use carrick_mem::Sys;
use carrick_sync::{
    Alerts, At, Begins, Both, Crowd, Current, Ended, Gate, MaySleep, MayWaitForever, Meets,
    ObjectL, Prompt, Side, State, ToFind, Until, Walked, WatchSet, Watched, Won,
};
use carrick_wire::{check, must, wrong};
use core::{
    convert::Infallible,
    fmt::Debug,
    hash::{Hash, Hasher},
    marker::PhantomData,
    pin::{Pin, pin},
    ptr,
};

/// What a sleeper and a wake say beside the key. The table always asks the wake's or the move's own whether it means the sleeper's.
/// `()` means everybody.
pub trait SleepMark: Copy + Debug + Send + 'static {
    /// It meets every other.
    const ALL: Self;
    /// Does a wake with `self` mean a sleeper with this one?
    fn meets(self, sleeper: Self) -> bool;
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
}
/// Who waits in a gate's queue: a sleeping thread, or a caller waiting for the gate's turn.
#[derive(Clone, Copy, Debug)]
enum Waiter<K, M> {
    Sleeps(Sleeps<K, M>),
    Turn,
}
/// What one gate holds. A wake leaves nothing here: whoever comes later sleeps.
struct Bucket<K, M> {
    /// Goes up when a walk begins. So the walk knows who has come after that.
    epoch: Epoch,
    /// Somebody walks here, and needs more than one hold.
    turn_held: bool,
    crowd: Crowd,
    sleeps: PhantomData<fn() -> (K, M)>,
}
impl<K, M> Bucket<K, M> {
    fn empty() -> Self {
        Bucket {
            epoch: Epoch::ZERO,
            turn_held: false,
            // SAFETY: only a new gate gets this, with the rest of its state, and nobody here takes it out of there.
            crowd: unsafe { Crowd::new() },
            sleeps: PhantomData,
        }
    }
    fn next_epoch(&mut self) -> Epoch {
        self.epoch = self.epoch.next();
        self.epoch
    }
}
impl<K: SleepKey, M: SleepMark> State for Bucket<K, M> {
    type Shared = ();
    type Want = Waiter<K, M>;
    type Got = ();
    const NAME: &'static str = "a sleep by a key";
    fn crowd(&self) -> Option<&Crowd> {
        Some(&self.crowd)
    }
    fn stands_before(want: &Waiter<K, M>) -> bool {
        matches!(want, Waiter::Turn)
    }
    fn ready(&self, _: &(), it: &Waiter<K, M>) -> bool {
        matches!(it, Waiter::Turn) && !self.turn_held
    }
    fn take(&mut self, _: &(), it: &Waiter<K, M>) {
        if let Waiter::Turn = it {
            self.turn_held = true
        }
    }
    fn is_over(&self) -> bool {
        self.turn_held
    }
}
impl<K: SleepKey, M: SleepMark> Prompt for Bucket<K, M> {}
/// A gate for all keys that come to it.
type Door<K, M, S> = Gate<Bucket<K, M>, ObjectL, S>;
/// One hold of two of them.
type Hold<'a, 'h, K, M, S> = Both<'a, 'h, Bucket<K, M>, ObjectL, S>;

/// A walk along one gate's sleepers.
struct Walk<K, M> {
    side: Side,
    whom: Whom<K, M>,
    /// Those who move sleep by this one from then on.
    to: K,
    /// Whoever came at this time or later isn't meant.
    cut: Epoch,
    /// So many when it began, and so many now.
    meant: ToFind,
    left: ToFind,
    stands: Stands,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stands {
    NotBegun,
    OnItsWay,
    AtItsEnd,
}
impl<K: SleepKey, M: SleepMark> Walk<K, M> {
    /// It means those who sleep now. So the caller holds the gate on that side.
    fn begins<S: Sys>(
        hold: &mut Hold<'_, '_, K, M, S>,
        side: Side,
        whom: Whom<K, M>,
        to: K,
        meant: ToFind,
    ) -> Self {
        Walk {
            side,
            whom,
            to,
            cut: Self::now(hold, side),
            meant,
            left: meant,
            stands: Stands::NotBegun,
        }
    }
    /// Whoever comes after this hold is later.
    fn now<S: Sys>(hold: &mut Hold<'_, '_, K, M, S>, side: Side) -> Epoch {
        let bucket = match (side, hold.states()) {
            (Side::Other, (_, Some(other))) => other,
            (_, (one, _)) => one,
        };
        bucket.next_epoch()
    }
    /// As far as this hold may look.
    fn goes_on<S: Sys>(&mut self, hold: &mut Hold<'_, '_, K, M, S>) -> Walked {
        let from = match self.stands {
            Stands::NotBegun => Begins::AtTheFront,
            Stands::OnItsWay => Begins::WhereItStopped,
            Stands::AtItsEnd => return Walked::ToItsEnd,
        };
        if self.stands == Stands::NotBegun && wrong!(TheSecondWalkBeginsLater) {
            self.cut = Self::now(hold, self.side)
        }
        let (whom, to, cut) = (self.whom, self.to, self.cut);
        let walked = hold.walk(self.side, from, &mut self.left, |there, it| {
            S::step();
            match it {
                // Nobody in the crowd wants that.
                Waiter::Turn => Meets::NotThis,
                Waiter::Sleeps(it) if it.born >= cut && !wrong!(AWalkFollowsWhoComesLater) => {
                    Meets::NobodyFromHere
                }
                Waiter::Sleeps(it) if it.key == whom.key && whom.mark.meets(it.mark) => {
                    Meets::This(Waiter::Sleeps(Sleeps {
                        key: to,
                        mark: if wrong!(AMovedOneLosesItsBits) {
                            M::ALL
                        } else {
                            it.mark
                        },
                        born: there.epoch,
                    }))
                }
                Waiter::Sleeps(_) => Meets::NotThis,
            }
        });
        self.stands = match walked {
            Walked::ToItsEnd => Stands::AtItsEnd,
            Walked::NotAll => Stands::OnItsWay,
        };
        walked
    }
}
/// One walk, or two, one after the other. Both begin in the same hold.
type Walks<K, M> = [Option<Walk<K, M>>; 2];
fn all_go_on<K: SleepKey, M: SleepMark, S: Sys>(
    walks: &mut Walks<K, M>,
    hold: &mut Hold<'_, '_, K, M, S>,
) -> Walked {
    let mut walks = walks.iter_mut().flatten();
    let all = walks.all(|walk| walk.goes_on(hold) == Walked::ToItsEnd);
    if all {
        Walked::ToItsEnd
    } else {
        Walked::NotAll
    }
}
/// Whoever holds both gates has both turns from now on if its walk isn't at its end, or else neither.
fn has_the_turns<K: SleepKey, M: SleepMark, S: Sys>(
    hold: &mut Hold<'_, '_, K, M, S>,
    walked: Walked,
) {
    let has = walked == Walked::NotAll;
    let (one, other) = hold.states();
    one.turn_held = has && !wrong!(AWalkKeepsNoTurn);
    if let Some(other) = other {
        other.turn_held = has && !wrong!(AMoveSkipsTheSecondTurn)
    }
}
/// `begin` runs in the first hold, once nobody else walks at either gate, and says whom to walk for. It may refuse, and then nobody walks.
/// All that it says is done when this returns, also if the thread is killed meanwhile.
fn walk<K: SleepKey, M: SleepMark, S: Sys, H: MaySleep, N>(
    [one, other]: [&'static Door<K, M, S>; 2],
    at: &mut At<'_, H>,
    me: &Current<'_, S>,
    begin: impl FnOnce(&mut Hold<'_, '_, K, M, S>) -> Result<Walks<K, M>, N>,
) -> Result<Walks<K, M>, N> {
    let mut begin = Some(begin);
    let mut has_the_turn = false;
    let (mut walks, mut walked) = loop {
        let first = one.hold_two(other, at, S::LOOKS_AT_ONCE, |hold| {
            let (a, b) = hold.states();
            let taken = a.turn_held || b.is_some_and(|b| b.turn_held);
            if taken && !has_the_turn && !wrong!(AWalkSkipsTheTurn) {
                return None;
            }
            let done = must(begin.take(), "a walk begins once")(hold).map(|mut walks| {
                let walked = all_go_on(&mut walks, hold);
                (walks, walked)
            });
            let walked = done
                .as_ref()
                .map_or(Walked::ToItsEnd, |(_, walked)| *walked);
            let keeps = done.is_err() && wrong!(ARefusedWalkKeepsItsTurns);
            if (has_the_turn || walked == Walked::NotAll) && !keeps {
                has_the_turns(hold, walked)
            }
            Some(done)
        });
        match first {
            Some(done) => break done?,
            None => take_two_turns(one, other, at, me),
        }
        has_the_turn = true
    };
    while walked == Walked::NotAll {
        if wrong!(AKilledWakerStopsBetweenPortions) && me.word().alive().is_err() {
            break;
        }
        walked = one.hold_two(other, at, S::LOOKS_AT_ONCE, |hold| {
            let walked = all_go_on(&mut walks, hold);
            if walked == Walked::ToItsEnd || wrong!(ATurnIsForTwoHolds) {
                has_the_turns(hold, Walked::ToItsEnd)
            }
            walked
        })
    }
    Ok(walks)
}
/// So many have been woken or moved.
fn found<K, M>(walks: &Walks<K, M>) -> HowMany {
    let each = walks.iter().flatten().map(|Walk { meant, left, .. }| {
        // Each by itself: both together may be more than fits.
        let wakes = meant.wakes.saturating_sub(left.wakes);
        wakes.saturating_add(meant.moves.saturating_sub(left.moves))
    });
    HowMany(each.fold(0, u32::saturating_add))
}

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
    gate.wait_prompt(at, me, Waiter::Turn)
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
/// How many gates a table has. Two keys rarely come to the same one, and it does no harm but for a longer look.
///
/// With 10,000 sleepers at a key each, 39 of them stand at a gate. That is fewer than [`LOOKS_AT_ONCE`](Sys::LOOKS_AT_ONCE), so whoever walks
/// there needs one hold and no turn (#5337).
pub const GATES: usize = 256;
/// Where some of those who sleep stand. Whoever makes a table keeps [`GATES`] of them for ever.
pub struct SleepGate<K: SleepKey, M: SleepMark, S: Sys>(Door<K, M, S>);
impl<K: SleepKey, M: SleepMark, S: Sys> SleepGate<K, M, S> {
    pub fn empty() -> Self {
        SleepGate(Gate::new(Bucket::empty()))
    }
}
/// All who sleep by a key of one kind, in every container of the machine.
pub struct Sleepers<K: SleepKey, M: SleepMark, S: Sys> {
    gates: &'static [SleepGate<K, M, S>],
    secret: Secret,
}
impl<K: SleepKey, M: SleepMark, S: Sys> Sleepers<K, M, S> {
    /// With [`GATES`] of them that nobody else has.
    pub fn new(secret: Secret, gates: &'static [SleepGate<K, M, S>]) -> Self {
        const {
            check(
                S::LOOKS_AT_ONCE > 0,
                "a walk that may look at nobody in one hold never ends",
            )
        };
        check(gates.len() == GATES, "a table has all of its gates");
        Sleepers { gates, secret }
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
        let gate = nr.and_then(|nr| self.gates.get(nr));
        &must(gate, "less than there are gates").0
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
    /// As [`Self::sleep`], but no longer than until a time on the wall clock. It asks `look` first, and only then whether that time has come.
    ///
    /// The thread stays in the queue of its key until all is over, also if somebody sets the clock. So it misses no wake and no move.
    ///
    /// # Errors
    /// What `look` says.
    pub fn sleep_by_the_wall<H: MayWaitForever, N>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        whom: Whom<K, M>,
        (by, accept): (&ByTheWall<S>, Alerts),
        look: impl FnOnce() -> Result<(), N>,
    ) -> Result<Result<(), Ended>, N> {
        let time = pin!(by.watch(me));
        let time = time.as_ref();
        let until = Until {
            deadline: None,
            accept,
        };
        let won = self
            .of(&whom.key)
            .wait_or_any(at, me, until, &OnlyOne(time), |bucket, _| {
                look()?;
                Ok(Waiter::Sleeps(Sleeps {
                    key: whom.key,
                    mark: whom.mark,
                    born: bucket.epoch,
                }))
            })?;
        Ok(won.and_then(|won| match won {
            Won::This(()) => Ok(()),
            Won::Another(_) => {
                me.has_come(must(
                    time.got(),
                    "a time that has come says which tick it was",
                ));
                Err(Ended::TimedOut)
            }
        }))
    }
    /// Wakes at most so many of those who sleep like this, and says how many.
    pub fn wake<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        whom: Whom<K, M>,
        HowMany(most): HowMany,
    ) -> HowMany {
        let door = self.of(&whom.key);
        let wakes = |wakes| {
            let wakes = ToFind { wakes, moves: 0 };
            move |hold: &mut Hold<'_, '_, K, M, S>| {
                let walk = Walk::begins(hold, Side::One, whom, whom.key, wakes);
                Ok::<_, Infallible>([Some(walk), None])
            }
        };
        if wrong!(AWakeGoesOneByOne) {
            let one = |_: &u32| {
                let Ok(walks) = walk([door; 2], at, me, wakes(1));
                found(&walks) == HowMany::ONE
            };
            let woken = (0..most).take_while(one).count();
            return HowMany(must(woken.try_into().ok(), "no more than it should"));
        }
        let most = if wrong!(WakesOneTooMany) {
            most.saturating_add(1)
        } else {
            most
        };
        let Ok(walks) = walk([door; 2], at, me, wakes(most));
        found(&walks)
    }
    /// Wakes some, and moves others to another key without waking them, as if nobody came between the two. Says how many it was, all together.
    ///
    /// `look` runs once in the first hold.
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
        let mut look = Some(look);
        if wrong!(ComparesOutsideTheLock)
            && let Some(look) = look.take()
        {
            look()?
        }
        let whom = Whom {
            key: how.from,
            mark: M::ALL,
        };
        let (HowMany(before), HowMany(wakes)) = if wrong!(AMoveIsTwoWalks) {
            (self.wake(at, me, whom, how.wakes), HowMany(0))
        } else {
            (HowMany(0), how.wakes)
        };
        let find = ToFind {
            wakes,
            moves: how.moves.0,
        };
        let walks = walk([self.of(&how.from), self.of(&how.to)], at, me, |hold| {
            if let Some(look) = look {
                look()?
            }
            let walk = Walk::begins(hold, Side::One, whom, how.to, find);
            Ok([Some(walk), None])
        })?;
        let HowMany(found) = found(&walks);
        Ok(HowMany(found.saturating_add(before)))
    }
    /// Runs `change`, and wakes by the first key and then by the second, as if nobody came between the three. `change` says whether the second
    /// key is meant too. Says how many were woken, all together.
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
        let at_key = |key| Whom { key, mark: M::ALL };
        if wrong!(AWakeAtTwoUsesTwoHolds) {
            let wakes_too = change()?;
            let HowMany(one) = self.wake(at, me, at_key(how.first), how.wakes_first);
            let HowMany(two) = if wakes_too {
                self.wake(at, me, at_key(how.second), how.wakes_second)
            } else {
                HowMany(0)
            };
            return Ok(HowMany(one.saturating_add(two)));
        }
        let gates = [self.of(&how.first), self.of(&how.second)];
        let walks = walk(gates, at, me, |hold| {
            let wakes_too = change()?;
            let mut wakes = |side, key, HowMany(wakes)| {
                Walk::begins(hold, side, at_key(key), key, ToFind { wakes, moves: 0 })
            };
            let first = wakes(Side::One, how.first, how.wakes_first);
            let second = wakes_too.then(|| wakes(Side::Other, how.second, how.wakes_second));
            Ok([Some(first), second])
        })?;
        Ok(found(&walks))
    }
}

/// A set of one.
struct OnlyOne<'w, S: Sys>(Pin<&'w dyn Watched<S>>);
impl<S: Sys> WatchSet<S> for OnlyOne<'_, S> {
    fn nth(&self, n: usize) -> Option<Pin<&dyn Watched<S>>> {
        (n == 0).then_some(self.0)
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
