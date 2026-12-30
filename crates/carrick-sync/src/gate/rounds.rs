//! A gate where everybody who waits only looks. A change there may let all of them go, however many they are, and it looks at a few in each
//! hold.
//!
//! **The gate counts its changes, and each place says for which one somebody has looked at it last.** A place with an older number is *old*. All
//! that are old stand in front: whoever joins has looked, and whoever is looked at and can't go goes to the back. So a change makes everybody
//! old by counting one up, and nobody has to remember where a hold has stopped.
use super::*;
use crate::{ChangeL, Law};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Which change of a gate. None has the first number, so nobody is old at a gate that hasn't changed yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoundNr(u64);
/// What a gate has beside its lock, and what each place in its queue notes of that.
pub trait Beside: Sync + Default {
    /// Whether this counts the changes. Then the gate changes in [rounds](Gate::changes), and in no other way.
    const COUNTS_CHANGES: bool = false;
    /// `()` where nothing is counted. So a place takes no room for it there.
    type Seen: Copy + Default + PartialEq;
    /// What somebody notes who has just looked.
    fn now(&self) -> Self::Seen;
}
impl Beside for () {
    type Seen = ();
    fn now(&self) {}
}
/// Beside a gate's lock, in the [`Shared`](State::Shared) of a state that [`OnlyLooks`]. So no other gate pays for it.
///
/// It changes only under that lock. So no model has to try orders of it.
#[derive(Debug, Default)]
pub struct Rounds(AtomicU64);
impl Beside for Rounds {
    const COUNTS_CHANGES: bool = true;
    type Seen = RoundNr;
    fn now(&self) -> RoundNr {
        RoundNr(self.0.load(Relaxed))
    }
}
impl Counts for Rounds {
    fn next(&self) -> RoundNr {
        let next = RoundNr(self.now().0.wrapping_add(1));
        self.0.store(next.0, Relaxed);
        next
    }
}
/// The same for a gate that changes in other ways too. Whoever waits there may take something, and a hold that brings that asks everybody, as at
/// any gate. Only a change that nobody takes goes in rounds: [`Gate::begins_a_round`].
#[derive(Debug, Default)]
pub struct AlsoInRounds(Rounds);
impl Beside for AlsoInRounds {
    type Seen = RoundNr;
    fn now(&self) -> RoundNr {
        self.0.now()
    }
}
impl Counts for AlsoInRounds {
    fn next(&self) -> RoundNr {
        self.0.next()
    }
}
/// It has a number for each round.
pub trait Counts: Beside<Seen = RoundNr> {
    fn next(&self) -> RoundNr;
}
/// Some changes of this go over those who wait in several holds. In each of them [`ready`](State::ready) says whether somebody can go, from what is
/// there by then. So a newer round has all that an older one had to say.
pub trait InRounds: State<Shared: Counts> {
    /// So many places one hold looks at. A model has 1, so that something can come between any two.
    ///
    /// Bare: a count.
    const A_PORTION: usize = A_PORTION;
}
/// Nobody who waits for this takes anything: [`take`](State::take) leaves it as it was. So whoever goes changes nothing for the others, and
/// nobody has to be the first.
///
/// It changes only in [`Gate::changes`], and whoever only wants to see it calls [`Gate::reads`].
pub trait OnlyLooks: InRounds + State<Shared = Rounds> + Copy + PartialEq {}

/// Whoever has changed a gate goes on with this until nobody there is old: [`Gate::goes_on`]. If somebody else changes the gate meanwhile, that
/// one goes over all of them, and this one is over.
#[must_use = "nobody else looks at those who are left"]
#[derive(Debug, Default)]
pub struct Round(Option<RoundNr>);
/// It has no rule of its own.
impl Law for Round {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Round {
    /// There is nobody left for it to look at.
    pub fn is_over(&self) -> bool {
        self.0.is_none()
    }
}
/// Is there anybody at whom nobody has looked since the last change?
#[must_use = "nobody else looks at those who are left"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Left {
    Nobody,
    Some,
}
impl From<Round> for Left {
    fn from(round: Round) -> Left {
        match round.0 {
            None => Left::Nobody,
            Some(_) => Left::Some,
        }
    }
}
/// So many places one hold looks at, but for a model.
pub const A_PORTION: usize = 64;

impl<T: State, L: Spin, P: Platform> Waiting<T, L, P> {
    /// `place` has just joined.
    ///
    /// # Safety
    /// It's in this queue.
    pub(super) unsafe fn has_looked(&self, shared: &T::Shared, place: &Place<T, L, P>) {
        if !wrong!(WhoeverComesIsOld) {
            // SAFETY: the caller's.
            unsafe { place.inner(|i| i.seen = shared.now()) }
        }
    }
    /// Somebody has joined who can go already. An object does that: it isn't asked before.
    ///
    /// # Safety
    /// `place` is in this queue. The caller uses it no more if an object waits there.
    pub(crate) unsafe fn goes_as_it_comes(
        &mut self,
        shared: &T::Shared,
        at: &mut At<'_, L>,
        place: ptr::NonNull<Place<T, L, P>>,
    ) {
        if !T::Shared::COUNTS_CHANGES {
            return self.settle(shared, at);
        }
        // SAFETY: the caller's.
        unsafe { self.goes(shared, at, place) };
    }
    /// Is `place` one of those at whom nobody has looked since the last change? Whoever made that is on the way.
    pub(super) fn is_old(&self, shared: &T::Shared, place: &Place<T, L, P>) -> bool {
        // SAFETY: whoever has `self` holds the lock, and it's in our queue.
        unsafe { place.inner(|i| i.seen) != shared.now() }
    }
}
impl<T: InRounds, L: Spin, P: Platform> Waiting<T, L, P> {
    /// Looks at the next few that are old.
    fn looks_at_a_few(&mut self, shared: &T::Shared, at: &mut At<'_, L>, nr: RoundNr) -> Round {
        let few = if wrong!(APortionIsAll) {
            usize::MAX
        } else {
            T::A_PORTION
        };
        self.looks_at(shared, at, nr, few).0
    }
    /// Looks at so many that are old at most, and says at how many it has.
    fn looks_at(
        &mut self,
        shared: &T::Shared,
        at: &mut At<'_, L>,
        nr: RoundNr,
        few: usize,
    ) -> (Round, usize) {
        for looked_at in 0..few {
            let Some(first) = self.queue.first().filter(|it| self.is_old(shared, it)) else {
                return (Round(None), looked_at);
            };
            P::looks_at_one();
            // SAFETY: we hold the lock, and it is in our queue.
            let (who, want) = unsafe { first.waiter() };
            if self.state.ready(shared, &want) {
                // SAFETY: it is in our queue. If it's an object's, nobody uses `first` after this.
                unsafe { self.goes(shared, at, first.into()) };
                continue;
            }
            // SAFETY: as above.
            unsafe { first.inner(|i| i.seen = nr) }
            if wrong!(WhoeverIsLookedAtStaysInFront) {
                continue;
            }
            // SAFETY: it is in our queue, and stays there.
            unsafe { self.queue.moves_to_the_back(first) }
            if matches!(who, Who::Object(_)) {
                self.queue.knows(first)
            }
        }
        let is_left = self.queue.first().is_some_and(|it| self.is_old(shared, it));
        (Round(is_left.then_some(nr)), few)
    }
}
impl<T: OnlyLooks, L: Spin, P: Platform> Gate<T, L, P> {
    /// What is there. It looks at nobody who waits.
    pub fn reads<H: Level>(&self, at: &mut At<'_, H>) -> T {
        self.hold_raw(at, |w, _| w.state)
    }
    /// Changes the state, and looks at the first few who wait. If `f` leaves what was there, that's no change, and nobody is looked at.
    pub fn changes<H: Level>(&self, at: &mut At<'_, H>, f: impl FnOnce(&mut T)) -> Round {
        const {
            check(
                !T::FIFO && !T::SORTED && !T::KNOWS_ITS_LINE && !T::EXTERNAL_RELEASE,
                "whoever only looks stands in no order",
            )
        };
        self.hold_raw(at, |w, at| match self.is_new(w, f) {
            Some(nr) => w.looks_at_a_few(&self.shared, at, nr),
            None => Round(None),
        })
    }
    /// Changes the state, and says for which change everybody is looked at now. `None` if there is none, or nobody waits.
    fn is_new(&self, w: &mut Waiting<T, L, P>, f: impl FnOnce(&mut T)) -> Option<RoundNr> {
        let before = w.state;
        f(&mut w.state);
        let is_new = before != w.state || wrong!(TheSameIsNews);
        if !is_new || w.queue.is_empty() {
            return None;
        }
        let rounds = &self.shared;
        let was_left = w.queue.first().is_some_and(|it| w.is_old(rounds, it));
        Some(if was_left && wrong!(ANewChangeIsTheOldRound) {
            rounds.now()
        } else {
            rounds.next()
        })
    }
    /// The same for whoever may not pause, and so can't [go on](Self::goes_on). Whoever is left is somebody else's: [`looks_on`](Self::looks_on).
    ///
    /// One drain may change many gates, because whoever goes may be an object that changes another one. **It looks at one portion in all,** whichever
    /// gates they wait at (`DrainList::may_look_at`). So what happens between two pauses doesn't grow with them.
    pub fn changes_at_a_drain<H: Level>(&self, at: &mut At<'_, H>, f: impl FnOnce(&mut T)) -> Left {
        self.hold_raw(at, |w, at| {
            let nobody_waits = w.queue.is_empty();
            let Some(nr) = self.is_new(w, f) else {
                // Whoever says so in another hold has nobody for it: the last one may have gone by then.
                return if nobody_waits && wrong!(AnEmptyQueueHasARest) {
                    Left::Some
                } else {
                    Left::Nobody
                };
            };
            // SAFETY: it only looks at a mark.
            let mut few = unsafe { P::drain_list(|list| list.may_look_at(T::A_PORTION)) };
            if wrong!(EachChangeInADrainLooks) {
                few = T::A_PORTION
            }
            if few < T::A_PORTION && wrong!(OnlyTheFirstChangeLooks) {
                few = 0
            }
            let (round, many) = w.looks_at(&self.shared, at, nr, few);
            // SAFETY: it only counts.
            unsafe { P::drain_list(|list| list.has_looked_at(many)) }
            if few < T::A_PORTION && wrong!(APartOfAPortionLeavesNobody) {
                return Left::Nobody;
            }
            round.into()
        })
    }
    /// The next few at whom nobody has looked since the last change, whoever made that.
    pub fn looks_on(&self, at: &mut At<'_, Drain>) -> Left {
        self.hold_raw(at, |w, at| {
            let now = self.shared.now();
            w.looks_at_a_few(&self.shared, at, now).into()
        })
    }
    /// Goes on until nobody is left whom this change has made old, with a pause before each hold. A kill changes nothing: whoever is killed
    /// goes on too, because nobody else does.
    pub fn goes_on<H: MayAllocate>(&self, at: &mut At<'_, H>, mut round: Round) {
        while !round.is_over() && !wrong!(TheRestIsForgotten) {
            if !wrong!(NobodyComesBetweenPortions) {
                P::pauses_in_a_wait(&mut at.lend::<ChangeL>())
            }
            round = self.a_portion(at, round)
        }
    }
}
impl<T: InRounds, L: Spin, P: Platform> Gate<T, L, P> {
    /// One more hold of `round`. For whoever can't [go on](Self::goes_on) here, because nobody may pause where they are.
    pub fn a_portion<H: Level>(&self, at: &mut At<'_, H>, round: Round) -> Round {
        let Some(nr) = round.0 else {
            return Round(None);
        };
        self.hold_raw(at, |w, at| {
            let now = self.shared.now();
            if now == nr {
                w.looks_at_a_few(&self.shared, at, nr)
            } else if wrong!(AnOldRoundGoesOn) {
                w.looks_at_a_few(&self.shared, at, now)
            } else {
                Round(None)
            }
        })
    }
}
impl<T: InRounds<Shared = AlsoInRounds>, L: Spin, P: Platform> Gate<T, L, P> {
    /// Changes the state so that somebody may go who takes nothing, however many wait. Everybody who waits now is old. It looks at nobody yet,
    /// because a hold like this may have much else to do. Whoever calls this goes on with [`a_portion`](Self::a_portion).
    pub fn begins_a_round<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T) -> R,
    ) -> (R, Round) {
        self.hold_raw(at, |w, _| {
            let r = f(&mut w.state);
            let anybody = !w.queue.is_empty();
            (r, Round(anybody.then(|| self.shared.next())))
        })
    }
}
