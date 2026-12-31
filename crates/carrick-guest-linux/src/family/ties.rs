//! What ties a group to its session, and what happens once nothing does: setpgid(2), signal(7). `SLICE5.md`, 5.5, "Orphaned groups".
//!
//! A member ties its group if its parent is in the same session and in another group. Without any the group is orphaned. No shell can make anybody there
//! go on, so SIGTSTP, SIGTTIN and SIGTTOU stop nobody. And if a process ends, and the last tie goes with it, all of the group get SIGHUP and then SIGCONT
//! if somebody there has to stand. A tie that goes in another way, by a `setpgid` or a `setsid`, tells nobody *(record: `orphaned_group`, `orphaned_ties`)*.
//!
//! **Nobody keeps the ties.** Whoever needs to know [`Look`]s at the members, so many in each hold of the family's lock. A tie that it finds counts only in
//! that hold. That there is none is known only after the last one, and only if no member can have got one meanwhile: [`Moves`].
//!
//! **Whoever is just leaving ties nobody any more,** and may have left some of its children to an heir who does. So whoever goes to another group, and a stop, help it to its end first. Then the
//! two can't miss each other: either the process has a tie and counts as one that may stand, in the hold in which its halt begins, and whoever ends later finds
//! it there. Or the end came first, and the signal does nothing.
use super::*;

/// So often has somebody got a tie, or may have. It never goes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Moves(u64);
impl Moves {
    pub(super) const NONE: Moves = Moves(0);
    pub(super) fn one_more(&mut self) {
        self.0 = must(self.0.checked_add(1), "nobody moves 2^64 times")
    }
}
/// Whether a process has begun to stand, and nobody has seen since then that it goes on. That may be old news, and then a look at its group is for
/// nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stood {
    No,
    Perhaps,
}
/// What a hold has found out about a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tie {
    /// Somebody ties it now.
    Is,
    /// Nobody does.
    IsNot,
    /// Not everybody has been looked at.
    MayBe,
}
/// Somebody is looking for a tie.
#[derive(Clone, Copy)]
pub(super) struct Look {
    group: Belongs,
    /// If somebody has moved since then, it begins again.
    since: Moves,
    /// These are still ahead: from the one to the other. It begins with whoever has made the group, because its members nearly always come
    /// close behind.
    ahead: Option<(Pid, Pid)>,
    /// And then those before that one.
    then: Option<(Pid, Pid)>,
    /// Whether somebody has to stand, of those that have been looked at.
    stands: Stood,
    /// An earlier hold has found a tie.
    #[cfg(carrick_planted)]
    has_found_one: bool,
}
impl Look {
    fn new(group: Belongs, since: Moves) -> Look {
        let highest = must(Pid::new(HIGHEST), IS_A_NUMBER);
        let maker = group.group.maker();
        let before = maker.get().checked_sub(1).and_then(Pid::new);
        Look {
            group,
            since,
            ahead: Some((maker, highest)),
            then: before
                .filter(|_| !wrong!(OnlyWhoComesAfterTheMakerIsAsked))
                .map(|before| (Pid::FIRST, before)),
            stands: Stood::No,
            #[cfg(carrick_planted)]
            has_found_one: false,
        }
    }
}
/// What is still to do for a group whose tie has just gone with whoever leaves.
#[derive(Clone, Copy)]
pub(super) enum Unties {
    /// Is there another one? And does anybody have to stand?
    Looks(Look),
    /// Neither. So each of them gets the two signals, and this one is next.
    Tells {
        group: Group,
        next: Pid,
        signal: LetsGo,
    },
}
/// First the one, and then the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LetsGo {
    HangsUp,
    GoesOn,
}
/// What a thread does in one hold that has a signal for its process to stop.
pub(super) enum Stops {
    /// All that is left is to tell each thread.
    Begins(signal::Walk),
    /// Somebody has taken the signal back, or it does nothing here.
    Nothing,
    /// Whoever is just leaving has to leave first.
    HelpsFirst,
    /// There are more members to look at.
    LooksOn,
}
/// So many members are looked at in one hold.
const LOOKS: usize = fewer_in_the_model!(64);

impl<S: Sys> Known<S> {
    /// Whether this member ties its group, if whoever `leaves` counts no more. One that has ended ties nobody, also before somebody has waited for it.
    fn ties(&self, who: Pid, leaves: Option<Pid>) -> bool {
        let Some(number) = self.people.get(&who) else {
            return false;
        };
        let (parent, its) = match &number.person {
            Person::Lives {
                parent, belongs, ..
            } => (*parent, *belongs),
            Person::Left {
                parent, belongs, ..
            } if wrong!(TheDeadTieTheirGroup) => (*parent, *belongs),
            Person::Comes | Person::Thread { .. } | Person::Left { .. } | Person::OnlyAName(_) => {
                return false;
            }
        };
        let left = |who| Some(who) == leaves && !wrong!(WhoeverLeavesStillTies);
        let parent = parent.filter(|parent| !left(*parent) && !left(who));
        let parents = parent.and_then(|parent| self.belongs(parent));
        parents.is_some_and(|parents| parents.session == its.session && parents.group != its.group)
    }
    /// One hold of a look for a tie. `leaves` is whoever is just leaving, if that is who looks.
    fn looks_for_a_tie(
        &mut self,
        at: &mut At<'_, FamilyL>,
        look: &mut Look,
        leaves: Option<Pid>,
    ) -> Tie {
        if look.since != self.moves && !wrong!(ALookMissesAMove) {
            *look = Look::new(look.group, self.moves)
        }
        for _ in 0..LOOKS {
            let next = look.ahead.and_then(|(first, last)| {
                let (pid, _) = self.between(first, last).next()?;
                Some((pid, last))
            });
            let Some((pid, last)) = next else {
                look.ahead = look.then.take();
                if look.ahead.is_none() {
                    return Tie::IsNot;
                }
                continue;
            };
            look.ahead = pid.after().map(|next| (next, last));
            let is_in = self
                .belongs(pid)
                .is_some_and(|its| its.group == look.group.group);
            if !is_in {
                continue;
            }
            if self.ties(pid, leaves) {
                return Tie::Is;
            }
            if self.has_to_stand(at, pid) {
                look.stands = Stood::Perhaps
            }
        }
        Tie::MayBe
    }
    /// Whether it does just now. If not, nobody has to ask again before it begins the next time. Whoever was killed goes out, and stands no more.
    fn has_to_stand(&mut self, at: &mut At<'_, FamilyL>, who: Pid) -> bool {
        let member = self.living(who);
        let stands = member.is_some_and(|member| member.signals.has_to_stand_still(at));
        if stands && (self.still_goes_on(at, who).is_some() || wrong!(TheKilledStandOn)) {
            return true;
        }
        self.stands_perhaps(who, Stood::No);
        false
    }
    /// It begins to stand now, or it doesn't any more. So its group knows how many may.
    pub(super) fn stands_perhaps(&mut self, who: Pid, now: Stood) {
        let person = self.people.get_mut(&who).map(|number| &mut number.person);
        let Some(Person::Lives { stood, belongs, .. }) = person else {
            return;
        };
        let (before, group) = (mem::replace(stood, now), belongs.group);
        self.counts_in(group, before, now)
    }
    /// One of this group, or somebody who comes or goes.
    pub(super) fn counts_in(&mut self, group: Group, before: Stood, now: Stood) {
        const KEPT: &str = "a group that somebody is in has lost its number";
        if before == now {
            return;
        }
        let number = must(self.people.get_mut(&group.maker()), KEPT);
        let stood = match now {
            Stood::Perhaps => number.stood.checked_add(1),
            Stood::No => number.stood.checked_sub(1),
        };
        number.stood = must(stood, "fewer stand in a group than have begun to")
    }
    /// Whether somebody there may have to stand. Nearly always nobody does, and then an end looks no further.
    fn may_stand(&self, group: Group) -> bool {
        let number = self.people.get(&group.maker());
        number.is_some_and(|number| number.stood > 0)
    }
    /// What a member that lives has [begun](Self::stands_perhaps) to do.
    pub(super) fn stood(&self, who: Pid) -> Stood {
        match self.people.get(&who).map(|number| &number.person) {
            Some(Person::Lives { stood, .. }) => *stood,
            _ => Stood::No,
        }
    }
    /// `who` ends, and this child of its has just got another parent. That one may tie the child's group. Or nobody does any more.
    pub(super) fn has_another_parent(
        &mut self,
        at: &mut At<'_, FamilyL>,
        who: &Member<S>,
        child: Pid,
    ) -> Option<Unties> {
        if self.ties(child, None) {
            self.moves.one_more()
        }
        self.unties_a_childs(at, who, child)
    }
    /// `who` ends, and has just left this child to somebody else. If the child's group has lost its tie with that, somebody has to look at it.
    ///
    /// All of its children in that group have to be with their heir by then, or they would count as untied too early. So it's the last one that says so.
    fn unties_a_childs(
        &self,
        at: &mut At<'_, FamilyL>,
        who: &Member<S>,
        child: Pid,
    ) -> Option<Unties> {
        let mine = self.belongs(who.pid)?;
        self.living(child)?;
        let its = self.belongs(child)?;
        let was_tied = its.session == mine.session && its.group != mine.group;
        if !was_tied || !self.may_stand(its.group) || wrong!(AnEndUntiesNoChild) {
            return None;
        }
        let has_more =
            |all: &mut Children<S>, _: &mut At<'_, _>| all.has_a_living_one_in(its.group);
        if who.children.with(at, has_more) {
            return None;
        }
        Some(Unties::Looks(Look::new(its, self.moves)))
    }
    /// The same for the group of `who` itself, which it may have tied to its parent's session. That is so without any child too *(record:
    /// `stop_short-tie`)*.
    pub(super) fn unties_its_own(&self, who: Pid) -> Option<Unties> {
        let its = self.belongs(who)?;
        let looks = self.may_stand(its.group) && self.ties(who, None);
        (looks && !wrong!(AnEndUntiesOnlyChildren))
            .then(|| Unties::Looks(Look::new(its, self.moves)))
    }
    /// One hold of that, for whoever `leaves`. What comes back is still to do.
    // In a function of its own, or each end would have room for this on its stack.
    #[inline(never)]
    pub(super) fn unties(
        &mut self,
        at: &mut At<'_, FamilyL>,
        what: Unties,
        leaves: Pid,
        does: (&mut signal::Budget<S>, &mut Heard<S>),
    ) -> Option<Unties> {
        match what {
            Unties::Looks(mut look) => match self.looks_for_a_tie(at, &mut look, Some(leaves)) {
                Tie::MayBe => Some(Unties::Looks(look)),
                Tie::Is => None,
                Tie::IsNot if look.stands == Stood::No && !wrong!(EachOrphanedGroupHears) => None,
                Tie::IsNot => Some(Unties::Tells {
                    group: look.group.group,
                    next: Pid::FIRST,
                    signal: LetsGo::HangsUp,
                }),
            },
            Unties::Tells {
                group,
                next,
                signal,
            } => self.lets_go_on(at, group, (next, signal), leaves, does),
        }
    }
    /// SIGHUP and then SIGCONT, for one member after the other. The hold ends with the first whose signal isn't finished.
    fn lets_go_on(
        &self,
        at: &mut At<'_, FamilyL>,
        group: Group,
        from: (Pid, LetsGo),
        leaves: Pid,
        (budget, heard): (&mut signal::Budget<S>, &mut Heard<S>),
    ) -> Option<Unties> {
        let highest = must(Pid::new(HIGHEST), IS_A_NUMBER);
        let mut next = Some(from);
        while let Some((first, signal)) = next {
            let rest = Unties::Tells {
                group,
                next: first,
                signal,
            };
            if budget.is_empty() || !heard.is_nothing() {
                return Some(rest);
            }
            let (pid, person) = self.between(first, highest).next()?;
            // Between its two signals nobody goes: processes leave one after the other, and one is just leaving.
            check(
                pid == first || signal == LetsGo::HangsUp,
                "somebody has gone who had only SIGHUP",
            );
            let behind = pid.after().map(|pid| (pid, LetsGo::HangsUp));
            let is_in = person.belongs().is_some_and(|its| its.group == group) && pid != leaves;
            let Person::Lives {
                member, process, ..
            } = person
            else {
                budget.spends_one();
                next = behind;
                continue;
            };
            if !is_in {
                budget.spends_one();
                next = behind;
                continue;
            }
            let (which, then) = match signal {
                LetsGo::HangsUp => (Signal::SIGHUP, Some((pid, LetsGo::GoesOn))),
                LetsGo::GoesOn => (Signal::SIGCONT, behind),
            };
            #[cfg(carrick_planted)]
            let which = match which {
                Signal::SIGHUP if wrong!(ItGoesOnBeforeItHangsUp) => Signal::SIGCONT,
                Signal::SIGCONT if wrong!(ItGoesOnBeforeItHangsUp) => Signal::SIGHUP,
                which => which,
            };
            next = then;
            if signal == LetsGo::GoesOn && wrong!(AnOrphanedGroupStandsOn) {
                continue;
            }
            let message = Message {
                signal: which,
                to: signal::To::Many,
                from: Sender::TheKernel.into(),
            };
            let sent = member.is_told(at, process.as_ref(), message, signal::Needs::NoRoom, budget);
            self.has_heard(at, member, sent, (&mut *budget, &mut *heard))
        }
        None
    }
}
impl<S: Sys> Member<S> {
    /// The next signal stops the process, and this thread takes it. In the end each thread has been told, however many holds that takes.
    ///
    /// SIGSTOP always does. The other three do nothing if the group is orphaned.
    pub(super) fn begins_to_stop(&self, at: &mut At<'_, Top>, nth: Nth) {
        let mut look = None;
        let walk = loop {
            let now = |known: &mut Known<S>, at: &mut At<'_, _>| {
                self.stops_in_this_hold(known, at, nth, &mut look)
            };
            match (self.family.known).with(at, now) {
                Stops::Begins(walk) => break walk,
                Stops::Nothing => return,
                Stops::HelpsFirst => self.helps_whoever_leaves(at),
                Stops::LooksOn => signal::others_go_first::<S>(at),
            }
        };
        if !wrong!(OnlyTheFirstOnesHaveToStand) {
            self.signals.tells_all_to_stand(at, walk)
        }
    }
    pub(super) fn stops_in_this_hold(
        &self,
        known: &mut Known<S>,
        at: &mut At<'_, FamilyL>,
        nth: Nth,
        look: &mut Option<Look>,
    ) -> Stops {
        let Some(signal) = self.signals.next_stop(at, nth) else {
            return Stops::Nothing;
        };
        if signal != Signal::SIGSTOP && !wrong!(AnOrphanedGroupStops) {
            if known.leaving.is_some() && !wrong!(AStopOvertakesAnEnd) {
                return Stops::HelpsFirst;
            }
            let its = must(known.belongs(self.pid), ASKS);
            let begins = || Look::new(its, known.moves);
            let look = look.get_or_insert_with(begins);
            if look.group != its {
                *look = begins()
            }
            #[cfg(carrick_planted)]
            if wrong!(AnOldTieCounts) && !look.has_found_one {
                look.has_found_one = known.looks_for_a_tie(at, look, None) == Tie::Is;
                if look.has_found_one {
                    return Stops::LooksOn;
                }
            }
            let tie = known.looks_for_a_tie(at, look, None);
            #[cfg(carrick_planted)]
            let tie = if look.has_found_one { Tie::Is } else { tie };
            match tie {
                Tie::Is => {}
                Tie::MayBe => return Stops::LooksOn,
                Tie::IsNot => {
                    self.signals.loses_a_stop(at, nth);
                    return Stops::Nothing;
                }
            }
        }
        if !wrong!(NobodyCountsWhoStands) {
            known.stands_perhaps(self.pid, Stood::Perhaps)
        }
        let budget = &mut signal::Budget::of_one_hold();
        Stops::Begins(self.signals.begins_to_stop(at, nth, budget))
    }
}
