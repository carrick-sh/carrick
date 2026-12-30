//! A process that has to stand still, and how its parent hears of it: signal(7), wait(2). `SLICE5.md`, 5.5.
//!
//! The halt itself is in `signal/state.rs`, with the signals that begin and end it. What is here is the hold of the family's lock around that. A
//! thread counts itself in it, or a SIGCONT ends the halt, and the parent hears the [`OfAHalt`] in the same hold. So nobody can come between.
//!
//! **If the parent is just leaving,** its children go to their heir in several holds, and the heir sees them only after the last one. The news is kept
//! with the child, wherever that stands by then, and goes along with it. If it's the heir who hears of it, a wait of its helps the other one to leave
//! first, as after an orphan's end ([`Known::knows_of_half_an_end`]). And whoever sleeps in a wait looks when the orphans come.
use super::*;
use carrick_kernel::Cx;

/// What a thread finds when it looks at its process's signals.
pub(crate) enum Look<T> {
    /// It goes on with this.
    Got(T),
    /// The next signal stops the process, and still waits.
    Stops,
    /// The process has to stand, and this thread hasn't counted itself yet.
    HasToStand,
    /// It has.
    Stands,
}
/// Whether a thread has stood before it could go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HasStood {
    No,
    Yes,
}
/// What is left to do of the signals that a process has got in one hold, and what its parent has got because of them.
#[must_use = "until it's finished, somebody may not have heard of a signal"]
pub(super) struct Heard<S: Sys> {
    itself: Option<Told<S>>,
    its_parent: Option<ToldOfAChild<S>>,
}
/// Who was told what a child did, or that orphans have come, and what is still to do for that: who sleeps in a wait there and hasn't been looked at,
/// and who hasn't heard of the signal.
pub(super) struct ToldOfAChild<S: Sys> {
    parent: Ref<Member<S>>,
    sleepers: Round,
    rest: Option<signal::RestOfSigchld<S>>,
}
impl<S: Sys> ToldOfAChild<S> {
    /// `None` if nothing is left to do.
    pub(super) fn new(
        parent: &Ref<Member<S>>,
        sleepers: Round,
        rest: Option<signal::Rest<S>>,
    ) -> Option<Self> {
        (!sleepers.is_over() || rest.is_some()).then(|| ToldOfAChild {
            parent: parent.clone(),
            sleepers,
            rest: rest.map(signal::Rest::of_sigchld),
        })
    }
    /// `between` comes before each hold.
    pub(super) fn finishes<H: Level>(
        told: Option<Self>,
        at: &mut At<'_, H>,
        between: fn(&mut At<'_, H>),
    ) {
        let Some(told) = told else { return };
        let ToldOfAChild {
            parent,
            mut sleepers,
            rest,
        } = told;
        // Whoever sleeps there looks for itself, however late it's woken.
        while !sleepers.is_over() {
            between(at);
            sleepers = parent.children.a_portion(at, sleepers);
            if wrong!(TheOtherSleepersArentWoken) {
                break;
            }
        }
        if let Some(rest) = rest {
            rest.finishes(at, &parent.signals, between)
        }
    }
}
impl<S: Sys> Heard<S> {
    pub(super) const NOTHING: Self = Heard {
        itself: None,
        its_parent: None,
    };
    pub(super) fn is_nothing(&self) -> bool {
        self.itself.is_none() && self.its_parent.is_none()
    }
    /// `between` comes before each hold. What the sender still has in `budget` is for the signal itself: SIGCONT waits only once each thread has
    /// been asked, and then it needs its place.
    pub(super) fn finishes<H: Level>(
        self,
        at: &mut At<'_, H>,
        budget: &mut signal::Budget<S>,
        between: fn(&mut At<'_, H>),
    ) {
        ToldOfAChild::finishes(self.its_parent, at, between);
        let Some((member, mut rest)) = self.itself else {
            return;
        };
        // At its parent's end it may have asked for SIGCONT too. Whoever sends that needs the family's lock, because its new parent has to hear of it.
        while rest.has_to_send() {
            between(at);
            let told = (member.family.known).with(at, |known, at| {
                let mut budget = signal::Budget::of_one_hold();
                let news = rest.sends(at, &member.signals, &mut budget)?;
                if wrong!(ALaterHoldTellsNoParent) {
                    return None;
                }
                known.tells_of_a_halt(at, member.pid, news, &mut budget)
            });
            ToldOfAChild::finishes(told, at, between)
        }
        if wrong!(AWalkForgetsWhatWasSaid) {
            return rest.finishes(
                at,
                &member.signals,
                &mut signal::Budget::of_one_hold(),
                between,
            );
        }
        rest.finishes(at, &member.signals, budget, between)
    }
}
impl<S: Sys> Known<S> {
    /// This one has got a signal. If it goes on after a halt, its parent hears of that now. What is left of both goes into `heard`, because that is
    /// too big to pass on from one stack frame to the next.
    pub(super) fn has_heard(
        &self,
        at: &mut At<'_, FamilyL>,
        who: &Ref<Member<S>>,
        (rest, news): (Option<signal::Rest<S>>, Option<OfAHalt>),
        (budget, heard): (&mut signal::Budget<S>, &mut Heard<S>),
    ) {
        heard.itself = rest.map(|rest| (who.clone(), rest));
        heard.its_parent = news.and_then(|news| self.tells_of_a_halt(at, who.pid, news, budget))
    }
    /// The parent of `who` hears of its halt: a wait finds it, and SIGCHLD comes, whatever signal the child sends at its end *(record:
    /// `stop_news`)*. What comes back is what is left of that signal.
    ///
    /// The entry gets the news in any case, because a wait asks before it tells of it. SIGCHLD only comes if the process still goes on.
    ///
    /// **Nobody who sleeps is woken in this hold,** because it may have much to do already: all threads of the child have their queues looked through. It
    /// goes over them afterwards, a few in each hold ([`ToldOfAChild::finishes`]). Each of them is looked at as a new wait looks, so it finds the news of
    /// every child, and a newer round has all that an older one had to say.
    fn tells_of_a_halt(
        &self,
        at: &mut At<'_, FamilyL>,
        who: Pid,
        news: OfAHalt,
        budget: &mut signal::Budget<S>,
    ) -> Option<ToldOfAChild<S>> {
        let news = HaltNews::of(news);
        if wrong!(NobodyHearsOfAStop) {
            return None;
        }
        if wrong!(TheHeirCantSeeItYet) && self.leaving.is_some() {
            return None;
        }
        let parent = self.stands_with(who)?;
        let goes_on = self.still_goes_on(at, who);
        let goes_on = goes_on.or_else(|| wrong!(ADeadProcessHasStopped).then(GoesOn::by_mistake));
        let sent = goes_on.map(|goes_on| news.sigchld(who, &goes_on));
        let sent = sent.map(|sent| FromAChild::default().and_sigchld(sent));
        let sent = sent.unwrap_or_default();
        let process = self.process(parent.pid);
        let hears = |at: &mut At<'_, _>, _| {
            (parent.children).begins_a_round(at, |all| all.does(who, news.life()))
        };
        let (((), sleepers), rest, news) =
            (parent.signals).hears_of_a_child(at, process, sent, budget, hears);
        check(news.is_none(), "SIGCHLD ends no halt");
        let rest = rest.filter(|_| !wrong!(TheParentsRestIsForgotten));
        ToldOfAChild::new(parent, sleepers, rest)
    }
}
impl<S: Sys> Member<S> {
    /// This thread looks at its process's signals, and stands for as long as the process has to.
    ///
    /// **It has stood from the hold in which it was counted,** also if it never slept: its parent may hear of the stop in that hold, and make the process
    /// go on before this thread looks again.
    pub(crate) fn stands_or_goes_on<T>(
        &self,
        cx: &mut Cx<'_, S>,
        nth: Nth,
        mut look: impl FnMut(&mut At<'_, Top>, &Process<S>, &Thread<S>) -> Look<T>,
    ) -> Result<(T, HasStood), Killed> {
        let mut stood = HasStood::No;
        cx.stands_still(signal::SIGNAL, |cx| {
            let (process, thread) = (cx.process(), cx.thread());
            let said = self.looks(&mut cx.at, nth, |at| {
                let said = look(at, process, thread);
                if matches!(said, Look::HasToStand) && !wrong!(OnlyWhoeverSleepsHasStood) {
                    stood = HasStood::Yes
                }
                said
            });
            if said.is_none() {
                stood = HasStood::Yes
            }
            said.map(|what| (what, stood))
        })
    }
    /// One look of this thread at its process's signals. `None` if the process has to stand. Then the thread is counted, and looks again once it has
    /// slept: [`stands_still`](carrick_kernel::Cx::stands_still).
    pub(crate) fn looks<T>(
        &self,
        at: &mut At<'_, Top>,
        nth: Nth,
        mut look: impl FnMut(&mut At<'_, Top>) -> Look<T>,
    ) -> Option<T> {
        loop {
            match look(at) {
                Look::Got(what) => return Some(what),
                Look::Stands => return None,
                Look::HasToStand => {
                    let news = |signals: &signal::OfProcess<S>, at: &mut At<'_, _>| {
                        signals.stands(at, nth)
                    };
                    self.counts(at, news, signal::others_go_first::<S>)
                }
                Look::Stops => self.begins_to_stop(at, nth),
            }
        }
    }
    /// A thread counts itself, or comes off the count. If all stand now, its process's parent hears of it in this hold.
    pub(super) fn counts<H: Level>(
        &self,
        at: &mut At<'_, H>,
        counts: impl FnOnce(&signal::OfProcess<S>, &mut At<'_, FamilyL>) -> Option<OfAHalt>,
        between: fn(&mut At<'_, H>),
    ) {
        let told = (self.family.known).with(at, |known, at| {
            let news = counts(&self.signals, at)?;
            known.tells_of_a_halt(at, self.pid, news, &mut signal::Budget::of_one_hold())
        });
        ToldOfAChild::finishes(told, at, between)
    }
    /// This thread leaves: see [`takes_no_more`](signal::OfProcess::takes_no_more). If the process has to stand, it may be the last for which the others
    /// have waited.
    pub(crate) fn takes_no_more(&self, at: &mut At<'_, Drain>, nth: Nth) {
        if let Err(still) = self.signals.takes_no_more(at, nth)
            && !wrong!(WhoeverHasGoneStillCounts)
        {
            self.leaves_the_count(at, nth, still)
        }
    }
    // Nearly always no halt is on.
    #[cold]
    fn leaves_the_count(&self, at: &mut At<'_, Drain>, nth: Nth, still: StillCounts) {
        let news = |signals: &signal::OfProcess<S>, at: &mut At<'_, _>| {
            signals.comes_off_the_count(at, nth, still)
        };
        self.counts(at, news, signal::goes_on_at_once)
    }
    /// Sends a signal to the one thread with this number, if it belongs to `process` (when given): tkill(2), tgkill(2), rt_tgsigqueueinfo(2). Says
    /// whether that thread was there. If not, it's ESRCH.
    pub(crate) fn sends_to_one(
        &self,
        at: &mut At<'_, Top>,
        (process, thread): (Option<Tid>, Tid),
        signal: Option<Signal>,
        from: signal::Brings,
    ) -> Result<bool, signal::NotSent> {
        self.sends_to_whom(at, (process, thread, None), signal, from)
    }
    /// The same for whoever was born with this, and for nobody who has the number later: pidfd_send_signal(2).
    pub(crate) fn sends_to_this_one(
        &self,
        at: &mut At<'_, Top>,
        (thread, birth): (Tid, Birth),
        signal: Option<Signal>,
        from: signal::Brings,
    ) -> Result<bool, signal::NotSent> {
        self.sends_to_whom(at, (None, thread, Some(birth)), signal, from)
    }
    fn sends_to_whom(
        &self,
        at: &mut At<'_, Top>,
        (process, thread, birth): (Option<Tid>, Tid, Option<Birth>),
        signal: Option<Signal>,
        from: signal::Brings,
    ) -> Result<bool, signal::NotSent> {
        let comes = from.into();
        let needs = signal::Needs::new(signal, comes);
        let mut budget = signal::Budget::of_one_hold();
        budget.renews(at, needs, signal::AtMost::One, from);
        let mut heard = Heard::NOTHING;
        let mut is_another = false;
        let found = self.reaches(at, process, thread, |known, at, who| {
            if let Some(birth) = birth
                && !known.is_still(thread.as_any_of_a_process(), birth)
            {
                is_another = true;
                return;
            }
            let Some(Found::Lives { member, process }) = known.found_one(who.process) else {
                return;
            };
            if let (Some(signal), Some(nth)) = (signal, who.nth) {
                let message = Message {
                    signal,
                    to: signal::To::Thread(nth),
                    from: comes,
                };
                let sent = member.is_told(at, process, message, needs, &mut budget);
                known.has_heard(at, member, sent, (&mut budget, &mut heard))
            }
        });
        if wrong!(OneThreadsWalkIsForgotten) {
            return Ok(found);
        }
        if wrong!(OneThreadsWalkForgetsWhatWasSaid) {
            budget = signal::Budget::of_one_hold()
        }
        heard.finishes(at, &mut budget, signal::others_go_first::<S>);
        if !wrong!(OneThreadsSignalIsLostUnsaid) {
            budget.says_so()?
        }
        Ok(found && !is_another)
    }
}
