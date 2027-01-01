//! CPU time that has been used is a clock too, though not a CPU's: `docs/design/SLICE5.md`, 5.8, "Layer b".
//!
//! Each process has two, and they go with it. Time only comes there while one of its threads works, so no alarm of the machine rings for it by
//! itself. Whoever enrols here has to see to it that somebody [looks](Gate::has_used). That's why there is no other way to enrol than
//! [`Gate::enrol_for`], which says so.
#[cfg(carrick_planted)]
use super::wrong;
use super::{At, Drain, Gate, Level, Node, Observer, Platform, State, Ticks, TimerL, Waits};
use core::{cmp::Ordering, fmt};

/// Whose time a [`Meter`] counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhichWork {
    /// All that a process has used.
    All,
    /// Only its programs' own instructions.
    Program,
}
/// So much has been used, and somebody waited for that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rang {
    pub of: WhichWork,
    pub used: Ticks,
}
/// What somebody waits for. It says whose time that is, because the gate doesn't: each process has two gates, and pays for what is in there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Goal {
    pub of: WhichWork,
    /// So much has to be used.
    pub when: Ticks,
}
/// How much has been used, as the last look has said.
pub struct Meter(Ticks);
impl State for Meter {
    type Shared = ();
    type Want = Goal;
    type Got = Rang;
    const NAME: &'static str = "CPU time that is used";
    /// So nobody enrols but with [`Gate::enrol_for`], and no thread waits here without a deadline.
    const TELLS_THE_TIME: bool = true;
    /// The least comes first.
    const SORTED: bool = true;
    fn cmp_want(a: &Goal, b: &Goal) -> Ordering {
        a.when.cmp(&b.when)
    }
    fn ready(&self, _: &(), goal: &Goal) -> bool {
        self.0 >= goal.when
    }
    fn take(&mut self, _: &(), goal: &Goal) -> Rang {
        Rang {
            of: goal.of,
            used: self.0,
        }
    }
}
pub type Meters<P> = Gate<Meter, TimerL, P>;
/// Whoever has enrolled asks for a look at the CPU time by then.
#[must_use = "nobody looks by itself, so it would never ring"]
pub struct AskFor(pub Ticks);
impl<P: Platform> Meters<P> {
    /// Nothing has been used yet.
    pub fn unused() -> Self {
        Gate::new(Meter(Ticks(0)))
    }
    /// The owner hears once so much has been used. As with a [`Timer`](crate::Timer), it has a lock around each call here, and a call for an old
    /// time may come late. So it looks again at what it waits for.
    pub fn enrol_for<O: Observer<Meter>, H: Level>(
        &self,
        at: &mut At<'_, H>,
        owner: &O::Ref,
        node: fn(&O) -> &Node<Meter, TimerL, P>,
        goal: Goal,
    ) -> AskFor {
        node(owner).enrol::<O, H>(at, owner.clone(), self, goal);
        AskFor(goal.when)
    }
    /// For the idle check: each object that waits here is shown to `f`, and what it waits for is in `out`. So whoever has enrolled one needn't show
    /// it himself.
    pub fn shows(
        &self,
        at: &mut At<'_, Drain>,
        out: &mut dyn fmt::Write,
        mut f: impl FnMut(Waits),
    ) {
        self.inner.hold(at, |w, _| {
            let mut next = w.queue.first();
            while let Some(place) = next {
                next = w.queue.after(place);
                // SAFETY: it's in our queue, whose lock we hold.
                f(unsafe { w.look(&self.shared, place, out) })
            }
        })
    }
    /// Everybody who has waited for this is granted. Says what the next one waits for.
    ///
    /// Two CPUs may look one after the other, and come here in the other order. Then this goes back for a moment. That's no loss: whoever
    /// enrols just then asks for a look, and hears from that one.
    pub fn has_used<H: Level>(&self, at: &mut At<'_, H>, used: Ticks) -> Option<AskFor> {
        self.hold_raw(at, |w, at| {
            w.state.0 = used;
            #[cfg(carrick_planted)]
            // SAFETY: as below.
            let finds_somebody =
                (w.queue.first()).is_some_and(|first| unsafe { first.waiter().1.when } <= used);
            #[cfg(carrick_planted)]
            if wrong!(ARingForNobodyNamesNoNext) && !finds_somebody {
                return None;
            }
            #[cfg(carrick_planted)]
            if wrong!(ARingForNobodyIsRungAgain) && !finds_somebody {
                return Some(AskFor(used));
            }
            w.settle(&self.shared, at);
            let first = w.queue.first()?;
            // SAFETY: we hold the lock, and it is in our queue.
            Some(AskFor(unsafe { first.waiter().1.when }))
        })
    }
}
