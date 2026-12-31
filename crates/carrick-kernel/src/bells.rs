//! Somebody hears once a process has used so much CPU time: a timer, or a limit (`docs/design/SLICE5.md`, 5.8, "Layer b").
//!
//! **The two rules.** Whoever sets a goal calls every CPU that runs the process ([`sets`]). And a CPU looks when it gets a thread of
//! it, when somebody has called, and when the time that it has reckoned has come ([`Bells::looks`]). Between two goals there is none, while a CPU
//! rings. Whoever looks just then finds nothing, and the call for the next goal brings it back.
#![deny(clippy::todo)]
#![expect(
    clippy::disallowed_types,
    reason = "a goal is written with the run queue's lock. Who reads one without it either sees it, or is called: `any`"
)]
use crate::{
    AllIdle, CpuSet, Finding,
    sched::RunQueue,
    worked::{Account, Used},
};
use carrick_mem::Sys;
use carrick_sync::{AskFor, At, Level, Meters, Platform, WhichWork};
use carrick_wire::{CpuId, Ticks, wrong};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The earliest time that somebody waits for at each of a process's two gates. The run queue's lock changes them.
pub(crate) struct Goals {
    all: AtomicU64,
    program: AtomicU64,
}
impl Goals {
    /// No process ever has used so much.
    const NONE: u64 = u64::MAX;
    pub(crate) const fn none() -> Goals {
        Goals {
            all: AtomicU64::new(Self::NONE),
            program: AtomicU64::new(Self::NONE),
        }
    }
    fn of(&self, of: WhichWork) -> &AtomicU64 {
        match of {
            WhichWork::All => &self.all,
            WhichWork::Program => &self.program,
        }
    }
    /// Whether there is one, for a CPU that has no lock. If it was set before the hold in which the CPU got its thread, this sees it. If it was set
    /// later, the CPU is called after that. So nobody goes by a "no" that is too old.
    pub(crate) fn any(&self) -> bool {
        [&self.all, &self.program]
            .iter()
            .any(|goal| goal.load(Relaxed) != Self::NONE)
    }
    pub(crate) fn at(&self, of: WhichWork) -> Option<Ticks> {
        let goal = self.of(of).load(Relaxed);
        (goal != Self::NONE).then_some(Ticks(goal))
    }
    /// It's this from now on, or stays at what is earlier. True if that has changed it.
    fn is_by(&self, of: WhichWork, Ticks(when): Ticks) -> bool {
        let goal = self.of(of);
        let changes = when < goal.load(Relaxed) || wrong!(TheLastGoalCounts);
        if changes {
            goal.store(when, Relaxed)
        }
        changes
    }
    /// If so much is enough for it, there is none from now on. So only one CPU rings.
    fn takes(&self, of: WhichWork, used: Ticks) -> Option<Ticks> {
        self.at(of).filter(|goal| *goal <= used)?;
        if wrong!(EachCpuRings) {
            return Some(used);
        }
        #[cfg(carrick_planted)]
        if wrong!(TheGoalIsTakenAfterTheLook) {
            return Some(used);
        }
        self.of(of).store(Self::NONE, Relaxed);
        Some(used)
    }
}
/// What a CPU finds in one hold of the run queue.
struct Look {
    /// It rings for these: so much is used.
    all: Option<Ticks>,
    program: Option<Ticks>,
    /// Otherwise it looks again then.
    again: Option<Ticks>,
}
impl RunQueue {
    /// The goal is this time or an earlier one. These CPUs run the process, and have to look.
    fn sets_goal(&self, account: &Account, of: WhichWork, AskFor(when): AskFor) -> CpuSet {
        if account.goals.is_by(of, when) {
            account.on()
        } else {
            CpuSet::EMPTY
        }
    }
    fn looks(&self, account: &Account, least: Ticks, clock: impl Fn() -> Ticks) -> Look {
        let Used { program, kernel } = self.usage(account, &clock).time;
        let all = Used { program, kernel }.all();
        Look {
            all: account.goals.takes(WhichWork::All, all),
            program: account.goals.takes(WhichWork::Program, program),
            again: self.looks_again(
                account,
                [(WhichWork::All, all), (WhichWork::Program, program)],
                least,
                clock(),
            ),
        }
    }
    /// A process can't use more than all CPUs give. So what is left, divided by all of them, is never too late, whoever joins it or leaves.
    fn looks_again(
        &self,
        account: &Account,
        used: [(WhichWork, Ticks); 2],
        least: Ticks,
        Ticks(now): Ticks,
    ) -> Option<Ticks> {
        let cpus = if wrong!(ALookGoesByWhoRunsNow) {
            u64::from(account.on().count())
        } else {
            u64::from(self.cpus())
        };
        let left = used.iter().filter_map(|(of, Ticks(used))| {
            let Ticks(goal) = account.goals.at(*of)?;
            Some(goal.saturating_sub(*used))
        });
        let left = if wrong!(TheLaterOfTwoGoalsCounts) {
            left.max()?
        } else {
            left.min()?
        };
        let share = left.checked_div(cpus).unwrap_or(left);
        let least = if wrong!(AShortRestIsRoundedUp) {
            least.0
        } else {
            least.0.min(left) // one that works alone has used it up by then
        };
        Some(Ticks(now.saturating_add(share.max(least))))
    }
}

/// What a bell needs of the machine around it.
pub(crate) trait Ropes {
    fn queue<H: Level, R>(&self, at: &mut At<'_, H>, f: impl FnOnce(&RunQueue) -> R) -> R;
    fn here(&self) -> CpuId;
    fn now(&self) -> Ticks;
    /// Nobody looks more often than that, but for a last time, once all that is left may be used up.
    fn least(&self) -> Ticks;
    /// This CPU looks before it goes back to its program. It may be the caller's own.
    fn calls(&self, cpu: CpuId);
}
/// The one way to set a goal, for whoever [has enrolled](Meters::enrol_for) and for a CPU that has rung: every CPU that runs the process is called.
pub(crate) fn sets<H: Level>(
    at: &mut At<'_, H>,
    ropes: &impl Ropes,
    account: &Account,
    of: WhichWork,
    ask: AskFor,
) {
    let on = ropes.queue(at, |queue| queue.sets_goal(account, of, ask));
    if !wrong!(AGoalIsOnlyNoted) {
        on.each().for_each(|cpu| ropes.calls(cpu))
    }
}
/// Who waits for a process to have used so much.
pub(crate) struct Bells<P: Platform> {
    all: Meters<P>,
    program: Meters<P>,
}
impl<P: Platform> Bells<P> {
    pub(crate) fn new() -> Self {
        Bells {
            all: Meters::unused(),
            program: Meters::unused(),
        }
    }
    /// Everybody who waits here waits rightly, while no thread works. And nobody will ever ring for them by himself, so a machine where nobody
    /// else waits is stuck.
    pub(crate) fn audit(&self, idle: &mut AllIdle<'_, P>) -> Result<(), Finding>
    where
        P: Sys,
    {
        [&self.all, &self.program]
            .iter()
            .try_for_each(|gate| idle.look_at_all(gate))
    }
    pub(crate) fn gate(&self, of: WhichWork) -> &Meters<P> {
        match of {
            WhichWork::All => &self.all,
            WhichWork::Program => &self.program,
        }
    }
    /// For a CPU that has a thread of this process: rings if it's time, and says when to look again.
    ///
    /// The goal has been taken before the gate is looked at. So whoever enrols after that sets one that stays.
    pub(crate) fn looks<H: Level>(
        &self,
        at: &mut At<'_, H>,
        ropes: &impl Ropes,
        account: &Account,
    ) -> Option<Ticks> {
        let least = ropes.least();
        let look = ropes.queue(at, |queue| queue.looks(account, least, || ropes.now()));
        for (of, used) in [
            (WhichWork::All, look.all),
            (WhichWork::Program, look.program),
        ] {
            let Some(used) = used else { continue };
            let next = self.gate(of).has_used(at, used);
            #[cfg(carrick_planted)]
            if wrong!(TheGoalIsTakenAfterTheLook) {
                ropes.queue(at, |_| account.goals.of(of).store(Goals::NONE, Relaxed))
            }
            let Some(ask) = next else { continue };
            if wrong!(ARingSetsItsGoalUnsaid) {
                let on = ropes.queue(at, |queue| queue.sets_goal(account, of, ask));
                if on.has(ropes.here()) {
                    ropes.calls(ropes.here())
                }
                continue;
            }
            sets(at, ropes, account, of, ask)
        }
        look.again
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        sched::{Joins, Seat},
        worked::{Leaves, Share},
    };
    use core::cell::Cell;
    use std::boxed::Box;

    fn for_ever<T>(it: T) -> &'static T {
        Box::leak(Box::new(it))
    }
    /// A works alone and has 100 to go. B joins it and leaves again just before A would look, if A had reckoned with two that work.
    #[test]
    fn one_that_joins_and_leaves_makes_no_look_late() {
        let account = for_ever(Account::new());
        let mut queue = RunQueue::new(2);
        let now = Cell::new(Ticks(0));
        let clock = || now.get();
        let threads = [0, 1].map(|n| {
            let (seat, share) = (for_ever(Seat::saved(1 << n)), for_ever(Share::new()));
            // SAFETY: both stay for ever.
            unsafe { seat.worked().is_for(account, share) };
            seat
        });
        let takes = |queue: &mut RunQueue, n: usize| {
            // SAFETY: there are no CPUs here, and it stays for ever.
            unsafe { queue.put_at(threads[n].into(), Joins::AtTheEnd, clock) };
            queue.take(CpuId(n as u32), clock());
        };
        takes(&mut queue, 0);
        assert!(
            queue
                .sets_goal(account, WhichWork::All, AskFor(Ticks(100)))
                .has(CpuId(0))
        );
        let mut next = queue.looks(account, Ticks(1), clock).again;
        takes(&mut queue, 1);
        let mut looks = 0;
        while let Some(Ticks(at)) = next {
            if account.on().has(CpuId(1)) && at >= 49 {
                now.set(Ticks(49));
                queue.lets_go(threads[1], Leaves::ToSleep, clock)
            }
            now.set(Ticks(at));
            looks += 1;
            next = queue.looks(account, Ticks(1), clock).again
        }
        let Ticks(used) = queue.usage(account, clock).time.all();
        assert!(
            (100..=101).contains(&used),
            "the goal of 100 is over by {}",
            used - 100
        );
        assert_eq!(looks, 2, "that's how often it looks: at 50, and at 51")
    }
    /// A process has a goal at each gate, and works alone. Its CPU looks when the first of the two comes, whichever that is.
    #[test]
    fn the_first_of_two_goals_counts() {
        for (all, program) in [(100, 300), (300, 100)] {
            let account = for_ever(Account::new());
            let mut queue = RunQueue::new(1);
            let clock = || Ticks(0);
            let (seat, share) = (for_ever(Seat::saved(1)), for_ever(Share::new()));
            // SAFETY: both stay for ever.
            unsafe { seat.worked().is_for(account, share) };
            // SAFETY: there are no CPUs here, and it stays for ever.
            unsafe { queue.put_at(seat.into(), Joins::AtTheEnd, clock) };
            queue.take(CpuId(0), clock());
            for (of, goal) in [(WhichWork::All, all), (WhichWork::Program, program)] {
                queue.sets_goal(account, of, AskFor(Ticks(goal)));
            }
            let look = queue.looks(account, Ticks(1), clock);
            assert_eq!(look.again, Some(Ticks(100)), "goals {all} and {program}")
        }
    }
    /// A program works in short turns, and sleeps in between. 80 of 100 are used, and nobody looks more often than every 50. It has its time in the
    /// middle of its next turn all the same: a program that asks where it works would else hear of the end of each sleep, and of nothing else.
    #[test]
    fn a_short_rest_is_over_in_the_middle_of_a_turn() {
        let account = for_ever(Account::new());
        let mut queue = RunQueue::new(2);
        let now = Cell::new(Ticks(0));
        let clock = || now.get();
        let (seat, share) = (for_ever(Seat::saved(1)), for_ever(Share::new()));
        // SAFETY: both stay for ever.
        unsafe { seat.worked().is_for(account, share) };
        let mut next = None;
        for begins in [0, 1_000] {
            now.set(Ticks(begins));
            // SAFETY: there are no CPUs here, and it stays for ever.
            unsafe { queue.put_at(seat.into(), Joins::AtTheEnd, clock) };
            queue.take(CpuId(0), clock());
            if begins == 0 {
                queue.sets_goal(account, WhichWork::All, AskFor(Ticks(100)));
                now.set(Ticks(80));
                queue.lets_go(seat, Leaves::ToSleep, clock);
                continue;
            }
            next = queue.looks(account, Ticks(50), clock).again
        }
        assert_eq!(next, Some(Ticks(1_020)), "when it looks again");
        now.set(Ticks(1_020));
        let look = queue.looks(account, Ticks(50), clock);
        assert_eq!(
            look.all,
            Some(Ticks(100)),
            "it rings, and then there is no goal"
        );
        assert_eq!(look.again, None)
    }
}
