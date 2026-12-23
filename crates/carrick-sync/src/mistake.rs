//! Mistakes for the model to catch. They exist only in this crate's own unit tests: in any other
//! build `wrong!` is `false`, `order!` is the right ordering, and `note!` is nothing.

/// Has the model asked for this mistake?
macro_rules! wrong {
    ($name:ident) => {{
        #[cfg(test)]
        let on = $crate::mistake::on($crate::mistake::Mistake::$name);
        #[cfg(not(test))]
        let on = false;
        on
    }};
}
/// The ordering that is needed, and the mistake that relaxes it.
macro_rules! order {
    ($right:ident, $name:ident) => {
        if wrong!($name) { Relaxed } else { $right }
    };
}
/// A line in the model's story of what happened.
macro_rules! note {
    ($what:expr) => {{
        #[cfg(test)]
        $crate::mistake::note($what);
    }};
}

#[cfg(test)]
pub(crate) use for_tests::*;
#[cfg(test)]
mod for_tests {
    use std::{
        cell::RefCell,
        string::String,
        sync::atomic::{AtomicU8, Ordering::Relaxed},
        vec::Vec,
    };

    macro_rules! mistakes { ($($(#[$doc:meta])* $name:ident,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq)]
        pub enum Mistake { $($(#[$doc])* $name,)* }
        impl Mistake {
            pub const ALL: &[Mistake] = &[$(Mistake::$name),*];
        }
    } }
    mistakes! {
        // Threads.
        /// The state is changed for a waiter that something else has already claimed.
        TakeBeforeClaim,
        /// Claimed under the lock, and handed its result after it.
        GrantOutsideLock,
        /// The timer doesn't ask whether something else has won.
        TimeoutAlwaysWins,
        RequeueMovesClaimed,
        /// The look at the alerts and the arming are two steps.
        ArmChecksFirst,
        /// A kill between the look and the sleep is only noted.
        PostIgnoresArming,
        ParkRelaxed,
        ClaimRelaxed,
        PostRelaxed,
        /// A post that doesn't carry what was done before it.
        PostWithoutRelease,
        AttentionRelaxed,
        /// Parking overwrites a claim that came first.
        ParkStores,
        /// Two lock holds where there must be one.
        CheckThenEnrol,
        /// Off the clock's queue under its lock, claimed after it.
        TimerClaimsLate,
        /// The waiter leaves the clock of the CPU it is on now, not the one it joined.
        LeavesThisCpusClock,
        /// A waiter that gives up doesn't let the next one go.
        LeaveWithoutLaw,
        /// `try_now` takes something without settling waiters it unblocked.
        TryNowWithoutLaw,
        /// `join` takes something without settling waiters it unblocked.
        JoinWithoutLaw,
        /// New waiters join at the front of the queue instead of the back.
        LifoQueue,
        /// A FIFO gate skips a first waiter that isn't ready yet.
        FifoSkipsFirst,
        /// `try_briefly` keeps retrying even after someone else has queued.
        TryBriefIgnoresQueue,
        /// `Ended::by` reports an attention alert before a kill.
        AttentionBeforeKill,
        /// `Word::alive` reads with `Relaxed` instead of `Acquire`.
        AliveRelaxed,
        /// `Word::disarm` reads with `Relaxed` instead of `Acquire`.
        DisarmRelaxed,
        /// `Word::arm` returns alerts from a `Relaxed` load when it refuses a wait.
        ArmRefusesRelaxed,
        /// A clock says that there is an earlier time only if nobody waited there before.
        OnlyTheFirstTimeTells,
        /// `Timers::tick` lets the clock move backwards.
        ClockGoesBack,
        PromptTakesKill,
        /// After a requeue, unlinked under the old gate's lock.
        StaleHome,
        /// Waiting on several, leaves only the gate that won.
        AnyStays,
        /// `wait_any` lets an alert hide a ready gate.
        AnyRefusedBlind,
        /// A `take` that lets an earlier waiter go isn't noticed.
        OnePass,
        /// A newcomer doesn't look at the FIFO queue.
        Barge,
        /// The next errand is looked up after this one has run.
        NextReadLate,
        /// Nobody interrupts a thread in user mode.
        NoNudge,
        /// `nudge` reads the thread's CPU, and what it has told the thread isn't there yet.
        NudgeWithoutFence,
        /// A thread comes to a CPU and looks at its word before anybody can know that it's there.
        MovesWithoutFence,
        /// The thread runs before what it was queued for is there. A kernel's `queue`.
        QueueCarriesNothing,
        /// Opening the last lock doesn't queue the threads that were woken under it.
        WokenNeverQueued,
        /// The clock's next deadline is that of the first in its queue, which came first.
        TickLooksAtOne,
        /// A timer that belongs in the middle of the clock's queue is appended to the back.
        TimerMiddleToBack,
        /// A timer goes ahead of those that were set earlier for the same moment.
        EqualTimerGoesFirst,
        /// Not in this crate: a personality that looks at its signals, and then clears the alert.
        LooksThenClears,

        // Locks.
        UnlockRelaxed,
        /// A requeue whose two words share a gate.
        LocksOneGateTwice,
        /// Two locks of one level taken in call order instead of address order.
        LocksPairInCallOrder,
        /// Taking a second spinlock when all of them are one.
        LocksTheOneLockTwice,

        // Objects.
        SettleSkipsAnObject,
        /// A grant links the errand though it is on a list already.
        ObjectLinkedTwice,
        /// `withdraw` returns the result, and `granted` gets it too.
        ObjectRunsTwice,
        /// `withdraw` says there was no result, and drops it.
        ResultDropped,
        /// The node keeps nobody alive.
        NodeTakesNoCount,
        /// `withdraw` gives the count back while the errand is on a list.
        WithdrawFreesALinkedNode,
        CountNeverGivenBack,
        /// An errand that was left behind gives back the count of the new wait.
        ErrandTakesTheNewCount,
        /// The errand takes the lock of a gate that may have gone.
        AnErrandFollowsItsGate,
        /// The idle check looks for the gate where the node joined it. It may have moved since.
        ACheckFollowsItsGate,
        /// Skips the address-match rule (the queue moves with its gate, so the queue check alone
        /// would still be memory-safe).
        SkipsHomeCheck,
        /// Trusts the node's saved gate address without looking for it in this gate's queue.
        SkipsQueueCheck,
        /// An object that joins a gate that is ready for it isn't noticed.
        ObjectNobodyChecks,
        /// The state is looked at in one hold, and the node joins in the next.
        ObjectChecksThenEnrols,
        /// The errand resets its node after `granted`, which may have enrolled it again.
        ClearsAfterGranted,
        /// One round of the drain list, without what the errands added.
        DrainsOnce,
        /// Not in this crate: a timer that was set again takes a late call for the new time.
        TrustsALateCall,
    }

    // Set before a model starts, or a storm. Each has a process to itself.
    static ON: AtomicU8 = AtomicU8::new(u8::MAX);
    pub fn plant(m: Option<Mistake>) {
        ON.store(m.map_or(u8::MAX, |m| m as u8), Relaxed)
    }
    pub fn on(m: Mistake) -> bool {
        ON.load(Relaxed) == m as u8
    }

    std::thread_local! {
        /// Loom runs all its threads on one.
        static STORY: RefCell<Option<Vec<(String, &'static str)>>> = const { RefCell::new(None) };
    }
    /// Starts a new story.
    pub fn tell() {
        STORY.with(|s| *s.borrow_mut() = Some(Vec::new()))
    }
    pub fn story() -> Vec<(String, &'static str)> {
        STORY.with(|s| s.borrow().clone().unwrap_or_default())
    }
    pub fn note(what: &'static str) {
        STORY.with(|s| {
            if let Some(story) = &mut *s.borrow_mut() {
                story.push((std::format!("{:?}", loom::thread::current().id()), what))
            }
        })
    }
    /// Did the thread that asks do this? It then happened before whatever it does next.
    pub fn did(what: &str) -> bool {
        let me = std::format!("{:?}", loom::thread::current().id());
        story().iter().any(|(who, did)| *who == me && *did == what)
    }
}
