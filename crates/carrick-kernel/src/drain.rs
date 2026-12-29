//! A CPU's loose ends.
#![deny(clippy::todo)]
use crate::ThisCpu;
use carrick_mem::Sys;
use carrick_sync::{At, ChangeL, Drain, Level};
use carrick_wire::wrong;

/// Replies, granted objects and dead objects, until there are none, and then one doorbell for all that
/// was started. Called before user mode, before a CPU looks for a thread, and in `breathe`. Whoever
/// implements [`Platform`](carrick_sync::Platform) calls it.
pub fn drain_here<S: Sys>(at: &mut At<'_, Drain>) {
    drain_quietly::<S>(at);
    ThisCpu::<S>::here(at).0.host.ring()
}
/// The same without the doorbell, for a thread on its way out. So the host hears in one trip that a program's outputs are
/// closed, and that it has ended.
///
/// **Who rings then?** The same CPU, whatever comes next. A thread that leaves doesn't sleep any more, and nothing takes
/// its CPU away in the kernel. So it goes to [`Desk::turn`](crate::sched::Desk::turn), and that one begins with
/// `catch_up`, which ends with a [`drain_here`], before it looks who is next:
///
/// | What comes next | The bell comes before |
/// |---|---|
/// | the program has ended with it | its report, or with it if that can go at once |
/// | its container goes on, because another process still runs | anything else. Nobody has a report to send, and nobody needs one |
/// | this CPU runs another thread, which may compute for ever | that one's first step |
/// | this CPU goes idle | it sleeps |
///
/// Two callers on the control thread also use it: `control::launch` (after dropping a failed launch's
/// payload before reporting `NoMemory`) and [`Job::follow`](crate::job::Job::follow) (after dropping the
/// launch's stream holds so `Stream::last` marks them hung up before emptying). Both return directly to
/// the control loop, which runs [`drain_here`] before sleeping for the next command.
///
/// Nobody else may use this, unless as much is true of it.
pub(crate) fn drain_quietly<S: Sys>(at: &mut At<'_, Drain>) {
    loop {
        // SAFETY: an errand gets a token that can't sleep.
        let ran = unsafe { S::drain_list(|list| list.run(at)) };
        let (cpu, mut at) = ThisCpu::<S>::here(at);
        let replies = cpu.host.drain(&mut at, &cpu.came);
        if !replies && !ran {
            break;
        }
    }
}
/// Finishes what the running thread has let go, with a [pause](Sys::pauses) after each part. A kill changes nothing: whoever is killed
/// finishes what it has let go, or nobody would.
///
/// **Who calls this?** Whoever takes a thread to where it has nothing in hand any more: before its call goes back, before it sleeps for
/// long, and before it leaves for good. If somebody forgets that, [`Word`](carrick_sync::Word) stops a checked kernel as the thread falls
/// asleep.
///
/// There is always a thread that can do it. What ends in parts is held by threads alone: an open file has its counts in the tables of
/// processes and in calls, and none in an errand or an interrupt.
pub fn finishes<S: Sys>(at: &mut At<'_, ChangeL>) {
    // SAFETY: an errand gets a token that can't sleep.
    unsafe { S::drain_list(|list| list.run(&mut at.lend())) };
    let leaves_it = || {
        wrong!(AKilledThreadLeavesItsRest)
            && S::with_me(|me, _| me.word().alive().is_err()) == Some(true)
    };
    // SAFETY: a part gets a token that can't sleep.
    while !leaves_it() && unsafe { S::drain_list(|list| list.does_a_part(&mut at.lend())) } {
        // What that has let go may be the last of something else, which ends in parts too. The pause drains that.
        S::pauses(at);
        if wrong!(ASleepAfterOnePart) {
            return;
        }
    }
}
/// In the middle of something long: does what others want of this CPU, and looks at its clock.
pub(crate) fn catch_up<S: Sys>(at: &mut At<'_, impl Level>) {
    if wrong!(LongLoopMissesTheAlarm) {
        drain_here::<S>(&mut at.lend())
    } else if !wrong!(LongLoopKeepsErrands) {
        let (cpu, mut at) = ThisCpu::<S>::here(at);
        cpu.catch_up(&mut at);
    }
}
