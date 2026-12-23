//! A CPU's loose ends.
#![deny(clippy::todo)]
use crate::ThisCpu;
use carrick_mem::Sys;
use carrick_sync::{At, Drain};
use carrick_wire::wrong;

/// Replies, granted objects and dead objects, until there are none, and then one doorbell for all that
/// was started. Called before user mode, before a CPU looks for a thread, and in `breathe`. Whoever
/// implements [`Platform`](carrick_sync::Platform) calls it.
pub fn drain_here<S: Sys>(at: &mut At<'_, Drain>) {
    loop {
        // SAFETY: an errand gets a token that can't sleep.
        let ran = unsafe { S::drain_list(|list| list.run(at)) };
        let (cpu, mut at) = ThisCpu::<S>::here(at);
        let replies = cpu.host.drain(&mut at);
        if replies && !wrong!(OnlyInterruptsCount) {
            // The host may see that we have it, and then it sends no interrupt.
            cpu.came.set(true)
        }
        if !replies && !ran {
            return cpu.host.ring();
        }
    }
}
