//! A CPU's loose ends.
use crate::ThisCpu;
use carrick_mem::Sys;
use carrick_sync::{At, Drain};

/// Replies, granted objects, dead objects and the doorbell, until all are empty. Called before user
/// mode, before every switch away, when idle, and in `breathe`. Whoever implements `Platform` calls it
/// from `switch_away`.
pub fn drain_here<S: Sys>(at: &mut At<'_, Drain>) {
    loop {
        // SAFETY: an errand gets a token that can't sleep.
        let ran = unsafe { S::drain_list(|list| list.run(at)) };
        let (cpu, mut at) = ThisCpu::<S>::here(at);
        if !cpu.host.drain(&mut at) && !ran {
            return cpu.host.ring();
        }
    }
}
