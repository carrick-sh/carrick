//! What a CPU does with nothing to run.
use crate::{Kernel, ThisCpu};
use carrick_mem::Sys;
use carrick_sync::{At, Drain, Top};

/// Drains, lets go of the user mappings, and sleeps until there is something to do.
pub(crate) fn idle<S: Sys>(cpu: &ThisCpu<S>, at: &mut At<'_, Drain>) {
    todo!()
}

/// Every CPU is idle, and none can leave until this is dropped. No operation is half done.
pub struct AllIdle<'k, S: Sys> {
    at: At<'k, Top>,
    kernel: &'k Kernel<S>,
}
impl<S: Sys> AllIdle<'_, S> {
    /// Good for any spinlock.
    pub fn at(&mut self) -> At<'_, Drain> {
        self.at.lend()
    }
}
