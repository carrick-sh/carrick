//! The moment when no CPU has anything to do.
use crate::Kernel;
use carrick_mem::Sys;
use carrick_sync::{At, Drain, Top};

/// Every CPU is idle, and none can leave until this is dropped. No operation is half done.
pub struct AllIdle<'k, S: Sys> {
    at: At<'k, Top>,
    kernel: &'k Kernel<S>,
}
impl<'k, S: Sys> AllIdle<'k, S> {
    pub(crate) fn new(at: At<'k, Top>, kernel: &'k Kernel<S>) -> Self {
        AllIdle { at, kernel }
    }
    pub(crate) fn kernel(&self) -> &'k Kernel<S> {
        self.kernel
    }
    /// Good for any spinlock.
    pub fn at(&mut self) -> At<'_, Drain> {
        self.at.lend()
    }
}
