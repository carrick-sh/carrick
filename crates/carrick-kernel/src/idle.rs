//! The moment when no CPU has anything to do.
use crate::{Finding, Kernel, StallReport};
use carrick_mem::Sys;
use carrick_sync::{At, Drain, Gate, Node, Spin, State, Waits};

/// Every CPU is idle, and none can leave until this is dropped. No operation is half done.
pub struct AllIdle<'k, S: Sys> {
    pub(crate) at: At<'k, Drain>,
    pub(crate) kernel: &'k Kernel<S>,
    pub(crate) report: StallReport,
    /// How many objects wait, says the CPUs' own count, and how many of them somebody has shown us.
    pub(crate) waiting: isize,
    pub(crate) seen: isize,
}
impl<'k, S: Sys> AllIdle<'k, S> {
    pub(crate) fn new(at: At<'k, Drain>, kernel: &'k Kernel<S>, waiting: isize) -> Self {
        AllIdle {
            at,
            kernel,
            report: StallReport::new(),
            waiting,
            seen: 0,
        }
    }
    pub(crate) fn kernel(&self) -> &'k Kernel<S> {
        self.kernel
    }
    /// Good for any spinlock.
    pub fn at(&mut self) -> At<'_, Drain> {
        self.at.lend()
    }
    /// Should the object that `node` belongs to have gone on? Each one is to be shown here once, by whoever
    /// keeps it. If somebody forgets one, the count says so.
    pub fn look<T: State, L: Spin>(
        &mut self,
        gate: &Gate<T, L, S>,
        node: &Node<T, L, S>,
    ) -> Result<(), Finding> {
        self.report.about(format_args!("an object waits for "));
        match gate.check(&mut self.at, node, &mut self.report) {
            Waits::No => Ok(()),
            Waits::Rightly => {
                self.seen += 1;
                Ok(())
            }
            Waits::Overlooked => Err(Finding("an object sleeps that should have gone on")),
        }
    }
}
