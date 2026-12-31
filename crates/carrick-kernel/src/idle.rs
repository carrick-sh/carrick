//! The moment when no CPU has anything to do.
use crate::{Finding, Kernel, StallReport};
use carrick_mem::{Pool, Pooled, Sys};
use carrick_sync::{At, Drain, Gate, Meters, Node, Spin, State, Timer, Waits};
use carrick_wire::wrong;

/// Every CPU is idle, and none can leave until this is dropped. No operation is half done.
pub struct AllIdle<'k, S: Sys> {
    pub(crate) at: At<'k, Drain>,
    pub(crate) kernel: &'k Kernel<S>,
    pub(crate) report: StallReport,
    /// How many objects wait, says the CPUs' own count, and how many of them somebody has shown us.
    ///
    /// Bare: a count of objects that wait. One CPU alone may be below 0.
    pub(crate) waiting: isize,
    /// Bare: a count of objects, to compare with the other.
    pub(crate) shown: isize,
}
impl<'k, S: Sys> AllIdle<'k, S> {
    /// Bare: a count of objects that wait. One CPU alone may be below 0.
    pub(crate) fn new(at: At<'k, Drain>, kernel: &'k Kernel<S>, waiting: isize) -> Self {
        AllIdle {
            at,
            kernel,
            report: StallReport::new(),
            waiting,
            shown: 0,
        }
    }
    pub(crate) fn kernel(&self) -> &'k Kernel<S> {
        self.kernel
    }
    /// Good for any spinlock.
    pub fn at(&mut self) -> At<'_, Drain> {
        self.at.lend()
    }
    /// All live objects of a [`listed`](Pool::listed) pool, until one is a finding.
    pub fn each<T: Pooled>(
        &mut self,
        pool: &Pool<T>,
        mut look: impl FnMut(&T, &mut Self) -> Result<(), Finding>,
    ) -> Result<(), Finding> {
        let mut last = None;
        while let Some(next) = pool.after(&mut self.at, last.as_ref()) {
            look(&next, self)?;
            last = Some(next)
        }
        Ok(())
    }
    /// Should the object that `node` belongs to have gone on? Each one is to be shown here once, by whoever
    /// keeps it. If somebody forgets one, or shows it twice, the count says so. That's why a process mustn't show
    /// what it may share with another, such as a pipe. [`Personality::audit`](crate::Personality::audit) does.
    pub fn look<T: State, L: Spin>(
        &mut self,
        gate: &Gate<T, L, S>,
        node: &Node<T, L, S>,
    ) -> Result<(), Finding> {
        self.asks(|at, report| gate.check(at, node, report))
    }
    /// The same for a timer, which knows by itself which CPU's clock it waits at.
    pub fn look_at_a_timer(&mut self, timer: &Timer<S>) -> Result<(), Finding> {
        self.asks(|at, report| timer.check(at, report))
    }
    /// Each object that waits for CPU time to be used up, at a gate of a process.
    pub(crate) fn look_at_all(&mut self, gate: &Meters<S>) -> Result<(), Finding> {
        if wrong!(NobodyShowsWhoWaitsForWork) {
            return Ok(());
        }
        let mut all = Ok(());
        self.report.about(format_args!("objects wait for "));
        gate.shows(&mut self.at, &mut self.report, |waits| {
            let one = Self::is(waits, &mut self.shown);
            all = all.and(one)
        });
        all
    }
    fn asks(
        &mut self,
        object: impl FnOnce(&mut At<'_, Drain>, &mut StallReport) -> Waits,
    ) -> Result<(), Finding> {
        self.report.about(format_args!("an object waits for "));
        let waits = object(&mut self.at, &mut self.report);
        Self::is(waits, &mut self.shown)
    }
    /// Bare: a count of objects, as [`shown`](Self::shown).
    fn is(waits: Waits, shown: &mut isize) -> Result<(), Finding> {
        match waits {
            Waits::No => Ok(()),
            Waits::Rightly => {
                *shown += 1;
                Ok(())
            }
            Waits::Overlooked => Err(Finding("an object sleeps that should have gone on")),
        }
    }
}
