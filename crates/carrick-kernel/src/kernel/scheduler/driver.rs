//! Production deadline-driven preemption driver for a [`Scheduler`].

use std::sync::Arc;
use std::thread::JoinHandle;

use super::{PreemptionDriverError, PreemptionWork, Scheduler};

/// Proof of the driver thread's execution, minted inside the spawned thread.
pub(in crate::kernel) struct RunningDriver<'scheduler> {
    scheduler: &'scheduler Scheduler,
}

impl<'scheduler> RunningDriver<'scheduler> {
    pub(in crate::kernel) fn scheduler(&self) -> &'scheduler Scheduler {
        self.scheduler
    }

    fn serve(self, started: std::sync::mpsc::SyncSender<Result<(), PreemptionDriverError>>) {
        let admitted = Scheduler::claim_host_fairness(&self);
        let _ = started.send(admitted.clone());
        if admitted.is_ok() {
            while let PreemptionWork::Due(requests) = self.scheduler.wait_preemption_work() {
                for request in requests {
                    self.scheduler.deliver_preemption(request);
                }
            }
        }
    }
}

impl Drop for RunningDriver<'_> {
    fn drop(&mut self) {
        self.scheduler.stop_preemption_driver();
    }
}

/// Carrier-owned scheduling-deadline driver.
///
/// Drives preemption deadlines for an active [`Scheduler`]. Exactly one driver
/// is attached to a scheduler at a time. The driver thread blocks on the kernel's
/// wait predicate until a deadline expires or scheduler state changes; no periodic
/// sleep or scanning tick is performed.
///
/// Host fairness for host-loaded slots (#4141/#4142) is claimed by the driver
/// thread itself once it runs, and retired the moment the driver is stopped
/// (`shutdown`, or [`Scheduler::close`]). No public operation attaches,
/// claims or stops a driver on its own:
///
/// ```compile_fail,E0624
/// fn attach(scheduler: &std::sync::Arc<carrick_kernel::kernel::Scheduler>) {
///     let _ = scheduler.attach_preemption_driver();
/// }
/// ```
/// ```compile_fail,E0599
/// fn claim(scheduler: &carrick_kernel::kernel::Scheduler) {
///     let _ = scheduler.claim_host_fairness();
/// }
/// ```
/// ```compile_fail,E0603
/// fn forge(_driver: carrick_kernel::kernel::scheduler::RunningDriver<'_>) {}
/// ```
/// ```compile_fail,E0624
/// fn stop(scheduler: &carrick_kernel::kernel::Scheduler) {
///     scheduler.stop_preemption_driver();
/// }
/// ```
/// ```compile_fail,E0599
/// fn serve(scheduler: &carrick_kernel::kernel::Scheduler) {
///     let (running, _) = std::sync::mpsc::sync_channel(1);
///     scheduler.serve_preemption_driver(running);
/// }
/// ```
///
/// Its underlying state transitions are internal as well.
/// ```compile_fail,E0624
/// fn attach_driver(state: &mut carrick_kernel::kernel::scheduler::preemption::PreemptionState) {
///     let _ = state.attach_driver();
/// }
/// ```
/// ```compile_fail,E0624
/// fn detach_driver(state: &mut carrick_kernel::kernel::scheduler::preemption::PreemptionState) {
///     let _ = state.detach_driver();
/// }
/// ```
/// ```compile_fail,E0624
/// fn stop_driver(state: &mut carrick_kernel::kernel::scheduler::preemption::PreemptionState) {
///     let _ = state.stop_driver();
/// }
/// ```
#[derive(Debug)]
pub struct PreemptionDriver {
    thread: Option<JoinHandle<()>>,
    scheduler: Arc<Scheduler>,
    enabled: bool,
    attached: bool,
}

impl PreemptionDriver {
    /// Start the preemption driver for the given scheduler.
    ///
    /// If `CARRICK_FAIR_PREEMPTION=0` is set in the environment, the driver is
    /// disabled (no background thread is spawned), `thread` is `None`, and
    /// host fairness is never claimed: EL1 keeps its own slice clock.
    pub fn start(scheduler: Arc<Scheduler>) -> Result<Self, PreemptionDriverError> {
        let enabled = match std::env::var("CARRICK_FAIR_PREEMPTION") {
            Ok(raw) => raw.trim() != "0",
            Err(_) => true,
        };
        Self::start_with(scheduler, enabled)
    }

    /// [`Self::start`] with `CARRICK_FAIR_PREEMPTION` already read.
    pub(crate) fn start_with(
        scheduler: Arc<Scheduler>,
        enabled: bool,
    ) -> Result<Self, PreemptionDriverError> {
        scheduler.attach_preemption_driver()?;

        if !enabled {
            return Ok(Self {
                thread: None,
                scheduler,
                enabled: false,
                attached: true,
            });
        }

        let driver_sched = Arc::clone(&scheduler);
        let (running, claimed) = std::sync::mpsc::sync_channel(1);
        let thread = match std::thread::Builder::new()
            .name("carrick-preemption-driver".to_string())
            .spawn(move || {
                RunningDriver {
                    scheduler: &driver_sched,
                }
                .serve(running);
            }) {
            Ok(thread) => thread,
            Err(e) => {
                scheduler.detach_preemption_driver();
                return Err(PreemptionDriverError::SpawnFailed(e.to_string()));
            }
        };

        // The driver thread runs and has settled its own fairness claim
        // (taken, or refused on a scheduler already closed): `start` returns
        // only after that ordering edge.
        let refusal = match claimed.recv() {
            Ok(Ok(())) => None,
            Ok(Err(reason)) => Some(reason),
            Err(_) => Some(PreemptionDriverError::SpawnFailed(
                "preemption driver thread exited before it ran".to_string(),
            )),
        };
        if let Some(reason) = refusal {
            scheduler.stop_preemption_driver();
            let _ = thread.join();
            scheduler.detach_preemption_driver();
            return Err(reason);
        }

        Ok(Self {
            thread: Some(thread),
            scheduler,
            enabled: true,
            attached: true,
        })
    }

    #[cfg(test)]
    pub(super) fn join_worker_for_test(&mut self) -> std::thread::Result<()> {
        self.thread.take().expect("started worker").join()
    }

    /// Whether the driver was configured to spawn a background thread.
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Stop the driver and join its helper thread. Stopping hands fairness
    /// back to EL1 before the driver stops serving it.
    pub fn shutdown(&mut self) {
        if self.attached {
            self.scheduler.stop_preemption_driver();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            self.scheduler.detach_preemption_driver();
            self.attached = false;
        }
    }
}

impl Drop for PreemptionDriver {
    fn drop(&mut self) {
        self.shutdown();
    }
}
