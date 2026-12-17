//! Production deadline-driven preemption driver for the persistent executor pool.

use std::sync::Arc;
use std::thread::JoinHandle;

use carrick_kernel::kernel::{HostFairnessOwner, PreemptionDriverError, PreemptionWork, Scheduler};

/// Carrier-owned scheduling-deadline driver.
///
/// Drives preemption deadlines for an active [`Scheduler`]. Exactly one driver
/// is attached to a scheduler at a time. The driver thread blocks on the kernel's
/// wait predicate until a deadline expires or scheduler state changes; no periodic
/// sleep or scanning tick is performed.
#[derive(Debug)]
pub struct PreemptionDriver {
    thread: Option<JoinHandle<()>>,
    scheduler: Arc<Scheduler>,
    enabled: bool,
    attached: bool,
    /// Host fairness, held only while the driver thread runs: with
    /// `CARRICK_FAIR_PREEMPTION=0` EL1 keeps its own slice clock.
    fairness: Option<HostFairnessOwner>,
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

        scheduler.attach_preemption_driver()?;

        if !enabled {
            return Ok(Self {
                thread: None,
                scheduler,
                enabled: false,
                attached: true,
                fairness: None,
            });
        }

        let driver_sched = Arc::clone(&scheduler);
        let thread = match std::thread::Builder::new()
            .name("carrick-preemption-driver".to_string())
            .spawn(move || {
                while let PreemptionWork::Due(requests) = driver_sched.wait_preemption_work() {
                    for req in requests {
                        driver_sched.deliver_preemption(req);
                    }
                }
            }) {
            Ok(thread) => thread,
            Err(e) => {
                scheduler.detach_preemption_driver();
                return Err(PreemptionDriverError::SpawnFailed(e.to_string()));
            }
        };

        // The driver thread runs: it, and only it, owns host fairness. A
        // scheduler already closed has stopped its driver, which then serves
        // no fairness: the claim is refused and EL1 keeps its slice clock.
        let fairness = scheduler.claim_host_fairness().ok();

        Ok(Self {
            thread: Some(thread),
            scheduler,
            enabled: true,
            attached: true,
            fairness,
        })
    }

    /// Whether the preemption driver thread is enabled and running.
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Stop the driver and join its helper thread.
    pub fn shutdown(&mut self) {
        // Hand fairness back to EL1 before the driver stops serving it.
        drop(self.fairness.take());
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
