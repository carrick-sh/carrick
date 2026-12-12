//! Re-export of the shared host signal ingress producer from `carrick-kernel`,
//! plus runtime-local helpers for x86 CPL0 retained metadata and tests.

#[cfg(test)]
pub(crate) use carrick_kernel::signal_ingress_producer::HostIngressStep;
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) use carrick_kernel::signal_ingress_producer::RingOwnerControl;
pub(crate) use carrick_kernel::signal_ingress_producer::{
    HostIngressTarget, HostSignalEntryAction, HostSignalIngressProducer,
};

/// Publish pending host-signal ingress for the loaded task `context` at a
/// stopped boundary: drain the host bridge into the native ingress queue
/// when the task is a native signal owner, or mark its EL1 host-work
/// doorbell when the bridge holds work it cannot target yet.
///
/// One owner for HVF (`ProductionHvpatchLoopState::publish_external_ingress`)
/// and Soft A64 (native owner-wait cancellation, #3918): the ingress must be
/// visible before an engine transfers a fatal owner wait to native custody.
pub(crate) fn publish_loaded_ingress(
    producer: &mut HostSignalIngressProducer,
    context: Option<&carrick_kernel::kernel::KernelContext>,
    host_signal: &dyn carrick_hal::HostSignalBridge,
) -> Result<(), carrick_kernel::run_result::RuntimeError> {
    let target = context.and_then(HostIngressTarget::from_context);
    if target.is_none() && producer.pending_event().is_none() {
        if let Some(context) = context
            && producer.entry_action(None, context.thread().registry_id(), host_signal)
                == HostSignalEntryAction::MarkPendingHostWorkAndEnter
        {
            carrick_el1_abi::mark_pending_host_work_for_task(
                carrick_el1_abi::El1TaskId::from_linux_tid(context.thread().key().tid.raw()),
            );
        }
        return Ok(());
    }
    let queue = carrick_el1_abi::signal_ingress_host().ok_or_else(|| {
        carrick_kernel::run_result::RuntimeError::Configuration(
            "native signal ingress has no shared reservation".into(),
        )
    })?;
    producer
        .publish(queue, target, |tid| host_signal.take_pending_event_for(tid))
        .map_err(|error| {
            carrick_kernel::run_result::RuntimeError::Configuration(format!(
                "external ingress: {error:?}"
            ))
        })?;
    Ok(())
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) fn retained_ring_owner_control<'a>(
    owner: &carrick_x86_cpl0_host::cpl0_boot::LoadedRingOwnerControl<'a>,
) -> RingOwnerControl<'a> {
    RingOwnerControl::from_parts(owner.binding(), owner.control())
}

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) fn cpl0_host_ingress_target(
    context: &carrick_kernel::kernel::KernelContext,
    owner: carrick_x86_cpl0_host::cpl0_boot::LoadedRingOwnerControl<'_>,
    loaded_generation: carrick_kernel::kernel::objects::ExecutionGeneration,
) -> Option<HostIngressTarget> {
    let target = HostIngressTarget::for_retained_ring_owner(
        context,
        retained_ring_owner_control(&owner),
        loaded_generation,
    );
    if target.is_some() {
        // The native guest updates retained control while it runs. The host
        // wait service samples this separate arena slot; copy eligibility at
        // each stopped boundary before a forwarded wait can enroll.
        let host_slot = context.thread().control_slot();
        let _ = host_slot
            .store_blocked_then_read_pending(owner.control().blocked(), host_slot.pending());
        host_slot.set_non_interrupting(owner.control().non_interrupting());
    }
    target
}

/// Custody of the host signal bridge's process globals for one test.
///
/// `carrick_signal_linux`'s pending sets are process-wide, so the guard holds
/// the binary's [`carrick_test_support::HostGlobalsLease`]: a test that
/// drains another test's pending signal cannot run beside it (#3674).
#[cfg(test)]
pub(crate) struct HostSignalBridgeGuard {
    test_name: &'static str,
    lease: carrick_test_support::HostGlobalsLease,
}

#[cfg(test)]
impl HostSignalBridgeGuard {
    pub(crate) fn acquire(test_name: &'static str) -> Self {
        let lease = carrick_test_support::HostGlobalsLease::acquire();
        assert_eq!(
            take_leaked_process_signal(&lease),
            None,
            "{test_name}: preceding test leaked a pending process signal in carrick_signal_linux::PROC_PENDING"
        );
        Self { test_name, lease }
    }

    /// The held lease, for publishing an EL1 region beside the bridge.
    pub(crate) fn lease(&self) -> &carrick_test_support::HostGlobalsLease {
        &self.lease
    }

    /// Publish a process-directed host signal while this guard holds the
    /// pending sets. The raw `carrick_signal_linux` writers are disallowed
    /// in this crate (`just lint-host-globals`): a test can only publish while it
    /// holds a guard, so no other test sees or consumes the signal (#3674).
    #[allow(
        clippy::disallowed_methods,
        reason = "the guard is the leased publisher"
    )]
    pub(crate) fn publish_process_signal(&self, signum: i32) {
        carrick_signal_linux::publish_process_signal(signum);
    }

    /// Publish a thread-directed host signal for `tid` under this guard.
    #[allow(
        clippy::disallowed_methods,
        reason = "the guard is the leased publisher"
    )]
    pub(crate) fn publish_pending_for(&self, tid: i32, signum: i32) {
        carrick_signal_linux::publish_pending_for(tid, signum);
    }

    /// Publish a process-directed timer signal under this guard.
    #[allow(
        clippy::disallowed_methods,
        reason = "the guard is the leased publisher"
    )]
    pub(crate) fn publish_process_timer_signal(
        &self,
        signum: i32,
        info: Option<carrick_signal_linux::PendingTimerInfo>,
    ) {
        carrick_signal_linux::publish_process_timer_signal(signum, info);
    }

    /// Consume `tid`'s next pending signal event under this guard.
    #[allow(
        clippy::disallowed_methods,
        reason = "the guard is the leased consumer"
    )]
    pub(crate) fn take_pending_event_for(
        &self,
        tid: i32,
    ) -> Option<carrick_signal_linux::PendingSignalEvent> {
        carrick_signal_linux::take_pending_event_for(tid)
    }

    /// Consume `tid`'s next pending signum under this guard.
    #[allow(
        clippy::disallowed_methods,
        reason = "the guard is the leased consumer"
    )]
    pub(crate) fn take_pending_for(&self, tid: i32) -> i32 {
        carrick_signal_linux::take_pending_for(tid)
    }

    /// Claim one signal `tid` does not block, under this guard.
    #[allow(
        clippy::disallowed_methods,
        reason = "the guard is the leased consumer"
    )]
    pub(crate) fn claim_unblocked_pending_for(
        &self,
        tid: i32,
        block_mask: carrick_abi::SigBlockMask,
    ) -> bool {
        carrick_signal_linux::claim_unblocked_pending_for(tid, block_mask)
    }

    /// Drop every pending host signal while this guard still holds them.
    pub(crate) fn clear_pending(&self) {
        clear_host_pending();
    }
}

/// Publish a thread-directed host signal for a test that holds the host
/// globals lease without a bridge guard (it publishes an EL1 region and
/// drives the native signal path itself). The lease is the custody.
#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "the caller's lease covers the pending sets"
)]
pub(crate) fn publish_pending_for_under_lease(
    _lease: &carrick_test_support::HostGlobalsLease,
    tid: i32,
    signum: i32,
) {
    carrick_signal_linux::publish_pending_for(tid, signum);
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "the guard's lease covers the pending sets"
)]
fn take_leaked_process_signal(
    _lease: &carrick_test_support::HostGlobalsLease,
) -> Option<carrick_signal_linux::PendingSignalEvent> {
    carrick_signal_linux::take_pending_event_for(0)
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "only the leased guard clears the pending sets"
)]
fn clear_host_pending() {
    carrick_signal_linux::clear_proc_pending();
    carrick_signal_linux::clear_thread_pending();
}

#[cfg(test)]
impl Drop for HostSignalBridgeGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.clear_pending();
            return;
        }
        let leaked_proc = take_leaked_process_signal(&self.lease);
        self.clear_pending();
        assert_eq!(
            leaked_proc, None,
            "{}: test completed without draining carrick_signal_linux::PROC_PENDING",
            self.test_name
        );
    }
}
