//! Re-export of the shared host signal ingress producer from `carrick-kernel`,
//! plus runtime-local helpers for x86 CPL0 retained metadata and tests.

#[cfg(test)]
pub(crate) use carrick_kernel::signal_ingress_producer::HostIngressStep;
#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) use carrick_kernel::signal_ingress_producer::RingOwnerControl;
pub(crate) use carrick_kernel::signal_ingress_producer::{
    HostIngressTarget, HostSignalIngressProducer,
};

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
            carrick_signal_linux::take_pending_event_for(0),
            None,
            "{test_name}: preceding test leaked a pending process signal in carrick_signal_linux::PROC_PENDING"
        );
        Self { test_name, lease }
    }

    /// The held lease, for publishing an EL1 region beside the bridge.
    pub(crate) fn lease(&self) -> &carrick_test_support::HostGlobalsLease {
        &self.lease
    }
}

#[cfg(test)]
impl Drop for HostSignalBridgeGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            carrick_signal_linux::clear_proc_pending();
            carrick_signal_linux::clear_thread_pending();
            return;
        }
        let leaked_proc = carrick_signal_linux::take_pending_event_for(0);
        carrick_signal_linux::clear_proc_pending();
        carrick_signal_linux::clear_thread_pending();
        assert_eq!(
            leaked_proc, None,
            "{}: test completed without draining carrick_signal_linux::PROC_PENDING",
            self.test_name
        );
    }
}
