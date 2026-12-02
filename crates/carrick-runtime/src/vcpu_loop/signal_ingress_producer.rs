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
    owner: carrick_x86_cpl0_host::cpl0_boot::LoadedRingOwnerControl<'a>,
    loaded_generation: carrick_kernel::kernel::objects::ExecutionGeneration,
) -> RingOwnerControl<'a> {
    let mut binding = owner.binding();
    binding.generation = carrick_el1_abi::SnapshotGeneration::from_raw(loaded_generation.raw());
    RingOwnerControl::from_parts(binding, owner.control())
}

#[cfg(test)]
pub(crate) struct HostSignalBridgeGuard {
    test_name: &'static str,
}

#[cfg(test)]
impl HostSignalBridgeGuard {
    pub(crate) fn acquire(test_name: &'static str) -> Self {
        assert_eq!(
            carrick_signal_linux::take_pending_event_for(0),
            None,
            "{test_name}: preceding test leaked a pending process signal in carrick_signal_linux::PROC_PENDING"
        );
        Self { test_name }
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
