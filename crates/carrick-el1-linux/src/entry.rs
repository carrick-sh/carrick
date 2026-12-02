//! Carrick in-guest EL1 kernel entry point, header, and panic handler.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(not(target_os = "none"))]
fn main() {}

fn carrier_fatal(reason: carrick_el1_abi::EntryBindingFatalReason) -> ! {
    #[cfg(target_os = "none")]
    carrick_el1::substrate::sched::hw::fatal_entry_binding(reason);
    #[cfg(not(target_os = "none"))]
    carrick_fatal::carrick_fatal!("el1::carrier_capabilities", "{reason:?}")
}

#[cfg(target_os = "none")]
core::arch::global_asm!(
    ".global CARRICK_EL1_IMAGE_CAPACITY",
    ".set CARRICK_EL1_IMAGE_CAPACITY, {bytes}",
    bytes = const carrick_el1_abi::EL1_IMAGE_SIZE.raw(),
);

/// In-guest syscall entry point called from the EL1 exception vector.
///
/// Every return toward EL0 (and every kicked interrupt leaving for the host)
/// first applies the thread's MM's pending host descriptor submissions
/// ([`carrick_el1::fault::drain_before_el0`]). A frame whose `esr` is
/// [`carrick_el1_abi::DESCRIPTOR_DRAIN_ESR`] is the host-driven drain call,
/// entered with the maintenance `hvc #1` as its return address.
///
/// Invoked with `frame` pointing to a [`carrick_el1_abi::TrapFrame`] allocated
/// on the per-vCPU EL1 kernel stack.
/// Also the entry of the vector's EL0 IRQ hook, which saves the same
/// [`carrick_el1_abi::TrapFrame`] with `esr == 0`.
///
/// Returns [`carrick_el1_abi::Action`] encoded as `u64`, built only by
/// `El1Exit::encode` (an idle exit carries proof that it vacated the slot,
/// #1100):
/// - 0 (`Action::Served`): The syscall was fully handled in-guest (or the
///   interrupt was); restore registers and issue `eret` back to guest EL0.
/// - 1 (`Action::Forward`): The syscall must be forwarded to the host; restore all
///   guest registers and branch to `mailbox_capture` (an interrupt: `hvc #4`).
/// - 2 (`Action::ServedWithWork`): served, and host work is pending.
/// - 3 (`Action::Idle`): the thread parked and the idle vCPU leaves for the
///   host with no thread on it (`hvc #5`), on the maintenance root with its
///   slot's occupancy word vacant.
///
/// # Safety
///
/// If `frame` is non-null, it must point to a valid, aligned, and mutable
/// [`carrick_el1_abi::TrapFrame`] on the calling vCPU's kernel stack.
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn carrick_el1_syscall(
    frame: *mut carrick_el1_abi::TrapFrame,
) -> carrick_el1::substrate::sched::ExitWord {
    use carrick_el1::substrate::sched::El1Exit;
    if frame.is_null() {
        return El1Exit::Forward.encode();
    }
    carrick_el1_linux::mm_portal::initialize_pending_forks();
    let frame_ref = unsafe { &mut *frame };
    if frame_ref.esr == carrick_el1_abi::MM_PORTAL_MAINTENANCE_ESR {
        carrick_el1_linux::mm_portal::serve_backing_maintenance_hw(frame_ref);
        return El1Exit::Served.encode();
    }
    if frame_ref.esr == carrick_el1_abi::MM_PORTAL_FORK_ESR {
        carrick_el1_linux::mm_portal::serve_fork_hw(frame_ref);
        return El1Exit::Served.encode();
    }
    if frame_ref.esr == carrick_el1_abi::MM_PORTAL_FORK_FINISH_ESR {
        carrick_el1_linux::mm_portal::finish_fork_hw(frame_ref);
        return El1Exit::Served.encode();
    }
    if frame_ref.esr == carrick_el1_abi::MM_PORTAL_BIND_ESR {
        carrick_el1_linux::mm_portal::bind_transfer_hw(frame_ref);
        return El1Exit::Served.encode();
    }
    if frame_ref.esr == carrick_el1_abi::MM_PORTAL_GRANT_ESR {
        carrick_el1_linux::mm_portal::serve_grant_hw(frame_ref);
        return El1Exit::Served.encode();
    }
    if frame_ref.esr == carrick_el1_abi::MM_PORTAL_SELECT_ESR {
        carrick_el1_linux::mm_portal::select_transfer_hw(frame_ref);
        return El1Exit::Served.encode();
    }
    if frame_ref.esr == carrick_el1_abi::MM_PORTAL_SERVICE_ESR {
        carrick_el1_linux::mm_portal::serve_transfer_hw(frame_ref);
        return El1Exit::Served.encode();
    }
    if frame_ref.esr == carrick_el1_abi::DESCRIPTOR_DRAIN_ESR {
        carrick_el1::fault::serve_host_drain_hw(frame_ref);
        return El1Exit::Served.encode();
    }
    if let Some(slot) = carrick_el1_abi::SlotId::from_index(frame_ref.slot as usize) {
        let zone =
            unsafe { &*(carrick_el1_abi::EL1_ZONE_BASE as *const carrick_el1_abi::ZoneTables) };
        let capabilities = zone.carrier_capabilities().unwrap_or_else(|| {
            carrier_fatal(carrick_el1_abi::EntryBindingFatalReason::CarrierCapabilitiesMissing)
        });
        let frequency =
            carrick_guest_arch::InterruptBackend::frequency(&mut carrick_el1::isa::signal_clock())
                .unwrap_or_else(|_| {
                    carrier_fatal(carrick_el1_abi::EntryBindingFatalReason::CounterFrequencyMissing)
                });
        if frequency != capabilities.counter_frequency() {
            carrier_fatal(carrick_el1_abi::EntryBindingFatalReason::CounterFrequencyMismatch);
        }
        if zone.counter_frequency().is_none() {
            zone.publish_counter_frequency(frequency);
        }
        let now = carrick_el1::substrate::sched::ThreadCpu::now(
            &carrick_el1::substrate::sched::HardwareCpu,
        );
        zone.cpu_enter_ring(
            slot,
            zone.current_record_ref(slot),
            carrick_sched_core::CounterTick::new(now),
        );
    }
    let counters_ref =
        unsafe { &*(carrick_el1_abi::EL1_COUNTERS_BASE as *const carrick_el1_abi::Counters) };
    let mut fault = carrick_el1_linux::cow_resolver::FaultExit::default();
    // This exception owns any host record its ring dispatch stages; its
    // native exit consumes it.
    let staged = carrick_el1_linux::dispatch::StagedRingRecord::open(frame_ref.slot as usize);
    let action = carrick_el1_linux::dispatch::dispatch_entry(frame_ref, counters_ref, &mut fault);
    let action = carrick_el1::fault::drain_before_el0_hw(frame_ref, action);
    let action = carrick_el1_linux::dispatch::capture_native_service_exit(
        frame_ref,
        action,
        fault,
        staged,
        counters_ref,
    );
    carrick_el1_linux::dispatch::seal_entry_exit(frame_ref, action).encode()
}

/// Observable bare-metal panic handler.
///
/// When running in-guest at EL1 (`target_os = "none"`), standard output facilities
/// are unavailable. To ensure a panic is observable by the host, this handler writes
/// [`carrick_el1_abi::PANIC_SENTINEL`] (`0xDEAD_CAFE_DEAD_BEEF`) into the last counter
/// slot (`carrick_el1_abi::PANIC_SENTINEL_SYSCALL_NR` = 511) of both `served` and
/// `forwarded` counters in the shared `Counters` page.
///
/// Host diagnostic tools (`carrick trace`, `carrick-lldb`, test assertions) inspecting
/// the `Counters` page can immediately detect this distinctive sentinel rather than
/// mistaking a panic for an unresponsive hang.
#[cfg(target_os = "none")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let counters =
        unsafe { &*(carrick_el1_abi::EL1_COUNTERS_BASE as *const carrick_el1_abi::Counters) };
    counters.served[carrick_el1_abi::PANIC_SENTINEL_SYSCALL_NR].store(
        carrick_el1_abi::PANIC_SENTINEL,
        core::sync::atomic::Ordering::Relaxed,
    );
    counters.forwarded[carrick_el1_abi::PANIC_SENTINEL_SYSCALL_NR].store(
        carrick_el1_abi::PANIC_SENTINEL,
        core::sync::atomic::Ordering::Relaxed,
    );
    let (line, column) = info.location().map_or((0, 0), |location| {
        (u64::from(location.line()), u64::from(location.column()))
    });
    let detail = carrick_el1::fault::panic_publication_detail();
    unsafe {
        core::arch::asm!(
            "hvc #3",
            in("x0") carrick_el1_abi::PANIC_SENTINEL,
            in("x1") line,
            in("x2") column,
            in("x3") detail,
        );
    }
    loop {
        core::hint::spin_loop();
    }
}
