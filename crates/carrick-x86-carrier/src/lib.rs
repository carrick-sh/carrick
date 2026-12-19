#![cfg_attr(target_os = "none", no_std)]

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
extern crate alloc as rust_alloc;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod entry;
#[cfg(all(target_arch = "x86_64", any(test, target_os = "none")))]
pub mod exec_build;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod initial_boot;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod native_execution;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod native_irq;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod personality;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod table_span;
// The admission is plain arithmetic, so its tests run on the host.
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
mod table_admission;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub use personality::{
    CallContext, ControlFlow, EntryDecodeError, ExecutionContext, OwnedContinuation, Personality,
    PersonalityAbi, TerminationKind, TerminationRequest, TerminationStatus, UserCopy,
};

/// Ring host work while the publishing task still owns the CPU slot.
/// The host consumes the flags before this call returns to the guest.
pub fn settle_owed_before_switch(
    task: &carrick_el1_abi::CurrentTask,
    mut pending: impl FnMut() -> bool,
    ring: impl FnOnce(),
) {
    if pending() || task.linux.served_boundary_pending() {
        ring();
    }
}

/// The tail of a return to user mode: its invalidation check, the wakes its
/// drain owes, and the host work this CPU's task carries.
///
/// `validate` is the return's TLB generation check; it may drain a
/// shootdown this CPU owed, and `drained` then reports it. `notify_drained`
/// wakes the waiters parked on that drain. `pending` reads this CPU's
/// host-work doorbell word and `ring` crosses to the host for it.
///
/// The notification can wake a fault parked on the carrier's reservation
/// pool, and handing that homed record to the host's completion chain marks
/// this CPU's task with host work (#4223). Only a host boundary drains the
/// chain: a mark left at a return stays behind while this CPU runs user
/// code, and the woken thread never runs. The mark may come from this
/// return's drain, or from earlier on the same kernel entry (a page fault's
/// entry notifies the drains it finds). So the tail rings whatever the word
/// holds before user mode, and runs the invalidation check again after the
/// ring, a host exit. It rings again only for a further drain, so a host
/// that leaves the word set costs one ring, and the tail ends with the
/// shootdowns posted to this CPU.
pub fn settle_user_return<E>(
    mut validate: impl FnMut() -> Result<(), E>,
    mut drained: impl FnMut() -> bool,
    mut notify_drained: impl FnMut(),
    mut pending: impl FnMut() -> bool,
    mut ring: impl FnMut(),
) -> Result<(), E> {
    let mut rang = false;
    loop {
        validate()?;
        let drain = drained();
        if drain {
            notify_drained();
        }
        if !pending() || (rang && !drain) {
            return Ok(());
        }
        ring();
        rang = true;
    }
}

#[cfg(test)]
mod user_return_tests;

#[macro_export]
macro_rules! export_carrier {
    ($personality:ty) => {
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        // SAFETY: no_mangle hardware entry called by assembly on SYSCALL.
        #[unsafe(no_mangle)]
        pub extern "C" fn carrick_x86_enter(
            frame: &mut $crate::entry::NativeFrame,
            binding: &$crate::entry::CpuBinding,
            early_xstate: &mut $crate::entry::XsaveArea,
        ) {
            $crate::entry::carrier_enter::<$personality>(frame, binding, early_xstate);
        }

        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        // SAFETY: no_mangle hardware return validator called by assembly before SYSRET/IRET.
        #[unsafe(no_mangle)]
        pub extern "C" fn carrick_x86_validate_return(
            frame: &mut $crate::entry::NativeFrame,
            xsave: &mut $crate::entry::XsaveArea,
        ) {
            $crate::entry::carrier_validate_return::<$personality>(frame, xsave);
        }

        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        // SAFETY: no_mangle hardware IRQ entry called by assembly interrupt stub.
        #[unsafe(no_mangle)]
        // SAFETY: assembly stub provides valid, non-aliased frame and xsave pointers.
        pub unsafe extern "C" fn carrick_x86_receive_irq(
            vector: u32,
            frame: *mut $crate::entry::InterruptFrame,
            xsave: *mut $crate::entry::XsaveArea,
        ) {
            // SAFETY: caller guarantees valid interrupt frame and xsave pointers.
            unsafe {
                $crate::native_irq::carrier_receive_irq::<$personality>(vector, frame, xsave);
            }
        }

        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        // SAFETY: no_mangle hardware #PF handler called by assembly on vector 14.
        #[unsafe(no_mangle)]
        pub extern "C" fn carrick_x86_handle_user_page_fault(
            frame: &mut $crate::entry::PageFaultStack,
            fpstate: &$crate::entry::XsaveArea,
        ) -> u64 {
            let code = <$personality as $crate::personality::Personality>::handle_page_fault(
                frame, fpstate,
            );
            // A resolved fault (0) returns to user: the last-chance delivery
            // point for the reschedule IPIs this CPU owes (#3083). An
            // unresolved one goes to its own report, which an APIC fault
            // must not supersede.
            if code == 0 {
                $crate::entry::settle_served_fault_return::<$personality>();
                carrick_el1::isa::x86::interrupt::deliver_owed_resched_before_user(
                    carrick_el1::isa::x86::interrupt::UserReturn::PageFault,
                );
            }
            code
        }

        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        // SAFETY: no_mangle boot entry called by initial boot header stub.
        #[unsafe(no_mangle)]
        pub extern "C" fn carrick_x86_initial_boot(request_va: u64) -> ! {
            $crate::initial_boot::carrier_initial_boot::<$personality>(request_va)
        }

        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        // SAFETY: no_mangle peer boot entry called by initial boot header stub.
        #[unsafe(no_mangle)]
        pub extern "C" fn carrick_x86_peer_boot() -> ! {
            $crate::initial_boot::carrier_peer_boot::<$personality>()
        }

        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        // SAFETY: no_mangle fixture hold hook invoked by x86 kernel shootdown.
        #[unsafe(no_mangle)]
        pub extern "Rust" fn carrick_fixture_hold_check(
            table: &carrick_el1::isa::x86::context::native::ShootdownTable,
            target_mode: u32,
        ) -> Result<(), carrick_el1::isa::ArchError> {
            $crate::personality::Personality::fixture_hold_check(
                &<$personality as core::default::Default>::default(),
                table,
                target_mode,
            )
        }

        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        #[panic_handler]
        fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
            $crate::entry::fatal_panic(info)
        }
    };
}
