//! Hosted tests for the shared synchronous-fault lane in
//! [`super::carrier_loop`]: classification, owner handoff and pending
//! native-fault settlement. The HVPatch runtime (HVF/KVM aarch64) and the
//! soft AArch64 runner both call these functions, so their behaviour is
//! pinned here, where it runs in hosted CI on every OS (#3305).

use super::SyscallDispatcher;
use super::carrier_loop::{
    PendingNativeFault, SynchronousFaultDelivery, SynchronousFaultDeliveryError,
    classify_synchronous_fault, deliver_synchronous_fault_to_owner,
    settle_pending_native_synchronous_fault, take_settled_native_fault_verdict,
};
use carrick_hal::{NativeFaultSignalEntry, SignalInjection, ThreadId, TrapError};

const SIGSEGV: i32 = crate::linux_abi::LINUX_SIGSEGV;
const SIGBUS: i32 = crate::linux_abi::LINUX_SIGBUS;
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
/// The high host-alias hint `read_only_alias.rs` stores to.
const ALIAS_VA: u64 = 0x2100_0000_0000;
/// Asymmetric high-bit values, so a truncated or swapped word cannot match.
const HANDLER_VA: u64 = 0x0000_ffff_8765_4320;
const RESTORER_VA: u64 = 0x0000_ffff_1234_5670;
const INTERRUPTED_PC: u64 = 0x0000_aaaa_0040_1234;

#[derive(Default)]
struct FaultLaneTrap {
    protections: carrick_guest_mem::protections::MemoryProtections,
    no_native_fault_venue: bool,
    native_fault_entries: usize,
    injected: Option<SignalInjection>,
    owner_signal_wait_once: Option<carrick_el1_abi::PortalOwnerWait>,
}

impl carrick_guest_mem::GuestMemory for FaultLaneTrap {
    fn protections(&self) -> Option<carrick_guest_mem::LegacyProtectionRead<'_>> {
        Some(carrick_guest_mem::LegacyProtectionRead::borrowed(
            &self.protections,
        ))
    }

    fn read_bytes_raw(
        &self,
        address: u64,
        length: usize,
    ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
        Err(carrick_guest_mem::MemoryError::OutOfBounds { address, length })
    }

    fn write_bytes_raw(
        &mut self,
        address: u64,
        data: &[u8],
    ) -> Result<(), carrick_guest_mem::MemoryError> {
        Err(carrick_guest_mem::MemoryError::OutOfBounds {
            address,
            length: data.len(),
        })
    }
}

impl carrick_guest_mem::CurrentMmMemory for FaultLaneTrap {}

impl carrick_hal::SyscallTrap for FaultLaneTrap {
    fn next_syscall(&mut self) -> Result<Option<carrick_hal::RawSyscall>, TrapError> {
        Err(TrapError::UnsupportedPlatform)
    }

    fn current_pc(&self) -> Result<u64, TrapError> {
        Err(TrapError::UnsupportedPlatform)
    }

    fn complete_syscall(&mut self, _return_value: i64) -> Result<(), TrapError> {
        Err(TrapError::UnsupportedPlatform)
    }

    fn execve_into(
        &mut self,
        _new_image: &carrick_mem::memory::AddressSpace,
    ) -> Result<(), TrapError> {
        Err(TrapError::UnsupportedPlatform)
    }

    fn enter_native_fault_signal(&mut self) -> Result<NativeFaultSignalEntry, TrapError> {
        self.native_fault_entries += 1;
        Ok(if self.no_native_fault_venue {
            NativeFaultSignalEntry::NoVenue
        } else {
            NativeFaultSignalEntry::Entered
        })
    }

    fn inject_signal(&mut self, signal: SignalInjection) -> Result<(), TrapError> {
        if let Some(wait) = self.owner_signal_wait_once.take() {
            return Err(TrapError::OwnerSignalWait(wait));
        }
        self.injected = Some(signal);
        Ok(())
    }

    fn restore_from_sigframe(&mut self) -> Result<u64, TrapError> {
        Err(TrapError::UnsupportedPlatform)
    }
}

fn install_siginfo_handler(context: &crate::kernel::KernelContext, signum: i32) {
    let signal = crate::kernel::LinuxSignal::for_signal_number(signum).expect("signal");
    let mut caught = carrick_abi::LinuxSigaction::empty();
    caught.sa_handler = HANDLER_VA;
    caught.sa_restorer = RESTORER_VA;
    caught.sa_flags = carrick_abi::LINUX_SA_SIGINFO | carrick_abi::LINUX_SA_RESTORER;
    context.signal_authority().install_action(signal, caught);
}

fn commit_native_signal_owner(context: &crate::kernel::KernelContext) {
    let custody =
        carrick_core::lifecycle::MemberControlCustody::retain(context.thread().control_slot())
            .expect("retain control custody");
    custody.commit_registration();
    custody.commit_native_signal_owner();
    assert!(context.thread().control_slot().native_signal_owner());
}

fn this_tid(context: &crate::kernel::KernelContext) -> ThreadId {
    ThreadId::synthetic_for_tests(context.thread().key().tid.raw())
}

#[test]
fn classify_upgrades_maperr_to_accerr_only_on_a_protected_alias_page() {
    let dispatcher = SyscallDispatcher::new();
    let trap = FaultLaneTrap::default();
    trap.protections.set_no_access(ALIAS_VA, 4096, true);
    assert_eq!(
        classify_synchronous_fault(&trap, &dispatcher, SIGSEGV, SEGV_MAPERR, ALIAS_VA),
        (SIGSEGV, SEGV_ACCERR),
        "PROT_NONE alias page: a stage-1 translation fault is SEGV_ACCERR"
    );
    assert_eq!(
        classify_synchronous_fault(&trap, &dispatcher, SIGSEGV, SEGV_MAPERR, ALIAS_VA + 4096),
        (SIGSEGV, SEGV_MAPERR),
        "an untracked page next to it stays SEGV_MAPERR"
    );
    let read_only = FaultLaneTrap::default();
    read_only.protections.set_no_write(ALIAS_VA, 4096, true);
    assert_eq!(
        classify_synchronous_fault(&read_only, &dispatcher, SIGSEGV, SEGV_ACCERR, ALIAS_VA),
        (SIGSEGV, SEGV_ACCERR)
    );
    assert_eq!(
        classify_synchronous_fault(&trap, &dispatcher, SIGBUS, 2, ALIAS_VA),
        (SIGBUS, 2),
        "only SIGSEGV is reclassified"
    );
}

#[test]
fn carrier_owned_handler_receives_the_classified_siginfo_and_interrupted_pc() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.exact_signal_context_for_test();
    install_siginfo_handler(&context, SIGSEGV);
    let mut trap = FaultLaneTrap::default();
    trap.protections.set_no_access(ALIAS_VA, 4096, true);
    let (signum, si_code) =
        classify_synchronous_fault(&trap, &dispatcher, SIGSEGV, SEGV_MAPERR, ALIAS_VA);
    let delivery = deliver_synchronous_fault_to_owner(
        &mut trap,
        &dispatcher,
        &context,
        this_tid(&context),
        signum,
        si_code,
        ALIAS_VA,
        Some(INTERRUPTED_PC),
    )
    .expect("deliver");
    assert_eq!(delivery, SynchronousFaultDelivery::Injected);
    let injected = trap.injected.expect("handler frame injected");
    assert_eq!(injected.signum, SIGSEGV);
    assert_eq!(injected.handler, HANDLER_VA);
    assert_eq!(injected.sa_restorer, RESTORER_VA);
    assert_eq!(injected.interrupted_pc, Some(INTERRUPTED_PC));
    assert_eq!(injected.fault_siginfo, Some((SEGV_ACCERR, ALIAS_VA)));
    assert_eq!(injected.pending_syscall_retval, None);
    assert!(!injected.restart_syscall);
    assert_eq!(trap.native_fault_entries, 0);
}

#[test]
fn carrier_owned_default_disposition_terminates_without_a_frame() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.exact_signal_context_for_test();
    let mut trap = FaultLaneTrap::default();
    let delivery = deliver_synchronous_fault_to_owner(
        &mut trap,
        &dispatcher,
        &context,
        this_tid(&context),
        SIGSEGV,
        SEGV_ACCERR,
        ALIAS_VA,
        Some(INTERRUPTED_PC),
    )
    .expect("deliver");
    assert_eq!(delivery, SynchronousFaultDelivery::Terminate(SIGSEGV));
    assert!(trap.injected.is_none());
}

#[test]
fn native_owner_receives_the_published_fault_and_never_a_carrier_frame() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.exact_signal_context_for_test();
    commit_native_signal_owner(&context);
    // A stale carrier-side action must never be selected for a native owner.
    install_siginfo_handler(&context, SIGSEGV);
    let mut trap = FaultLaneTrap::default();
    let delivery = deliver_synchronous_fault_to_owner(
        &mut trap,
        &dispatcher,
        &context,
        this_tid(&context),
        SIGSEGV,
        SEGV_ACCERR,
        ALIAS_VA,
        Some(INTERRUPTED_PC),
    )
    .expect("deliver");
    assert_eq!(delivery, SynchronousFaultDelivery::Injected);
    assert_eq!(trap.native_fault_entries, 1);
    assert!(trap.injected.is_none());
    let control = context.thread().control_slot();
    let (signal, si_code, si_addr, default) = control.synchronous_fault().expect("published");
    assert_eq!(
        (signal.number(), si_code, si_addr, default),
        (SIGSEGV, SEGV_ACCERR, ALIAS_VA, false)
    );
    // Not yet a verdict: the owner has not chosen default termination.
    assert_eq!(take_settled_native_fault_verdict(control), None);
    assert!(control.synchronous_fault().is_some());

    // The owner selects default; the verdict is taken exactly once.
    control.synchronous_fault_default();
    assert_eq!(
        take_settled_native_fault_verdict(control),
        Some((SIGSEGV, SEGV_ACCERR, ALIAS_VA))
    );
    assert!(control.synchronous_fault().is_none());
    assert_eq!(take_settled_native_fault_verdict(control), None);
}

#[test]
fn native_owner_without_a_fault_venue_terminates_and_clears_the_slot() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.exact_signal_context_for_test();
    commit_native_signal_owner(&context);
    let mut trap = FaultLaneTrap {
        no_native_fault_venue: true,
        ..FaultLaneTrap::default()
    };
    let delivery = deliver_synchronous_fault_to_owner(
        &mut trap,
        &dispatcher,
        &context,
        this_tid(&context),
        SIGSEGV,
        SEGV_MAPERR,
        ALIAS_VA,
        None,
    )
    .expect("deliver");
    assert_eq!(delivery, SynchronousFaultDelivery::Terminate(SIGSEGV));
    assert!(
        context
            .thread()
            .control_slot()
            .synchronous_fault()
            .is_none()
    );
}

#[test]
fn synchronous_fault_owner_wait_leaves_signal_state_untouched_then_injects() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use std::num::NonZeroU64;

    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.exact_signal_context_for_test();
    let tid = this_tid(&context);
    let signal = crate::kernel::LinuxSignal::for_signal_number(SIGSEGV).expect("signal");
    let mut caught = carrick_abi::LinuxSigaction::empty();
    caught.sa_handler = HANDLER_VA;
    caught.sa_restorer = RESTORER_VA;
    caught.sa_flags = carrick_abi::LINUX_SA_SIGINFO
        | carrick_abi::LINUX_SA_RESTORER
        | carrick_abi::LINUX_SA_RESETHAND;
    context.signal_authority().install_action(signal, caught);

    let handle = unsafe {
        El1MmHandle::from_admitted_owner(
            NonZeroU64::new(1).unwrap(),
            ReservationMm::new(2).unwrap(),
            NonZeroU64::new(3).unwrap(),
        )
    };
    let wait = unsafe { PortalOwnerWait::from_owner(handle, PortalWaitCause::Reservations, 17) };
    let mut trap = FaultLaneTrap {
        owner_signal_wait_once: Some(wait),
        ..FaultLaneTrap::default()
    };

    let first = deliver_synchronous_fault_to_owner(
        &mut trap,
        &dispatcher,
        &context,
        tid,
        SIGSEGV,
        SEGV_MAPERR,
        ALIAS_VA,
        None,
    )
    .expect("first deliver");
    assert_eq!(first, SynchronousFaultDelivery::OwnerWait(wait));
    assert!(trap.injected.is_none());
    assert!(
        !dispatcher.signal_blocked(&context, tid, SIGSEGV),
        "OwnerSignalWait must not block SIGSEGV before inject succeeds"
    );
    assert!(
        dispatcher
            .registered_signal_handler(&context, SIGSEGV)
            .is_some(),
        "OwnerSignalWait must not trigger SA_RESETHAND before inject succeeds"
    );

    let second = deliver_synchronous_fault_to_owner(
        &mut trap,
        &dispatcher,
        &context,
        tid,
        SIGSEGV,
        SEGV_MAPERR,
        ALIAS_VA,
        None,
    )
    .expect("retry deliver");
    assert_eq!(second, SynchronousFaultDelivery::Injected);
    assert!(trap.injected.is_some());
    assert!(dispatcher.signal_blocked(&context, tid, SIGSEGV));
    assert!(
        dispatcher
            .registered_signal_handler(&context, SIGSEGV)
            .is_none(),
        "SA_RESETHAND must fire once inject succeeds"
    );
}

#[test]
fn native_owner_rejects_an_invalid_signal_number() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.exact_signal_context_for_test();
    commit_native_signal_owner(&context);
    let mut trap = FaultLaneTrap::default();
    let error = deliver_synchronous_fault_to_owner(
        &mut trap,
        &dispatcher,
        &context,
        this_tid(&context),
        0x7fff_0001,
        SEGV_MAPERR,
        ALIAS_VA,
        None,
    )
    .expect_err("invalid signal");
    assert!(matches!(
        error,
        SynchronousFaultDeliveryError::InvalidNativeSignal(0x7fff_0001)
    ));
    assert_eq!(trap.native_fault_entries, 0);
}

#[test]
fn pending_native_fault_reenters_then_settles_default_when_the_venue_is_gone() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.exact_signal_context_for_test();
    commit_native_signal_owner(&context);
    let control = context.thread().control_slot();
    let mut trap = FaultLaneTrap::default();
    assert_eq!(
        settle_pending_native_synchronous_fault(control, &mut trap).expect("settle"),
        PendingNativeFault::None
    );
    assert_eq!(trap.native_fault_entries, 0);

    let signal =
        carrick_personality_linux::signal::policy::Signal::from_number(SIGSEGV).expect("SIGSEGV");
    control.publish_synchronous_fault(signal, SEGV_ACCERR, ALIAS_VA);
    assert_eq!(
        settle_pending_native_synchronous_fault(control, &mut trap).expect("settle"),
        PendingNativeFault::Reentered
    );
    assert_eq!(trap.native_fault_entries, 1);

    trap.no_native_fault_venue = true;
    assert_eq!(
        settle_pending_native_synchronous_fault(control, &mut trap).expect("settle"),
        PendingNativeFault::DefaultTermination {
            signum: SIGSEGV,
            si_code: SEGV_ACCERR,
            si_addr: ALIAS_VA,
        }
    );
    // NoVenue marks the slot default, so the next turn retires without
    // entering the hook again.
    assert_eq!(
        settle_pending_native_synchronous_fault(control, &mut trap).expect("settle"),
        PendingNativeFault::DefaultTermination {
            signum: SIGSEGV,
            si_code: SEGV_ACCERR,
            si_addr: ALIAS_VA,
        }
    );
    assert_eq!(trap.native_fault_entries, 2);
    assert_eq!(
        take_settled_native_fault_verdict(control),
        Some((SIGSEGV, SEGV_ACCERR, ALIAS_VA))
    );
}
