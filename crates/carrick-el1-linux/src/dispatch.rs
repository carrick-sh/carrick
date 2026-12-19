//! Linux syscall dispatch and completion mapping.
extern crate alloc;

use super::cow_resolver::dispatch_fault;
use super::{file, inotify, ipc, lifecycle, sched};
use crate::file::UserCopy;
use crate::sched::LinuxSchedEntry;
use carrick_el1::memory;
use carrick_el1_abi::{
    Action, Counters, CurrentTask, DELEGATED_STATE_GUEST, DelegatedFile, DelegatedInotify,
    DelegatedOpenFile, FdMapSlot, InotifyNameCache, MAX_DELEGATED_FILES, MAX_ZONE_OPEN_FILES,
    SlotId, TrapFrame, ZoneTables, fd_map_lookup,
};
#[cfg(target_os = "none")]
use carrick_el1_abi::{
    EL1_CURRENT_TASKS_BASE, EL1_FD_MAP_BASE, EL1_INOTIFY_TABLE_BASE, EL1_NAME_CACHE_BASE,
    EL1_OBJECT_TABLE_BASE, EL1_OPEN_FILE_TABLE_BASE, EL1_STACK_SLOTS, EL1_ZONE_BASE,
    FD_MAP_CAPACITY, MAX_DELEGATED_INOTIFY,
};
use carrick_personality_linux::abi::entry::{LinuxTaskState, SyscallResult};
use carrick_personality_linux::dispatch::SyscallFrame;
use carrick_personality_linux::dispatch::{EntryCounters, LifecycleWorkCounters};
use carrick_personality_linux::dispatch::{FamilyCompletion, PendingFamilies};
#[cfg(target_os = "none")]
use carrick_personality_linux::pending_anonymous::{DelegatedStep, PermissionStep, RetirementStep};
use carrick_personality_linux::pending_file::PendingFileVenue;
use core::sync::atomic::Ordering;

/// ARM frame access is retained for scheduler/IPC park leaves that have not
/// yet acquired an ISA-neutral saved-context contract.
#[derive(::core::clone::Clone, ::core::marker::Copy)]
pub enum PollTimeoutKind {
    Milliseconds,
    Timespec,
}

#[derive(::core::clone::Clone, ::core::marker::Copy)]
pub enum PollSignalMask {
    Inherit,
    Replace(carrick_signal_core::SignalSet),
}

use carrick_personality_linux::native_host_file::ppoll_timeout_ms;

/// Futex owner preparation can finish synchronously without a syscall result.
/// Preserve the input registers and re-enter the ISA's syscall instruction.
fn futex_lifecycle_effect(
    frame: &mut impl GuestDispatchFrame,
    outcome: &lifecycle::LifecycleOutcome,
) -> FamilyCompletion {
    if matches!(outcome, lifecycle::LifecycleOutcome::Redispatch) {
        frame.restart_syscall();
    }
    lifecycle::lifecycle_effect(outcome)
}

pub trait GuestDispatchFrame: SyscallFrame {
    fn native_number(&self) -> carrick_guest_arch::NativeOrdinal;
    fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet;
    /// Whether this execution venue settles owed work at an owned wait's
    /// park boundary and after restoring a signal frame before guest return.
    fn settles_owed_work_at_continuation_boundary(&self) -> bool {
        false
    }
    fn crossing_strict(&self, arm_policy: impl FnOnce() -> bool) -> bool {
        match self.crossing_set() {
            carrick_personality_linux::crossing::HostCrossingSet::X86 => true,
            carrick_personality_linux::crossing::HostCrossingSet::Aarch64 => arm_policy(),
        }
    }
    /// Whether this native call has the poll argument contract.
    fn may_serve_poll(&self) -> bool {
        false
    }
    fn poll_timeout_kind(&self) -> PollTimeoutKind {
        PollTimeoutKind::Timespec
    }
    fn may_serve_descriptor(&self) -> bool {
        false
    }
    fn preflight_host_crossing(
        &mut self,
        _ordinal: u64,
    ) -> carrick_personality_linux::dispatch::HostCrossingPreflight {
        carrick_personality_linux::dispatch::HostCrossingPreflight::Proceed
    }
    /// Stage an unserved call on the venue's retained host-file owner ahead
    /// of the crossing table. ARM stages after its `Forward` route instead.
    fn stage_native_host_file(&mut self) -> bool {
        false
    }
    /// Whether this venue publishes a record the ring built for the current
    /// call ([`Self::stage_ring_record`]) after the call's `Forward`, and
    /// reruns the call once the carrier settles it. Only a native owner's
    /// venue does; a ring owner that keeps an operation for the rerun asks
    /// first, before any effect.
    fn accepts_ring_record(&self) -> bool {
        false
    }
    /// Retain a host record the ring built for the current call. Called
    /// only after [`Self::accepts_ring_record`] answered `true`; the venue
    /// publishes it in place of staging the call itself.
    // The venue retains the boxed record; the default has no venue.
    #[allow(clippy::boxed_local)]
    fn stage_ring_record(&mut self, _record: alloc::boxed::Box<[u8]>) {
        crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
    }
    /// Whether this call has already staged a ring record for the carrier to
    /// publish on `Forward` (e.g. a readiness set's `ReadinessSetCtl`). A
    /// staged call MUST return `Forward` to the venue and never fall through
    /// to a second poll/readiness route while its operation token is retained.
    fn has_staged_ring_record(&self) -> bool {
        false
    }
    /// The stage just retained names no host request: the call stays with
    /// its ring owner.
    fn staged_for_ring_owner(&self) -> bool {
        false
    }
    fn release_host_object(
        &mut self,
        _binding: carrick_el1_abi::HostObjectBinding,
        _handle: u32,
        _incarnation: u64,
    ) -> bool {
        false
    }
    /// ISA mechanics for an unpublished native thread context. The shared
    /// lifecycle owner supplies Linux's stack, TLS and return policy.
    fn can_capture_thread_child(
        &self,
        _stack: carrick_guest_arch::UserVa,
        _tls: Option<carrick_guest_arch::UserVa>,
    ) -> bool {
        false
    }
    fn capture_x86_thread_child(
        &self,
        _child: &mut carrick_sched_core::ParkedContextWords,
        _context: &lifecycle::ChildContext,
    ) -> bool {
        false
    }
    /// Rewind the unchanged call for a rerun after this venue's work
    /// boundary settles owed host work. Overridden by live ISA frames
    /// (`TrapFrame` on ARM, `X86Adapter` on x86 CPL0); `false` only for
    /// venues without a rewindable syscall frame.
    fn rerun_after_owed_work(&mut self) -> bool {
        false
    }
    /// Re-enter this ISA's syscall instruction after argument preparation.
    /// The frame's own position says where its PC sits, so a call already
    /// rewound is never rewound again (#2900).
    fn restart_syscall(&mut self) {
        let frame = self
            .arm_frame()
            .unwrap_or_else(|| invalid_completion(NativeInvariant::EntryBinding));
        rewind_live_frame(frame);
    }
    /// The PC of this call's syscall instruction, where a parked operation
    /// re-executes it: from the frame's own position, as
    /// [`Self::restart_syscall`] rewinds it (#2900). `None` is a corrupt
    /// position or an underflowing PC.
    fn operation_resume_pc(
        &self,
    ) -> Option<carrick_el1::substrate::sched::object_wait::OperationResumePc> {
        carrick_el1::substrate::sched::object_wait::OperationResumePc::new(
            carrick_guest_arch::SyscallReturnFrame::syscall_pc(self.arm_frame_ref()?)?,
        )
    }
    fn arm_frame(&mut self) -> Option<&mut TrapFrame>;
    fn arm_frame_ref(&self) -> Option<&TrapFrame>;
    fn arm_scheduler(&self) -> bool;
    fn robust_publications(&self) -> Option<&core::sync::atomic::AtomicU64>;
    /// Distinguish an ISA-only refusal from a family or venue refusal.
    fn record_isa_unsupported_forward(&self) {}
    fn restore_signal_frame(
        &mut self,
        copy_in: &mut dyn carrick_personality_linux::lifecycle::UserCopy,
    ) -> Result<
        carrick_personality_linux::signal::RestoredSignalFrame,
        carrick_syscall_abi::LinuxErrno,
    > {
        let _ = copy_in;
        Err(carrick_personality_linux::abi::signal::LINUX_ENOSYS)
    }
    fn setup_signal_frame(
        &mut self,
        params: carrick_personality_linux::signal::SignalFrameParams,
        siginfo: Option<&[u8]>,
        copy_out: &mut dyn carrick_personality_linux::lifecycle::UserCopy,
    ) -> Result<carrick_guest_arch::UserVa, carrick_syscall_abi::LinuxErrno> {
        let _ = (params, siginfo, copy_out);
        Err(carrick_personality_linux::abi::signal::LINUX_ENOSYS)
    }
    /// Query exact host-bound descriptions through the carrier. A blocking
    /// adapter suspends inside this call and resumes the same guest poll.
    fn query_host_readiness(
        &mut self,
        _entries: &mut [carrick_el1_abi::HostReadinessEntry],
        _timeout_ms: i32,
        _sig_mask: PollSignalMask,
    ) -> Option<i64> {
        None
    }
}

#[cfg(test)]
mod operation_resume_pc_tests {
    use super::GuestDispatchFrame;
    use carrick_guest_arch::{SavedSyscallPc, SavedSyscallPcWord};

    /// A parked operation re-executes its call's `SVC`, found from the
    /// frame's own position as x86's is (#2900): a frame already on its
    /// `SVC` is not moved back again, and a PC with no instruction before
    /// it names none.
    #[test]
    fn arm_operation_resume_pc_reads_the_frame_position() {
        let frame = |elr, position| carrick_el1_abi::TrapFrame {
            elr,
            syscall_position: SavedSyscallPcWord::new(position),
            ..Default::default()
        };
        let pc =
            |frame: &carrick_el1_abi::TrapFrame| frame.operation_resume_pc().map(|pc| pc.raw());
        assert_eq!(
            pc(&frame(0x4004, SavedSyscallPc::AfterSyscall)),
            Some(0x4000)
        );
        assert_eq!(pc(&frame(0x4000, SavedSyscallPc::AtSyscall)), Some(0x4000));
        assert_eq!(pc(&frame(0, SavedSyscallPc::AfterSyscall)), None);
        let mut corrupt = frame(0x4004, SavedSyscallPc::AfterSyscall);
        corrupt.syscall_position = SavedSyscallPcWord::from_stored(7);
        assert_eq!(pc(&corrupt), None);
    }
}

#[cfg(test)]
mod poll_timeout_tests {
    #[test]
    fn ppoll_timeout_rounds_up_and_rejects_invalid_nanoseconds() {
        assert_eq!(super::ppoll_timeout_ms(0, 1), Ok(1));
        assert_eq!(super::ppoll_timeout_ms(0, 999_999), Ok(1));
        assert_eq!(super::ppoll_timeout_ms(0, 1_000_001), Ok(2));
        assert_eq!(
            super::ppoll_timeout_ms(0, 1_000_000_000),
            Err(carrick_syscall_abi::LINUX_EINVAL)
        );
        assert_eq!(
            super::ppoll_timeout_ms(-1, 0),
            Err(carrick_syscall_abi::LINUX_EINVAL)
        );
        assert_eq!(super::ppoll_timeout_ms(i64::MAX, 999_999_999), Ok(i32::MAX));
    }
}

impl GuestDispatchFrame for TrapFrame {
    fn native_number(&self) -> carrick_guest_arch::NativeOrdinal {
        carrick_guest_arch::NativeOrdinal::new(self.x[8])
    }
    /// A native owner's SVC: its `Forward` reaches [`native_host_file_stage`],
    /// which publishes the retained record first.
    ///
    /// Owed host work under the strict allowlist turns an effect-free
    /// `Forward` into the host replay boundary (`ServedWithWork`), which
    /// settles that work and replays this SVC before any record publishes.
    /// The set is then "not now": it stages nothing (its host members leave
    /// the call unrouted, effect-free) and the replay builds it again.
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    fn accepts_ring_record(&self) -> bool {
        (self.esr >> 26) & 0x3f == 0x15
            && arm_native_entry(self).is_some_and(|(task, ..)| {
                // SAFETY: ARM entry maps the ABI aperture for the lifetime of EL1.
                let strict = unsafe { carrick_el1_abi::aperture_control() }.is_strict();
                !(strict && task.linux.has_pending_host_work())
            })
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    fn stage_ring_record(&mut self, record: alloc::boxed::Box<[u8]>) {
        arm_ring_record::stage(self.slot as usize, record);
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    fn has_staged_ring_record(&self) -> bool {
        arm_ring_record::has_staged(self.slot as usize)
    }
    /// A host test stands in for the native venue that publishes the record.
    #[cfg(test)]
    fn accepts_ring_record(&self) -> bool {
        test_ring_record::accepts()
    }
    #[cfg(test)]
    fn stage_ring_record(&mut self, record: alloc::boxed::Box<[u8]>) {
        test_ring_record::stage(record);
    }
    #[cfg(test)]
    fn has_staged_ring_record(&self) -> bool {
        test_ring_record::has_staged()
    }
    fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet {
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64
    }
    fn rerun_after_owed_work(&mut self) -> bool {
        carrick_guest_arch::SyscallReturnFrame::rewind_to_syscall(self).is_some()
    }
    fn may_serve_poll(&self) -> bool {
        self.x[8] == carrick_syscall_abi::nr::PPOLL.raw()
    }
    fn arm_frame(&mut self) -> Option<&mut TrapFrame> {
        Some(self)
    }
    fn arm_scheduler(&self) -> bool {
        true
    }
    fn arm_frame_ref(&self) -> Option<&TrapFrame> {
        Some(self)
    }
    fn robust_publications(&self) -> Option<&core::sync::atomic::AtomicU64> {
        None
    }
}

/// Put a live ARM frame's PC on its `SVC` from the position it carries. A
/// corrupt position or an underflowing PC names no call to rerun.
fn rewind_live_frame(frame: &mut TrapFrame) {
    if carrick_guest_arch::SyscallReturnFrame::rewind_to_syscall(frame).is_none() {
        invalid_completion(NativeInvariant::EntryBinding)
    }
}

/// T2's SVC integration point. A Work result is an owned continuation, not a
/// completed syscall and not permission to enter the host syscall dispatcher.
pub enum AnonymousReservationRoute {
    Action(Action),
    Work(memory::PendingReservationSyscall),
    Unavailable(memory::reservations::Refusal),
}

pub fn dispatch_anonymous_with_reservations(
    frame: &mut TrapFrame,
    counters: &Counters,
    current: &CurrentTask,
    model: &mut memory::reservations::Reservations<'_>,
) -> AnonymousReservationRoute {
    use carrick_personality_linux::dispatch::ReservationDecision;
    let decision = match memory::decide_anonymous_syscall(frame, current, model) {
        memory::ReservationDisposition::Forward => ReservationDecision::Forward,
        memory::ReservationDisposition::Return(value) => ReservationDecision::Return(value),
        // The serving call commits its own decision under this guard.
        memory::ReservationDisposition::Policy(change) => match model.commit_policy(change) {
            Ok(value) => ReservationDecision::Return(value as i64),
            Err(reason) => ReservationDecision::Unavailable(reason),
        },
        memory::ReservationDisposition::Work(work) => ReservationDecision::Work(work),
        memory::ReservationDisposition::Unavailable(reason) => {
            ReservationDecision::Unavailable(reason)
        }
    };
    let entry = EntryCounters {
        served: &counters.served,
        forwarded: &counters.forwarded,
    };
    let route = carrick_personality_linux::dispatch::dispatch_anonymous(decision, |served| {
        if served {
            entry.served(frame.x[8]);
        } else {
            entry.forwarded(frame.x[8]);
        }
    });
    match route {
        ReservationDecision::Forward => AnonymousReservationRoute::Action(Action::Forward),
        ReservationDecision::Return(value) => {
            frame.x[0] = value as u64;
            AnonymousReservationRoute::Action(Action::Served)
        }
        ReservationDecision::Work(work) => AnonymousReservationRoute::Work(work),
        ReservationDecision::Unavailable(reason) => AnonymousReservationRoute::Unavailable(reason),
    }
}

/// The shared-record layout this image was built against; the image header
/// points at it and the host refuses an image whose value differs
/// (`carrick_el1_abi::check_image_abi`).
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
#[used]
pub static CARRICK_EL1_ABI_HASH: u64 = carrick_el1_abi::EL1_ABI_LAYOUT_HASH;

// Literal layout pins for the packed editor word on the ARM EL1 image ABI (#3633).
const _: () = assert!(core::mem::size_of::<carrick_sched_core::spaces::SpaceEntry>() == 384);
const _: () = assert!(core::mem::align_of::<carrick_sched_core::spaces::SpaceEntry>() == 64);
const _: () = assert!(carrick_sched_core::SPACE_ENTRY_ACTIVE_EDITOR_OFFSET == 48);
const _: () = assert!(carrick_sched_core::EDITOR_WORD_LAYOUT_VERSION == 1);
const _: () = assert!(
    carrick_sched_core::EDITOR_HOLDER_SHIFT == 0 && carrick_sched_core::EDITOR_HOLDER_BITS == 16
);
const _: () = assert!(
    carrick_sched_core::FORK_INTENT_RECORD_SHIFT == 16
        && carrick_sched_core::FORK_INTENT_RECORD_BITS == 12
);
const _: () = assert!(
    carrick_sched_core::FORK_INTENT_SERIAL_SHIFT == 28
        && carrick_sched_core::FORK_INTENT_SERIAL_BITS == 36
);

/// Dispatch an in-guest Linux syscall at EL1.
pub fn dispatch_syscall(frame: &mut TrapFrame, counters: &Counters) -> Action {
    #[cfg(target_os = "none")]
    {
        let current_tasks: &'static [CurrentTask; EL1_STACK_SLOTS as usize] =
            unsafe { &*(EL1_CURRENT_TASKS_BASE as *const [CurrentTask; EL1_STACK_SLOTS as usize]) };
        if let Some(task) = current_tasks.get(frame.slot as usize) {
            counters.record_syscall_frame(
                carrick_el1_abi::SyscallFrameSource::FreshTrap,
                frame,
                crate::common_entry::execution_binding(task),
            );
        }
        let fd_map = unsafe { &*(EL1_FD_MAP_BASE as *const [FdMapSlot; FD_MAP_CAPACITY]) };
        let object_table =
            unsafe { &*(EL1_OBJECT_TABLE_BASE as *const [DelegatedFile; MAX_DELEGATED_FILES]) };
        let open_table = unsafe {
            &*(EL1_OPEN_FILE_TABLE_BASE as *const [DelegatedOpenFile; MAX_ZONE_OPEN_FILES])
        };
        let inotify_table = unsafe {
            &*(EL1_INOTIFY_TABLE_BASE as *const [DelegatedInotify; MAX_DELEGATED_INOTIFY])
        };
        let name_cache = unsafe { &*(EL1_NAME_CACHE_BASE as *const InotifyNameCache) };
        let zone: &'static ZoneTables = unsafe { &*(EL1_ZONE_BASE as *const ZoneTables) };
        let cache_lookup = |handle| carrick_el1_abi::delegated_file_cache_va(handle) as *mut u8;
        #[cfg(target_arch = "aarch64")]
        let slot = SlotId::from_index(frame.slot as usize);
        #[cfg(target_arch = "aarch64")]
        {
            use super::native_process_runtime::NativeThreadGroupOwner;

            let (nr, flags) = (frame.x[8], frame.x[0]);
            // A process creation this carrier refuses is never the owner's:
            // it leaves the ring for the carrier's counted refusal (#3675).
            let carrier_refused = arm_carrier_refuses_process_creation(zone, nr, flags);
            // Without a published lifecycle no owner can retain this thread.
            let unowned = !carrier_refused
                && arm_process_call_claimed(nr, flags, RootExecServer::HostForward, || {
                    NativeThreadGroupOwner::Unowned
                });
            let (Some(slot), Some(task)) = (slot, current_tasks.get(frame.slot as usize)) else {
                return refuse_owner_process_call(frame, counters, current_tasks);
            };
            let Some((page, control)) = task.lifecycle_refs() else {
                return fallback_or_refuse_arm_process_call(
                    frame,
                    counters,
                    current_tasks,
                    fd_map,
                    object_table,
                    open_table,
                    inotify_table,
                    name_cache,
                    Some(Zone {
                        tables: zone,
                        cpu: &mut sched::HardwareCpu,
                        user: &sched::HardwareUserWord,
                    }),
                    ipc::guest_venue(frame.slot as u32).as_ref(),
                    cache_lookup,
                    unowned,
                );
            };
            let refused = || {
                !carrier_refused
                    && arm_owner_must_serve(
                        nr,
                        flags,
                        RootExecServer::for_arm_task(zone, task, control),
                        || arm_thread_group_owner(zone, task, page),
                        carrick_el1_abi::Lifecycle::live(page),
                    )
            };
            let mut saved = alloc::boxed::Box::new(carrick_el1_abi::Aarch64ParkedContext::ZERO);
            sched::ThreadCpu::save(&mut sched::HardwareCpu, frame, &mut saved);
            let ttbr0 = carrick_el1::isa::aarch64::hardware_live_ttbr();
            let mut service =
                match super::aarch64_process::Aarch64NativeProcessService::new(task, slot) {
                    Ok(service) => service,
                    Err(_) => {
                        return fallback_or_refuse_arm_process_call(
                            frame,
                            counters,
                            current_tasks,
                            fd_map,
                            object_table,
                            open_table,
                            inotify_table,
                            name_cache,
                            Some(Zone {
                                tables: zone,
                                cpu: &mut sched::HardwareCpu,
                                user: &sched::HardwareUserWord,
                            }),
                            ipc::guest_venue(frame.slot as u32).as_ref(),
                            cache_lookup,
                            refused(),
                        );
                    }
                };
            let route = dispatch_arm_syscall_with_native_process(
                frame,
                counters,
                current_tasks,
                fd_map,
                object_table,
                open_table,
                inotify_table,
                name_cache,
                Some(Zone {
                    tables: zone,
                    cpu: &mut sched::HardwareCpu,
                    user: &sched::HardwareUserWord,
                }),
                ipc::guest_venue(frame.slot as u32).as_ref(),
                lifecycle::guest_venue(),
                page,
                control,
                carrick_sched_core::Aarch64EntryContext::saved(&saved),
                ttbr0,
                &mut service,
                cache_lookup,
            );
            match route {
                Ok(route) => {
                    resolve_arm_process_route(route, frame, counters, current_tasks, refused)
                }
                Err(_) => fallback_or_refuse_arm_process_call(
                    frame,
                    counters,
                    current_tasks,
                    fd_map,
                    object_table,
                    open_table,
                    inotify_table,
                    name_cache,
                    Some(Zone {
                        tables: zone,
                        cpu: &mut sched::HardwareCpu,
                        user: &sched::HardwareUserWord,
                    }),
                    ipc::guest_venue(frame.slot as u32).as_ref(),
                    cache_lookup,
                    refused(),
                ),
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            dispatch_syscall_with_ipc(
                frame,
                counters,
                current_tasks,
                fd_map,
                object_table,
                open_table,
                inotify_table,
                name_cache,
                Some(Zone {
                    tables: zone,
                    cpu: &mut sched::HardwareCpu,
                    user: &sched::HardwareUserWord,
                }),
                ipc::guest_venue(frame.slot as u32).as_ref(),
                cache_lookup,
            )
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        let nr = frame.x[8] as usize;
        // SAFETY: entry retains the registered EL1 region, or no mapping is registered.
        let is_strict =
            unsafe { carrick_el1_abi::host_aperture_control() }.is_none_or(|ctrl| ctrl.is_strict());
        let canonical = carrick_personality_linux::abi::entry::CanonicalOrdinal::new(frame.x[8]);
        let decision = carrick_personality_linux::crossing::evaluate_host_crossing(
            carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
            is_strict,
            Some(canonical),
            Some(carrick_personality_linux::crossing::NativeNr(frame.x[8])),
            Some(&counters.refused),
            |ret| frame.x[0] = ret.raw() as u64,
        );
        match decision {
            carrick_personality_linux::crossing::HostCrossingDecision::Refused => Action::Served,
            carrick_personality_linux::crossing::HostCrossingDecision::Forward => {
                if nr < 512 {
                    counters.forwarded[nr].fetch_add(1, Ordering::Relaxed);
                }
                Action::Forward
            }
        }
    }
}

/// Production ARM admission and the single process capability passed to the
/// shared Linux pipeline. The VM-free witness calls this exact adapter.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_arm_syscall_with_native_process<F, C, U, X>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &'static [CurrentTask],
    fd_map: &[FdMapSlot],
    object_table: &[DelegatedFile],
    open_table: &[DelegatedOpenFile],
    inotify_table: &[DelegatedInotify],
    name_cache: &InotifyNameCache,
    zone: Option<Zone<'_, C, U>>,
    ipc: Option<&ipc::IpcVenue<'static>>,
    lifecycle: Option<&dyn lifecycle::LifecycleVenue>,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    service: &mut super::aarch64_process::Aarch64NativeProcessService<'static, X>,
    cache_lookup: F,
) -> Result<
    carrick_personality_linux::dispatch::CompletionRoute,
    super::native_process_runtime::NativeProcessError,
>
where
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    X: super::aarch64_process::ForkStockCrossing,
{
    let source = carrick_el1_abi::BornInZoneSource {
        zone: service.zone,
        slot: service.slot,
    };
    super::aarch64_process::with_admitted_process_at(
        source,
        service.task,
        entry,
        ttbr0,
        page,
        control,
        service,
        carrick_el1_abi::ProcessEntrySite::Dispatch,
        |process| {
            // Dispatch may park this owner and install a peer's frame. The
            // final EL0 checkpoint re-enters that selected owner only after
            // this pre-dispatch entry has released its borrow.
            dispatch_syscall_with_native(
                frame,
                counters,
                current_tasks,
                fd_map,
                object_table,
                open_table,
                inotify_table,
                name_cache,
                zone,
                ipc,
                lifecycle,
                Some(&mut *process),
                Some(source),
                None,
                cache_lookup,
            )
        },
    )
}

/// Who serves the run root's own `execve`/`execveat` on an ISA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootExecServer {
    /// The root forwards its exec to the host, which runs the shared root
    /// exec transaction itself (AArch64 HVF, `drive_root_exec`).
    HostForward,
    /// The native exec service serves the root's exec as it does a fork
    /// child's; the carrier consumes the root's settlement and runs the
    /// shared root exec transaction there (x86 CPL0, #2142).
    NativeService,
    /// The exec'ing root thread holds no root custody: it is not its lane's
    /// host-loaded home record. Its settlement would reach a lane that
    /// cannot consume it, past the exec's point of no return, so the exec
    /// is left unrouted (the counted ENOSYS) until the thread takes the
    /// root's custody with its TID (#2723).
    NoCustody,
}

impl RootExecServer {
    /// The x86 server of a root thread's exec on a lane whose host-loaded
    /// home record is `home`, issued by the record EL1 switched in there
    /// (`running`; none while the host-loaded thread runs unswitched). Only
    /// the home record holds the root's loaded custody: a home record runs
    /// on its home lane only, so its exec settles where the carrier can
    /// consume it. A non-leader root thread, or any thread on the idle
    /// peer, is no home record.
    pub fn native_service_for(
        home: Option<carrick_sched_core::RecordId>,
        running: Option<carrick_sched_core::RecordId>,
    ) -> Self {
        match (home, running) {
            (Some(_), None) => Self::NativeService,
            (Some(home), Some(running)) if home == running => Self::NativeService,
            _ => Self::NoCustody,
        }
    }

    /// The AArch64 server of the root's exec, from the venue the carrier
    /// published in its capability record (#4225): a ring venue's native
    /// service serves it and the carrier retargets the root's seat; every
    /// other venue, and a zone with no published record, forwards it to the
    /// host. Only the root's leader holds its seat's custody: on a ring
    /// venue a non-leader root thread's exec is left unrouted
    /// ([`Self::NoCustody`]) until its settlement can take the leader's
    /// seat.
    pub fn for_arm_capabilities(
        capabilities: Option<carrick_core_abi::carrier_capabilities::CarrierCapabilities>,
        leader: bool,
    ) -> Self {
        use carrick_core_abi::carrier_capabilities::RootExec;
        match capabilities.map(|record| record.root_exec()) {
            Some(RootExec::Ring) if leader => Self::NativeService,
            Some(RootExec::Ring) => Self::NoCustody,
            Some(RootExec::HostForward) | None => Self::HostForward,
        }
    }

    /// Whether the run root's exec is served in the ring here, whether or
    /// not this caller holds the root's custody: never forwarded to the
    /// host ([`unclaimed_native_exec`]).
    pub fn is_ring_venue(self) -> bool {
        match self {
            Self::NativeService | Self::NoCustody => true,
            Self::HostForward => false,
        }
    }

    /// The server of `task`'s root exec on this zone's carrier: its
    /// published venue, and whether `task` is its thread group's leader.
    pub fn for_arm_task(
        zone: &ZoneTables,
        task: &CurrentTask,
        control: &carrick_el1_abi::ThreadControlSlot,
    ) -> Self {
        Self::for_arm_capabilities(
            zone.carrier_capabilities(),
            task.visible_pid()
                .is_some_and(|pid| Some(pid) == control.visible_tid()),
        )
    }
}

/// Whether the native exec service owns this exec: a ring-owned fork
/// child's always, the run root's only where `root` says the native service
/// serves it. A host-loaded (unowned) task execs through the host.
pub fn native_exec_claimed(
    root: RootExecServer,
    owner: impl FnOnce() -> super::native_process_runtime::NativeThreadGroupOwner,
) -> bool {
    use super::native_process_runtime::NativeThreadGroupOwner;
    match owner() {
        NativeThreadGroupOwner::ForkChild => true,
        NativeThreadGroupOwner::Root => root == RootExecServer::NativeService,
        NativeThreadGroupOwner::Unowned => false,
    }
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn arm_process_call_claimed(
    nr: u64,
    flags: u64,
    root: RootExecServer,
    owner: impl FnOnce() -> super::native_process_runtime::NativeThreadGroupOwner,
) -> bool {
    use super::native_process_runtime::NativeThreadGroupOwner;

    // A ring-owned fork child's execve and execveat are always the native
    // owner's: it has no host task, and the native exec service resolves a
    // descriptor its execveat names in the child's ring table (#1530). The
    // root's are the owner's only where `root` says its carrier serves them
    // in the ring (`RootExec::Ring`, #4225); otherwise the root execs
    // through the host (`RootExecServer::HostForward`) with its own live
    // cwd, credentials, executable and descriptor table.
    nr == 435
        || (nr == 220 && flags & 0x0001_0000 == 0)
        || match nr {
            221 | 281 => native_exec_claimed(root, owner),
            260 | 93 | 94 | 95 | 58 | 139 => owner() != NativeThreadGroupOwner::Unowned,
            _ => false,
        }
}

/// Whether `zone`'s carrier record refuses the process creation that
/// `clone(flags, ...)` asks for, by the one shared classifier
/// ([`carrick_personality_linux::capability_refusal::classify_capability_refusal`]).
/// Such a call is never the ring owner's to answer: the owner's refusal is
/// an `ENOSYS` the refusal census never sees. It leaves the ring, and the
/// carrier's crossing classifies it again and answers a counted `ENOSYS`
/// (#3675). A thread clone (`CLONE_THREAD`) and every other call stay the
/// owner's. `clone3` keeps its own routing: its flags live in guest memory.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn arm_carrier_refuses_process_creation(zone: &ZoneTables, nr: u64, flags: u64) -> bool {
    use carrick_personality_linux::capability_refusal::{
        CapabilityRefusal, classify_capability_refusal,
    };
    nr == carrick_syscall_abi::nr::CLONE.raw()
        && zone.carrier_capabilities().is_some_and(|capabilities| {
            classify_capability_refusal(
                &capabilities,
                carrick_syscall_abi::nr::CLONE,
                &[flags, 0, 0, 0, 0, 0],
                |_| None,
            ) == Some(CapabilityRefusal::ProcessFork)
        })
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn arm_process_refusal_must_abort(nr: u64) -> bool {
    matches!(nr, 93 | 94)
}

/// Whether the retained process owner must serve this call, so that neither
/// the host nor the owner-free pipeline may answer it. A non-last thread's raw
/// `exit` is never the owner's: the host retires that thread.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn arm_owner_must_serve(
    nr: u64,
    flags: u64,
    root: RootExecServer,
    owner: impl FnOnce() -> super::native_process_runtime::NativeThreadGroupOwner,
    live: u32,
) -> bool {
    !(nr == carrick_personality_linux::lifecycle::SYS_EXIT as u64 && live > 1)
        && arm_process_call_claimed(nr, flags, root, owner)
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn resolve_arm_process_route(
    route: carrick_personality_linux::dispatch::CompletionRoute,
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    refuse_forward: impl FnOnce() -> bool,
) -> Action {
    match route {
        carrick_personality_linux::dispatch::CompletionRoute::HostCustody => Action::HostCustody,
        carrick_personality_linux::dispatch::CompletionRoute::NativeService => Action::Forward,
        carrick_personality_linux::dispatch::CompletionRoute::Served => Action::Served,
        carrick_personality_linux::dispatch::CompletionRoute::WithWork => Action::ServedWithWork,
        carrick_personality_linux::dispatch::CompletionRoute::Suspended => Action::Idle,
        carrick_personality_linux::dispatch::CompletionRoute::Forward => {
            if refuse_forward() {
                refuse_owner_process_call(frame, counters, current_tasks)
            } else {
                Action::Forward
            }
        }
        carrick_personality_linux::dispatch::CompletionRoute::InvalidCompletion => {
            invalid_completion(NativeInvariant::EntryBinding)
        }
    }
}

/// The exact admitted owner kind for this thread's group at any address.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn arm_thread_group_owner(
    zone: &ZoneTables,
    task: &CurrentTask,
    page: &carrick_el1_abi::ThreadLifecyclePage,
) -> super::native_process_runtime::NativeThreadGroupOwner {
    task.visible_pid().map_or(
        super::native_process_runtime::NativeThreadGroupOwner::Unowned,
        |pid| super::aarch64_process::registry().thread_group_owner(zone, page, pid),
    )
}

/// A thread the process venue could not admit still runs every call the
/// owner need not serve through the ordinary pipeline (never a blanket
/// ENOSYS); `refused` names a call only the retained owner may answer.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn fallback_or_refuse_arm_process_call<F, C, U>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    fd_map: &[FdMapSlot],
    object_table: &[DelegatedFile],
    open_table: &[DelegatedOpenFile],
    inotify_table: &[DelegatedInotify],
    name_cache: &InotifyNameCache,
    zone: Option<Zone<'_, C, U>>,
    ipc: Option<&ipc::IpcVenue<'static>>,
    cache_lookup: F,
    refused: bool,
) -> Action
where
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
{
    if refused {
        refuse_owner_process_call(frame, counters, current_tasks)
    } else {
        dispatch_syscall_with_ipc(
            frame,
            counters,
            current_tasks,
            fd_map,
            object_table,
            open_table,
            inotify_table,
            name_cache,
            zone,
            ipc,
            cache_lookup,
        )
    }
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn refuse_owner_process_call(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
) -> Action {
    let nr = frame.x[8] as usize;
    if arm_process_refusal_must_abort(nr as u64) {
        invalid_completion(NativeInvariant::EntryBinding);
    }
    let task = current_tasks
        .get(frame.slot as usize)
        .unwrap_or_else(|| invalid_completion(NativeInvariant::EntryBinding));
    task.linux.orig_arg0.store(frame.x[0], Ordering::Relaxed);
    frame.x[0] = (-38_i64) as u64;
    if nr < 512 {
        counters.served[nr].fetch_add(1, Ordering::Relaxed);
    }
    task.linux.record_completed_with_work();
    Action::ServedWithWork
}

/// Handle an interrupt taken while EL0 ran (the vector's EL0 IRQ hook marks
/// such a frame with `esr == 0`). `Served` returns to EL0, possibly as
/// another thread; `Forward` leaves through the host at this EL0 boundary.
pub fn dispatch_irq(frame: &mut TrapFrame, counters: &Counters) -> Action {
    #[cfg(target_os = "none")]
    {
        let current_tasks =
            unsafe { &*(EL1_CURRENT_TASKS_BASE as *const [CurrentTask; EL1_STACK_SLOTS as usize]) };
        let zone = unsafe { &*(EL1_ZONE_BASE as *const ZoneTables) };
        #[cfg(target_arch = "aarch64")]
        if frame.elr == 0
            && zone.signal_ingress_owed(carrick_el1::isa::signal_ingress_guest().is_empty())
            && let (Some(task), Some(slot)) = (
                current_tasks.get(frame.slot as usize),
                SlotId::from_index(frame.slot as usize),
            )
        {
            super::aarch64_process::drain_idle_signal_ingress(zone, slot, task);
        }
        dispatch_irq_with_regions(
            frame,
            counters,
            current_tasks,
            Zone {
                tables: zone,
                cpu: &mut sched::HardwareCpu,
                user: &sched::HardwareUserWord,
            },
        )
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (frame, counters);
        Action::Forward
    }
}

/// Unified entry dispatch (interrupts, lower-EL data aborts, and syscalls).
pub fn dispatch_entry(
    frame: &mut TrapFrame,
    counters: &Counters,
    fault: &mut super::cow_resolver::FaultExit,
) -> Action {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    if matches!(frame.esr, 0xfffc..=0xfffe) {
        return arm_signal_user_return(frame);
    }
    let action = if frame.esr == 0 {
        dispatch_irq(frame, counters)
    } else {
        match (frame.esr >> 26) & 0x3f {
            0x20 | 0x24 => dispatch_fault(frame, counters, fault),
            0x15 => dispatch_syscall(frame, counters),
            // Any other EL0 synchronous exception (BRK, step, undefined
            // instruction, alignment, FP) is never a syscall (#1502). It
            // forwards unserved: a native owner captures it as its exception
            // service; a host task's leaves through `hvc #2` as before.
            _ => Action::Forward,
        }
    };
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    let action = {
        let current_tasks =
            unsafe { &*(EL1_CURRENT_TASKS_BASE as *const [CurrentTask; EL1_STACK_SLOTS as usize]) };
        let zone = unsafe { &*(EL1_ZONE_BASE as *const ZoneTables) };
        run_owed_entry_switch(
            frame,
            counters,
            current_tasks,
            Zone {
                tables: zone,
                cpu: &mut sched::HardwareCpu,
                user: &sched::HardwareUserWord,
            },
            action,
        )
    };
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    return final_user_return(frame, action, arm_signal_user_return);
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    action
}

/// Run the scheduler switch a park owed this entry (#3093), now that the
/// dispatch's frames have unwound: the next thread's resume runs beneath
/// the entry alone, never beneath the park site. A park releases its slot
/// as `Idle`; any other exit with a switch owed is a broken invariant.
///
/// The one entry tail: [`dispatch_entry`] calls it at EL1, and every host
/// harness that stands in for the entry calls it after its dispatch.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) fn run_owed_entry_switch<C, U>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    zone: Zone<'_, C, U>,
    action: Action,
) -> Action
where
    C: sched::ThreadCpu,
    U: sched::UserWord,
{
    let Some(slot) = SlotId::from_index(frame.slot as usize) else {
        return action;
    };
    if !sched::entry_switch::owed(slot) {
        return action;
    }
    let Some(task) = current_tasks.get(frame.slot as usize) else {
        invalid_completion(NativeInvariant::EntryBinding);
    };
    let mut sched = sched::Sched {
        handoff: None,
        zone: zone.tables,
        slot,
        task,
        cpu: zone.cpu,
        user: zone.user,
        counters,
    };
    match run_owed_switch(&mut sched, frame, action == Action::Idle) {
        None => action,
        Some(sched::Served::Returned { .. }) => Action::Served,
        Some(sched::Served::Idle) => Action::Idle,
    }
}

/// The scheduler-level step of [`run_owed_entry_switch`], for a harness
/// that already holds the slot's [`sched::Sched`]: run the switch a park
/// owed, once the dispatch that parked has returned. `released`: that
/// dispatch answered `Idle`, the only exit a park may owe a switch on.
/// `None`: nothing was owed.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) fn run_owed_switch<C, U>(
    sched: &mut sched::Sched<'_, C, U>,
    frame: &mut TrapFrame,
    released: bool,
) -> Option<sched::Served>
where
    C: sched::ThreadCpu,
    U: sched::UserWord,
{
    if !sched::entry_switch::owed(sched.slot) {
        return None;
    }
    if !released {
        invalid_completion(NativeInvariant::EntryBinding);
    }
    Some(sched.run_entry_switch(frame).unwrap_or(sched::Served::Idle))
}

/// [`run_owed_entry_switch`] for a host harness whose dispatch answers a
/// [`CompletionRoute`](carrick_personality_linux::dispatch::CompletionRoute):
/// a park's `Suspended` becomes the switched-in thread's `Served`.
#[cfg(test)]
pub(crate) fn run_owed_entry_route<C, U>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    zone: Zone<'_, C, U>,
    route: carrick_personality_linux::dispatch::CompletionRoute,
) -> carrick_personality_linux::dispatch::CompletionRoute
where
    C: sched::ThreadCpu,
    U: sched::UserWord,
{
    use carrick_personality_linux::dispatch::CompletionRoute;
    let action = match route {
        CompletionRoute::Suspended => Action::Idle,
        CompletionRoute::Served => Action::Served,
        _ => Action::Forward,
    };
    match run_owed_entry_switch(frame, counters, current_tasks, zone, action) {
        Action::Served if route == CompletionRoute::Suspended => CompletionRoute::Served,
        _ => route,
    }
}

/// [`run_owed_entry_route`] for a harness whose dispatch may refuse: a
/// refusal owes nothing, and a refusal with a switch owed is the same broken
/// invariant as any other non-`Idle` exit.
#[cfg(test)]
pub(crate) fn run_owed_entry_result<C, U, E>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    zone: Zone<'_, C, U>,
    completed: Result<carrick_personality_linux::dispatch::CompletionRoute, E>,
) -> Result<carrick_personality_linux::dispatch::CompletionRoute, E>
where
    C: sched::ThreadCpu,
    U: sched::UserWord,
{
    match completed {
        Ok(route) => Ok(run_owed_entry_route(
            frame,
            counters,
            current_tasks,
            zone,
            route,
        )),
        Err(error) => {
            run_owed_entry_switch(frame, counters, current_tasks, zone, Action::Forward);
            Err(error)
        }
    }
}

/// Re-enter the selected owner after dispatch and scheduler continuation settle.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn final_user_return(
    frame: &mut TrapFrame,
    action: Action,
    checkpoint: impl FnOnce(&mut TrapFrame) -> Action,
) -> Action {
    if matches!(action, Action::Served | Action::ServedWithWork)
        && (frame.esr == 0 || matches!((frame.esr >> 26) & 0x3f, 0x15 | 0x20 | 0x24))
    {
        return match checkpoint(frame) {
            // Signal publication must not erase an already committed entry's
            // remaining work. The capture boundary still owns that ledger.
            Action::Served => action,
            outcome => outcome,
        };
    }
    action
}

/// Capture only after the final descriptor drain has selected its boundary.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub fn capture_native_service_exit(
    frame: &mut TrapFrame,
    action: Action,
    fault: super::cow_resolver::FaultExit,
    staged: StagedRingRecord,
    counters: &Counters,
) -> Action {
    // The exception's ring record goes with its exit: only the native
    // host-file stage publishes it, and any other exit drops its owner.
    if matches!(action, Action::Forward | Action::ServedWithWork)
        && let Some(owned) = arm_native_service_exit(frame, action, fault, staged, counters)
    {
        return owned;
    }
    action
}

/// Where a native-owned syscall goes when its owner claimed none of it.
/// Linux policy shared by every ISA: ARM's owned native entry and x86 CPL0's
/// Forward arm both ask [`unclaimed_native_syscall`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnclaimedNativeSyscall {
    /// A root (host-loaded) or unadmitted task keeps its existing route: an
    /// unclaimed exec leaves for its host task, any other call is captured
    /// as a crossing for the carrier.
    HostRoute,
    /// A ring-owned fork child (or its exec successor) has no host task, so a
    /// raw host exit has no one to serve it: the executor would fail and the
    /// carrier with it (#1530). A crossing could only be refused by the
    /// carrier. Ring-first: counted ENOSYS, in ring, counted once here.
    /// So is a root exec on a ring venue that no owner claimed
    /// ([`unclaimed_native_exec`]).
    CountedEnosys,
}

/// The one place that decides an unclaimed native syscall's route, so a
/// future unclaimed ordinal is covered too. Both of an owned native entry's
/// unclaimed exits ask it: an unclaimed exec (`arm_native_service_exit`)
/// and a syscall no ring stage served (`native_unstaged_exit`). x86 CPL0
/// asks it for a call its Forward arm would send to a host task.
pub fn unclaimed_native_syscall(
    owner: super::native_process_runtime::NativeThreadGroupOwner,
) -> UnclaimedNativeSyscall {
    use super::native_process_runtime::NativeThreadGroupOwner;
    match owner {
        NativeThreadGroupOwner::ForkChild => UnclaimedNativeSyscall::CountedEnosys,
        NativeThreadGroupOwner::Root | NativeThreadGroupOwner::Unowned => {
            UnclaimedNativeSyscall::HostRoute
        }
    }
}

/// The route of an `execve`/`execveat` its native owner did not claim, by
/// who serves the run root's exec on this carrier (`root`). A ring venue
/// ([`RootExecServer::NativeService`], [`RootExecServer::NoCustody`])
/// never forwards a root exec: its carrier serves none from the host, so
/// the forward could only end the run (#4225). It is answered in ring
/// with a counted ENOSYS: a root thread that holds no custody of the
/// root's seat, or a task no owner admitted. A host-forward venue keeps
/// [`unclaimed_native_syscall`]'s route.
pub fn unclaimed_native_exec(
    root: RootExecServer,
    owner: super::native_process_runtime::NativeThreadGroupOwner,
) -> UnclaimedNativeSyscall {
    if root.is_ring_venue() {
        UnclaimedNativeSyscall::CountedEnosys
    } else {
        unclaimed_native_syscall(owner)
    }
}

/// Count an unclaimed native syscall's in-ring refusal and return the
/// ENOSYS the caller installs in its ISA's return register. Only
/// [`UnclaimedNativeSyscall::CountedEnosys`] reaches this boundary: its
/// admitted owner is a fork child, including an exec successor with the
/// same lineage.
pub fn count_unclaimed_native_refusal(
    ordinal: carrick_guest_arch::NativeOrdinal,
    counters: &Counters,
) -> carrick_guest_arch::NativeReturnWord {
    count_unclaimed_native_refusal_from(
        ordinal,
        carrick_core_abi::service::ServiceOrigin::Descendant,
        counters,
    )
}

/// [`count_unclaimed_native_refusal`] attributed to `origin`.
fn count_unclaimed_native_refusal_from(
    ordinal: carrick_guest_arch::NativeOrdinal,
    origin: carrick_core_abi::service::ServiceOrigin,
    counters: &Counters,
) -> carrick_guest_arch::NativeReturnWord {
    counters.record_refusal(ordinal, origin, carrick_el1_abi::RefusalVenue::Ring);
    if let Some(served) = counters.served.get(ordinal.raw() as usize) {
        served.fetch_add(1, Ordering::Relaxed);
    }
    carrick_guest_arch::NativeReturnWord(carrick_syscall_abi::LINUX_ENOSYS.guest_retval() as u64)
}

/// Answer an unclaimed native syscall with a counted ENOSYS in ring,
/// attributed to `origin`.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn refuse_unclaimed_native_syscall(
    frame: &mut TrapFrame,
    counters: &Counters,
    origin: carrick_core_abi::service::ServiceOrigin,
) -> Action {
    counters.record_futex_refusal(frame);
    frame.x[0] = count_unclaimed_native_refusal_from(
        carrick_guest_arch::NativeOrdinal::new(frame.x[8]),
        origin,
        counters,
    )
    .0;
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        arm_signal_user_return(frame)
    }
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    {
        Action::Served
    }
}

/// How an owned native entry that no ring stage served leaves the ring.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[derive(Debug, Eq, PartialEq)]
pub(super) enum NativeUnstagedExit {
    /// Answered in ring ([`refuse_unclaimed_native_syscall`]); return to EL0.
    Refused(Action),
    /// Park on this operation for the carrier.
    Operation(carrick_core_abi::service::ServiceOperation),
    /// A ring-owned family forwarded a call it guarantees to finish (an
    /// admitted futex wake) for a task with no host route: no server exists
    /// for its forward. Fatal
    /// ([`NativeInvariant::OwnedFamilyForward`]), never a silent errno.
    OwnedFamilyForward,
    /// No operation describes this boundary: the entry keeps its action.
    Declined,
}

/// The final capture of an owned native entry no stage served. An unserved
/// syscall asks [`unclaimed_native_syscall`] before it may become a
/// crossing, so the in-ring refusal is the single exit for a fork child's
/// unclaimed call and is counted once, never also as a carrier refusal.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn native_unstaged_exit(
    frame: &mut TrapFrame,
    state: &carrick_el1_abi::LinuxTaskState,
    action: Action,
    exit: super::cow_resolver::FaultExit,
    owner: impl FnOnce() -> super::native_process_runtime::NativeThreadGroupOwner,
    counters: &Counters,
) -> NativeUnstagedExit {
    if action == Action::Forward && (frame.esr >> 26) & 0x3f == 0x15 {
        return match unclaimed_native_syscall(owner()) {
            UnclaimedNativeSyscall::CountedEnosys => {
                // The counted ENOSYS answers an unported call or a declined
                // one. An admitted futex wake always finishes in ring; a
                // forward of one would lose the wake (#1941). A futex wait
                // may decline and keeps the counted refusal.
                let mut args = [0; 6];
                args.copy_from_slice(&frame.x[..6]);
                if carrick_personality_linux::sched::ring_owned_futex(
                    carrick_guest_arch::NativeOrdinal::new(frame.x[8]),
                    args,
                ) {
                    return NativeUnstagedExit::OwnedFamilyForward;
                }
                NativeUnstagedExit::Refused(refuse_unclaimed_native_syscall(
                    frame,
                    counters,
                    carrick_core_abi::service::ServiceOrigin::Descendant,
                ))
            }
            // The task's process holds a host task context (a root's member,
            // or a thread the venue could not admit): the call leaves as the
            // plain forward its carrier serves under that process's authority
            // (`ForwardAuthority::TaskMember`), the exit x86 CPL0's Forward
            // arm takes for the same decision. Never a `Crossing` service:
            // no carrier supplies one, so it could only be a counted ENOSYS
            // for a call the process's host context serves (#4125).
            UnclaimedNativeSyscall::HostRoute => NativeUnstagedExit::Declined,
        };
    }
    native_service_operation(frame, state, action, exit)
        .map_or(NativeUnstagedExit::Declined, NativeUnstagedExit::Operation)
}

/// The entry's last step (#1100): seal its decision into the vector's
/// return word. An idle exit vacates the slot here
/// ([`sched::El1Exit::seal`]), whichever producer chose it.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub fn seal_entry_exit_with(
    frame: &TrapFrame,
    action: Action,
    zone: &ZoneTables,
    cpu: &mut impl sched::ThreadCpu,
) -> sched::El1Exit {
    sched::El1Exit::seal(action, zone, SlotId::from_index(frame.slot as usize), cpu)
}

/// [`seal_entry_exit_with`] on this vCPU and the image's zone tables.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub fn seal_entry_exit(frame: &TrapFrame, action: Action) -> sched::El1Exit {
    // SAFETY: the EL1 zone tables are fixed image-lifetime ABI storage.
    let zone: &'static ZoneTables = unsafe { &*(EL1_ZONE_BASE as *const ZoneTables) };
    seal_entry_exit_with(frame, action, zone, &mut sched::HardwareCpu)
}

/// Interpret the final entry boundary without granting custody. Only the
/// authenticated native owner below may publish the resulting operation.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn native_service_operation(
    frame: &mut TrapFrame,
    state: &carrick_el1_abi::LinuxTaskState,
    action: Action,
    exit: super::cow_resolver::FaultExit,
) -> Option<carrick_core_abi::service::ServiceOperation> {
    use carrick_core_abi::service::{NativeException, NativeExceptionKind, ServiceOperation};
    use carrick_guest_arch::{Access, FaultInfo, NativeOrdinal, UserVa};
    use carrick_sched_core::object_wait::OwnerEntry;
    if action == Action::ServedWithWork {
        let entry = match state.served_word() {
            carrick_el1_abi::SERVED_WAKES_OWED => OwnerEntry::Syscall,
            carrick_el1_abi::SERVED_FORWARD_WORK => OwnerEntry::Exception,
            // Metadata commits require their own operation, never a replay
            // that could repeat an already visible effect.
            _ => return None,
        };
        match state.take_served_boundary()? {
            carrick_el1_abi::ServedBoundary::Completed => {}
            carrick_el1_abi::ServedBoundary::ForwardOriginal { x0 } => {
                frame.x[0] = x0;
                carrick_guest_arch::SyscallReturnFrame::rewind_to_syscall(frame)?;
            }
            carrick_el1_abi::ServedBoundary::ReplayOriginal { .. } => return None,
        }
        // This operation owns the work until its exact carrier reply. Do not
        // manufacture the vector's independent host-work doorbell: a reply
        // consumed in ring would otherwise leave that doorbell armed forever.
        return Some(ServiceOperation::CarrierWork {
            entry,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        });
    }
    if action != Action::Forward {
        return None;
    }
    if frame.esr == 0 {
        return state
            .has_pending_host_work()
            .then_some(ServiceOperation::CarrierWork {
                entry: OwnerEntry::Exception,
                demand: carrick_core_abi::service::CarrierDemand::Work,
            });
    }
    match (frame.esr >> 26) & 0x3f {
        kind @ (0x20 | 0x24) => Some(ServiceOperation::Fault(exit.forwarded(FaultInfo {
            address: UserVa::new(frame.far),
            access: if kind == 0x20 {
                Access::Execute
            } else if frame.esr & (1 << 6) != 0 {
                Access::Write
            } else {
                Access::Read
            },
            cause: carrick_guest_arch::FaultCause::from_hardware(
                !(0x04..=0x07).contains(&(frame.esr & 0x3f)),
            ),
        }))),
        0x15 => Some(ServiceOperation::Crossing {
            ordinal: NativeOrdinal::new(frame.x[8]),
        }),
        0x3c => Some(ServiceOperation::Exception(NativeException {
            kind: NativeExceptionKind::Breakpoint,
            address: UserVa::new(frame.elr),
        })),
        0x32 | 0x33 => Some(ServiceOperation::Exception(NativeException {
            kind: NativeExceptionKind::SingleStep,
            address: UserVa::new(frame.elr),
        })),
        0x30 | 0x31 | 0x34 | 0x35 => Some(ServiceOperation::Exception(NativeException {
            kind: NativeExceptionKind::HardwareBreakpoint,
            address: UserVa::new(frame.elr),
        })),
        0x00 | 0x0e => Some(ServiceOperation::Exception(NativeException {
            kind: NativeExceptionKind::UndefinedInstruction,
            address: UserVa::new(frame.elr),
        })),
        0x22 | 0x26 => Some(ServiceOperation::Exception(NativeException {
            kind: NativeExceptionKind::Alignment,
            address: UserVa::new(frame.far),
        })),
        0x07 | 0x2c => Some(ServiceOperation::Exception(NativeException {
            kind: NativeExceptionKind::FloatingPoint,
            address: UserVa::new(frame.elr),
        })),
        // Every other EL0 synchronous exception the vector delivers (a
        // trapped `wfi`/`wfe`, SVE/SME access, PAC, BTI, FPAC, ...): Linux
        // answers an EL0 exception it has no handler for with SIGILL
        // (ILL_ILLOPC) at the PC. Never `None`: a native process has no host
        // task, so a host exit would kill its executor (#1502).
        _ => Some(ServiceOperation::Exception(NativeException {
            kind: NativeExceptionKind::UndefinedInstruction,
            address: UserVa::new(frame.elr),
        })),
    }
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn native_exec_stage(frame: &TrapFrame, task: &CurrentTask) -> Option<NativeExecStage> {
    if (frame.esr >> 26) & 0x3f != 0x15 {
        return None;
    }
    let args = [
        frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[4], frame.x[5],
    ];
    let request = crate::exec_stage::ExecStageRequest::from_canonical(frame.x[8], args)?;
    native_exec_stage_request(task, &file::HardwareValidator, request)
}

/// What staging a native exec's arguments decided.
pub enum NativeExecStage {
    Payload(alloc::boxed::Box<[u8]>),
    Fault(carrick_guest_arch::FaultInfo),
    Failed(carrick_syscall_abi::LinuxErrno),
}

/// The EL0 data-abort syndrome a staging copy would have taken: a read or a
/// write translation fault, or a write permission fault on a present page
/// (COW), so the ordinary owner fault selector resolves it exactly.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn native_stage_fault_syndrome(fault: carrick_guest_arch::FaultInfo) -> u64 {
    const DATA_ABORT_EL0: u64 = 0x24 << 26;
    const WRITE: u64 = 1 << 6;
    match fault.access {
        carrick_guest_arch::Access::Write
            if file::MemoryValidator::readable_bytes(
                &file::HardwareValidator,
                fault.address.raw(),
                1,
            ) == 1 =>
        {
            DATA_ABORT_EL0 | WRITE | 0x0f
        }
        carrick_guest_arch::Access::Write => DATA_ABORT_EL0 | WRITE | 0x07,
        _ => DATA_ABORT_EL0 | 0x04,
    }
}

/// A staged host-file request, boxed so the service exit frame (a retained
/// EL1 stack chain) does not carry it by value.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
struct StagedHostFile {
    record: alloc::boxed::Box<[u8]>,
    output: Option<carrick_personality_linux::native_host_file::HostFileOutput>,
    resolves_path: bool,
    map: Option<carrick_personality_linux::native_host_file::NativeMapKey>,
    chdir: bool,
}

/// One staged native service request, before its owner publishes it.
/// Stage only a bounded accessible prefix; the exact-MM owner prepares COW
/// and authenticates it before entropy is requested from the carrier.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn native_entropy_stage(
    frame: &TrapFrame,
) -> (
    carrick_guest_arch::UserVa,
    usize,
    crate::native_process_runtime::NativeEntropyFlags,
    carrick_guest_arch::GuestLen,
) {
    crate::native_process_runtime::native_entropy_stage(
        crate::native_process_runtime::NativeEntropyArgs {
            address: carrick_guest_arch::UserVa::new(frame.x[0]),
            length: carrick_guest_arch::GuestLen::new(frame.x[1]),
            flags: crate::native_process_runtime::NativeEntropyFlags::from_bits_retain(
                frame.x[2] as u32,
            ),
        },
    )
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
enum NativeServiceStage {
    Exec(alloc::boxed::Box<[u8]>),
    HostFile(alloc::boxed::Box<StagedHostFile>),
    Entropy {
        address: carrick_guest_arch::UserVa,
        capacity: usize,
        flags: crate::native_process_runtime::NativeEntropyFlags,
        requested: carrick_guest_arch::GuestLen,
    },
    /// Supply `fault`, then retry the SVC. A refused supply serves the
    /// staged `prefix` record and its output (a short write, or a batch's
    /// entries before the faulting one) when staging built one.
    Fault {
        fault: carrick_guest_arch::FaultInfo,
        prefix: Option<StagePrefix>,
        /// The owner fault selector's answer, when staging already fed it
        /// this access ([`supply_host_file_stage`]).
        dispatched: Option<(Action, super::cow_resolver::FaultExit)>,
    },
    Return(i64),
    Operation,
}

/// A staged prefix record and its output, served if a stage fault's supply
/// is refused.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
type StagePrefix = (
    alloc::boxed::Box<[u8]>,
    Option<carrick_personality_linux::native_host_file::HostFileOutput>,
);

struct HostFileCopy<'a, V: file::MemoryValidator>(file::ValidatedCopy<'a, V>);

impl<V: file::MemoryValidator> carrick_personality_linux::native_host_file::HostFileUser
    for HostFileCopy<'_, V>
{
    fn copy_in(&mut self, dst: &mut [u8], src: u64) -> bool {
        file::UserCopy::copy_in(&mut self.0, dst, src)
    }
    fn writable(&mut self, dst: u64, len: usize) -> usize {
        self.0.validator.writable_bytes(dst, len)
    }
    fn readable(&mut self, src: u64, len: usize) -> usize {
        self.0.validator.readable_bytes(src, len)
    }
}

/// One synchronous supply of a stage's user access, by the ISA's fault venue.
#[derive(Debug, Eq, PartialEq)]
pub enum StageAccessSupply<R> {
    /// The owner resolved the access in place; staging may continue.
    Supplied,
    /// The access needs its owner's settlement (a wait, a service, a
    /// refusal): the venue settles `R` against the stage that asked for it.
    Settle(R),
}

/// Where a host-file stage stands once its user accesses were supplied.
#[derive(Debug, Eq, PartialEq)]
pub enum SuppliedHostFileStage<R> {
    /// Every access the stage named was supplied: the call proceeds as this
    /// stage, in the same entry, with no re-dispatch. It is `InRing` only
    /// when the first stage was: after a supply, an `InRing` stage reruns.
    Staged(carrick_personality_linux::native_host_file::HostFileStage),
    /// This stage's access needs the venue's settlement.
    Settle(
        carrick_personality_linux::native_host_file::HostFileStage,
        R,
    ),
    /// Staging stopped making progress (an access already supplied faults
    /// again, or the call no longer stages): re-enter the call, as every
    /// stage fault did before #3275.
    Rerun,
}

/// Supply a host-file stage's user accesses and continue staging in the
/// same entry, at the next access it names (#3275). A call whose output
/// spans fresh pages names one page per stage; rerunning the whole syscall
/// dispatch for each of them cost one re-entry per destination page (1266
/// dispatches for 90 `pread64` calls into fresh maps). The continuation's
/// offset is the last supplied address: staging only moves forward through
/// the call's declared ranges, so a later stage must name a higher address.
/// Anything else (the access refaulted after its supply, a gather out of
/// order, or a stage that vanished) reruns the call through its dispatch,
/// the slow but exact path. Staging is effect-free, so restaging is too.
pub fn supply_host_file_stage<R>(
    first: carrick_personality_linux::native_host_file::HostFileStage,
    mut restage: impl FnMut() -> Option<carrick_personality_linux::native_host_file::HostFileStage>,
    mut supply: impl FnMut(u64, carrick_guest_arch::Access) -> StageAccessSupply<R>,
) -> SuppliedHostFileStage<R> {
    let mut stage = first;
    let mut supplied: Option<u64> = None;
    loop {
        let Some((address, access)) = stage.fault() else {
            // A stage that turns `InRing` once its destination is resident
            // names the in-ring owner, which declined only for the access
            // just supplied: it serves the call on re-entry. Lowering it as
            // staged would answer a counted ENOSYS for a call the ring owns
            // (#3781 review). Only an unsupplied first stage is `InRing`
            // as staged, the ring's own refusal.
            if supplied.is_some()
                && matches!(
                    stage,
                    carrick_personality_linux::native_host_file::HostFileStage::InRing
                )
            {
                return SuppliedHostFileStage::Rerun;
            }
            return SuppliedHostFileStage::Staged(stage);
        };
        if supplied.is_some_and(|last| address <= last) {
            return SuppliedHostFileStage::Rerun;
        }
        match supply(address, access) {
            StageAccessSupply::Supplied => supplied = Some(address),
            StageAccessSupply::Settle(settle) => {
                return SuppliedHostFileStage::Settle(stage, settle);
            }
        }
        match restage() {
            Some(next) => stage = next,
            None => return SuppliedHostFileStage::Rerun,
        }
    }
}

/// Stage an ISA-decoded host-file call against the caller's ring namespace.
/// Both exception venues use the same validated user-copy implementation;
/// transports retain the resulting record until its service completes.
#[inline(never)]
pub fn stage_native_host_file<V: file::MemoryValidator>(
    call: carrick_personality_linux::native_host_file::HostFileCall,
    task: &CurrentTask,
    validator: &V,
    namespace: &mut carrick_personality_linux::native_host_file::NativeNamespace<'_>,
) -> Option<carrick_personality_linux::native_host_file::HostFileStage> {
    let mut user = HostFileCopy(file::ValidatedCopy { task, validator });
    carrick_personality_linux::native_host_file::stage(call, namespace, &mut user)
}

/// Marshal only the socket half of a native epoll control request. The
/// descriptor family selects this path after classifying both operands.
pub fn stage_native_socket_epoll<V: file::MemoryValidator>(
    task: &CurrentTask,
    validator: &V,
    table: [u64; 3],
    args: [u64; 6],
    abi: carrick_abi::LinuxGuestAbi,
) -> carrick_personality_linux::native_host_file::HostFileStage {
    use carrick_core_abi::host_file::HOST_FILE_HEADER_BYTES;
    use carrick_personality_linux::native_host_file::{EpollSocketCtl, HostFileStage};
    let event_bytes = match abi {
        carrick_abi::LinuxGuestAbi::Aarch64 => carrick_syscall_abi::LINUX_AARCH64_EPOLL_EVENT_BYTES,
        carrick_abi::LinuxGuestAbi::X86_64 => carrick_syscall_abi::LINUX_X8664_EPOLL_EVENT_BYTES,
    } as usize;
    let [epoll, op, target, address, ..] = args;
    let op = op as u32 as u64;
    let mut event = [0u8; 16];
    let decoded = if op != carrick_abi::LINUX_EPOLL_CTL_DEL {
        let mut copy = file::ValidatedCopy { task, validator };
        if !copy.copy_in(&mut event[..event_bytes], address) {
            let prefix = validator
                .readable_bytes(address, event_bytes)
                .min(event_bytes);
            return HostFileStage::Fault {
                address: address.saturating_add(prefix as u64),
                access: carrick_guest_arch::Access::Read,
            };
        }
        match abi {
            carrick_abi::LinuxGuestAbi::Aarch64 => {
                carrick_abi::LinuxEpollEvent::decode_aarch64(event)
            }
            carrick_abi::LinuxGuestAbi::X86_64 => carrick_abi::LinuxX8664EpollEvent::decode_event(
                event[..12].try_into().unwrap_or_default(),
            ),
        }
    } else {
        carrick_abi::LinuxEpollEvent::new(0, carrick_abi::EpollUserData::ZERO)
    };
    let header = EpollSocketCtl {
        op,
        target: target as i32,
        events: decoded.events,
        data: decoded.data,
    }
    .into_header(table, epoll as i32);
    let mut record = alloc::vec![0; HOST_FILE_HEADER_BYTES].into_boxed_slice();
    carrick_core_abi::host_file::encode(&mut record, header, &[], 0)
        .unwrap_or_else(|_| invalid_completion(NativeInvariant::EntryBinding));
    HostFileStage::Request {
        record,
        output: None,
        resolves_path: false,
        map: None,
        chdir: false,
    }
}

/// The owner fault a host-file stage needs supplied before it can retry.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn native_host_file_fault(
    address: u64,
    access: carrick_guest_arch::Access,
) -> carrick_guest_arch::FaultInfo {
    carrick_guest_arch::FaultInfo {
        address: carrick_guest_arch::UserVa::new(address),
        access,
        // A write to a readable page is a permission (COW) fault.
        cause: carrick_guest_arch::FaultCause::from_hardware(
            access == carrick_guest_arch::Access::Write
                && file::MemoryValidator::readable_bytes(&file::HardwareValidator, address, 1) == 1,
        ),
    }
}

/// Route a native SVC through the host-file venue. `None` keeps the call on
/// its existing route; the descriptor is resolved in the caller's own ring
/// namespace by `descriptor`.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(never)]
pub(super) fn native_host_file_stage<V: file::MemoryValidator>(
    frame: &TrapFrame,
    task: &CurrentTask,
    validator: &V,
    table: [u64; 3],
    origin: carrick_core_abi::service::ServiceOrigin,
    mut descriptor: impl FnMut(i32) -> Option<NativeDescriptor>,
    releases: &mut dyn FnMut(&mut [carrick_core_abi::host_file::MapSourceReply]) -> usize,
) -> Option<carrick_personality_linux::native_host_file::HostFileStage> {
    use carrick_personality_linux::native_host_file::{HostFileCall, NativeNamespace};
    if (frame.esr >> 26) & 0x3f != 0x15 {
        return None;
    }
    if frame.x[8] == carrick_personality_linux::crossing::nr::EPOLL_CTL.raw()
        && origin == carrick_core_abi::service::ServiceOrigin::Descendant
        && matches!(
            descriptor(frame.x[0] as i32),
            Some(NativeDescriptor::InZone(
                carrick_personality_linux::native_host_file::InZoneKind::Epoll,
            ))
        )
        && matches!(
            descriptor(frame.x[2] as i32),
            Some(NativeDescriptor::HostBacked { .. })
        )
    {
        let args = core::array::from_fn(|index| frame.x[index]);
        return Some(stage_native_socket_epoll(
            task,
            validator,
            table,
            args,
            carrick_abi::LinuxGuestAbi::Aarch64,
        ));
    }
    // AArch64 native numbers are the canonical Linux numbers.
    let call = HostFileCall::decode(
        carrick_syscall_abi::CanonicalNr::new(frame.x[8]),
        &[
            frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[4], frame.x[5],
        ],
    )?;
    if origin == carrick_core_abi::service::ServiceOrigin::Initial {
        let at_empty = carrick_personality_linux::native_host_file::LINUX_AT_EMPTY_PATH as u64;
        // The ARM root's filesystem and host-opened descriptor table live in
        // the host FileTable/FsView (no native child RootFs). Every path/cwd
        // operation (including symlinkat/mkdirat/unlinkat/renameat/linkat/...)
        // and every non-stdio descriptor operation keeps its host route so one
        // authority owns the root's fd namespace and writable host filesystem,
        // while implicit stdio (0..=2), file mmap and readiness sets keep
        // their staged venues. Exhaustive match: new HostFileCall variants
        // must be classified explicitly.
        let keeps_host_route = call.child_venue_only()
            || match call {
                HostFileCall::Openat { .. }
                | HostFileCall::Mkdirat { .. }
                | HostFileCall::Unlinkat { .. }
                | HostFileCall::Symlinkat { .. }
                | HostFileCall::Linkat { .. }
                | HostFileCall::Utimensat { .. }
                | HostFileCall::Renameat { .. }
                | HostFileCall::Truncate { .. }
                | HostFileCall::Ftruncate { .. }
                | HostFileCall::Fchmodat { .. }
                | HostFileCall::Fchownat { .. }
                | HostFileCall::Chdir { .. }
                | HostFileCall::Fchdir { .. }
                | HostFileCall::Readlinkat { .. }
                | HostFileCall::Statfs { .. }
                | HostFileCall::Xattr { .. }
                | HostFileCall::Socket(_) => true,
                HostFileCall::Faccessat { flags, .. } => flags & at_empty == 0,
                HostFileCall::Newfstatat { dirfd, flags, .. }
                | HostFileCall::Statx { dirfd, flags, .. } => {
                    flags & at_empty == 0 || !matches!(dirfd, 0..=2)
                }
                HostFileCall::Read { fd, .. }
                | HostFileCall::Readv { fd, .. }
                | HostFileCall::Pread { fd, .. }
                | HostFileCall::Write { fd, .. }
                | HostFileCall::Writev { fd, .. }
                | HostFileCall::Pwrite64 { fd, .. }
                | HostFileCall::Pwritev { fd, .. }
                | HostFileCall::Lseek { fd, .. }
                | HostFileCall::Getdents64 { fd, .. }
                | HostFileCall::Ioctl { fd, .. }
                | HostFileCall::Fstat { fd, .. }
                | HostFileCall::Fstatfs { fd, .. }
                | HostFileCall::Fsync { fd }
                | HostFileCall::Syncfs { fd }
                | HostFileCall::SyncFileRange { fd, .. }
                | HostFileCall::Fallocate { fd, .. }
                | HostFileCall::Fchmod { fd, .. }
                | HostFileCall::Fchown { fd, .. } => !matches!(fd, 0..=2),
                HostFileCall::MapPrivate(_)
                | HostFileCall::MapShared(_)
                | HostFileCall::MapSharedAnonymous(_)
                | HostFileCall::Ppoll { .. }
                | HostFileCall::Poll { .. }
                | HostFileCall::Select { .. } => false,
            };
        if keeps_host_route {
            return None;
        }
    }
    let mut namespace = NativeNamespace {
        table,
        resolve: &mut descriptor,
        releases,
    };
    stage_native_host_file(call, task, validator, &mut namespace)
        .or_else(|| call.unstaged_for(origin))
}

/// The byte sources the caller's reservation owner retired, for the
/// carrier to release with this private-mapping request.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
fn native_source_releases<C: Copy + Send + Sync + zerocopy::FromZeros>(
    task: &CurrentTask,
    access: carrick_sched_core::spaces::notification::SpaceAccess<'_, C>,
    slot: u32,
    out: &mut [carrick_core_abi::host_file::MapSourceReply],
) -> usize {
    let mut taken = [(core::num::NonZeroU64::MIN, core::num::NonZeroU64::MIN);
        carrick_core_abi::host_file::MAX_MAP_RELEASES];
    let limit = out.len().min(taken.len());
    let count = memory::take_native_source_releases(
        task,
        access,
        memory::reservations::shared_guest(),
        slot,
        &mut taken[..limit],
    );
    for (dst, (handle, generation)) in out.iter_mut().zip(&taken[..count]) {
        *dst = carrick_core_abi::host_file::MapSourceReply {
            handle: *handle,
            generation: *generation,
        };
    }
    count
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
use carrick_personality_linux::native_host_file::NativeDescriptor;

struct ExecStageCopy<'a, V: file::MemoryValidator> {
    inner: file::ValidatedCopy<'a, V>,
    fault: Option<u64>,
}

impl<V: file::MemoryValidator> file::UserCopy for ExecStageCopy<'_, V> {
    fn copy_out(&mut self, dst_va: u64, src: &[u8]) -> bool {
        self.inner.copy_out(dst_va, src)
    }

    fn copy_in(&mut self, dst: &mut [u8], src_va: u64) -> bool {
        let copied = self.inner.copy_in(dst, src_va);
        if !copied && self.fault.is_none() {
            self.fault = Some(src_va);
        }
        copied
    }
}

pub fn native_exec_stage_request<V: file::MemoryValidator>(
    task: &CurrentTask,
    validator: &V,
    request: crate::exec_stage::ExecStageRequest,
) -> Option<NativeExecStage> {
    let mut user = ExecStageCopy {
        inner: file::ValidatedCopy { task, validator },
        fault: None,
    };
    let staged = crate::exec_stage::stage_exec_payload(&mut user, request);
    Some(match (staged, user.fault) {
        (Ok(payload), _) => NativeExecStage::Payload(payload),
        (Err(errno), Some(address)) if errno == carrick_syscall_abi::LINUX_EFAULT => {
            NativeExecStage::Fault(carrick_guest_arch::FaultInfo {
                address: carrick_guest_arch::UserVa::new(address),
                access: carrick_guest_arch::Access::Read,
                cause: carrick_guest_arch::FaultCause::Translation,
            })
        }
        (Err(errno), _) => NativeExecStage::Failed(errno),
    })
}

/// The CPL0 completion of a native-service call no x86 service serves: the
/// counted ring refusal, attributed to the record's lineage. An exec (a
/// fork child's, #2235, or the run root's, #2142) never arrives here: the
/// x86 entry hands it to the native exec service first
/// (`native_exec_claimed`). One body for the CPL0
/// target and the host witnesses. Returns the guest return word.
pub fn settle_unwired_native_service<'a, M: Clone, C: carrick_guest_arch::ProcessContext>(
    registry: &super::native_process_runtime::NativeProcessRegistry<'a, M, C>,
    zone: &carrick_sched_core::ZoneTables<C>,
    record: Option<carrick_sched_core::RecordRef>,
    native: carrick_guest_arch::NativeOrdinal,
    counters: &Counters,
) -> i64 {
    let child = record.is_some_and(|record| registry.record_is_fork_child(zone, record));
    counters.record_refusal(
        native,
        if child {
            carrick_core_abi::service::ServiceOrigin::Descendant
        } else {
            carrick_core_abi::service::ServiceOrigin::Initial
        },
        carrick_el1_abi::RefusalVenue::Ring,
    );
    carrick_syscall_abi::LINUX_ENOSYS.guest_retval()
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn refuse_traced_native_exec(
    frame: &mut TrapFrame,
    task: &CurrentTask,
    counters: &Counters,
    child: impl FnOnce() -> bool,
) -> bool {
    if (frame.esr >> 26) & 0x3f != 0x15 || !matches!(frame.x[8], 221 | 281) || !task.ptrace_traced()
    {
        return false;
    }
    let nr = frame.x[8] as usize;
    counters.record_refusal(
        carrick_guest_arch::NativeOrdinal::new(frame.x[8]),
        if child() {
            carrick_core_abi::service::ServiceOrigin::Descendant
        } else {
            carrick_core_abi::service::ServiceOrigin::Initial
        },
        carrick_el1_abi::RefusalVenue::Ring,
    );
    counters.served[nr].fetch_add(1, Ordering::Relaxed);
    frame.x[0] = carrick_syscall_abi::LINUX_EPERM.guest_retval() as u64;
    true
}

/// Settle a host-file staging answer in ring. Staging can refuse before a
/// carrier request exists, so its ENOSYS belongs to the ring census too.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn native_host_file_return(
    result: i64,
    ordinal: carrick_guest_arch::NativeOrdinal,
    counters: &Counters,
    child: impl FnOnce() -> bool,
) -> i64 {
    if result == carrick_syscall_abi::LINUX_ENOSYS.guest_retval() {
        counters.record_refusal(
            ordinal,
            if child() {
                carrick_core_abi::service::ServiceOrigin::Descendant
            } else {
                carrick_core_abi::service::ServiceOrigin::Initial
            },
            carrick_el1_abi::RefusalVenue::Ring,
        );
        // The exact readlink family already counted the served handoff.
        if ordinal.raw() != carrick_personality_linux::crossing::nr::READLINKAT.raw()
            && let Some(served) = counters.served.get(ordinal.raw() as usize)
        {
            served.fetch_add(1, Ordering::Relaxed);
        }
    }
    result
}

/// A staged native service request, ready for its owner to publish.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) struct NativeServiceBegin {
    pub(super) operation: Option<carrick_core_abi::service::ServiceOperation>,
    exec_payload: Option<alloc::boxed::Box<[u8]>>,
    host_file: Option<alloc::boxed::Box<StagedHostFile>>,
    entropy: Option<(
        carrick_guest_arch::UserVa,
        usize,
        crate::native_process_runtime::NativeEntropyFlags,
        carrick_guest_arch::GuestLen,
    )>,
    retry_exec_stage: bool,
    stage_prefix: Option<StagePrefix>,
    service_wait: Option<carrick_core_abi::PortalOwnerWait>,
}

/// What staging decided for one owned native syscall or exception exit.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) enum NativeServiceDecision {
    /// The call keeps its existing route.
    Decline,
    /// The ring answered the call with this value; no carrier request.
    Reply(i64),
    /// The ring finished the exit with this action; no carrier request.
    Action(Action),
    /// Publish this request to the carrier.
    Begin(alloc::boxed::Box<NativeServiceBegin>),
}

/// Decide what an owned native exit publishes. `host_file` stages the
/// host-file venue in the caller's ring namespace (None keeps the call's
/// route); the bare-metal wrapper supplies the guest IPC venue and hardware
/// validator, host witnesses their own, but everything after staging is this
/// one body. `fault_owner` supplies a stage's user access: the shipping
/// SVC exit passes `cow_resolver::dispatch_fault`. Hosted witnesses of a
/// supplied stage name an owner that serves the access, which the hosted
/// `dispatch_fault` never does.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn native_service_decision(
    frame: &mut TrapFrame,
    task: &CurrentTask,
    action: Action,
    exit: super::cow_resolver::FaultExit,
    counters: &Counters,
    owner: impl Fn() -> super::native_process_runtime::NativeThreadGroupOwner,
    mut host_file: impl FnMut(
        &TrapFrame,
    ) -> Option<carrick_personality_linux::native_host_file::HostFileStage>,
    mut fault_owner: impl FnMut(&mut TrapFrame, &mut super::cow_resolver::FaultExit) -> Action,
) -> NativeServiceDecision {
    let child = || owner() == super::native_process_runtime::NativeThreadGroupOwner::ForkChild;
    let mut service_wait = exit.owner_wait;
    // Syscall staging (exec, getrandom, host-file) applies only to SVC #0
    // (EC = 0x15). Non-SVC exceptions (data/instruction aborts, breakpoints,
    // IRQs) may carry leftover syscall ordinals in x8 (e.g. x8 = 278 from a
    // prior getrandom) and must go straight to native_unstaged_exit so fault
    // selections published in PortalGrantSlot are consumed rather than hijacked.
    let is_svc = (frame.esr >> 26) & 0x3f == 0x15;
    let staged = if !is_svc {
        NativeServiceStage::Operation
    } else {
        match native_exec_stage(frame, task) {
            Some(NativeExecStage::Payload(payload)) => NativeServiceStage::Exec(payload),
            Some(NativeExecStage::Failed(errno)) => {
                NativeServiceStage::Return(errno.guest_retval())
            }
            Some(NativeExecStage::Fault(fault)) => NativeServiceStage::Fault {
                fault,
                prefix: None,
                dispatched: None,
            },
            // Only an unserved call crosses. A call served with owed host
            // work first settles that work (CarrierWork) and is replayed;
            // staging it here would pre-empt the settlement forever.
            None if action != Action::Forward => NativeServiceStage::Operation,
            None if frame.x[8] == carrick_personality_linux::crossing::nr::GETRANDOM.raw() => {
                let (address, capacity, flags, requested) = native_entropy_stage(frame);
                NativeServiceStage::Entropy {
                    address,
                    capacity,
                    flags,
                    requested,
                }
            }
            None => {
                // Supply each fresh page a stage names and stage again in this
                // entry (#3275); only an access its owner must settle leaves
                // with the stage that named it, already dispatched below.
                let mut dispatched = None;
                let staged = match host_file(frame).map(|first| {
                    supply_host_file_stage(
                        first,
                        || host_file(frame),
                        |address, access| {
                            let fault = native_host_file_fault(address, access);
                            let mut synthetic = *frame;
                            synthetic.esr = native_stage_fault_syndrome(fault);
                            synthetic.far = fault.address.raw();
                            let mut fault_exit = super::cow_resolver::FaultExit::default();
                            match fault_owner(&mut synthetic, &mut fault_exit) {
                                Action::Served => StageAccessSupply::Supplied,
                                action => StageAccessSupply::Settle((action, fault_exit)),
                            }
                        },
                    )
                }) {
                    None => None,
                    Some(SuppliedHostFileStage::Staged(stage)) => Some(stage),
                    Some(SuppliedHostFileStage::Settle(stage, settled)) => {
                        dispatched = Some(settled);
                        Some(stage)
                    }
                    Some(SuppliedHostFileStage::Rerun) => {
                        // Staging made no descriptor/IPC effect: re-enter the
                        // ring at the same SVC.
                        rewind_live_frame(frame);
                        return NativeServiceDecision::Action(Action::Served);
                    }
                };
                match staged {
                    Some(carrick_personality_linux::native_host_file::HostFileStage::Request {
                        record,
                        output,
                        resolves_path,
                        map,
                        chdir,
                    }) => NativeServiceStage::HostFile(alloc::boxed::Box::new(StagedHostFile {
                        record,
                        output,
                        resolves_path,
                        map,
                        chdir,
                    })),
                    Some(
                        carrick_personality_linux::native_host_file::HostFileStage::Returned(
                            result,
                        ),
                    ) => NativeServiceStage::Return(native_host_file_return(
                        result.raw(),
                        carrick_guest_arch::NativeOrdinal::new(frame.x[8]),
                        counters,
                        child,
                    )),
                    Some(
                        carrick_personality_linux::native_host_file::HostFileStage::InRingReply {
                            output,
                            bytes,
                        },
                    ) => {
                        // Staging proved the destination writable; the ring
                        // copies its own answer.
                        let mut copy = file::ValidatedCopy {
                            task,
                            validator: &file::HardwareValidator,
                        };
                        NativeServiceStage::Return(
                            if file::UserCopy::copy_out(&mut copy, output.address, &bytes) {
                                0
                            } else {
                                carrick_syscall_abi::LINUX_EFAULT.guest_retval()
                            },
                        )
                    }
                    Some(carrick_personality_linux::native_host_file::HostFileStage::Fault {
                        address,
                        access,
                    }) => NativeServiceStage::Fault {
                        fault: native_host_file_fault(address, access),
                        prefix: None,
                        dispatched: dispatched.take(),
                    },
                    // Only a host-crossing output stage (x86's strict set) yields
                    // these; the same supply and retry applies if one ever arrives.
                    Some(
                        carrick_personality_linux::native_host_file::HostFileStage::PrepareOutput {
                            address,
                        },
                    ) => NativeServiceStage::Fault {
                        fault: native_host_file_fault(address, carrick_guest_arch::Access::Write),
                        prefix: None,
                        dispatched: dispatched.take(),
                    },
                    Some(carrick_personality_linux::native_host_file::HostFileStage::Crossing) => {
                        NativeServiceStage::Operation
                    }
                    Some(
                        carrick_personality_linux::native_host_file::HostFileStage::FaultAfterPrefix {
                            address,
                            access,
                            prefix,
                            output,
                        },
                    ) => NativeServiceStage::Fault {
                        fault: native_host_file_fault(address, access),
                        prefix: Some((prefix, output)),
                        dispatched: dispatched.take(),
                    },
                    Some(carrick_personality_linux::native_host_file::HostFileStage::InRing) => {
                        // An in-zone object the ring does not serve yet never
                        // exits to the host: counted ENOSYS here, in ring.
                        NativeServiceStage::Return(native_host_file_return(
                            carrick_syscall_abi::LINUX_ENOSYS.guest_retval(),
                            carrick_guest_arch::NativeOrdinal::new(frame.x[8]),
                            counters,
                            child,
                        ))
                    }
                    None => NativeServiceStage::Operation,
                }
            }
        }
    };
    let (operation, exec_payload, host_file, entropy, retry_exec_stage, stage_prefix) = match staged
    {
        NativeServiceStage::Exec(payload) => (None, Some(payload), None, None, false, None),
        NativeServiceStage::HostFile(staged) => (None, None, Some(staged), None, false, None),
        NativeServiceStage::Entropy {
            address,
            capacity,
            flags,
            requested,
        } => (
            None,
            None,
            None,
            Some((address, capacity, flags, requested)),
            false,
            None,
        ),
        NativeServiceStage::Return(result) => {
            return NativeServiceDecision::Reply(result);
        }
        NativeServiceStage::Fault {
            fault,
            prefix,
            dispatched,
        } => {
            // `AT S1E0R` reports an inherited sparse page without taking
            // an EL0 abort. Feed that exact read through the ordinary
            // owner fault selector, retaining the syscall frame for retry.
            // A host-file stage's access was already fed there by
            // `supply_host_file_stage`, which settles only an unserved one.
            let (action, fault_exit) = dispatched.unwrap_or_else(|| {
                let mut synthetic = *frame;
                synthetic.esr = native_stage_fault_syndrome(fault);
                synthetic.far = fault.address.raw();
                let mut fault_exit = super::cow_resolver::FaultExit::default();
                let action =
                    super::cow_resolver::dispatch_fault(&mut synthetic, counters, &mut fault_exit);
                (action, fault_exit)
            });
            match action {
                Action::Served => {
                    // Staging made no descriptor/IPC effect. Re-enter the
                    // ring at the same SVC rather than staging InRing into
                    // ENOSYS after the owner resolved its destination.
                    rewind_live_frame(frame);
                    return NativeServiceDecision::Action(Action::Served);
                }
                Action::Forward | Action::ServedWithWork => {
                    service_wait = fault_exit.owner_wait;
                    (
                        Some(carrick_core_abi::service::ServiceOperation::Fault(
                            fault_exit.forwarded(fault),
                        )),
                        None,
                        None,
                        None,
                        true,
                        prefix,
                    )
                }
                Action::Idle | Action::HostCustody => {
                    invalid_completion(NativeInvariant::EntryBinding)
                }
            }
        }
        NativeServiceStage::Operation => {
            match native_unstaged_exit(frame, &task.linux, action, exit, owner, counters) {
                NativeUnstagedExit::Refused(refused) => {
                    return NativeServiceDecision::Action(refused);
                }
                NativeUnstagedExit::Operation(operation) => {
                    (Some(operation), None, None, None, false, None)
                }
                NativeUnstagedExit::Declined => return NativeServiceDecision::Decline,
                NativeUnstagedExit::OwnedFamilyForward => {
                    invalid_completion(NativeInvariant::OwnedFamilyForward)
                }
            }
        }
    };
    NativeServiceDecision::Begin(alloc::boxed::Box::new(NativeServiceBegin {
        operation,
        exec_payload,
        host_file,
        entropy,
        retry_exec_stage,
        stage_prefix,
        service_wait,
    }))
}

/// Begin the staged request on the native process entry and settle its exit.
/// `service_counters` outlives every continuation of the request.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(never)]
// The request stays boxed from staging to here: the exit chain's EL1 stack
// frames are budgeted (see frame_budget.rs), so it is never moved by value.
#[allow(clippy::boxed_local)]
pub(super) fn begin_native_service<X: super::aarch64_process::ForkStockCrossing>(
    process: &mut super::native_process_runtime::NativeProcessEntry<
        '_,
        'static,
        super::aarch64_process::Mm,
        carrick_el1_abi::Aarch64ParkedContext,
        super::aarch64_process::Aarch64NativeProcessService<'static, X>,
    >,
    ordinal: u64,
    begin: alloc::boxed::Box<NativeServiceBegin>,
    fault_sequence: Option<core::num::NonZeroU64>,
    counters: &Counters,
    service_counters: &'static Counters,
    exec_table: impl FnOnce() -> Option<[u64; 3]>,
) -> (
    Result<
        super::native_process_runtime::NativeResume,
        super::native_process_runtime::NativeProcessError,
    >,
    super::native_process_runtime::NativeServicePhase,
) {
    let NativeServiceBegin {
        operation,
        exec_payload,
        host_file,
        entropy,
        retry_exec_stage,
        stage_prefix,
        service_wait,
    } = *begin;
    let result =
        if let Some(payload) = exec_payload {
            if service_wait.is_some() {
                Err(super::native_process_runtime::NativeProcessError::ServiceQuarantined(
                super::native_process_runtime::NativeServiceQuarantine::ExecPayloadOwnerWait,
            ))
            } else {
                // The exec service resolves a descriptor `execveat`
                // names in the caller's own ring table (#1530), read
                // through the stable owned-table authority: an unrelated
                // table-map update must not read as "no table" (ENOSYS).
                let table = exec_table();
                process.begin_exec_service(
                    payload,
                    table,
                    crate::native_process_runtime::NativeServiceCall::new(
                        carrick_guest_arch::NativeOrdinal::new(ordinal),
                        counters,
                    ),
                )
            }
        } else if let Some((address, capacity, flags, requested)) = entropy {
            process.begin_entropy_service(address, capacity, flags, requested)
        } else if let Some(staged) = host_file {
            if service_wait.is_some() {
                Err(
                    super::native_process_runtime::NativeProcessError::ServiceQuarantined(
                        super::native_process_runtime::NativeServiceQuarantine::HostFileOwnerWait,
                    ),
                )
            } else {
                let StagedHostFile {
                    record,
                    output,
                    resolves_path,
                    map,
                    chdir,
                } = *staged;
                process.begin_host_file_service(
                    record,
                    output,
                    resolves_path,
                    map,
                    chdir,
                    crate::native_process_runtime::NativeServiceCall::new(
                        carrick_guest_arch::NativeOrdinal::new(ordinal),
                        service_counters,
                    ),
                )
            }
        } else if retry_exec_stage {
            match operation {
            Some(carrick_core_abi::service::ServiceOperation::Fault(fault)) => process
                .begin_exec_stage_fault_service(
                    fault,
                    fault_sequence,
                    service_wait,
                    stage_prefix.map(|(record, output)| {
                        (
                            record,
                            output,
                            crate::native_process_runtime::NativeServiceCall::new(
                                carrick_guest_arch::NativeOrdinal::new(ordinal),
                                service_counters,
                            ),
                        )
                    }),
                ),
            _ => Err(super::native_process_runtime::NativeProcessError::ServiceQuarantined(
                super::native_process_runtime::NativeServiceQuarantine::RetryExecStageOperation,
            )),
        }
        } else if let Some(operation) = operation {
            if let Some(wait) = service_wait {
                process.begin_owner_service_wait(operation, wait)
            } else {
                process.begin_service(operation, fault_sequence)
            }
        } else {
            Err(
                super::native_process_runtime::NativeProcessError::ServiceQuarantined(
                    super::native_process_runtime::NativeServiceQuarantine::MissingOperation,
                ),
            )
        };
    let result = process.drain_and_settle_service_exit(result);
    (result, process.native_service_phase())
}

/// Admit the trapped thread for its service exit: save the exact frame the
/// boundary left (a `ForwardOriginal` rerun already sits on its `SVC`; an
/// interrupt or fault frame names its resume point) and enter its native
/// owner, which may park that saved context for the carrier. Inlined: the
/// EL1 frame budget charges `with_process_entry` under the service exit.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(super) fn arm_native_service_entry<C: sched::ThreadCpu, X, R>(
    cpu: &mut C,
    frame: &TrapFrame,
    source: carrick_el1_abi::BornInZoneSource<'static, carrick_el1_abi::Aarch64ParkedContext>,
    task: &'static CurrentTask,
    ttbr0: u64,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    service: &mut super::aarch64_process::Aarch64NativeProcessService<'static, X>,
    begin: impl FnOnce(
        &mut super::native_process_runtime::NativeProcessEntry<
            '_,
            'static,
            super::aarch64_process::Mm,
            carrick_el1_abi::Aarch64ParkedContext,
            super::aarch64_process::Aarch64NativeProcessService<'static, X>,
        >,
    ) -> R,
) -> Result<R, super::native_process_runtime::NativeProcessError>
where
    X: super::aarch64_process::ForkStockCrossing,
{
    let mut saved = alloc::boxed::Box::new(carrick_el1_abi::Aarch64ParkedContext::ZERO);
    sched::ThreadCpu::save(cpu, frame, &mut saved);
    super::aarch64_process::with_admitted_process_at(
        source,
        task,
        carrick_sched_core::Aarch64EntryContext::saved(&saved),
        ttbr0,
        page,
        control,
        service,
        carrick_el1_abi::ProcessEntrySite::Dispatch,
        begin,
    )
}

/// How an exception that dispatch left unserved (or served with owed work)
/// leaves the owned ARM native exit (`arm_native_service_exit`).
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ArmNativeExit {
    /// Not the native services': the exception keeps its action.
    Host,
    /// Answered in ring with a counted ENOSYS, attributed to `origin`.
    Refuse(carrick_core_abi::service::ServiceOrigin),
    /// The native services stage and serve it.
    Serve,
}

/// The one route decision of the owned ARM native exit, for `task` on
/// `source`'s lane trapped with syndrome `esr` and syscall `nr`. Only an
/// owned native entry reaches the native services. A host-served root
/// retains its exec and executable-link dispatcher; descendants use their
/// own MM custody through the native services.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn arm_native_exit(
    source: carrick_el1_abi::BornInZoneSource<'_, carrick_el1_abi::Aarch64ParkedContext>,
    task: &CurrentTask,
    page: &carrick_el1_abi::ThreadLifecyclePage,
    control: &carrick_el1_abi::ThreadControlSlot,
    esr: u64,
    nr: u64,
    owner: impl Fn() -> super::native_process_runtime::NativeThreadGroupOwner,
) -> ArmNativeExit {
    use super::native_process_runtime::NativeThreadGroupOwner;
    use carrick_core_abi::service::ServiceOrigin;
    let svc = (esr >> 26) & 0x3f == 0x15;
    let entry = if svc {
        carrick_sched_core::object_wait::OwnerEntry::Syscall
    } else {
        carrick_sched_core::object_wait::OwnerEntry::Exception
    };
    let exec = svc && matches!(nr, 221 | 281);
    let root = RootExecServer::for_arm_task(source.zone, task, control);
    // The run root's exec arrives from its own host-loaded venue, never a
    // native-owned one. On a ring venue it is still this exit's: the
    // carrier serves no root exec from the host, so keeping the host route
    // would end the run (#4225).
    let ring_exec = exec && root.is_ring_venue();
    if !(ring_exec
        || super::native_process_runtime::native_entry_owned(source, task, page, control, entry))
    {
        return ArmNativeExit::Host;
    }
    if exec && !arm_process_call_claimed(nr, 0, root, &owner) {
        let owner = owner();
        return match unclaimed_native_exec(root, owner) {
            UnclaimedNativeSyscall::HostRoute => ArmNativeExit::Host,
            UnclaimedNativeSyscall::CountedEnosys => {
                ArmNativeExit::Refuse(if owner == NativeThreadGroupOwner::ForkChild {
                    ServiceOrigin::Descendant
                } else {
                    ServiceOrigin::Initial
                })
            }
        };
    }
    if svc
        && nr == carrick_personality_linux::crossing::nr::READLINKAT.raw()
        && unclaimed_native_syscall(owner()) == UnclaimedNativeSyscall::HostRoute
    {
        return ArmNativeExit::Host;
    }
    ArmNativeExit::Serve
}

/// The native owner of this exception's task, when its entry is owned:
/// the task, its slot, the zone and its lifecycle page and control slot.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
fn arm_native_entry(
    frame: &TrapFrame,
) -> Option<(
    &'static CurrentTask,
    SlotId,
    &'static ZoneTables,
    &'static carrick_el1_abi::ThreadLifecyclePage,
    &'static carrick_el1_abi::ThreadControlSlot,
)> {
    let task = carrick_el1_abi::current_task_guest(frame.slot as usize)?;
    let slot = SlotId::from_index(frame.slot as usize)?;
    let zone: &'static ZoneTables = unsafe { &*(EL1_ZONE_BASE as *const ZoneTables) };
    let (page, control) = task.lifecycle_refs()?;
    let entry = if (frame.esr >> 26) & 0x3f == 0x15 {
        carrick_sched_core::object_wait::OwnerEntry::Syscall
    } else {
        carrick_sched_core::object_wait::OwnerEntry::Exception
    };
    super::native_process_runtime::native_entry_owned(
        carrick_el1_abi::BornInZoneSource { zone, slot },
        task,
        page,
        control,
        entry,
    )
    .then_some((task, slot, zone, page, control))
}

/// The venue double of a host test: whether the frame publishes ring
/// records, and the record the ring staged for the current call.
#[cfg(test)]
pub(crate) mod test_ring_record {
    extern crate alloc;
    use alloc::boxed::Box;
    use core::cell::RefCell;

    std::thread_local! {
        static CELL: RefCell<Option<Option<Box<[u8]>>>> = const { RefCell::new(None) };
    }

    /// Publish records on this thread's frames, with none staged.
    pub(crate) fn accept() {
        CELL.with(|cell| *cell.borrow_mut() = Some(None));
    }

    pub(super) fn accepts() -> bool {
        CELL.with(|cell| matches!(*cell.borrow(), Some(None)))
    }

    pub(super) fn has_staged() -> bool {
        CELL.with(|cell| matches!(*cell.borrow(), Some(Some(_))))
    }

    pub(super) fn stage(record: Box<[u8]>) {
        CELL.with(|cell| {
            let mut cell = cell.borrow_mut();
            assert!(matches!(*cell, Some(None)), "one record per accepting call");
            *cell = Some(Some(record));
        });
    }

    /// The record staged since [`accept`], leaving the frame accepting.
    pub(crate) fn take() -> Option<Box<[u8]>> {
        CELL.with(|cell| cell.borrow_mut().as_mut().and_then(Option::take))
    }
}

/// A host record the ring built for a native owner's current SVC (a
/// readiness set's carrier sockets), owned by that exception (#1051).
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
mod arm_ring_record {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicPtr, Ordering};

    extern crate alloc;

    type Record = Box<[u8]>;

    const SLOTS: usize = carrick_el1_abi::EL1_STACK_SLOTS as usize;

    /// The cell the ring's `Forward` stages into, emptied only by its
    /// slot's [`StagedRingRecord`]: every exception opens it empty.
    static CELLS: [AtomicPtr<Record>; SLOTS] =
        [const { AtomicPtr::new(core::ptr::null_mut()) }; SLOTS];

    fn broken() -> ! {
        super::invalid_completion(super::NativeInvariant::EntryBinding)
    }

    /// The owner of one SVC exception's ring record. The exception's entry
    /// opens it before dispatch and its native exit consumes it:
    /// [`Self::take`] hands the record to the host-file stage, which
    /// publishes it. A record can never outlive the exception that staged
    /// it or reach another call: dropping an owner whose record was never
    /// taken releases the record (its set's retained operation is still
    /// `SelectHosts::Owed`, so the rerun that takes it rebuilds the set
    /// whole), and an exception that opens a cell an earlier exception left
    /// full is a broken invariant.
    #[must_use]
    pub struct StagedRingRecord {
        slot: Option<usize>,
    }

    impl StagedRingRecord {
        /// Open this slot's owner for the exception now entering.
        pub fn open(slot: usize) -> Self {
            let Some(cell) = CELLS.get(slot) else {
                broken();
            };
            if !cell.load(Ordering::Acquire).is_null() {
                broken();
            }
            Self { slot: Some(slot) }
        }

        /// An exit with no ring dispatch before it (a host work boundary):
        /// it owns no record and opens no cell.
        pub const fn none() -> Self {
            Self { slot: None }
        }

        /// Consume the owner: the record its exception staged, if any.
        pub fn take(mut self) -> Option<Record> {
            take_cell(self.slot.take()?)
        }
    }

    impl Drop for StagedRingRecord {
        fn drop(&mut self) {
            let Some(slot) = self.slot.take() else {
                return;
            };
            // Unpublished: the owed operation, not this record, owns the set.
            drop(take_cell(slot));
        }
    }

    fn take_cell(slot: usize) -> Option<Record> {
        let staged = CELLS[slot].swap(core::ptr::null_mut(), Ordering::AcqRel);
        // SAFETY: only `stage` stores a non-null pointer, from `Box::into_raw`.
        (!staged.is_null()).then(|| *unsafe { Box::from_raw(staged) })
    }

    /// Stage the ring's record for this slot's open exception.
    pub(super) fn has_staged(slot: usize) -> bool {
        CELLS
            .get(slot)
            .is_some_and(|cell| !cell.load(Ordering::Acquire).is_null())
    }

    pub(super) fn stage(slot: usize, record: Record) {
        let Some(cell) = CELLS.get(slot) else {
            broken();
        };
        let staged = Box::into_raw(Box::new(record));
        if !cell.swap(staged, Ordering::AcqRel).is_null() {
            // One record per exception.
            broken();
        }
    }
}
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub use arm_ring_record::StagedRingRecord;

/// Capture the exception while its native owner still owns the trap words.
/// The host receives a selector only after this continuation has parked.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline(never)]
fn arm_native_service_exit(
    frame: &mut TrapFrame,
    action: Action,
    fault: super::cow_resolver::FaultExit,
    staged: StagedRingRecord,
    counters: &Counters,
) -> Option<Action> {
    use super::native_process_runtime::NativeResume;
    let task = carrick_el1_abi::current_task_guest(frame.slot as usize)?;
    let slot = SlotId::from_index(frame.slot as usize)?;
    // SAFETY: the fixed initialized zone mapping of this carrier.
    let zone: &'static ZoneTables = unsafe { &*(EL1_ZONE_BASE as *const ZoneTables) };
    let (page, control) = task.lifecycle_refs()?;
    match arm_native_exit(
        carrick_el1_abi::BornInZoneSource { zone, slot },
        task,
        page,
        control,
        frame.esr,
        frame.x[8],
        || arm_thread_group_owner(zone, task, page),
    ) {
        ArmNativeExit::Host => return None,
        ArmNativeExit::Refuse(origin) => {
            return Some(refuse_unclaimed_native_syscall(frame, counters, origin));
        }
        ArmNativeExit::Serve => {}
    }
    let child = || {
        arm_thread_group_owner(zone, task, page)
            == super::native_process_runtime::NativeThreadGroupOwner::ForkChild
    };
    if refuse_traced_native_exec(frame, task, counters, child) {
        return Some(arm_signal_user_return(frame));
    }
    let mut staged = Some(staged);
    let begin = match native_service_decision(
        frame,
        task,
        action,
        fault,
        counters,
        || arm_thread_group_owner(zone, task, page),
        |frame| {
            // Consumed by the first stage; a restage after a supplied
            // access stages the call itself.
            if let Some(record) = staged.take().and_then(StagedRingRecord::take) {
                return Some(
                    carrick_personality_linux::native_host_file::HostFileStage::Request {
                        record,
                        output: None,
                        resolves_path: false,
                        map: None,
                        chdir: false,
                    },
                );
            }
            let venue = ipc::guest_venue(frame.slot as u32)?;
            let table = ipc::native_table(&venue, task)?;
            let access = carrick_el1::substrate::sched::object_wait::space_access(zone, slot);
            let lock_slot = frame.slot as u32;
            native_host_file_stage(
                frame,
                task,
                &file::HardwareValidator,
                table,
                if child() {
                    carrick_core_abi::service::ServiceOrigin::Descendant
                } else {
                    carrick_core_abi::service::ServiceOrigin::Initial
                },
                |fd| ipc::native_descriptor(&venue, table, fd),
                &mut |out| native_source_releases(task, access, lock_slot, out),
            )
        },
        |synthetic, fault_exit| {
            super::cow_resolver::dispatch_fault(synthetic, counters, fault_exit)
        },
    ) {
        NativeServiceDecision::Decline => return None,
        NativeServiceDecision::Reply(result) => {
            frame.x[0] = result as u64;
            return Some(arm_signal_user_return(frame));
        }
        NativeServiceDecision::Action(action) => return Some(action),
        NativeServiceDecision::Begin(begin) => begin,
    };
    let operation = begin.operation;
    // This CPU still exclusively owns its portal slot. Bind its selection
    // before park, so even a delayed first intake cannot steal a successor.
    let fault_sequence =
        if let Some(carrick_core_abi::service::ServiceOperation::Fault(fault)) = operation {
            // SAFETY: fixed initialized ABI region of this carrier.
            let portal = unsafe {
                &*(carrick_el1_abi::EL1_MM_PORTAL_BASE as *const carrick_el1_abi::MmPortalSlots)
            };
            portal
                .grant(frame.slot as usize)?
                .native_fault_sequence(task.mm.key.load(Ordering::Acquire), fault.address.raw())
        } else {
            None
        };
    let mut service = super::aarch64_process::Aarch64NativeProcessService::new(task, slot)
        .unwrap_or_else(|_| invalid_completion(NativeInvariant::EntryBinding));
    let (result, phase) = arm_native_service_entry(
        &mut sched::HardwareCpu,
        frame,
        carrick_el1_abi::BornInZoneSource { zone, slot },
        task,
        carrick_el1::isa::aarch64::hardware_live_ttbr(),
        page,
        control,
        &mut service,
        |process| {
            begin_native_service(
                process,
                frame.x[8],
                begin,
                fault_sequence,
                counters,
                // SAFETY: this in-ring path retains the fixed ABI mapping for
                // the lifetime of every continuation.
                unsafe { &*(carrick_el1_abi::EL1_COUNTERS_BASE as *const Counters) },
                || {
                    // The exec service resolves a descriptor `execveat` names
                    // in the caller's own ring table (#1530), read through the
                    // stable owned-table authority.
                    ipc::guest_venue(frame.slot as u32)
                        .and_then(|venue| ipc::native_exec_table(venue.tables, task))
                },
            )
        },
    )
    // Keep entry admission separate from dispatch/settlement: these source
    // locations and the exact error survive the existing fatal transport.
    .unwrap_or_else(|error| invalid_completion(native_service_invariant(error)));
    let result = native_service_completion(result, phase)
        .unwrap_or_else(|reason| invalid_completion(reason));
    Some(match result {
        NativeResume::Left(None) => native_service_idle(zone, slot, &mut sched::HardwareCpu),
        result => native_service_user_return(frame, operation, result, arm_signal_user_return),
    })
}

/// Publish an in-ring service completion before the final selected-owner
/// checkpoint. A parked service has no user-return boundary here.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(never)]
pub(super) fn native_service_user_return(
    frame: &mut TrapFrame,
    operation: Option<carrick_core_abi::service::ServiceOperation>,
    result: super::native_process_runtime::NativeResume,
    checkpoint: impl FnOnce(&mut TrapFrame) -> Action,
) -> Action {
    use super::native_process_runtime::NativeResume;
    match result {
        NativeResume::NoPending => checkpoint(frame),
        NativeResume::Returned(result) => {
            // Only an interrupted, uncommitted crossing may request restart.
            // Reuse the authenticated ARM return marker: FAR retains original
            // arg0 while the result word carries EINTR into shared policy.
            // An interrupted host-file call is retained for the shared
            // signal policy by its own service (#2414), on both ISAs.
            if result.raw() == carrick_syscall_abi::LINUX_EINTR.guest_retval()
                && matches!(operation,
                    Some(carrick_core_abi::service::ServiceOperation::Crossing { ordinal })
                    if ordinal.raw() == frame.x[8]
                        && carrick_signal_core::is_native_restartable_syscall(carrick_syscall_abi::CanonicalNr::new(ordinal.raw())))
            {
                frame.far = frame.x[0];
                frame.esr = 0xfffe;
            }
            frame.x[0] = result.raw() as u64;
            checkpoint(frame)
        }
        // The service settled before it parked: a supply the carrier
        // acknowledged ahead of the park probe, a cancelled host-file call
        // with no effect, or a retained map source. Re-enter the SVC with
        // every original argument, as the scheduler's owner replay does.
        NativeResume::RetrySyscall => {
            rewind_live_frame(frame);
            checkpoint(frame)
        }
        // Only a resumed checkpoint names a saved SVC, and a departure parks
        // through `native_service_idle`; neither reaches this live return.
        NativeResume::RetrySavedSyscall | NativeResume::Left(_) | NativeResume::Invalid => {
            invalid_completion(NativeInvariant::EntryBinding)
        }
    }
}

/// Finish the native service park before handing the executor to the host.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn native_service_idle(
    zone: &ZoneTables,
    slot: SlotId,
    cpu: &mut impl sched::ThreadCpu,
) -> Action {
    // The entry's seal vacates again (a no-op on a vacant word); leaving
    // here keeps the park's own order: the root first, then the word.
    let _vacated = sched::leave_space(zone, slot, cpu);
    Action::Idle
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn arm_deliver_declined_fault_signal_with<
    X: super::aarch64_process::ForkStockCrossing,
    F,
>(
    source: carrick_el1_abi::BornInZoneSource<'static, carrick_el1_abi::Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    service: &mut super::aarch64_process::Aarch64NativeProcessService<'static, X>,
    frame: &mut carrick_el1_abi::TrapFrame,
    declined: Option<carrick_guest_arch::SegvCause>,
    owner_wait: &mut Option<carrick_el1_abi::PortalOwnerWait>,
    deliver: F,
) -> Result<carrick_el1_abi::Action, super::native_process_runtime::NativeProcessError>
where
    F: FnOnce(
        &mut super::native_process_runtime::NativeProcessEntry<
            '_,
            'static,
            super::aarch64_process::Mm,
            carrick_el1_abi::Aarch64ParkedContext,
            super::aarch64_process::Aarch64NativeProcessService<'static, X>,
        >,
        &mut TrapFrame,
    ) -> Option<carrick_personality_linux::dispatch::CompletionRoute>,
{
    if control.synchronous_fault().is_some() && !classified_fault_entry_permitted(frame.esr) {
        return Err(super::native_process_runtime::NativeProcessError::Invalid);
    }
    if carrick_el1::substrate::sched::NativeEntryVenue::select_with_lifecycle(
        source.zone,
        source.slot,
        task,
        page,
        control,
    ) != carrick_el1::substrate::sched::NativeEntryVenue::SignalOwner
    {
        // A sibling's exec/exit may have closed admission after publication.
        // Return a terminal fallback through the host's existing core/exit path;
        // retaining an awaiting-owner payload here would re-enter forever.
        if !carrick_el1_abi::Lifecycle::gate(page).serves_ring()
            && control.synchronous_fault().is_some()
        {
            control.synchronous_fault_default();
        }
        return Ok(Action::Forward);
    }
    // A host-classified fault returns through the durable signal checkpoint.
    // It is a fault return, never fatal-owner cancellation or syscall restart.
    let entry_syndrome = (frame.esr, frame.far);
    if let Some((_, _, address, _)) = control.synchronous_fault() {
        frame.esr = HOST_CLASSIFIED_DATA_ABORT_ESR;
        frame.far = address;
    }
    let action = declined_fault_admission_result(
        super::aarch64_process::deliver_declined_fault_signal_with(
            source,
            task,
            entry,
            ttbr0,
            page,
            control,
            service,
            frame.far,
            declined,
            |process| deliver(process, frame),
        ),
        owner_wait,
    )?;
    // Admission can also close between venue selection and the owner retain.
    if action == Action::Forward
        && !carrick_el1_abi::Lifecycle::gate(page).serves_ring()
        && control.synchronous_fault().is_some()
    {
        control.synchronous_fault_default();
        // The terminal verdict supersedes the owner dependency: nothing will
        // rerun this fault in ring, so no receipt may park the thread.
        *owner_wait = None;
    }
    if owner_wait.is_some() {
        // Nothing was delivered. The parked thread resumes at the faulting
        // instruction, so the entry syndrome must survive for that rerun.
        (frame.esr, frame.far) = entry_syndrome;
    }
    if control
        .synchronous_fault()
        .is_some_and(|(_, _, _, default)| default)
    {
        super::native_diagnostic::signal_terminal(frame, control, entry_syndrome);
    }
    Ok(action)
}

/// Admission refusals precede signal publication; the loaded host executor
/// retains the fault on Forward. Only a broken binding is a carrier invariant.
/// An owner-memory wait is contention with a release notification: it keeps
/// the retained fault and hands the receipt to the caller, which parks the
/// thread on the owner and reruns the fault, exactly as a supply wait does.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) fn declined_fault_admission_result(
    result: Result<Action, super::native_process_runtime::NativeProcessError>,
    owner_wait: &mut Option<carrick_el1_abi::PortalOwnerWait>,
) -> Result<Action, super::native_process_runtime::NativeProcessError> {
    use super::native_process_runtime::NativeProcessError;
    match result {
        Ok(action) => Ok(action),
        Err(NativeProcessError::OwnerWait(wait)) => {
            *owner_wait = Some(wait);
            Ok(Action::Forward)
        }
        Err(
            error @ (NativeProcessError::Invalid
            | NativeProcessError::Stale
            | NativeProcessError::Quarantined),
        ) => Err(error),
        Err(error @ NativeProcessError::ServiceQuarantined(_)) => Err(error),
        Err(
            NativeProcessError::Busy
            | NativeProcessError::Exhausted
            | NativeProcessError::NoMemory
            | NativeProcessError::Fault
            | NativeProcessError::ForkRefused(_)
            | NativeProcessError::Unsupported
            | NativeProcessError::NeedsSupply
            | NativeProcessError::SupplySelected
            | NativeProcessError::GroupExitCustody
            | NativeProcessError::NoChild,
        ) => Ok(Action::Forward),
    }
}

#[cfg(test)]
#[test]
fn declined_fault_admission_busy_once_then_success() {
    use super::native_process_runtime::NativeProcessError;
    for error in [
        NativeProcessError::Busy,
        NativeProcessError::Exhausted,
        NativeProcessError::Fault,
        NativeProcessError::Unsupported,
        NativeProcessError::GroupExitCustody,
        NativeProcessError::NoChild,
    ] {
        let mut owner_wait = None;
        assert_eq!(
            declined_fault_admission_result(Err(error), &mut owner_wait),
            Ok(Action::Forward)
        );
        assert_eq!(owner_wait, None);
    }
    for error in [
        NativeProcessError::Invalid,
        NativeProcessError::Stale,
        NativeProcessError::Quarantined,
    ] {
        assert_eq!(
            declined_fault_admission_result(Err(error), &mut None),
            Err(error)
        );
    }
    assert_eq!(
        declined_fault_admission_result(Ok(Action::Served), &mut None),
        Ok(Action::Served)
    );
}

/// Production fault entry after ISA register capture and lifecycle address
/// binding. Admission composition is shared with the VM-free witnesses.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn arm_deliver_declined_fault_signal<X: super::aarch64_process::ForkStockCrossing, F>(
    source: carrick_el1_abi::BornInZoneSource<'static, carrick_el1_abi::Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    service: &mut super::aarch64_process::Aarch64NativeProcessService<'static, X>,
    frame: &mut carrick_el1_abi::TrapFrame,
    declined: Option<carrick_guest_arch::SegvCause>,
    owner_wait: &mut Option<carrick_el1_abi::PortalOwnerWait>,
    deliver: F,
) -> Result<carrick_el1_abi::Action, super::native_process_runtime::NativeProcessError>
where
    F: FnOnce(
        &mut super::native_process_runtime::NativeProcessEntry<
            '_,
            'static,
            super::aarch64_process::Mm,
            carrick_el1_abi::Aarch64ParkedContext,
            super::aarch64_process::Aarch64NativeProcessService<'static, X>,
        >,
        &mut TrapFrame,
    ) -> Option<carrick_personality_linux::dispatch::CompletionRoute>,
{
    arm_deliver_declined_fault_signal_with(
        source, task, entry, ttbr0, page, control, service, frame, declined, owner_wait, deliver,
    )
}

/// The in-ring synchronous fault venue for declined reservation permissions
/// and host-classified faults on a `SignalOwner` thread.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline(never)]
pub(crate) fn arm_deliver_declined_fault_signal_current(
    frame: &mut TrapFrame,
    declined: Option<carrick_guest_arch::SegvCause>,
    owner_wait: &mut Option<carrick_el1_abi::PortalOwnerWait>,
) -> Action {
    let current_tasks: &'static [CurrentTask; EL1_STACK_SLOTS as usize] =
        unsafe { &*(EL1_CURRENT_TASKS_BASE as *const [CurrentTask; EL1_STACK_SLOTS as usize]) };
    let Some(task) = current_tasks.get(frame.slot as usize) else {
        return Action::Forward;
    };
    let Some((page, control)) = task.lifecycle_refs() else {
        return Action::Forward;
    };
    let Some(slot) = SlotId::from_index(frame.slot as usize) else {
        return Action::Forward;
    };
    let zone: &'static ZoneTables = unsafe { &*(EL1_ZONE_BASE as *const ZoneTables) };
    let mut saved = alloc::boxed::Box::new(carrick_el1_abi::Aarch64ParkedContext::ZERO);
    sched::ThreadCpu::save(&mut sched::HardwareCpu, frame, &mut saved);
    let ttbr0 = carrick_el1::isa::aarch64::hardware_live_ttbr();
    let mut service = super::aarch64_process::Aarch64NativeProcessService::new(task, slot)
        .unwrap_or_else(|_| invalid_completion(NativeInvariant::EntryBinding));
    let action = arm_deliver_declined_fault_signal(
        carrick_el1_abi::BornInZoneSource { zone, slot },
        task,
        carrick_sched_core::Aarch64EntryContext::saved(&saved),
        ttbr0,
        page,
        control,
        &mut service,
        frame,
        declined,
        owner_wait,
        |process, frame| super::arm_signal::deliver_on_user_return(task, process, frame),
    )
    .unwrap_or_else(|_| invalid_completion(NativeInvariant::EntryBinding));
    if action == Action::Idle {
        native_service_idle(zone, slot, &mut sched::HardwareCpu)
    } else {
        action
    }
}

/// Lower-EL data abort, translation fault at level 0, used only to carry the
/// host-classified fault into the shared signal-frame builder.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const HOST_CLASSIFIED_DATA_ABORT_ESR: u64 = 0x9200_0004;

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn classified_fault_entry_permitted(esr: u64) -> bool {
    // NativeOwnerCancel is the explicit host-to-owner fault checkpoint.
    esr == 0xfffc || matches!((esr >> 26) & 0x3f, 0x20 | 0x24)
}

/// The one native signal checkpoint at the actual EL0 return boundary. The
/// syscall work ledger and scheduler resume result have already settled here;
/// IRQ, fault and SVC returns all pass through the same owner.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline(never)]
fn arm_signal_user_return(frame: &mut TrapFrame) -> Action {
    let current_tasks: &'static [CurrentTask; EL1_STACK_SLOTS as usize] =
        unsafe { &*(EL1_CURRENT_TASKS_BASE as *const [CurrentTask; EL1_STACK_SLOTS as usize]) };
    if current_tasks
        .get(frame.slot as usize)
        .and_then(|task| task.lifecycle_refs())
        .is_some_and(|(_, control)| control.synchronous_fault().is_some())
    {
        // A retained fault on a syscall/IRQ return is a broken entry binding.
        // Reject before the declined-fault prefix can rewrite the syndrome or
        // consume the syscall's unbudgeted service-exit stack envelope.
        if !classified_fault_entry_permitted(frame.esr) {
            invalid_completion(NativeInvariant::EntryBinding);
        }
        // This checkpoint has no fault rerun venue to park: an owner wait
        // stays Forward with the host-retained payload, as Busy does (#1083).
        // The host classified it, so no policy cause applies.
        return arm_deliver_declined_fault_signal_current(frame, None, &mut None);
    }
    let fatal_owner_cancel = frame.esr == 0xfffc;
    let Some(task) = current_tasks.get(frame.slot as usize) else {
        if fatal_owner_cancel {
            invalid_completion(NativeInvariant::EntryBinding)
        }
        return Action::Served;
    };
    let Some((page, control)) = task.lifecycle_refs() else {
        if fatal_owner_cancel {
            invalid_completion(NativeInvariant::EntryBinding)
        }
        return Action::Served;
    };
    let zone: &'static ZoneTables = unsafe { &*(EL1_ZONE_BASE as *const ZoneTables) };
    let Some(source) = arm_signal_user_return_check(
        frame,
        task,
        page,
        control,
        zone,
        carrick_el1::isa::signal_ingress_guest().is_empty(),
    ) else {
        return Action::Served;
    };
    let ttbr0 = carrick_el1::isa::aarch64::hardware_live_ttbr();
    let mut service = super::aarch64_process::Aarch64NativeProcessService::new(task, source.slot)
        .unwrap_or_else(|_| invalid_completion(NativeInvariant::EntryBinding));
    arm_signal_user_return_admitted_with_cpu(
        frame,
        source,
        task,
        page,
        control,
        &mut sched::HardwareCpu,
        ttbr0,
        &mut service,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn arm_signal_user_return_with_cpu<C, X>(
    frame: &mut TrapFrame,
    task: &'static CurrentTask,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    zone: &'static ZoneTables,
    cpu: &mut C,
    ttbr0: u64,
    ingress_empty: bool,
    service: &mut super::aarch64_process::Aarch64NativeProcessService<'static, X>,
) -> Action
where
    C: sched::ThreadCpu,
    X: super::aarch64_process::ForkStockCrossing,
{
    let Some(source) =
        arm_signal_user_return_check(frame, task, page, control, zone, ingress_empty)
    else {
        return Action::Served;
    };
    arm_signal_user_return_admitted_with_cpu(
        frame, source, task, page, control, cpu, ttbr0, service,
    )
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(always)]
fn arm_signal_user_return_check(
    frame: &TrapFrame,
    task: &'static CurrentTask,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    zone: &'static ZoneTables,
    ingress_empty: bool,
) -> Option<carrick_el1_abi::BornInZoneSource<'static, carrick_el1_abi::Aarch64ParkedContext>> {
    let fatal_owner_cancel = frame.esr == 0xfffc;
    let Some(slot) = SlotId::from_index(frame.slot as usize) else {
        invalid_completion(NativeInvariant::EntryBinding)
    };
    let source = carrick_el1_abi::BornInZoneSource { zone, slot };
    if arm_signal_return_gate(
        source,
        task,
        page,
        control,
        frame.esr,
        frame.x[0],
        ingress_empty,
    )
    .is_none()
    {
        if fatal_owner_cancel {
            invalid_completion(NativeInvariant::EntryBinding)
        }
        return None;
    }
    Some(source)
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn arm_signal_user_return_admitted_with_cpu<C, X>(
    frame: &mut TrapFrame,
    source: carrick_el1_abi::BornInZoneSource<'static, carrick_el1_abi::Aarch64ParkedContext>,
    task: &'static CurrentTask,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    cpu: &mut C,
    ttbr0: u64,
    service: &mut super::aarch64_process::Aarch64NativeProcessService<'static, X>,
) -> Action
where
    C: sched::ThreadCpu,
    X: super::aarch64_process::ForkStockCrossing,
{
    let mut saved = alloc::boxed::Box::new(carrick_el1_abi::Aarch64ParkedContext::ZERO);
    sched::ThreadCpu::save(cpu, frame, &mut saved);
    let site = if frame.esr == 0 {
        carrick_el1_abi::ProcessEntrySite::IrqReturn
    } else {
        carrick_el1_abi::ProcessEntrySite::SyscallReturn
    };
    let (action, _) = arm_signal_user_return_admitted_entry(
        source,
        task,
        carrick_sched_core::Aarch64EntryContext::saved(&saved),
        ttbr0,
        page,
        control,
        service,
        site,
        |process| {
            super::arm_signal::deliver_on_user_return_with_cpu(
                cpu,
                source.slot,
                task,
                control,
                process,
                frame,
            )
        },
    )
    // The fatal names the refusal's kind, not only its site (#1958).
    .unwrap_or_else(|error| invalid_completion(native_service_invariant(error)));
    if action == Action::Idle {
        native_service_idle(source.zone, source.slot, cpu)
    } else {
        action
    }
}

/// Decide whether an EL0 return owes the shared native signal and terminal
/// owner a checkpoint. A closed admission gate cannot suppress an already
/// requested group exit.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(super) fn arm_signal_return_admission(
    page: &carrick_el1_abi::ThreadLifecyclePage,
    work: super::signal_delivery::ReturnWork,
    fatal_owner_cancel: bool,
) -> Option<bool> {
    let needed = work.owes_owner_checkpoint();
    (fatal_owner_cancel || carrick_el1_abi::Lifecycle::gate(page).serves_ring() || needed)
        .then_some(needed)
}

/// The complete non-hardware EL0 return gate, shared by the vector and its
/// VM-free witness. `None` means that no signal or terminal work is owed.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
pub(super) fn arm_signal_return_gate(
    source: carrick_el1_abi::BornInZoneSource<'_, carrick_el1_abi::Aarch64ParkedContext>,
    task: &CurrentTask,
    page: &carrick_el1_abi::ThreadLifecyclePage,
    control: &carrick_el1_abi::ThreadControlSlot,
    esr: u64,
    x0: u64,
    ingress_empty: bool,
) -> Option<bool> {
    use super::signal_delivery::ReturnWork;
    let fatal_owner_cancel = esr == 0xfffc;
    let venue = carrick_el1::substrate::sched::NativeEntryVenue::select_with_lifecycle(
        source.zone,
        source.slot,
        task,
        page,
        control,
    );
    // The host's synthetic owner-cancel entry and a forwarded `EINTR` to
    // restart are ARM's own return mechanics; the rest is the shared word.
    let work = ReturnWork::owed(
        super::aarch64_process::registry(),
        source.zone,
        page,
        control,
        ingress_empty,
        ReturnWork::NONE.with_if(
            ReturnWork::ISA,
            fatal_owner_cancel
                || (esr == 0xfffe && x0 == carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64),
        ),
    );
    // An already closing member retains terminal execution authority even if
    // the ordinary entry venue has fallen back to Host after admission closed,
    // but only where the ring can hand its exact record to the host.
    let terminal_checkpoint = arm_signal_return_admission(page, work, fatal_owner_cancel)?;
    if venue == carrick_el1::substrate::sched::NativeEntryVenue::Host
        && !(fatal_owner_cancel && control.native_signal_owner())
        && !(terminal_checkpoint && closing_member_record_on_cpu(source, task, page, control))
    {
        return None;
    }
    if work.is_empty() {
        return None;
    }
    Some(terminal_checkpoint)
}

/// A closing member on a Host venue is the ring's to retire only as a
/// registered native signal owner whose own zone record is switched in: that
/// `OnCpu` record is what `yield_current_to_host` hands to its host owner. A
/// host-loaded member with no switched record, or an unregistered host birth,
/// is already its executor's: the host's control kick forwards it at the next
/// EL0 boundary, so it never claims a free home record or registers through
/// the closed gate.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn closing_member_record_on_cpu(
    source: carrick_el1_abi::BornInZoneSource<'_, carrick_el1_abi::Aarch64ParkedContext>,
    task: &CurrentTask,
    page: &carrick_el1_abi::ThreadLifecyclePage,
    control: &carrick_el1_abi::ThreadControlSlot,
) -> bool {
    task.owns_lifecycle_page(page)
        && task.owns_control_slot(control)
        && control.native_signal_owner()
        && source
            .zone
            .slot(source.slot)
            .current()
            .is_some_and(|current| control.zone_record() == Some(source.zone.record_ref(current)))
}

/// The signal checkpoint's process admission and delivery, shared by the EL1
/// vector and the VM-free witnesses. A refused admission is returned to the
/// caller: the vector's fatal names its kind (#1958).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn arm_signal_user_return_entry<X: super::aarch64_process::ForkStockCrossing>(
    source: carrick_el1_abi::BornInZoneSource<'static, carrick_el1_abi::Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    syndrome: (u64, u64),
    ingress_empty: bool,
    service: &mut super::aarch64_process::Aarch64NativeProcessService<'static, X>,
    deliver: impl FnOnce(
        &mut super::native_process_runtime::NativeProcessEntry<
            '_,
            'static,
            super::aarch64_process::Mm,
            carrick_el1_abi::Aarch64ParkedContext,
            super::aarch64_process::Aarch64NativeProcessService<'static, X>,
        >,
    ) -> Option<carrick_personality_linux::dispatch::CompletionRoute>,
) -> Result<Action, super::native_process_runtime::NativeProcessError> {
    let (esr, x0) = syndrome;
    let Some(admission) =
        arm_signal_return_gate(source, task, page, control, esr, x0, ingress_empty)
    else {
        return Ok(Action::Served);
    };
    let site = if esr == 0 {
        carrick_el1_abi::ProcessEntrySite::IrqReturn
    } else {
        carrick_el1_abi::ProcessEntrySite::SyscallReturn
    };
    let (action, terminal_owed) = arm_signal_user_return_admitted_entry(
        source, task, entry, ttbr0, page, control, service, site, deliver,
    )?;
    assert!(
        admission || !terminal_owed,
        "terminal request must survive the return gate"
    );
    Ok(action)
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
pub(super) fn arm_signal_user_return_admitted_entry<
    X: super::aarch64_process::ForkStockCrossing,
>(
    source: carrick_el1_abi::BornInZoneSource<'static, carrick_el1_abi::Aarch64ParkedContext>,
    task: &'static CurrentTask,
    entry: carrick_sched_core::Aarch64EntryContext<'_>,
    ttbr0: u64,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    service: &mut super::aarch64_process::Aarch64NativeProcessService<'static, X>,
    site: carrick_el1_abi::ProcessEntrySite,
    deliver: impl FnOnce(
        &mut super::native_process_runtime::NativeProcessEntry<
            '_,
            'static,
            super::aarch64_process::Mm,
            carrick_el1_abi::Aarch64ParkedContext,
            super::aarch64_process::Aarch64NativeProcessService<'static, X>,
        >,
    ) -> Option<carrick_personality_linux::dispatch::CompletionRoute>,
) -> Result<(Action, bool), super::native_process_runtime::NativeProcessError> {
    // The owner reports whether this return owed the closing group's
    // terminal checkpoint, read before delivery can consume that request.
    let (delivered, terminal_owed) = super::aarch64_process::with_admitted_process_at(
        source,
        task,
        entry,
        ttbr0,
        page,
        control,
        service,
        site,
        |process| {
            let owed = process.terminal_user_return_owed();
            (deliver(process), owed)
        },
    )?;
    Ok((
        match delivered {
            None | Some(carrick_personality_linux::dispatch::CompletionRoute::Served) => {
                Action::Served
            }
            Some(carrick_personality_linux::dispatch::CompletionRoute::Suspended) => Action::Idle,
            Some(_) => invalid_completion(NativeInvariant::EntryBinding),
        },
        terminal_owed,
    ))
}

/// [`dispatch_irq`] with explicitly supplied tables (EL1 and host tests).
pub fn dispatch_irq_with_regions<C, U>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    zone: Zone<'_, C, U>,
) -> Action
where
    C: sched::ThreadCpu,
    U: sched::UserWord,
{
    let (Some(task), Some(slot)) = (
        current_tasks.get(frame.slot as usize),
        SlotId::from_index(frame.slot as usize),
    ) else {
        return Action::Forward;
    };
    let mut sched = sched::Sched {
        handoff: None,
        zone: zone.tables,
        slot,
        task,
        cpu: zone.cpu,
        user: zone.user,
        counters,
    };
    // The idle entry: the host started this vCPU in the scheduler with no
    // thread (a frame with no EL0 return address, which an interrupt taken
    // at EL0 never has).
    if frame.elr == 0 {
        return sched.serve_idle_entry(frame);
    }
    sched.serve_irq(frame)
}

/// The in-guest scheduler's tables and the CPU and user-memory access an
/// in-guest switch uses ([`sched`]).
pub struct Zone<'a, C: sched::ThreadCpu, U: sched::UserWord> {
    pub tables: &'a ZoneTables,
    pub cpu: &'a mut C,
    pub user: &'a U,
}

/// Dispatch syscall with explicitly supplied tables (used at EL1 and for host tests).
#[allow(clippy::too_many_arguments)]
pub fn dispatch_syscall_with_regions<F, C, U>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    fd_map: &[FdMapSlot],
    object_table: &[DelegatedFile],
    open_table: &[DelegatedOpenFile],
    inotify_table: &[DelegatedInotify],
    name_cache: &InotifyNameCache,
    zone: Option<Zone<'_, C, U>>,
    cache_lookup: F,
) -> Action
where
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
{
    dispatch_syscall_with_ipc(
        frame,
        counters,
        current_tasks,
        fd_map,
        object_table,
        open_table,
        inotify_table,
        name_cache,
        zone,
        None,
        cache_lookup,
    )
}

/// [`dispatch_syscall_with_regions`] with the shared IPC authority, when
/// this venue has one: read/write on pipes and eventfds are served in EL1.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_syscall_with_ipc<F, C, U>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    fd_map: &[FdMapSlot],
    object_table: &[DelegatedFile],
    open_table: &[DelegatedOpenFile],
    inotify_table: &[DelegatedInotify],
    name_cache: &InotifyNameCache,
    zone: Option<Zone<'_, C, U>>,
    ipc: Option<&ipc::IpcVenue<'_>>,
    cache_lookup: F,
) -> Action
where
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
{
    dispatch_syscall_with_lifecycle(
        frame,
        counters,
        current_tasks,
        fd_map,
        object_table,
        open_table,
        inotify_table,
        name_cache,
        zone,
        ipc,
        lifecycle::guest_venue(),
        None,
        cache_lookup,
    )
}

/// [`dispatch_syscall_with_ipc`] with the thread lifecycle state the host
/// published for this venue ([`lifecycle::LifecycleVenue`]): thread clone
/// and exit and the per-thread setup calls are served in EL1.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_syscall_with_lifecycle<'a, 'ipc, F, C, U, G>(
    frame: &'a mut G,
    counters: &'a Counters,
    current_tasks: &'a [CurrentTask],
    fd_map: &'a [FdMapSlot],
    object_table: &'a [DelegatedFile],
    open_table: &'a [DelegatedOpenFile],
    inotify_table: &'a [DelegatedInotify],
    name_cache: &'a InotifyNameCache,
    zone: Option<Zone<'a, C, U>>,
    ipc: Option<&'a ipc::IpcVenue<'ipc>>,
    lifecycle: Option<&'a dyn lifecycle::LifecycleVenue>,
    process: Option<&'a mut dyn lifecycle::ProcessNative<'ipc, LegacyDispatchContext>>,
    cache_lookup: F,
) -> Action
where
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame,
{
    match dispatch_syscall_with_native(
        frame,
        counters,
        current_tasks,
        fd_map,
        object_table,
        open_table,
        inotify_table,
        name_cache,
        zone,
        ipc,
        lifecycle,
        process,
        None,
        None,
        cache_lookup,
    ) {
        carrick_personality_linux::dispatch::CompletionRoute::HostCustody => Action::HostCustody,
        carrick_personality_linux::dispatch::CompletionRoute::NativeService => Action::Forward,
        carrick_personality_linux::dispatch::CompletionRoute::Served => Action::Served,
        carrick_personality_linux::dispatch::CompletionRoute::WithWork => Action::ServedWithWork,
        carrick_personality_linux::dispatch::CompletionRoute::Suspended => Action::Idle,
        carrick_personality_linux::dispatch::CompletionRoute::Forward => Action::Forward,
        carrick_personality_linux::dispatch::CompletionRoute::InvalidCompletion => {
            invalid_completion(NativeInvariant::EntryBinding)
        }
    }
}

type LegacyDispatchContext = carrick_el1_abi::Aarch64ParkedContext;

/// Exact context capability for the shared dispatcher. Only the ARM context
/// can obtain an ARM scheduler source or consume an ARM scheduler receipt.
pub trait DispatchContext: carrick_el1_abi::EntryContext {
    fn capture_thread_child(
        _frame: &impl GuestDispatchFrame,
        _child: &mut Self,
        _context: &lifecycle::ChildContext,
    ) -> bool {
        false
    }
    fn arm_source(
        zone: &ZoneTables,
        slot: SlotId,
    ) -> Option<carrick_el1_abi::BornInZoneSource<'_, Self>>;
    fn arm_receipt(
        receipt: carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::Aarch64ParkedContext>,
    ) -> Option<carrick_el1_abi::EntryHandoffReceipt<Self>>;
    fn x86_receipt(
        receipt: carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::ParkedContextWords>,
    ) -> Option<carrick_el1_abi::EntryHandoffReceipt<Self>>;
}
impl DispatchContext for carrick_sched_core::ThreadCtx {
    fn arm_source(
        _: &ZoneTables,
        _: SlotId,
    ) -> Option<carrick_el1_abi::BornInZoneSource<'_, Self>> {
        None
    }
    fn arm_receipt(
        receipt: carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::Aarch64ParkedContext>,
    ) -> Option<carrick_el1_abi::EntryHandoffReceipt<Self>> {
        let _ = receipt;
        None
    }
    fn x86_receipt(
        _: carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::ParkedContextWords>,
    ) -> Option<carrick_el1_abi::EntryHandoffReceipt<Self>> {
        None
    }
}
impl DispatchContext for carrick_sched_core::ParkedContextWords {
    fn capture_thread_child(
        frame: &impl GuestDispatchFrame,
        child: &mut Self,
        context: &lifecycle::ChildContext,
    ) -> bool {
        frame.capture_x86_thread_child(child, context)
    }
    fn arm_source(
        _: &ZoneTables,
        _: SlotId,
    ) -> Option<carrick_el1_abi::BornInZoneSource<'_, Self>> {
        None
    }
    fn arm_receipt(
        _: carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::Aarch64ParkedContext>,
    ) -> Option<carrick_el1_abi::EntryHandoffReceipt<Self>> {
        None
    }
    fn x86_receipt(
        receipt: carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::ParkedContextWords>,
    ) -> Option<carrick_el1_abi::EntryHandoffReceipt<Self>> {
        Some(receipt)
    }
}
impl DispatchContext for carrick_sched_core::Aarch64ParkedContext {
    fn arm_source(
        zone: &ZoneTables,
        slot: SlotId,
    ) -> Option<carrick_el1_abi::BornInZoneSource<'_, Self>> {
        Some(carrick_el1_abi::BornInZoneSource { zone, slot })
    }
    fn arm_receipt(
        receipt: carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::Aarch64ParkedContext>,
    ) -> Option<carrick_el1_abi::EntryHandoffReceipt<Self>> {
        Some(receipt)
    }
    fn x86_receipt(
        _: carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::ParkedContextWords>,
    ) -> Option<carrick_el1_abi::EntryHandoffReceipt<Self>> {
        None
    }
}

/// Supply native process and anonymous custody to the same full Linux pipeline.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn dispatch_syscall_with_native<'a, 'ipc, F, C, U, G, Context>(
    frame: &'a mut G,
    counters: &'a Counters,
    current_tasks: &'a [CurrentTask],
    fd_map: &'a [FdMapSlot],
    object_table: &'a [DelegatedFile],
    open_table: &'a [DelegatedOpenFile],
    inotify_table: &'a [DelegatedInotify],
    name_cache: &'a InotifyNameCache,
    zone: Option<Zone<'a, C, U>>,
    ipc: Option<&'a ipc::IpcVenue<'ipc>>,
    lifecycle: Option<&'a dyn lifecycle::LifecycleVenue>,
    process: Option<&'a mut dyn lifecycle::ProcessNative<'ipc, Context>>,
    source: Option<carrick_el1_abi::BornInZoneSource<'a, Context>>,
    anonymous: Option<
        &'a mut dyn carrick_personality_linux::pending_anonymous::PendingAnonymousVenue,
    >,
    cache_lookup: F,
) -> carrick_personality_linux::dispatch::CompletionRoute
where
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame,
    Context: DispatchContext + 'a,
{
    let ordinal = frame.canonical_ordinal().raw();
    if let (Some(arm), Some(task)) = (frame.arm_frame_ref(), current_tasks.get(frame.task_index()))
    {
        counters.record_syscall_frame(
            carrick_el1_abi::SyscallFrameSource::DecodedDispatch,
            arm,
            crate::common_entry::execution_binding(task),
        );
    }
    let mut pending = El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        #[cfg(test)]
        lifecycle_user: None,
        frame,
        counters,
        current_tasks,
        fd_map,
        object_table,
        open_table,
        inotify_table,
        name_cache,
        zone,
        ipc,
        lifecycle,
        process,
        source,
        anonymous,
        cache_lookup,
    };
    let control = if cfg!(feature = "allocator-test-control") {
        carrick_el1_abi::SYS_CARRICK_EL1_CONTROL
    } else {
        u64::MAX
    };
    let route = carrick_personality_linux::dispatch::dispatch(ordinal, control, &mut pending);
    if pending.frame.arm_frame_ref().is_some()
        && let Some(process) = pending.process.as_deref_mut()
        && let Some(reason) = process.take_run_failure()
    {
        super::native_run_failure::complete_native_run_failure(process.binding(), reason);
    }
    route
}

/// Closed set of physical custody failures at the native completion boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhysicalCustodyInvariant {
    RootExitRefused,
    ForkCustodyRefused,
    AffinityTopologyMissing,
    InventoryRollbackFailed,
    /// The memory-ownership core was dropped holding a grant or an open
    /// host edit (#3061, V6).
    CoreDroppedHolding,
    /// A fork's owed abort (#3250) whose prepared child the running service
    /// can't name: a foreign type, another parent, or a second owed abort.
    OwedForkAbortForeign,
    /// The graph's vfork loan and the carrier's lifecycle-loan custody
    /// disagree (#3799): fatal under its own wire code.
    VforkLoanMismatch,
    NativeRunFailure(carrick_core_abi::NativeRunFailureReason),
}

impl PhysicalCustodyInvariant {
    /// Preserve the host fatal diagnostic text without using it as identity.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RootExitRefused => "root exit crossing refused",
            Self::ForkCustodyRefused => "admitted fork custody commit refused",
            Self::AffinityTopologyMissing => {
                "affinity carrier topology missing after venue admission"
            }
            Self::InventoryRollbackFailed => "unexposed physical inventory rollback failed",
            Self::CoreDroppedHolding => "memory-ownership core dropped holding custody",
            Self::OwedForkAbortForeign => "owed fork abort names a foreign prepared child",
            Self::VforkLoanMismatch => "vfork loan and carrier lifecycle custody disagree",
            Self::NativeRunFailure(reason) => reason.as_str(),
        }
    }
}

/// Native preparation, scheduling and completion retain an exact execution
/// binding. Missing frames and failed completion authentication share this
/// fail-stop transport; a completed effect must never be replayed by forwarding.
pub enum NativeInvariant {
    EntryBinding,
    NativeService(carrick_el1_abi::EntryBindingFatalReason),
    PhysicalCustody(PhysicalCustodyInvariant),
    MissingNativeFrame,
    RevisionCredit,
    SignalNumber,
    ProcessGraph(super::process_owner::GuestProcessInvariant),
    PipeOutput,
    /// An owned family tried to forward for a task with no host route.
    OwnedFamilyForward,
}

impl core::fmt::Debug for NativeInvariant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EntryBinding => f.write_str("EntryBinding"),
            Self::PipeOutput => f.write_str("PipeOutput"),
            Self::OwnedFamilyForward => f.write_str("OwnedFamilyForward"),
            Self::NativeService(error) => f.debug_tuple("NativeService").field(error).finish(),
            Self::PhysicalCustody(reason) => f
                .debug_tuple("PhysicalCustody")
                .field(&reason.as_str())
                .finish(),
            Self::MissingNativeFrame => f.write_str("MissingNativeFrame"),
            Self::RevisionCredit => f.write_str("RevisionCredit"),
            Self::SignalNumber => f.write_str("SignalNumber"),
            Self::ProcessGraph(invariant) => {
                f.debug_tuple("ProcessGraph").field(invariant).finish()
            }
        }
    }
}

impl NativeInvariant {
    /// Target-independent mapping keeps fatal reason selection exhaustive and
    /// testable without entering the terminal transport.
    pub fn fatal_reason(&self) -> carrick_el1_abi::EntryBindingFatalReason {
        use carrick_el1_abi::EntryBindingFatalReason as Fatal;
        match self {
            NativeInvariant::EntryBinding => Fatal::EntryBinding,
            NativeInvariant::PipeOutput => Fatal::NativeServiceQuarantined,
            NativeInvariant::OwnedFamilyForward => Fatal::OwnedFamilyForward,
            NativeInvariant::NativeService(reason) => *reason,
            NativeInvariant::PhysicalCustody(reason) => match reason {
                PhysicalCustodyInvariant::RootExitRefused => Fatal::RootExitRefused,
                PhysicalCustodyInvariant::ForkCustodyRefused => Fatal::ForkCustodyRefused,
                PhysicalCustodyInvariant::AffinityTopologyMissing => Fatal::AffinityTopologyMissing,
                PhysicalCustodyInvariant::VforkLoanMismatch => Fatal::VforkLoanMismatch,
                PhysicalCustodyInvariant::InventoryRollbackFailed
                | PhysicalCustodyInvariant::CoreDroppedHolding
                | PhysicalCustodyInvariant::OwedForkAbortForeign
                | PhysicalCustodyInvariant::NativeRunFailure(_) => Fatal::PhysicalCustody,
            },
            NativeInvariant::MissingNativeFrame => Fatal::MissingNativeFrame,
            NativeInvariant::RevisionCredit => Fatal::RevisionCredit,
            NativeInvariant::SignalNumber => Fatal::SignalNumber,
            NativeInvariant::ProcessGraph(invariant) => {
                use super::process_owner::GuestProcessInvariant as Graph;
                use carrick_sched_core::process::registry::RegistryInvariant as Registry;
                match invariant {
                    Graph::NamespaceInternalIdentityOutOfRange(_) => Fatal::NamespaceIdentityRange,
                    Graph::NamespaceVisibleIdentityLost(_) => Fatal::NamespaceIdentityLost,
                    Graph::ExitCustodyLost(_) => Fatal::ExitCustodyLost,
                    Graph::ExitPublicationLost(_) => Fatal::ExitPublicationLost,
                    Graph::ExitReleaseLost(_) => Fatal::ExitReleaseLost,
                    Graph::Registry(invariant) => match invariant {
                        Registry::EpochExhausted => Fatal::RegistryEpochExhausted,
                        Registry::BirthPayloadMismatch => Fatal::BirthPayloadMismatch,
                        Registry::ProcessGroupCollision => Fatal::ProcessGroupCollision,
                        Registry::ProcessGroupIndexLost => Fatal::ProcessGroupIndexLost,
                        Registry::SessionCollision => Fatal::SessionCollision,
                        Registry::SessionIndexLost => Fatal::SessionIndexLost,
                        Registry::AutoreapAccountingLost => Fatal::AutoreapAccountingLost,
                    },
                }
            }
        }
    }
}

/// Encode before constructing the fatal envelope: an OwnerWait contains a
/// dependency, which must not enlarge every EL1 invariant's by-value frame.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn native_service_invariant(
    error: super::native_process_runtime::NativeProcessError,
) -> NativeInvariant {
    NativeInvariant::NativeService(native_service_fatal_reason(error))
}

/// The production service-exit failure boundary, also exercised by VM-free
/// native-process witnesses without invoking the non-returning fatal transport.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) fn native_service_completion<
    E: Into<super::native_process_runtime::NativeProcessError>,
>(
    result: Result<super::native_process_runtime::NativeResume, E>,
    phase: super::native_process_runtime::NativeServicePhase,
) -> Result<super::native_process_runtime::NativeResume, NativeInvariant> {
    result.map_err(|error| native_service_invariant_at(error.into(), phase))
}

/// A stale dispatch identifies the last actual owner entered, rather than
/// implying that every stale refusal came from the service birth cell.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn native_service_invariant_at(
    error: super::native_process_runtime::NativeProcessError,
    phase: super::native_process_runtime::NativeServicePhase,
) -> NativeInvariant {
    use super::native_process_runtime::{NativeProcessError, NativeServicePhase as Phase};
    use carrick_el1_abi::EntryBindingFatalReason as Fatal;
    if !matches!(&error, NativeProcessError::Stale) {
        return native_service_invariant(error);
    }
    NativeInvariant::NativeService(match phase {
        Phase::Unspecified => Fatal::NativeServiceStale,
        Phase::Capability => Fatal::NativeServiceCapStale,
        Phase::Payload => Fatal::NativeServicePayloadStale,
        Phase::Member => Fatal::NativeServiceMemberStale,
        Phase::Birth => Fatal::NativeServiceBirthStale,
        Phase::Mm => Fatal::NativeServiceMmStale,
        Phase::Bind => Fatal::NativeServiceBindStale,
        Phase::Publication => Fatal::NativeServicePublishStale,
        Phase::Notice => Fatal::NativeServiceNoticeStale,
        Phase::Park => Fatal::NativeServiceParkStale,
        Phase::Completion => Fatal::NativeServiceCompleteStale,
        Phase::Settlement => Fatal::NativeServiceSettleStale,
    })
}

/// Preserve the refused operation's error without changing refusal policy.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
fn native_service_fatal_reason(
    error: super::native_process_runtime::NativeProcessError,
) -> carrick_el1_abi::EntryBindingFatalReason {
    use super::native_process_runtime::{
        NativeProcessError as Error, NativeServiceQuarantine as Quarantine,
    };
    use carrick_el1_abi::EntryBindingFatalReason as Fatal;
    use carrick_sched_core::object_wait::ObjectWaitError as ParkError;
    match error {
        Error::Invalid => Fatal::NativeServiceInvalid,
        Error::Stale => Fatal::NativeServiceStale,
        // Kernel memory is the service's exhausted resource.
        Error::Exhausted | Error::NoMemory => Fatal::NativeServiceExhausted,
        Error::Fault => Fatal::NativeServiceFault,
        // A supply request no owner took is an unsupported operation there.
        Error::Unsupported | Error::NeedsSupply | Error::SupplySelected => {
            Fatal::NativeServiceUnsupported
        }
        Error::GroupExitCustody => Fatal::NativeServiceGroupExit,
        Error::Busy => Fatal::NativeServiceBusy,
        Error::Quarantined => Fatal::NativeServiceQuarantined,
        Error::ServiceQuarantined(reason) => match reason {
            Quarantine::HandoffAuthentication => {
                Fatal::NativeServiceQuarantinedHandoffAuthentication
            }
            Quarantine::MemberWaitInstalled => Fatal::NativeServiceQuarantinedMemberWaitInstalled,
            Quarantine::ClaimOverflow => Fatal::NativeServiceQuarantinedClaimOverflow,
            Quarantine::ClosedGateNoExitRow => Fatal::NativeServiceQuarantinedClosedGateNoExitRow,
            Quarantine::DuplicateNoticeQueue => Fatal::NativeServiceQuarantinedDuplicateNoticeQueue,
            Quarantine::DuplicateNoticeCleanup => {
                Fatal::NativeServiceQuarantinedDuplicateNoticeCleanup
            }
            Quarantine::RetainedServiceMissing => {
                Fatal::NativeServiceQuarantinedRetainedServiceMissing
            }
            Quarantine::RetainedServiceUnexpectedResume => {
                Fatal::NativeServiceQuarantinedRetainedServiceUnexpectedResume
            }
            Quarantine::RetainedSignalWaitMissing => {
                Fatal::NativeServiceQuarantinedRetainedSignalWaitMissing
            }
            Quarantine::RetainedLifecycleMissing => {
                Fatal::NativeServiceQuarantinedRetainedLifecycleMissing
            }
            Quarantine::RetainedHostCustody => Fatal::NativeServiceQuarantinedRetainedHostCustody,
            Quarantine::RetainedLifecycleOutcome => {
                Fatal::NativeServiceQuarantinedRetainedLifecycleOutcome
            }
            Quarantine::AdapterOperationTake => Fatal::NativeServiceQuarantinedAdapterOperationTake,
            Quarantine::AdapterOperationRestore => {
                Fatal::NativeServiceQuarantinedAdapterOperationRestore
            }
            Quarantine::HostCompletionQueue => Fatal::NativeServiceQuarantinedHostCompletionQueue,
            Quarantine::ServiceParkRefused(error) => match error {
                ParkError::Busy => Fatal::NativeServiceQuarantinedServiceParkBusy,
                ParkError::Stale => Fatal::NativeServiceQuarantinedServiceParkStale,
                ParkError::Changed => Fatal::NativeServiceQuarantinedServiceParkChanged,
                ParkError::Occupied => Fatal::NativeServiceQuarantinedServiceParkOccupied,
                ParkError::Exhausted => Fatal::NativeServiceQuarantinedServiceParkExhausted,
            },
            Quarantine::NoticeParkRefused(error) => match error {
                ParkError::Busy => Fatal::NativeServiceQuarantinedNoticeParkBusy,
                ParkError::Stale => Fatal::NativeServiceQuarantinedNoticeParkStale,
                ParkError::Changed => Fatal::NativeServiceQuarantinedNoticeParkChanged,
                ParkError::Occupied => Fatal::NativeServiceQuarantinedNoticeParkOccupied,
                ParkError::Exhausted => Fatal::NativeServiceQuarantinedNoticeParkExhausted,
            },
            Quarantine::ParkResultMissing => Fatal::NativeServiceQuarantinedParkResultMissing,
            Quarantine::RetainOperation => Fatal::NativeServiceQuarantinedRetainOperation,
            Quarantine::RequeueRefused => Fatal::NativeServiceQuarantinedRequeueRefused,
            Quarantine::ReleaseRefused => Fatal::NativeServiceQuarantinedReleaseRefused,
            Quarantine::HandoffReceipt => Fatal::NativeServiceQuarantinedHandoffReceipt,
            Quarantine::ExecPayloadOwnerWait => Fatal::NativeServiceQuarantinedExecPayloadOwnerWait,
            Quarantine::HostFileOwnerWait => Fatal::NativeServiceQuarantinedHostFileOwnerWait,
            Quarantine::RetryExecStageOperation => {
                Fatal::NativeServiceQuarantinedRetryExecStageOperation
            }
            Quarantine::MissingOperation => Fatal::NativeServiceQuarantinedMissingOperation,
            Quarantine::IpcOperationToken => Fatal::NativeServiceQuarantinedIpcOperationToken,
            Quarantine::IpcOperationBinding => Fatal::NativeServiceQuarantinedIpcOperationBinding,
            Quarantine::IpcOperationUnpin => Fatal::NativeServiceQuarantinedIpcOperationUnpin,
            Quarantine::IpcOperationRelease => Fatal::NativeServiceQuarantinedIpcOperationRelease,
            Quarantine::IpcProgressOverflow => Fatal::NativeServiceQuarantinedIpcProgressOverflow,
            Quarantine::ClosingStatusMissing => Fatal::NativeServiceQuarantinedClosingStatusMissing,
            Quarantine::ClosingHostCustody => Fatal::NativeServiceQuarantinedClosingHostCustody,
            Quarantine::ExecAdoptServiceParked => {
                Fatal::NativeServiceQuarantinedExecAdoptServiceParked
            }
            Quarantine::TerminalServiceParked => {
                Fatal::NativeServiceQuarantinedTerminalServiceParked
            }
            Quarantine::ClosingLifecycleOutcome => {
                Fatal::NativeServiceQuarantinedClosingLifecycleOutcome
            }
            Quarantine::ServiceBindBusy => Fatal::NativeServiceQuarantinedServiceBindBusy,
            Quarantine::ServiceCancelBusy => Fatal::NativeServiceQuarantinedServiceCancelBusy,
            Quarantine::ServiceBirthReadBusy => Fatal::NativeServiceQuarantinedServiceBirthReadBusy,
            Quarantine::ServiceBirthProbeBusy => {
                Fatal::NativeServiceQuarantinedServiceBirthProbeBusy
            }
            Quarantine::OwnerWaitPublishBusy => Fatal::NativeServiceQuarantinedOwnerWaitPublishBusy,
            Quarantine::ServicePublishBusy => Fatal::NativeServiceQuarantinedServicePublishBusy,
            Quarantine::NoticePublishBusy => Fatal::NativeServiceQuarantinedNoticePublishBusy,
            Quarantine::NoticePublishDuplicate => {
                Fatal::NativeServiceQuarantinedNoticePublishDuplicate
            }
            Quarantine::SignalWaitAdapter => Fatal::SignalWaitAdapterQuarantine,
            Quarantine::RetainedServiceControl => Fatal::RetainedControlQuarantine,
            Quarantine::NoticeAbortBusy => Fatal::NativeServiceQuarantinedNoticeAbortBusy,
            Quarantine::NoticeConsumeBusy => Fatal::NativeServiceQuarantinedNoticeConsumeBusy,
            Quarantine::ParkCancelBusy => Fatal::NativeServiceQuarantinedParkCancelBusy,
            Quarantine::ParkReadyBusy => Fatal::NativeServiceQuarantinedParkReadyBusy,
            Quarantine::ParkConsumeBusy => Fatal::NativeServiceQuarantinedParkConsumeBusy,
            Quarantine::OwnerWaitFinishBusy => Fatal::NativeServiceQuarantinedOwnerWaitFinishBusy,
            Quarantine::WaitCompletionBusy => Fatal::NativeServiceQuarantinedWaitCompletionBusy,
            Quarantine::ServiceRecordRebindBusy => {
                Fatal::NativeServiceQuarantinedServiceRecordRebindBusy
            }
            Quarantine::ReturnWorkHandoff => Fatal::NativeServiceQuarantinedReturnWorkHandoff,
            Quarantine::SignalReturnWork => Fatal::NativeServiceQuarantinedSignalReturnWork,
            Quarantine::SignalDeferralOutcome => {
                Fatal::NativeServiceQuarantinedSignalDeferralOutcome
            }
            Quarantine::AdapterOperationIdentity => {
                Fatal::NativeServiceQuarantinedAdapterOperationIdentity
            }
            Quarantine::ServiceOutcome => Fatal::NativeServiceQuarantinedServiceOutcome,
            Quarantine::OwnerWaitParkRefused => Fatal::NativeServiceQuarantinedOwnerWaitParkRefused,
            Quarantine::OwedForkAbortUnnamedContention => {
                Fatal::NativeServiceQuarantinedOwedForkAbortUnnamedContention
            }
            Quarantine::ExecAdoption => Fatal::NativeServiceQuarantinedExecAdoption,
            Quarantine::WaitRecordMissing => Fatal::NativeServiceQuarantinedWaitRecordMissing,
            Quarantine::WaitHandoffStart => Fatal::NativeServiceQuarantinedWaitHandoffStart,
            Quarantine::WaitEnqueue => Fatal::NativeServiceQuarantinedWaitEnqueue,
            Quarantine::WaitHandoffReceipt => Fatal::NativeServiceQuarantinedWaitHandoffReceipt,
            Quarantine::AdapterResultOperationTake => {
                Fatal::NativeServiceQuarantinedAdapterResultOperationTake
            }
            Quarantine::CompletionRequestMismatch => {
                Fatal::NativeServiceQuarantinedCompletionRequestMismatch
            }
            Quarantine::FaultReplyCancellation => {
                Fatal::NativeServiceQuarantinedFaultReplyCancellation
            }
            Quarantine::ThreadStockReply => Fatal::NativeServiceQuarantinedThreadStockReply,
            Quarantine::RelativeFutexReply => Fatal::NativeServiceQuarantinedRelativeFutexReply,
            Quarantine::ClockReplyDecode => Fatal::NativeServiceQuarantinedClockReplyDecode,
            Quarantine::ClockReplyVariant => Fatal::NativeServiceQuarantinedClockReplyVariant,
            Quarantine::ClockOperationResult => Fatal::NativeServiceQuarantinedClockOperationResult,
            Quarantine::UnexpectedWaitResult => Fatal::NativeServiceQuarantinedUnexpectedWaitResult,
            Quarantine::CarrierContinuation => Fatal::NativeServiceQuarantinedCarrierContinuation,
            Quarantine::CarrierWorkRefused => Fatal::NativeServiceQuarantinedCarrierWorkRefused,
            Quarantine::EntropyReplyMissing => Fatal::NativeServiceQuarantinedEntropyReplyMissing,
            Quarantine::UnexpectedBackingFault => {
                Fatal::NativeServiceQuarantinedUnexpectedBackingFault
            }
            Quarantine::UnexpectedFailureResult => {
                Fatal::NativeServiceQuarantinedUnexpectedFailureResult
            }
            Quarantine::CrossingSupplied => Fatal::NativeServiceQuarantinedCrossingSupplied,
            Quarantine::HostFileReplyMissing => Fatal::NativeServiceQuarantinedHostFileReplyMissing,
            Quarantine::ExceptionSupplied => Fatal::NativeServiceQuarantinedExceptionSupplied,
            Quarantine::ExecSupplied => Fatal::NativeServiceQuarantinedExecSupplied,
            Quarantine::ExecPreparedConsumed => Fatal::NativeServiceQuarantinedExecPreparedConsumed,
            Quarantine::UnexpectedExecPrepared => {
                Fatal::NativeServiceQuarantinedUnexpectedExecPrepared
            }
            Quarantine::ExecCancelled => Fatal::NativeServiceQuarantinedExecCancelled,
            Quarantine::CompletionLifecycleOutcome => {
                Fatal::NativeServiceQuarantinedCompletionLifecycleOutcome
            }
            Quarantine::UserWriteMmCore => Fatal::NativeServiceQuarantinedUserWriteMmCore,
            Quarantine::BirthControlResetUnclaim => {
                Fatal::NativeServiceQuarantinedBirthControlResetUnclaim
            }
            Quarantine::BirthAffinityUnclaim => Fatal::NativeServiceQuarantinedBirthAffinityUnclaim,
            Quarantine::BirthVisibleTidUnclaim => {
                Fatal::NativeServiceQuarantinedBirthVisibleTidUnclaim
            }
            Quarantine::BirthRecordUnclaim => Fatal::NativeServiceQuarantinedBirthRecordUnclaim,
            Quarantine::ForkPublicationAbort => Fatal::NativeServiceQuarantinedForkPublicationAbort,
            Quarantine::BirthReservationRelease => {
                Fatal::NativeServiceQuarantinedBirthReservationRelease
            }
            Quarantine::BirthMmSettle => Fatal::NativeServiceQuarantinedBirthMmSettle,
            Quarantine::ChildGraphLookup => Fatal::NativeServiceQuarantinedChildGraphLookup,
            Quarantine::ChildRegistryRegistration => {
                Fatal::NativeServiceQuarantinedChildRegistryRegistration
            }
            Quarantine::ChildNativeOwnership => Fatal::NativeServiceQuarantinedChildNativeOwnership,
            Quarantine::ChildRequeue => Fatal::NativeServiceQuarantinedChildRequeue,
            Quarantine::SignalCompletionRoute => {
                Fatal::NativeServiceQuarantinedSignalCompletionRoute
            }
            Quarantine::ForkLoanScrub => Fatal::NativeServiceQuarantinedForkLoanScrub,
            Quarantine::ForkLoanAbort => Fatal::NativeServiceQuarantinedForkLoanAbort,
            Quarantine::ExecPredecessorMm => Fatal::NativeServiceQuarantinedExecPredecessorMm,
            Quarantine::ExecSuccessorMm => Fatal::NativeServiceQuarantinedExecSuccessorMm,
            Quarantine::ExecPredecessorSpace => Fatal::NativeServiceQuarantinedExecPredecessorSpace,
            Quarantine::ExecSuccessorSpace => Fatal::NativeServiceQuarantinedExecSuccessorSpace,
            Quarantine::ExecPredecessorGrant => Fatal::NativeServiceQuarantinedExecPredecessorGrant,
            Quarantine::ExecIdleRoot => Fatal::NativeServiceQuarantinedExecIdleRoot,
            Quarantine::ExecSuccessorGrant => Fatal::NativeServiceQuarantinedExecSuccessorGrant,
            Quarantine::ExecPortal => Fatal::NativeServiceQuarantinedExecPortal,
            Quarantine::ExecRetiredSpaceDrain => {
                Fatal::NativeServiceQuarantinedExecRetiredSpaceDrain
            }
            Quarantine::ForkPublishCore => Fatal::NativeServiceQuarantinedForkPublishCore,
            Quarantine::ForkInvalidRootAbort => Fatal::NativeServiceQuarantinedForkInvalidRootAbort,
            Quarantine::ForkReserveAbort => Fatal::NativeServiceQuarantinedForkReserveAbort,
            Quarantine::ForkAbortScrub => Fatal::NativeServiceQuarantinedForkAbortScrub,
            Quarantine::ForkAbortLoan => Fatal::NativeServiceQuarantinedForkAbortLoan,
            Quarantine::ForkSettleCustody => Fatal::NativeServiceQuarantinedForkSettleCustody,
        },
        Error::NoChild => Fatal::NativeServiceNoChild,
        Error::OwnerWait(_) => Fatal::NativeServiceOwnerWait,
        Error::ForkRefused(refusal) => native_service_fatal_reason(refusal.error()),
    }
}

#[track_caller]
pub fn invalid_completion(reason: NativeInvariant) -> ! {
    #[cfg(target_os = "none")]
    carrick_el1::substrate::sched::hw::fatal_entry_binding(reason.fatal_reason());
    #[cfg(not(target_os = "none"))]
    carrick_fatal::carrick_fatal!(
        "el1::entry_completion",
        "native entry invariant: {reason:?}"
    )
}

fn complete_poll_copyout<'p, C: carrick_core_abi::EntryContext>(
    process: Option<&mut (dyn lifecycle::ProcessNative<'_, C> + 'p)>,
    task: &CurrentTask,
    address: carrick_guest_arch::UserVa,
    bytes: &[u8],
    result: SyscallResult,
    diagnostic: (&Counters, carrick_syscall_abi::CanonicalNr, [u64; 6], u64),
) -> FamilyCompletion {
    if let Some(process) = process {
        let outcome = process.complete_copyout(address, bytes.to_vec(), result);
        if matches!(&outcome, lifecycle::LifecycleOutcome::Returned { result, .. } if result.raw() == -14)
        {
            diagnostic
                .0
                .record_copy_refusal(carrick_el1_abi::CopyRefusal {
                    ordinal: diagnostic.1,
                    arguments: diagnostic.2,
                    pc: diagnostic.3,
                    address,
                    len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
                    argument: Some(0),
                    access: carrick_guest_arch::Access::Write,
                    reason: carrick_el1_abi::CopyRefusalReason::OwnerFault,
                    owner_present: true,
                    presented: Some(process.binding()),
                    expected: Some(crate::common_entry::execution_binding(task)),
                });
        }
        return carrick_personality_linux::lifecycle::lifecycle_effect(&outcome);
    }
    let mut copy = file::ValidatedCopy {
        task,
        validator: &file::HardwareValidator,
    };
    if copy.copy_out(address.raw(), bytes) {
        FamilyCompletion::Complete(result.raw())
    } else {
        // Host-owned legacy callers retain their existing owner-memory path.
        FamilyCompletion::Forward
    }
}

fn complete_ring_poll_output<'p, C: carrick_core_abi::EntryContext>(
    process: Option<&mut (dyn lifecycle::ProcessNative<'_, C> + 'p)>,
    task: &CurrentTask,
    output: ipc::PollOutput,
    diagnostic: (&Counters, carrick_syscall_abi::CanonicalNr, [u64; 6], u64),
) -> FamilyCompletion {
    match output {
        ipc::PollOutput::Revents {
            address,
            pollfd,
            result,
        } => complete_poll_copyout(
            process,
            task,
            carrick_guest_arch::UserVa::new(
                address.0 + core::mem::offset_of!(crate::file_table::PollFd, revents) as u64,
            ),
            &pollfd.revents.to_ne_bytes(),
            SyscallResult::new(result),
            diagnostic,
        ),
        ipc::PollOutput::PollArray {
            address,
            revents,
            result,
        } => complete_poll_revents(
            process,
            task,
            carrick_guest_arch::UserVa::new(address.0),
            &revents,
            SyscallResult::new(result),
            diagnostic,
        ),
        ipc::PollOutput::Select { spans, result } => {
            if spans.is_empty() {
                return FamilyCompletion::Complete(result);
            }
            let Some(process) = process else {
                return FamilyCompletion::Forward;
            };
            let outcome = process.complete_copyout_spans(spans, SyscallResult::new(result));
            carrick_personality_linux::lifecycle::lifecycle_effect(&outcome)
        }
    }
}

fn complete_poll_array<'p, C: carrick_core_abi::EntryContext>(
    process: Option<&mut (dyn lifecycle::ProcessNative<'_, C> + 'p)>,
    task: &CurrentTask,
    address: carrick_guest_arch::UserVa,
    pollfds: &[super::file_table::PollFd],
    result: SyscallResult,
    diagnostic: (&Counters, carrick_syscall_abi::CanonicalNr, [u64; 6], u64),
) -> FamilyCompletion {
    let mut revents = alloc::vec::Vec::new();
    if revents.try_reserve_exact(pollfds.len()).is_err() {
        return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_ENOMEM.guest_retval());
    }
    for pollfd in pollfds {
        revents.push(pollfd.revents);
    }
    complete_poll_revents(process, task, address, &revents, result, diagnostic)
}

fn complete_poll_revents<'p, C: carrick_core_abi::EntryContext>(
    process: Option<&mut (dyn lifecycle::ProcessNative<'_, C> + 'p)>,
    task: &CurrentTask,
    address: carrick_guest_arch::UserVa,
    revents: &[i16],
    result: SyscallResult,
    diagnostic: (&Counters, carrick_syscall_abi::CanonicalNr, [u64; 6], u64),
) -> FamilyCompletion {
    let mut fields = alloc::vec::Vec::new();
    if fields.try_reserve_exact(revents.len()).is_err() {
        return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_ENOMEM.guest_retval());
    }
    for (index, &entry_revents) in revents.iter().enumerate() {
        let Some(record) = index
            .checked_mul(core::mem::size_of::<carrick_syscall_abi::LinuxPollFd>())
            .and_then(|offset| address.raw().checked_add(offset as u64))
        else {
            return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EFAULT.guest_retval());
        };
        fields.push(carrick_syscall_abi::PollReventsOutput::new(
            carrick_guest_arch::GuestVa::new(record),
            entry_revents,
        ));
    }
    if let Some(process) = process {
        let outcome = process.complete_poll_copyout(fields, result);
        if matches!(&outcome, lifecycle::LifecycleOutcome::Returned { result, .. } if result.raw() == -14)
        {
            diagnostic
                .0
                .record_copy_refusal(carrick_el1_abi::CopyRefusal {
                    ordinal: diagnostic.1,
                    arguments: diagnostic.2,
                    pc: diagnostic.3,
                    address,
                    len: carrick_guest_arch::GuestLen::new(
                        (revents.len() * core::mem::size_of::<carrick_syscall_abi::LinuxPollFd>())
                            as u64,
                    ),
                    argument: Some(0),
                    access: carrick_guest_arch::Access::Write,
                    reason: carrick_el1_abi::CopyRefusalReason::OwnerFault,
                    owner_present: true,
                    presented: Some(process.binding()),
                    expected: Some(crate::common_entry::execution_binding(task)),
                });
        }
        return carrick_personality_linux::lifecycle::lifecycle_effect(&outcome);
    }
    let mut copy = file::ValidatedCopy {
        task,
        validator: &file::HardwareValidator,
    };
    for field in &fields {
        let Ok((address, bytes)) = field.unit() else {
            return FamilyCompletion::Forward;
        };
        if !copy.copy_out(address.raw(), bytes) {
            return FamilyCompletion::Forward;
        }
    }
    FamilyCompletion::Complete(result.raw())
}

/// Test hold between a native close(2)/dup2(2) entry and the table
/// acquisition that retires the descriptor: a witness plays a sibling
/// thread's change of the same descriptor table there (#231), as a
/// concurrent caller sharing the table could at that instant.
#[cfg(test)]
pub(crate) mod close_retire_hold {
    use carrick_el1_abi::ipc::IpcRegion;
    use carrick_el1_abi::ipc::fd::{Fd, TableId};

    type Hold = Box<dyn FnOnce(&IpcRegion<'_>, TableId, Fd)>;
    std::thread_local! {
        static HOLD: core::cell::RefCell<Option<Hold>> = const { core::cell::RefCell::new(None) };
    }

    /// The next native close or exact dup on this thread runs `hold` with
    /// the table and the descriptor number it is about to retire. Its
    /// witnesses run where ring children's IPC transfers do (not macOS).
    #[cfg(not(target_os = "macos"))]
    pub(crate) fn set(hold: impl FnOnce(&IpcRegion<'_>, TableId, Fd) + 'static) {
        HOLD.with(|slot| *slot.borrow_mut() = Some(Box::new(hold)));
    }

    pub(super) fn run(region: &IpcRegion<'_>, table: TableId, fd: Fd) {
        if let Some(hold) = HOLD.with(|slot| slot.borrow_mut().take()) {
            hold(region, table, fd);
        }
    }
}

#[cfg(test)]
#[test]
fn host_owned_poll_copyout_refusal_keeps_the_host_fallback() {
    let task = CurrentTask::new();
    assert!(matches!(
        complete_poll_copyout::<carrick_sched_core::ThreadCtx>(
            None,
            &task,
            carrick_guest_arch::UserVa::new(carrick_guest_arch::USER_CEILING),
            &[0; 8],
            SyscallResult::new(1),
            (
                &Counters::new(),
                carrick_syscall_abi::CanonicalNr::new(73),
                [0; 6],
                0
            ),
        ),
        FamilyCompletion::Forward
    ));
}

pub struct El1PendingFamilies<
    'a,
    'ipc,
    F,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame = TrapFrame,
    Context: DispatchContext = carrick_sched_core::ThreadCtx,
> {
    pub(super) handoff:
        Option<carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::Aarch64ParkedContext>>,
    #[cfg(test)]
    pub(super) lifecycle_user: Option<&'a mut dyn file::UserCopy>,
    pub(super) futex_argument0: Option<carrick_guest_arch::UserVa>,
    pub(super) frame: &'a mut G,
    pub(super) counters: &'a Counters,
    pub(super) current_tasks: &'a [CurrentTask],
    pub(super) fd_map: &'a [FdMapSlot],
    pub(super) object_table: &'a [DelegatedFile],
    pub(super) open_table: &'a [DelegatedOpenFile],
    pub(super) inotify_table: &'a [DelegatedInotify],
    pub(super) name_cache: &'a InotifyNameCache,
    pub(super) zone: Option<Zone<'a, C, U>>,
    pub(super) ipc: Option<&'a ipc::IpcVenue<'ipc>>,
    pub(super) lifecycle: Option<&'a dyn lifecycle::LifecycleVenue>,
    pub(super) process: Option<&'a mut dyn lifecycle::ProcessNative<'ipc, Context>>,
    pub(super) source: Option<carrick_el1_abi::BornInZoneSource<'a, Context>>,
    pub(super) anonymous:
        Option<&'a mut dyn carrick_personality_linux::pending_anonymous::PendingAnonymousVenue>,
    pub(super) cache_lookup: F,
}
impl<
    'a,
    'ipc,
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame,
    Context: DispatchContext,
> PendingFamilies<'a, Context> for El1PendingFamilies<'a, 'ipc, F, C, U, G, Context>
{
    fn resume_owned_continuation(&mut self) -> Option<lifecycle::LifecycleOutcome> {
        let process = self.process.as_deref_mut()?;
        let args = core::array::from_fn(|index| self.frame.argument(index).unwrap_or(0));
        let native_shared_candidate = self.source.is_some()
            && self.frame.canonical_ordinal().raw()
                == carrick_personality_linux::sched::SYS_FUTEX as u64
            && carrick_personality_linux::sched::FutexCall { args }
                .shared_private_candidate()
                .is_some();
        if !native_shared_candidate
            && !carrick_personality_linux::sched::is_served_futex_op(
                self.frame.canonical_ordinal().raw(),
                args,
            )
        {
            let _ = process.take_relative_futex_wait();
        }
        process.scope_rerun_answers_to_entry();
        match process.resume_owned_continuation() {
            // A contended fork's continuation is this very clone SVC: it
            // consumed its retained row and is served afresh below.
            Some(lifecycle::LifecycleOutcome::Redispatch) => None,
            outcome => outcome,
        }
    }
    fn may_serve_poll(&self) -> bool {
        if carrick_personality_linux::dispatch::select_ordinal(self.frame.canonical_ordinal()) {
            return self.select_members().is_some();
        }
        self.frame.may_serve_poll()
    }
    fn may_complete_advisory_mmap_before_work(&self) -> bool {
        self.service_origin() == carrick_core_abi::service::ServiceOrigin::Descendant
            && memory::may_complete_advisory_mmap_before_work(
                self.frame.argument(3).unwrap_or(0),
                self.frame.argument(2).unwrap_or(0),
            )
    }
    fn native_descriptor_owner(&self) -> bool {
        matches!(
            self.native_descriptor_namespace(),
            NativeDescriptorNamespace::Native(_)
        )
    }
    fn native_host_file(&mut self) -> FamilyCompletion {
        // The ARM entry consumes NativeHostFile directly. CPL0 stages the
        // same call in its retained host-file venue on a family decline.
        if self.frame.arm_frame_ref().is_some()
            && self.process.as_deref().is_some_and(|process| {
                !process.is_root_process() && process.owns_descriptor_namespace()
            })
        {
            FamilyCompletion::NativeHostFile
        } else {
            FamilyCompletion::Forward
        }
    }
    fn may_serve_descriptor(&self) -> bool {
        let ordinal = self.frame.canonical_ordinal().raw();
        if self.native_descriptor_owner() {
            let canonical =
                carrick_personality_linux::dispatch::owner_ordinal(self.frame.canonical_ordinal());
            // A socket call is the ring's only on a ring stream end (#2361);
            // metadata calls also on a ring pipe end.
            let socket_call = carrick_personality_linux::dispatch::stream_socket_ordinal(canonical);
            if socket_call
                || matches!(
                    canonical,
                    carrick_personality_linux::crossing::nr::FSTAT
                        | carrick_personality_linux::crossing::nr::NEWFSTATAT
                        | carrick_personality_linux::crossing::nr::IOCTL
                        | carrick_personality_linux::crossing::nr::LSEEK
                )
            {
                if canonical == carrick_personality_linux::crossing::nr::NEWFSTATAT
                    && self.frame.argument(3).unwrap_or(0) & carrick_abi::LINUX_AT_EMPTY_PATH == 0
                {
                    return false;
                }
                let NativeDescriptorNamespace::Native(Some(raw)) =
                    self.native_descriptor_namespace()
                else {
                    return false;
                };
                let Some(venue) = self.ipc else {
                    return false;
                };
                // The close-on-exec flag is the table's, whatever the object.
                let cloexec = canonical == carrick_personality_linux::crossing::nr::IOCTL
                    && matches!(
                        self.frame.argument(1),
                        Some(carrick_abi::LINUX_FIOCLEX | carrick_abi::LINUX_FIONCLEX)
                    );
                return match venue.region.fd(NativeFdWait).get(
                    carrick_fd_core::TableId::from_raw(raw),
                    carrick_fd_core::Fd(self.frame.argument(0).unwrap_or(0) as i32),
                ) {
                    Ok(description) => {
                        cloexec
                            || match carrick_el1_abi::ipc::IpcBacking::decode(description.backing) {
                                Some(carrick_el1_abi::ipc::IpcBacking::Stream { .. }) => true,
                                Some(carrick_el1_abi::ipc::IpcBacking::Pipe { .. }) => !socket_call,
                                _ => false,
                            }
                    }
                    Err(carrick_fd_core::Error::BadFd) => true,
                    Err(_) => false,
                };
            }
            if [
                carrick_personality_linux::crossing::nr::FSTAT,
                carrick_personality_linux::crossing::nr::NEWFSTATAT,
                carrick_personality_linux::crossing::nr::IOCTL,
                carrick_personality_linux::crossing::nr::LSEEK,
                carrick_personality_linux::crossing::nr::PIPE2,
                carrick_personality_linux::crossing::nr::SOCKETPAIR,
                carrick_personality_linux::crossing::nr::EVENTFD2,
                carrick_personality_linux::crossing::nr::EPOLL_CREATE1,
                carrick_personality_linux::crossing::nr::EPOLL_CTL,
                carrick_personality_linux::crossing::nr::DUP,
                carrick_personality_linux::crossing::nr::DUP3,
                carrick_personality_linux::crossing::nr::CLOSE,
                carrick_personality_linux::crossing::nr::CLOSE_RANGE,
            ]
            .iter()
            .any(|nr| nr.raw() == ordinal)
                || matches!(
                    ordinal,
                    carrick_syscall_abi::CARRICK_PRIVATE_X86_DUP2
                        | carrick_syscall_abi::CARRICK_PRIVATE_X86_FSTAT
                        | carrick_syscall_abi::CARRICK_PRIVATE_X86_NEWFSTATAT
                )
            {
                return true;
            }
            if ipc::LockCall::decode(ordinal, self.frame.argument(1).unwrap_or(u64::MAX)).is_some()
            {
                // Advisory locks are the ring's on a file the carrier named
                // at open; a closed descriptor is EBADF here.
                let NativeDescriptorNamespace::Native(Some(raw)) =
                    self.native_descriptor_namespace()
                else {
                    return false;
                };
                let Some(venue) = self.ipc else {
                    return false;
                };
                // A woken wait is routed by the operation it retained,
                // before any look at the descriptor: a sibling sharing the
                // table may have closed or replaced that number meanwhile,
                // and the wait goes on with the description it pinned.
                if self.resumes_operation() {
                    return true;
                }
                return match venue.region.fd(NativeFdWait).file_identity(
                    carrick_fd_core::TableId::from_raw(raw),
                    carrick_fd_core::Fd(self.frame.argument(0).unwrap_or(0) as i32),
                ) {
                    Ok(identity) => identity.is_some(),
                    Err(carrick_fd_core::Error::BadFd) => true,
                    Err(_) => false,
                };
            }
            if ordinal == carrick_personality_linux::crossing::nr::FCNTL.raw() {
                return matches!(
                    self.frame.argument(1).unwrap_or(u64::MAX),
                    carrick_abi::LINUX_F_DUPFD
                        | carrick_abi::LINUX_F_GETFD
                        | carrick_abi::LINUX_F_SETFD
                        | carrick_abi::LINUX_F_GETFL
                        | carrick_abi::LINUX_F_SETFL
                        | carrick_abi::LINUX_F_DUPFD_CLOEXEC
                        | carrick_abi::LINUX_F_GETPIPE_SZ
                        | carrick_abi::LINUX_F_SETPIPE_SZ
                );
            }
            return false;
        }
        if self.frame.may_serve_descriptor() {
            return ordinal != carrick_personality_linux::crossing::nr::FCNTL.raw()
                && ordinal != carrick_personality_linux::crossing::nr::FLOCK.raw();
        }
        if ![
            carrick_personality_linux::crossing::nr::DUP,
            carrick_personality_linux::crossing::nr::DUP3,
            carrick_personality_linux::crossing::nr::CLOSE,
        ]
        .iter()
        .any(|nr| nr.raw() == ordinal)
        {
            return false;
        }
        // Native fork owns its copied file slots; the host has no child table.
        // Host views and inotify retain their existing mutation owner.
        self.task().is_some_and(|task| {
            let table = task.linux.file_table.load(Ordering::Acquire);
            let fd = self.frame.argument(0).unwrap_or(0) as i32;
            fd_map_lookup(self.fd_map, table, fd).is_some_and(|(handle, index)| {
                handle & carrick_el1_abi::FD_HANDLE_INOTIFY_TAG == 0
                    && self.fd_map[index].fd_flags.load(Ordering::Acquire) & FdMapSlot::HOST_VIEW
                        == 0
            })
        })
    }
    fn take_handoff_receipt(&mut self) -> Option<carrick_el1_abi::EntryHandoffReceipt<Context>> {
        if let Some(process) = self.process.as_deref_mut() {
            process.drain_owned_preparation();
        }
        self.anonymous
            .as_deref_mut()
            .and_then(|venue| venue.take_x86_handoff_receipt())
            .and_then(Context::x86_receipt)
            .or_else(|| {
                self.process
                    .as_deref_mut()
                    .and_then(|process| process.take_handoff_receipt())
            })
            .or_else(|| self.handoff.take().and_then(Context::arm_receipt))
    }
    fn binding(&self) -> Option<carrick_el1_abi::ExecutionBinding> {
        self.task().map(super::common_entry::execution_binding)
    }
    fn record_source(&self) -> Option<carrick_el1_abi::BornInZoneSource<'a, Context>> {
        self.source
            .or_else(|| Context::arm_source(self.zone.as_ref()?.tables, self.frame.slot()?))
    }
    fn anonymous_venue(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::pending_anonymous::PendingAnonymousVenue> {
        if self.anonymous.is_some() {
            return self.anonymous.as_mut().map(|anonymous| &mut **anonymous as &mut dyn carrick_personality_linux::pending_anonymous::PendingAnonymousVenue);
        }
        #[cfg(target_os = "none")]
        {
            Some(self)
        }
        #[cfg(not(target_os = "none"))]
        {
            None
        }
    }
    fn file_venue(&mut self) -> Option<&mut dyn PendingFileVenue> {
        Some(self)
    }
    fn sched_venue(&mut self) -> Option<&mut dyn carrick_personality_linux::sched::SchedVenue> {
        if matches!(self.frame.canonical_ordinal().raw(), 122 | 123)
            && (self.process.is_none() || self.carrier_topology().is_none())
        {
            return None;
        }
        Some(self)
    }
    fn time_native(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::lifecycle::LifecycleNative<'a>> {
        self.process_venue()?;
        Some(self)
    }
    fn signal_native(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::signal::SignalNative<'a>> {
        Some(self)
    }
    fn task_state(&self) -> Option<&LinuxTaskState> {
        self.task().map(|task| &task.linux)
    }
    fn entry_counters(&self) -> Option<EntryCounters<'_>> {
        Some(EntryCounters {
            served: &self.counters.served,
            forwarded: &self.counters.forwarded,
        })
    }
    fn read(&mut self) -> FamilyCompletion {
        self.ipc_transfer()
    }
    fn write(&mut self) -> FamilyCompletion {
        self.ipc_transfer()
    }
    fn epoll_wait(&mut self) -> FamilyCompletion {
        self.ipc_transfer()
    }
    fn poll(&mut self) -> FamilyCompletion {
        // #3093: the gathering frame (the zone's scheduler view, the owner
        // copy, host readiness) has returned before the answer's copyout
        // descends into the owner's write.
        let answer = self.gather_poll();
        self.complete_poll_answer(answer)
    }
    fn descriptor(&mut self) -> FamilyCompletion {
        if self.native_descriptor_owner() {
            return self.serve_owned_ipc_descriptor();
        }
        let Some(task) = self.task() else {
            return FamilyCompletion::Forward;
        };
        let file_table = task.linux.file_table.load(Ordering::Acquire).max(1);
        let ordinal = self.frame.canonical_ordinal().raw();
        let old = self.frame.argument(0).unwrap_or(0) as i32;
        let result = match ordinal {
            nr if nr == carrick_personality_linux::crossing::nr::DUP.raw() => {
                super::file_table::dup_host_binding(
                    self.fd_map,
                    self.open_table,
                    file_table,
                    old,
                    0,
                    super::file_table::GUEST_FD_LIMIT,
                    false,
                )
            }
            nr if nr == carrick_personality_linux::crossing::nr::DUP3.raw() => {
                let new = self.frame.argument(1).unwrap_or(0) as i32;
                let flags = self.frame.argument(2).unwrap_or(0);
                if flags & !carrick_syscall_abi::LINUX_O_CLOEXEC != 0 || old == new {
                    return FamilyCompletion::Complete(
                        carrick_syscall_abi::LINUX_EINVAL.guest_retval(),
                    );
                }
                super::file_table::dup2_host_binding(
                    self.fd_map,
                    self.open_table,
                    file_table,
                    old,
                    new,
                    flags != 0,
                )
            }
            nr if nr == carrick_syscall_abi::CARRICK_PRIVATE_X86_DUP2 => {
                let new = self.frame.argument(1).unwrap_or(0) as i32;
                super::file_table::dup2_host_binding(
                    self.fd_map,
                    self.open_table,
                    file_table,
                    old,
                    new,
                    false,
                )
            }
            nr if nr == carrick_personality_linux::crossing::nr::CLOSE.raw() => {
                super::file_table::close_host_binding(self.fd_map, self.open_table, file_table, old)
            }
            _ => return FamilyCompletion::Forward,
        };
        let Some(change) = result else {
            let errno = if ordinal == carrick_personality_linux::crossing::nr::DUP.raw()
                && fd_map_lookup(self.fd_map, file_table, old).is_some()
            {
                carrick_syscall_abi::LINUX_EMFILE
            } else {
                carrick_syscall_abi::LINUX_EBADF
            };
            return FamilyCompletion::Complete(errno.guest_retval());
        };
        if let Some(release) = change.release {
            task.linux.mark_pending_host_work();
            let binding = self
                .open_table
                .get(release.handle.checked_sub(1).unwrap_or(u32::MAX) as usize)
                .and_then(DelegatedOpenFile::host_object);
            if binding.is_some_and(|binding| binding.stdio_fd().is_some())
                && !binding.is_some_and(|binding| {
                    self.frame
                        .release_host_object(binding, release.handle, release.incarnation)
                })
            {
                return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EIO.guest_retval());
            }
        }
        FamilyCompletion::Complete(
            if ordinal == carrick_personality_linux::crossing::nr::CLOSE.raw() {
                0
            } else {
                i64::from(change.fd)
            },
        )
    }
    fn original_argument0(&self) -> u64 {
        self.frame.argument(0).unwrap_or(0)
    }
    fn return_requires_host_boundary(&self) -> bool {
        // ARM native process returns and the newly published getpid projection
        // otherwise bypass the host's owned return-event publisher. Retain the
        // completed result through the same boundary as other owed host work.
        // An owned descriptor call is different: its numeric and OFD effects
        // already committed in the ring. Inventing carrier work for that
        // completed call can only hand the same child straight back without a
        // producer changing state. Real descriptor host work still rings the
        // task doorbell and selects `WithWork` independently.
        let owned_descriptor = self.native_descriptor_owner() && self.may_serve_descriptor();
        self.frame.arm_frame_ref().is_some()
            && ((self.process.is_some() && !owned_descriptor)
                || self.frame.canonical_ordinal().raw()
                    == carrick_personality_linux::lifecycle::SYS_GETPID as u64)
    }
    fn install_result(&mut self, result: SyscallResult) {
        let arguments = (self.frame.canonical_ordinal().raw()
            == carrick_syscall_abi::nr::FUTEX.raw())
        .then(|| {
            let mut arguments = core::array::from_fn(|i| self.frame.argument(i).unwrap_or(0));
            arguments[0] = self
                .futex_argument0
                .take()
                .map_or(arguments[0], |address| address.raw());
            arguments
        });
        self.frame
            .set_result(carrick_guest_arch::NativeReturnWord(result.raw() as u64));
        // Observe the register actually installed by authenticated completion,
        // never a completion enum belonging to a switched-away caller.
        if let Some(arguments) = arguments {
            let binding = self
                .current_tasks
                .get(self.frame.task_index())
                .map(crate::common_entry::execution_binding);
            let pc = self.frame.arm_frame_ref().map_or(0, |frame| frame.elr);
            self.counters.record_futex_error(
                arguments,
                self.frame.result().0 as i64,
                pc,
                self.frame.task_index() as u64,
                binding,
            );
        }
    }
    fn ring_first_strict(&self) -> bool {
        self.frame.crossing_strict(|| {
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            {
                // SAFETY: ARM entry maps the ABI aperture for the lifetime of EL1.
                unsafe { carrick_el1_abi::aperture_control() }.is_strict()
            }
            #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
            {
                // SAFETY: this entry retains its registered region; tests without a
                // region return None before any pointer is dereferenced.
                unsafe { carrick_el1_abi::host_aperture_control() }
                    .is_none_or(|ctrl| ctrl.is_strict())
            }
        })
    }
    fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet {
        self.frame.crossing_set()
    }
    fn settles_owed_work_at_continuation_boundary(&self) -> bool {
        self.frame.settles_owed_work_at_continuation_boundary()
    }
    fn rerun_after_owed_work(&mut self) -> bool {
        self.frame.rerun_after_owed_work()
    }
    fn native_number(&self) -> Option<carrick_personality_linux::crossing::NativeNr> {
        Some(carrick_personality_linux::crossing::NativeNr(
            self.frame.native_number().raw(),
        ))
    }
    fn preflight_host_crossing(
        &mut self,
        ordinal: u64,
    ) -> carrick_personality_linux::dispatch::HostCrossingPreflight {
        self.frame.preflight_host_crossing(ordinal)
    }
    fn stage_native_host_file(&mut self) -> bool {
        self.frame.stage_native_host_file()
    }
    fn staged_for_ring_owner(&self) -> bool {
        self.frame.staged_for_ring_owner()
    }
    fn record_refusal(&self, bucket: usize) {
        self.counters.record_refusal(
            carrick_guest_arch::NativeOrdinal::new(bucket as u64),
            self.service_origin(),
            carrick_el1_abi::RefusalVenue::Ring,
        );
    }
    fn lifecycle_native(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::lifecycle::LifecycleNative<'a>> {
        if self.lifecycle.is_none() && self.process.is_none() {
            return None;
        }
        self.current_tasks.get(self.frame.task_index())?;
        Some(self)
    }
    fn identity_native(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::identity::IdentityNative<'a>> {
        self.process.as_ref()?;
        self.current_tasks.get(self.frame.task_index())?;
        Some(self)
    }
    fn sysinfo_native(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::sysinfo::SysinfoNative<'a>> {
        self.process.as_ref()?;
        self.current_tasks.get(self.frame.task_index())?;
        Some(self)
    }
    fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
        if self.frame.arm_scheduler() {
            carrick_guest_arch::GuestIsa::Aarch64
        } else {
            carrick_guest_arch::GuestIsa::X86_64
        }
    }
    fn ipc_native(&mut self) -> Option<&mut dyn carrick_personality_linux::ipc::IpcNative<'a>> {
        self.process.as_ref()?;
        self.current_tasks.get(self.frame.task_index())?;
        Some(self)
    }
    fn futex(&mut self) -> FamilyCompletion {
        self.futex_argument0 = Some(carrick_guest_arch::UserVa::new(
            self.frame.argument(0).unwrap_or(0),
        ));
        (|| {
            if !self.frame.arm_scheduler() {
                let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
                    return FamilyCompletion::Forward;
                };
                let Some(process) = self.process.as_deref_mut() else {
                    self.frame.record_isa_unsupported_forward();
                    return FamilyCompletion::Forward;
                };
                if process.binding() != super::common_entry::execution_binding(task) {
                    return FamilyCompletion::Forward;
                }
                let call = carrick_personality_linux::sched::FutexCall {
                    args: core::array::from_fn(|index| self.frame.argument(index).unwrap_or(0)),
                };
                let mut copy = file::ValidatedCopy {
                    task,
                    validator: &file::HardwareValidator,
                };
                let Some(outcome) = process.native_futex(call, &mut copy) else {
                    return FamilyCompletion::Forward;
                };
                return futex_lifecycle_effect(self.frame, &outcome);
            }
            let mut operation = self
                .process
                .as_deref_mut()
                .and_then(|process| process.take_relative_futex_wait());
            let Some(frame) = self.frame.arm_frame() else {
                self.frame.record_isa_unsupported_forward();
                return FamilyCompletion::Forward;
            };
            let counters = self.counters;
            let zone = &mut self.zone;
            let current_tasks = self.current_tasks;
            let slot = frame.slot as usize;
            let cur_task = current_tasks.get(slot);
            if let (Some(zone), Some(task), Some(zslot)) =
                (zone.as_mut(), cur_task, SlotId::from_index(slot))
            {
                let orig_x0 = frame.x[0];
                let served = {
                    // The admitted process owns the shared-private rule (#2124),
                    // as for x86's native entry: a shared word keys
                    // shared-private only on its MM's private anonymous memory.
                    let process = self.process.as_deref_mut().filter(|process| {
                        process.binding() == super::common_entry::execution_binding(task)
                    });
                    let mut authenticate = process.map(|process| {
                        move |address, retained| process.futex_shared_private(address, retained)
                    });
                    let mut sched =
                        native_scheduler(zone, task, counters, zslot, &mut self.handoff);
                    sched.serve_futex_operation(
                        frame,
                        &mut operation,
                        authenticate
                            .as_mut()
                            .map(|authenticate| authenticate as &mut sched::SharedFutexMapping<'_>),
                    )
                };
                let disposition = match served {
                    Ok(served) => served.map_or(ipc::IpcServed::Forward, ipc::IpcServed::from),
                    Err(sched::FutexRefusal::Mapping(outcome)) => {
                        return futex_lifecycle_effect(self.frame, &outcome);
                    }
                    Err(sched::FutexRefusal::Copy(carrick_core::user_copy::CopyOutcome::Fault)) => {
                        return FamilyCompletion::Complete(
                            carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
                        );
                    }
                    Err(sched::FutexRefusal::Copy(
                        carrick_core::user_copy::CopyOutcome::NotYet(request),
                    )) => {
                        let Some(process) = self.process.as_deref_mut() else {
                            return FamilyCompletion::Forward;
                        };
                        if let Some(operation) = operation {
                            process.retain_relative_futex_wait(operation);
                        }
                        let outcome = lifecycle::LifecycleNative::wait_guest_copy(self, request);
                        if !matches!(
                            outcome,
                            lifecycle::LifecycleOutcome::Redispatch
                                | lifecycle::LifecycleOutcome::Transferred { .. }
                        ) && let Some(process) = self.process.as_deref_mut()
                        {
                            let _ = process.take_relative_futex_wait();
                        }
                        return carrick_personality_linux::lifecycle::lifecycle_effect(&outcome);
                    }
                    Err(sched::FutexRefusal::Copy(carrick_core::user_copy::CopyOutcome::Done)) => {
                        invalid_completion(NativeInvariant::EntryBinding)
                    }
                };
                return carrick_personality_linux::dispatch::transfer_effect(
                    &task.linux,
                    orig_x0,
                    frame.x[0] as i64,
                    disposition,
                );
            }

            FamilyCompletion::Forward
        })()
    }
    #[cfg(feature = "allocator-test-control")]
    fn allocator_control(&mut self) -> FamilyCompletion {
        let Some(frame) = self.frame.arm_frame() else {
            self.frame.record_isa_unsupported_forward();
            return FamilyCompletion::Forward;
        };
        let counters = self.counters;
        let zone = &mut self.zone;
        let current_tasks = self.current_tasks;
        let slot = frame.slot as usize;
        let cur_task = current_tasks.get(slot);

        let orig_x0 = frame.x[0];
        #[cfg(target_os = "none")]
        let saved = *frame;
        // Consume the record-owned metadata wait before executing this
        // control transaction again; IPC cannot construct this token.
        if let (Some(zone), Some(task), Some(zslot)) =
            (zone.as_mut(), cur_task, SlotId::from_index(slot))
        {
            let sched = native_scheduler(zone, task, counters, zslot, &mut self.handoff);
            if let Ok(Some(operation)) = sched.take_object_operation()
                && operation.metadata_generation().is_none()
            {
                return FamilyCompletion::Handback;
            }
        }
        let res = match frame.x[0] {
            1 => carrick_el1::alloc::run_guest_allocator_test(frame.x[1], frame.x[2]),
            // The stack guard witness (#369): never returns while the guard
            // below this CPU's EL1 stack is unmapped.
            2 => carrick_el1::alloc::run_stack_guard_witness(frame.x[1].min(64)),
            // The same overflow with a user-copy fixup armed must still fail
            // loud; a user pointer into a guard must be EFAULT (#369).
            3 => carrick_el1::alloc::run_armed_stack_guard_witness(cur_task, frame.x[1].min(64)),
            4 => carrick_el1::alloc::run_guard_user_pointer_witness(cur_task),
            5 => carrick_el1::alloc::run_armed_guard_store_witness(cur_task),
            _ => 1,
        };
        if res == carrick_el1_abi::METADATA_GRANT_PENDING {
            #[cfg(target_os = "none")]
            if let (Some(zone), Some(task), Some(zslot)) =
                (zone.as_mut(), cur_task, SlotId::from_index(slot))
            {
                let mailbox = carrick_el1_abi::metadata_mailbox_guest();
                let generation = mailbox.request_generation();
                let mut sched = native_scheduler(zone, task, counters, zslot, &mut self.handoff);
                if let (Some(key), Some(operation), Some(resume)) = (
                    carrick_sched_core::object_wait::ObjectWaitKey::metadata_request(generation),
                    carrick_sched_core::object_wait::OperationToken::metadata_request(generation),
                    carrick_el1::substrate::sched::object_wait::OperationResumePc::new(
                        saved.elr.wrapping_sub(4),
                    ),
                ) && let Ok(snapshot) = sched.observe_object(key)
                    && matches!(
                        mailbox.state.load(Ordering::Acquire),
                        carrick_el1_abi::METADATA_MAILBOX_REQUESTED
                            | carrick_el1_abi::METADATA_MAILBOX_HOST_WORKING
                    )
                    && mailbox.request_generation() == generation
                    && let Ok(parked) =
                        sched.park_object(&saved, key,
                            // SAFETY: the epoch was sampled before the mailbox
                            // state/generation probe above; park validates it.
                            unsafe { carrick_sched_core::object_wait::ObjectStateSnapshot::before_object_probe(snapshot) },
                            resume, operation, None)
                {
                    let _ = sched.leave_after_object_park(parked);
                    return FamilyCompletion::AccountedSuspended;
                }
            }
        }
        frame.x[0] = res;
        carrick_personality_linux::dispatch::allocator_effect(
            cur_task.map(|task| &task.linux),
            orig_x0,
            SyscallResult::new(res as i64),
        )
    }

    fn resumes_operation(&self) -> bool {
        self.record_source().is_some_and(|source| {
            source
                .zone
                .slot(source.slot)
                .current()
                .is_some_and(|record| source.zone.record(record).holds_custody())
        })
    }
    fn ipc_available(&self) -> bool {
        self.ipc.is_some()
    }
    fn lifecycle_available(&self) -> bool {
        self.lifecycle.is_some() || self.process.is_some()
    }
    fn lifecycle_work_counters(&self) -> Option<LifecycleWorkCounters<'_>> {
        Some(LifecycleWorkCounters {
            exit: &self.counters.lifecycle_declines
                [carrick_el1_abi::LifecycleDecline::ExitDispatchHostWork as usize],
            clone: &self.counters.lifecycle_declines
                [carrick_el1_abi::LifecycleDecline::CloneDispatchHostWork as usize],
        })
    }
    fn declined_before_service(&self, ordinal: u64) {
        if self.ipc.is_none() {
            self.note_epoll_leave(ordinal, carrick_el1_abi::IpcLeave::EpollNoVenue);
        }
    }
    fn anonymous_declined_for_work(&self, _ordinal: u64) {
        #[cfg(target_os = "none")]
        if let (Some(zone), Some(task), Some(slot)) =
            (self.zone.as_ref(), self.task(), self.frame.slot())
            && memory::delegated_anonymous_root(
                _ordinal,
                task,
                carrick_el1::substrate::sched::object_wait::space_access(zone.tables, slot),
                memory::reservations::shared_guest(),
            )
            .is_some()
        {
            self.counters.anonymous_leaves
                [carrick_el1_abi::AnonymousLeave::PendingHostWork as usize]
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}
#[cfg(target_os = "none")]
impl<
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame,
    Context: DispatchContext,
> carrick_personality_linux::pending_anonymous::PendingAnonymousVenue
    for El1PendingFamilies<'_, '_, F, C, U, G, Context>
{
    fn original_argument0(&self) -> u64 {
        self.frame.argument(0).unwrap_or(0)
    }
    fn task_state(&self) -> Option<&LinuxTaskState> {
        self.task().map(|task| &task.linux)
    }
    fn delegated(&mut self) -> DelegatedStep {
        let (Some(zone), Some(task), Some(slot)) = (
            self.zone.as_ref(),
            self.current_tasks.get(self.frame.task_index()),
            self.frame.slot(),
        ) else {
            return DelegatedStep::NotDelegated;
        };
        let access = carrick_el1::substrate::sched::object_wait::space_access(zone.tables, slot);
        // A private file mmap the host-file venue already retained a byte
        // source for: this is its exact retry.
        let take = self
            .frame
            .arm_frame_ref()
            .filter(|frame| {
                frame.x[8] == carrick_personality_linux::native_host_file::LINUX_NR_MMAP.raw()
            })
            .map(|frame| {
                carrick_personality_linux::native_host_file::NativeMapKey::of(&[
                    frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[4], frame.x[5],
                ])
            })
            .and_then(|key| {
                self.process
                    .as_deref_mut()
                    .map(|process| process.take_map_source(key))
            })
            .unwrap_or_default();
        if !take.orphans.is_empty() {
            // Sources this thread was given but will not map go back to
            // the carrier through its MM's retirement stream.
            memory::retire_native_sources(
                task,
                access,
                memory::reservations::shared_guest(),
                slot.index() as u32,
                &take.orphans,
            );
        }
        let origin = self.service_origin();
        let file = take.matched;
        let tables = zone.tables;
        let mm_key = task.mm.key.load(Ordering::Acquire);
        let outcome = memory::serve_delegated_mapping(
            match self.frame.arm_frame() {
                Some(frame) => frame,
                None => {
                    self.frame.record_isa_unsupported_forward();
                    return DelegatedStep::NotDelegated;
                }
            },
            self.counters,
            task,
            access,
            memory::reservations::shared_guest(),
            &mut memory::HardwareAnonymousEditor,
            memory::NativeMapping {
                file: file.map(memory::NativeFileSource::Copied),
                origin,
            },
        );
        let step = match outcome {
            memory::DelegatedAnonymous::Contended(cause) => {
                return DelegatedStep::Contended(cause);
            }
            memory::DelegatedAnonymous::NotDelegated => return DelegatedStep::NotDelegated,
            memory::DelegatedAnonymous::Settle(_) => return DelegatedStep::Settle,
            memory::DelegatedAnonymous::Served => {
                DelegatedStep::Served(SyscallResult::new(self.frame.result().0 as i64))
            }
            // A private file mapping whose retained source the root still
            // would not take has no other venue: staging another source would
            // only repeat this answer. Counted ENOSYS, served in ring.
            memory::DelegatedAnonymous::Forward if file.is_some() => {
                let nr = carrick_personality_linux::native_host_file::LINUX_NR_MMAP.raw() as usize;
                <Self as PendingFamilies<'_, Context>>::record_refusal(self, nr);
                self.counters.served[nr].fetch_add(1, Ordering::Relaxed);
                DelegatedStep::Served(SyscallResult::new(
                    carrick_syscall_abi::LINUX_ENOSYS.guest_retval(),
                ))
            }
            memory::DelegatedAnonymous::Forward => DelegatedStep::Forward,
        };
        if carrick_core::wait::complete_anonymous_edit_replay(tables, slot, mm_key).is_err() {
            invalid_completion(NativeInvariant::EntryBinding);
        }
        step
    }
    #[cfg(target_arch = "aarch64")]
    fn park_settlement(&mut self) -> Option<FamilyCompletion> {
        // Only a ring-owned fork child rings the doorbell. The host-served
        // root forwards: its host venue settles before serving (unchanged).
        if self
            .process
            .as_deref()
            .is_none_or(|process| process.is_root_process())
        {
            return None;
        }
        let slot = self.frame.slot()?;
        let task = self.current_tasks.get(self.frame.task_index())?;
        let zone = self.zone.as_mut()?;
        let served = {
            let mut sched = native_scheduler(zone, task, self.counters, slot, &mut self.handoff);
            super::mm_portal::park_settling_anonymous_edit(
                &mut sched,
                self.frame.arm_frame()?,
                memory::reservations::shared_guest(),
                &carrick_el1::isa::aarch64::cross_hvc_return_settlement,
            )?
        };
        Some(
            carrick_personality_linux::dispatch::accounted_scheduler_effect(
                served,
                self.frame.result().0 as i64,
            ),
        )
    }
    fn park_prepared(&mut self) -> Option<FamilyCompletion> {
        let slot = self.frame.slot()?;
        let task = self.current_tasks.get(self.frame.task_index())?;
        let zone = self.zone.as_mut()?;
        let served = {
            let mut sched = native_scheduler(zone, task, self.counters, slot, &mut self.handoff);
            super::mm_portal::park_prepared_edit(
                &mut sched,
                self.frame.arm_frame()?,
                memory::reservations::shared_guest(),
            )?
        };
        Some(
            carrick_personality_linux::dispatch::accounted_scheduler_effect(
                served,
                self.frame.result().0 as i64,
            ),
        )
    }
    fn park_contended(
        &mut self,
        cause: carrick_sched_core::spaces::notification::SpaceWaitCause,
    ) -> Option<FamilyCompletion> {
        let origin = self.service_origin();
        let slot = self.frame.slot()?;
        let task = self.current_tasks.get(self.frame.task_index())?;
        let zone = self.zone.as_mut()?;
        let served = {
            let mut sched = native_scheduler(zone, task, self.counters, slot, &mut self.handoff);
            super::mm_portal::park_anonymous_edit(
                &mut sched,
                self.frame.arm_frame()?,
                memory::reservations::shared_guest(),
                cause,
                origin,
            )?
        };
        Some(
            carrick_personality_linux::dispatch::accounted_scheduler_effect(
                served,
                self.frame.result().0 as i64,
            ),
        )
    }
    fn permission(&mut self) -> PermissionStep {
        let (Some(zone), Some(slot)) = (self.zone.as_ref(), self.frame.slot()) else {
            return PermissionStep::Forward;
        };
        let access = carrick_el1::substrate::sched::object_wait::space_access(zone.tables, slot);
        match memory::try_serve_mprotect(
            match self.frame.arm_frame() {
                Some(frame) => frame,
                None => {
                    self.frame.record_isa_unsupported_forward();
                    return PermissionStep::Forward;
                }
            },
            self.current_tasks,
            access,
            &mut memory::HardwareAnonymousPermissionEditor,
        ) {
            memory::MprotectDisposition::Forward => PermissionStep::Forward,
            memory::MprotectDisposition::Return(result) => {
                PermissionStep::Return(SyscallResult::new(result))
            }
            memory::MprotectDisposition::ReturnWithWork => PermissionStep::CommitOwed,
        }
    }
    fn retirement(&mut self) -> RetirementStep {
        let (Some(zone), Some(slot)) = (self.zone.as_ref(), self.frame.slot()) else {
            return RetirementStep::Forward;
        };
        let access = carrick_el1::substrate::sched::object_wait::space_access(zone.tables, slot);
        match memory::try_serve_munmap(
            match self.frame.arm_frame() {
                Some(frame) => frame,
                None => {
                    self.frame.record_isa_unsupported_forward();
                    return RetirementStep::Forward;
                }
            },
            self.current_tasks,
            access,
            &mut memory::HardwareAnonymousRetirementEditor,
        ) {
            memory::MunmapDisposition::Forward => RetirementStep::Forward,
            memory::MunmapDisposition::Return(result) => {
                RetirementStep::Return(SyscallResult::new(result))
            }
            memory::MunmapDisposition::Retired => RetirementStep::Retired,
        }
    }
    fn install_result(&mut self, result: SyscallResult) {
        self.frame
            .set_result(carrick_guest_arch::NativeReturnWord(result.raw() as u64));
    }
}

pub(super) fn native_scheduler<'s, C: sched::ThreadCpu, U: sched::UserWord>(
    zone: &'s mut Zone<'_, C, U>,
    task: &'s CurrentTask,
    counters: &'s Counters,
    slot: SlotId,
    handoff: &'s mut Option<
        carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::Aarch64ParkedContext>,
    >,
) -> sched::Sched<'s, C, U> {
    sched::Sched {
        handoff: Some(handoff),
        zone: zone.tables,
        slot,
        task,
        cpu: &mut *zone.cpu,
        user: zone.user,
        counters,
    }
}

/// ARM scheduler transport for the shared IPC transfer engine. Source-backed
/// native entries use NativeIpcExecution through ipc_transfer_native instead;
/// neither transport changes the descriptor or operation owner.
#[allow(clippy::type_complexity)]
fn ipc_execution<'s, 'z: 's, C: sched::ThreadCpu, U: sched::UserWord, G: GuestDispatchFrame>(
    frame: &'s mut G,
    zone: &'s mut Option<Zone<'z, C, U>>,
    current_tasks: &'s [CurrentTask],
    counters: &'s Counters,
    handoff: &'s mut Option<
        carrick_el1_abi::EntryHandoffReceipt<carrick_sched_core::Aarch64ParkedContext>,
    >,
) -> Option<(sched::Sched<'s, C, U>, &'s mut TrapFrame, &'s CurrentTask)> {
    let frame = frame.arm_frame()?;
    let task = current_tasks.get(frame.slot as usize)?;
    let slot = SlotId::from_index(frame.slot as usize)?;
    let sched = native_scheduler(zone.as_mut()?, task, counters, slot, handoff);
    Some((sched, frame, task))
}

// An unavailable publication cannot select the legacy numeric namespace.
enum NativeDescriptorNamespace {
    Legacy,
    Native(Option<carrick_el1_abi::ipc::RawTableId>),
}

#[cfg(test)]
pub(crate) static NATIVE_FD_CONTENTIONS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
struct NativeFdWait;
impl carrick_el1_abi::ipc::LockWait for NativeFdWait {
    fn wait(&self, _attempt: u32) -> bool {
        #[cfg(test)]
        NATIVE_FD_CONTENTIONS.fetch_add(1, Ordering::Release);
        core::hint::spin_loop();
        true
    }
}

#[inline(never)]
fn unpin_native_in_ring(
    region: &carrick_el1_abi::ipc::IpcRegion<'_>,
    pin: carrick_el1_abi::ipc::fd::OfdPin,
) -> Result<carrick_el1_abi::ipc::fd::DeferredRelease, carrick_el1_abi::ipc::fd::Error> {
    region.fd(NativeFdWait).unpin_filtered(pin, |description| {
        ipc::can_release_backing_in_ring(region, description)
    })
}

/// Pin `fd` for an in-ring operation. A pin that landed on a record a
/// concurrent close freed and reused (`PinRaced`) holds that reuse: it is
/// released like any pin, and the slot is probed once more. The race is
/// already over when the pin reports it (the close and the reuse both
/// committed), so the rerun sees the fd as it is now, as a Linux `fget`
/// racing `close` does. Never an errno, and never a leaked hold (#3931).
#[inline(never)]
fn pin_native_in_ring<Z: carrick_el1_abi::EntryContext>(
    region: &carrick_el1_abi::ipc::IpcRegion<'_>,
    table: carrick_el1_abi::ipc::fd::TableId,
    fd: carrick_el1_abi::ipc::fd::Fd,
    zone: Option<(&carrick_sched_core::ZoneTables<Z>, SlotId)>,
    task: &CurrentTask,
) -> Result<
    (
        carrick_el1_abi::ipc::fd::OfdPin,
        carrick_el1_abi::ipc::fd::Description,
    ),
    FamilyCompletion,
> {
    use carrick_el1_abi::ipc::fd::{Error, OfdPin};
    loop {
        match region.fd(NativeFdWait).pin(table, fd) {
            Err(Error::PinRaced(raced)) => {
                let release =
                    unpin_native_in_ring(region, OfdPin::from_raw(raced)).map_err(map_fd_error)?;
                ipc::settle_native_release(region, release, zone, task).map_err(map_ipc_error)?;
            }
            pinned => return pinned.map_err(map_fd_error),
        }
    }
}

#[inline(never)]
fn close_native_in_ring(
    region: &carrick_el1_abi::ipc::IpcRegion<'_>,
    table: carrick_el1_abi::ipc::fd::TableId,
    old: carrick_el1_abi::ipc::fd::Fd,
) -> Result<carrick_el1_abi::ipc::fd::Retired, carrick_el1_abi::ipc::fd::Error> {
    region
        .fd(NativeFdWait)
        .close_filtered(table, old, |description| {
            ipc::can_release_backing_in_ring(region, description)
        })
}

struct RingEpollCtlArgs {
    old: carrick_el1_abi::ipc::fd::Fd,
    op: u64,
    member_fd: carrick_el1_abi::ipc::fd::Fd,
    event_address: u64,
    arm_scheduler: bool,
    native_service: bool,
}

#[inline(never)]
fn serve_ring_epoll_ctl<Z: carrick_el1_abi::EntryContext>(
    region: &carrick_el1_abi::ipc::IpcRegion<'_>,
    task: &CurrentTask,
    table: carrick_el1_abi::ipc::fd::TableId,
    call: RingEpollCtlArgs,
    zone: Option<(&carrick_sched_core::ZoneTables<Z>, SlotId)>,
) -> FamilyCompletion {
    use carrick_el1_abi::ipc::{
        IpcBacking,
        epoll::{EpollCtlError, EpollMember},
    };

    let authority = region.fd(NativeFdWait);
    let (epin, edesc) = match pin_native_in_ring(region, table, call.old, zone, task) {
        Ok(pair) => pair,
        Err(completion) => return completion,
    };
    let result = (|| {
        let epoll = match IpcBacking::decode(edesc.backing) {
            Some(IpcBacking::Epoll { object }) => object,
            Some(
                IpcBacking::Pipe { .. } | IpcBacking::EventFd { .. } | IpcBacking::Stream { .. },
            ) => {
                return match authority.get(table, call.member_fd) {
                    Err(error) => map_fd_error(error),
                    Ok(_) => {
                        FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EINVAL.guest_retval())
                    }
                };
            }
            Some(IpcBacking::Host(_)) | None => return FamilyCompletion::Forward,
        };
        if call.member_fd == call.old {
            return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EINVAL.guest_retval());
        }
        let (pin, description) = match pin_native_in_ring(region, table, call.member_fd, zone, task)
        {
            Ok(pair) => pair,
            Err(completion) => return completion,
        };
        let result = (|| {
            let backing = IpcBacking::decode(description.backing);
            if call.native_service && matches!(backing, Some(IpcBacking::Host(_))) {
                return FamilyCompletion::NativeHostFile;
            }
            let member = backing.and_then(EpollMember::of_backing);
            let nested_epoll =
                call.native_service && matches!(backing, Some(IpcBacking::Epoll { .. }));
            if !(member.is_some() || nested_epoll && call.op == carrick_abi::LINUX_EPOLL_CTL_ADD) {
                return FamilyCompletion::Forward;
            }
            let mut bytes = [0u8; 16];
            let data_offset = if call.arm_scheduler { 8 } else { 4 };
            let event_bytes = data_offset + 8;
            if call.op != carrick_abi::LINUX_EPOLL_CTL_DEL {
                let mut user = file::ValidatedCopy {
                    task,
                    validator: &file::HardwareValidator,
                };
                if !user.copy_in(&mut bytes[..event_bytes], call.event_address) {
                    return FamilyCompletion::Complete(
                        carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
                    );
                }
            }
            let decoded = if data_offset == 8 {
                carrick_abi::LinuxEpollEvent::decode_aarch64(bytes)
            } else {
                carrick_abi::LinuxX8664EpollEvent::decode_event(
                    bytes[..12].try_into().unwrap_or_default(),
                )
            };
            let events = decoded.events;
            let data = decoded.data;
            let Some((member, kind)) = member else {
                return match carrick_abi::LinuxEpollEvents::from_bits_retain(events)
                    .validate_add(true)
                {
                    Err(errno) => FamilyCompletion::Complete(errno.guest_retval()),
                    Ok(()) => FamilyCompletion::Forward,
                };
            };
            let key = pin.key();
            let key = (u64::from(key.index) << 32) | (key.generation & u64::from(u32::MAX));
            let result = match call.op {
                carrick_abi::LINUX_EPOLL_CTL_ADD => region.epoll_add(
                    epoll,
                    member,
                    kind,
                    call.member_fd.0,
                    key,
                    events,
                    data,
                    &NativeFdWait,
                ),
                carrick_abi::LINUX_EPOLL_CTL_MOD => {
                    region.epoll_modify(epoll, call.member_fd.0, key, events, data, &NativeFdWait)
                }
                carrick_abi::LINUX_EPOLL_CTL_DEL => region
                    .epoll_delete(epoll, call.member_fd.0, key, &NativeFdWait)
                    .map(|()| None),
                _ => {
                    return FamilyCompletion::Complete(
                        carrick_syscall_abi::LINUX_EINVAL.guest_retval(),
                    );
                }
            };
            match result {
                Ok(wake) => {
                    if let Some(wake) = wake {
                        ipc::notify_native_wake(wake, zone, task);
                    }
                    FamilyCompletion::Complete(0)
                }
                Err(EpollCtlError::Exists) => {
                    FamilyCompletion::Complete(carrick_abi::LINUX_EEXIST.guest_retval())
                }
                Err(EpollCtlError::NotFound) => {
                    FamilyCompletion::Complete(carrick_abi::LINUX_ENOENT.guest_retval())
                }
                Err(EpollCtlError::Invalid) => {
                    FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EINVAL.guest_retval())
                }
                Err(EpollCtlError::HostHalf(_)) => FamilyCompletion::Forward,
                Err(EpollCtlError::Ipc(error)) => map_ipc_error(error),
            }
        })();
        match unpin_native_in_ring(region, pin) {
            Ok(release) => {
                if let Err(error) = ipc::settle_native_release(region, release, zone, task) {
                    return map_ipc_error(error);
                }
            }
            Err(error) => return map_fd_error(error),
        }
        result
    })();
    match unpin_native_in_ring(region, epin) {
        Ok(release) => {
            if let Err(error) = ipc::settle_native_release(region, release, zone, task) {
                return map_ipc_error(error);
            }
        }
        Err(error) => return map_fd_error(error),
    }
    result
}

/// What a two-descriptor ring constructor makes ([`IpcPairKind`]), with
/// its descriptions' status and descriptor flags and its `int[2]` output.
struct IpcPair {
    kind: IpcPairKind,
    nonblock: bool,
    cloexec: bool,
    output: u64,
}

#[derive(Clone, Copy)]
enum IpcPairKind {
    /// `pipe2`: a reader and a writer.
    Pipe,
    /// `socketpair(AF_UNIX, SOCK_STREAM)`: two connected ends.
    Stream,
}

/// Constructor custody contains no published descriptor until copyout finishes.
/// The exact region, pins and numeric claims survive an owner-memory park.
struct PipeOutput<'a> {
    region: carrick_el1_abi::ipc::IpcRegion<'a>,
    claims: Option<carrick_fd_core::reservation::PairReservation>,
    pins: [Option<carrick_el1_abi::ipc::OfdPin>; 2],
    backings: [Option<carrick_el1_abi::ipc::BackingToken>; 2],
    cloexec: bool,
}
impl lifecycle::CopyoutEffect for PipeOutput<'_> {
    fn commit(&mut self) -> Result<(), carrick_syscall_abi::LinuxErrno> {
        let authority = self.region.fd(NativeFdWait);
        let claims = self.claims.as_mut().ok_or(carrick_syscall_abi::LINUX_EIO)?;
        authority
            .publish_pair(claims, &mut self.pins, self.cloexec)
            .map_err(|_| carrick_syscall_abi::LINUX_EIO)?;
        self.claims = None;
        Ok(())
    }
}
impl Drop for PipeOutput<'_> {
    fn drop(&mut self) {
        let authority = self.region.fd(NativeFdWait);
        if let Some(mut claims) = self.claims.take() {
            match authority.cancel_pair(&mut claims) {
                Ok(()) | Err(carrick_fd_core::Error::StaleTable) => {}
                Err(_) => invalid_completion(NativeInvariant::PipeOutput),
            }
        }
        for (pin, backing) in self.pins.iter_mut().zip(self.backings.iter_mut()) {
            let release = if let Some(pin) = pin.take() {
                authority
                    .unpin(pin)
                    .unwrap_or_else(|_| invalid_completion(NativeInvariant::PipeOutput))
                    .map(|description| description.backing)
            } else {
                backing.take()
            };
            if let Some(backing) = release {
                self.region
                    .release_backing(backing, &NativeFdWait)
                    .unwrap_or_else(|_| invalid_completion(NativeInvariant::PipeOutput));
            }
        }
    }
}

#[inline(never)]
fn serve_ring_pair_constructor<'ipc, Context: DispatchContext>(
    region: carrick_el1_abi::ipc::IpcRegion<'ipc>,
    table: carrick_el1_abi::ipc::fd::TableId,
    pair: IpcPair,
    create_zone: Option<(&ZoneTables, SlotId)>,
    process: &mut (dyn lifecycle::ProcessNative<'ipc, Context> + '_),
) -> FamilyCompletion {
    use carrick_el1_abi::ipc::{
        IpcBacking, StreamEnd,
        fd::{AccessMode, Description, StatusFlags},
        pipe::End,
    };
    let mut claims = match run_with_table_growth(&region, table, |auth| auth.reserve_pair(table)) {
        Ok(claims) => claims,
        Err(error) => return error,
    };
    let object = loop {
        let seen = region.object_count();
        let created = match pair.kind {
            IpcPairKind::Pipe => region.create_pipe(65536, &NativeFdWait),
            IpcPairKind::Stream => region.create_stream(&NativeFdWait),
        };
        match created {
            Ok(object) => break object,
            Err(carrick_el1_abi::ipc::IpcError::NoObjects) => {
                if let Err(error) = region.grow_objects(seen) {
                    let _ = region.fd(NativeFdWait).cancel_pair(&mut claims);
                    return map_ipc_error(error);
                }
            }
            Err(error) => {
                let _ = region.fd(NativeFdWait).cancel_pair(&mut claims);
                return map_ipc_error(error);
            }
        }
    };
    let Some(fds) = claims.fds() else {
        invalid_completion(NativeInvariant::PipeOutput)
    };
    let ends = match pair.kind {
        IpcPairKind::Pipe => [
            (
                IpcBacking::Pipe {
                    object,
                    end: End::Reader,
                },
                AccessMode::ReadOnly,
            ),
            (
                IpcBacking::Pipe {
                    object,
                    end: End::Writer,
                },
                AccessMode::WriteOnly,
            ),
        ],
        IpcPairKind::Stream => [
            (
                IpcBacking::Stream {
                    object,
                    end: StreamEnd::First,
                },
                AccessMode::ReadWrite,
            ),
            (
                IpcBacking::Stream {
                    object,
                    end: StreamEnd::Second,
                },
                AccessMode::ReadWrite,
            ),
        ],
    };
    let mut output = PipeOutput {
        region,
        claims: Some(claims),
        pins: [None, None],
        backings: ends.map(|(backing, _)| Some(backing.encode())),
        cloexec: pair.cloexec,
    };
    if let Some((zone, _)) = create_zone {
        for lane in [
            carrick_el1_abi::ipc::pipe::WaitFor::Readable,
            carrick_el1_abi::ipc::pipe::WaitFor::Writable,
        ] {
            if let Some(key) = carrick_el1_abi::ipc::object_wait_key(object, lane)
                && zone
                    .bind_object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    })
                    .is_err()
            {
                return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EIO.guest_retval());
            }
        }
    }
    for (index, (_, access)) in ends.into_iter().enumerate() {
        let Some(backing) = output.backings[index] else {
            invalid_completion(NativeInvariant::PipeOutput)
        };
        let description = Description::new(
            backing,
            access,
            StatusFlags {
                nonblock: pair.nonblock,
                ..StatusFlags::default()
            },
        );
        match run_with_table_growth(&region, table, |auth| auth.create_pinned(description)) {
            Ok(pin) => {
                output.pins[index] = Some(pin);
                output.backings[index] = None;
            }
            Err(error) => return error,
        }
    }
    let bytes = fds.into_iter().flat_map(|fd| fd.0.to_ne_bytes()).collect();
    lifecycle::lifecycle_effect(&process.complete_constructor_output(
        carrick_guest_arch::UserVa::new(pair.output),
        bytes,
        alloc::boxed::Box::new(output),
    ))
}

struct RingStreamSocketArgs<'a> {
    counters: &'a Counters,
    canonical_ordinal: carrick_syscall_abi::CanonicalNr,
    args: [u64; 6],
    pc: u64,
}

#[inline(never)]
fn serve_ring_stream_socket<'ipc, Z: carrick_el1_abi::EntryContext>(
    region: &carrick_el1_abi::ipc::IpcRegion<'_>,
    task: &CurrentTask,
    table: carrick_el1_abi::ipc::fd::TableId,
    call: RingStreamSocketArgs<'_>,
    zone: Option<(&carrick_sched_core::ZoneTables<Z>, SlotId)>,
    process: Option<&mut (dyn lifecycle::ProcessNative<'ipc, Z> + '_)>,
) -> FamilyCompletion {
    use crate::ipc;
    use carrick_abi::{
        LINUX_AF_UNIX, LINUX_EINVAL, LINUX_EISCONN, LINUX_ENOPROTOOPT, LINUX_SHUT_RD,
        LINUX_SHUT_RDWR, LINUX_SHUT_WR, LINUX_SO_ACCEPTCONN, LINUX_SO_DOMAIN, LINUX_SO_ERROR,
        LINUX_SO_PROTOCOL, LINUX_SO_RCVBUF, LINUX_SO_SNDBUF, LINUX_SO_TYPE, LINUX_SOCK_STREAM,
        LINUX_SOL_SOCKET,
    };
    use carrick_el1_abi::ipc::{IpcBacking, fd::Fd};
    use carrick_personality_linux::crossing::nr;

    let fd = Fd(call.args[0] as i32);
    let ordinal = carrick_personality_linux::dispatch::owner_ordinal(call.canonical_ordinal);
    let (object, end) = match region.fd(NativeFdWait).get(table, fd) {
        Ok(description) => match IpcBacking::decode(description.backing) {
            Some(IpcBacking::Stream { object, end }) => (object, end),
            _ => return FamilyCompletion::Forward,
        },
        Err(error) => return map_fd_error(error),
    };
    let errno =
        |errno: carrick_syscall_abi::LinuxErrno| FamilyCompletion::Complete(errno.guest_retval());
    let (value, value_at, length_at) = match ordinal {
        nr::SHUTDOWN => {
            let (read, write) = match call.args[1] as u32 as i32 {
                LINUX_SHUT_RD => (true, false),
                LINUX_SHUT_WR => (false, true),
                LINUX_SHUT_RDWR => (true, true),
                _ => return errno(LINUX_EINVAL),
            };
            return match region.shutdown_stream(object, end, read, write, &NativeFdWait) {
                Ok(wake) => {
                    ipc::notify_native_wake(wake, zone, task);
                    FamilyCompletion::Complete(0)
                }
                Err(error) => map_ipc_error(error),
            };
        }
        nr::GETSOCKOPT => {
            if call.args[1] as u32 as i32 != LINUX_SOL_SOCKET {
                return errno(carrick_syscall_abi::LINUX_EOPNOTSUPP);
            }
            let value = match call.args[2] as u32 as i32 {
                LINUX_SO_TYPE => LINUX_SOCK_STREAM,
                LINUX_SO_DOMAIN => LINUX_AF_UNIX,
                LINUX_SO_PROTOCOL | LINUX_SO_ERROR | LINUX_SO_ACCEPTCONN => 0,
                LINUX_SO_SNDBUF | LINUX_SO_RCVBUF => {
                    carrick_el1_abi::ipc::IPC_STREAM_LANE_BYTES as i32
                }
                _ => return errno(LINUX_ENOPROTOOPT),
            };
            (value.to_ne_bytes().to_vec(), call.args[3], call.args[4])
        }
        nr::GETSOCKNAME | nr::GETPEERNAME => (
            (LINUX_AF_UNIX as u16).to_ne_bytes().to_vec(),
            call.args[1],
            call.args[2],
        ),
        nr::SETSOCKOPT => return errno(LINUX_ENOPROTOOPT),
        nr::CONNECT => return errno(LINUX_EISCONN),
        nr::LISTEN | nr::ACCEPT | nr::ACCEPT4 => return errno(LINUX_EINVAL),
        _ => return errno(carrick_syscall_abi::LINUX_EOPNOTSUPP),
    };
    let mut copy = file::ValidatedCopy {
        task,
        validator: &file::HardwareValidator,
    };
    let mut word = [0u8; 4];
    match carrick_core::user_copy::UserCopy::copy_in(
        &mut copy,
        &mut word,
        carrick_guest_arch::UserVa::new(length_at),
    ) {
        lifecycle::CopyOutcome::Done => {}
        lifecycle::CopyOutcome::Fault => {
            return errno(carrick_syscall_abi::LINUX_EFAULT);
        }
        lifecycle::CopyOutcome::NotYet(request) => {
            let Some(process) = process else {
                return FamilyCompletion::Forward;
            };
            return lifecycle::lifecycle_effect(&process.wait_guest_copy(request));
        }
    }
    let Ok(room) = usize::try_from(i32::from_ne_bytes(word)) else {
        return errno(LINUX_EINVAL);
    };
    let written = value.len().min(room);
    if written != 0 {
        match carrick_core::user_copy::UserCopy::copy_out(
            &mut copy,
            carrick_guest_arch::UserVa::new(value_at),
            &value[..written],
        ) {
            lifecycle::CopyOutcome::Done => {}
            lifecycle::CopyOutcome::Fault => {
                return errno(carrick_syscall_abi::LINUX_EFAULT);
            }
            lifecycle::CopyOutcome::NotYet(request) => {
                let Some(process) = process else {
                    return FamilyCompletion::Forward;
                };
                return lifecycle::lifecycle_effect(&process.wait_guest_copy(request));
            }
        }
    }
    let reported = if ordinal == nr::GETSOCKOPT {
        written
    } else {
        value.len()
    } as u32;
    complete_poll_copyout(
        process,
        task,
        carrick_guest_arch::UserVa::new(length_at),
        &reported.to_ne_bytes(),
        SyscallResult::new(0),
        (call.counters, call.canonical_ordinal, call.args, call.pc),
    )
}

#[inline(never)]
fn serve_ring_object_create(
    region: &carrick_el1_abi::ipc::IpcRegion<'_>,
    table: carrick_el1_abi::ipc::fd::TableId,
    eventfd: bool,
    initval: u32,
    flags: u64,
    create_zone: Option<(&ZoneTables, SlotId)>,
) -> FamilyCompletion {
    use carrick_el1_abi::ipc::{
        EventMode, IpcBacking,
        fd::{AccessMode, Fd},
    };
    let allowed = carrick_syscall_abi::LINUX_O_CLOEXEC
        | if eventfd {
            carrick_abi::LINUX_O_NONBLOCK | carrick_abi::LINUX_EFD_SEMAPHORE
        } else {
            0
        };
    if flags & !allowed != 0 {
        return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EINVAL.guest_retval());
    }
    let object = loop {
        let seen = region.object_count();
        let created = if eventfd {
            let mode = if flags & carrick_abi::LINUX_EFD_SEMAPHORE != 0 {
                EventMode::Semaphore
            } else {
                EventMode::Counter
            };
            region.create_eventfd(initval, mode, &NativeFdWait)
        } else {
            region.create_epoll(&NativeFdWait)
        };
        match created {
            Ok(object) => break object,
            Err(carrick_el1_abi::ipc::IpcError::NoObjects) => {
                if let Err(error) = region.grow_objects(seen) {
                    return map_ipc_error(error);
                }
            }
            Err(error) => return map_ipc_error(error),
        }
    };
    let backing = if eventfd {
        IpcBacking::EventFd { object }
    } else {
        IpcBacking::Epoll { object }
    }
    .encode();
    if let Some((zone, _)) = create_zone {
        for lane in [
            carrick_el1_abi::ipc::pipe::WaitFor::Readable,
            carrick_el1_abi::ipc::pipe::WaitFor::Writable,
        ] {
            if let Some(key) = carrick_el1_abi::ipc::object_wait_key(object, lane)
                && zone
                    .bind_object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    })
                    .is_err()
            {
                if let Err(error) = region.release_backing(backing, &NativeFdWait) {
                    return map_ipc_error(error);
                }
                return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EIO.guest_retval());
            }
        }
    }
    let description = carrick_el1_abi::ipc::fd::Description::new(
        backing,
        AccessMode::ReadWrite,
        carrick_el1_abi::ipc::fd::StatusFlags {
            nonblock: eventfd && flags & carrick_abi::LINUX_O_NONBLOCK != 0,
            ..Default::default()
        },
    );
    let result = run_with_table_growth(region, table, |auth| {
        auth.open(
            table,
            Fd(0),
            description,
            flags & carrick_syscall_abi::LINUX_O_CLOEXEC != 0,
        )
    });
    match result {
        Ok(fd) => FamilyCompletion::Complete(i64::from(fd.0)),
        Err(error) => {
            if let Err(release) = region.release_backing(backing, &NativeFdWait) {
                return map_ipc_error(release);
            }
            error
        }
    }
}

#[derive(Clone, Copy)]
enum NativeDupTarget {
    Lowest(carrick_el1_abi::ipc::fd::Fd),
    FcntlMin(carrick_el1_abi::ipc::fd::Fd),
    Exact(carrick_el1_abi::ipc::fd::Fd),
}

#[derive(Clone, Copy)]
struct NativeDupRequest {
    old: carrick_el1_abi::ipc::fd::Fd,
    target: NativeDupTarget,
    cloexec: bool,
}

#[inline(never)]
fn raise_native_sigpipe<'p, Context: DispatchContext>(
    process: Option<&mut (dyn lifecycle::ProcessNative<'_, Context> + 'p)>,
) {
    if let Some(signals) = process.and_then(|p| p.signal_venue()) {
        signals.raise_sigpipe();
    }
}

fn map_fd_error(error: carrick_el1_abi::ipc::fd::Error) -> FamilyCompletion {
    use carrick_el1_abi::ipc::fd::Error;
    let errno = match error {
        Error::BadFd => carrick_syscall_abi::LINUX_EBADF,
        Error::InvalidArgument => carrick_syscall_abi::LINUX_EINVAL,
        Error::TooManyFiles => carrick_syscall_abi::LINUX_EMFILE,
        Error::NoMemory | Error::NeedsBacking { .. } | Error::NeedsOfds => {
            carrick_syscall_abi::LINUX_ENOMEM
        }
        Error::Busy => carrick_abi::LINUX_EBUSY,
        Error::Contended
        | Error::StaleTable
        | Error::BadBacking
        | Error::StalePin
        | Error::PinRaced(_) => carrick_syscall_abi::LINUX_EIO,
    };
    FamilyCompletion::Complete(errno.guest_retval())
}

fn map_ipc_error(error: carrick_el1_abi::ipc::IpcError) -> FamilyCompletion {
    match error {
        carrick_el1_abi::ipc::IpcError::ZoneLimit => {
            FamilyCompletion::Complete(carrick_abi::LINUX_ENFILE.guest_retval())
        }
        carrick_el1_abi::ipc::IpcError::Fd(fd_err) => map_fd_error(fd_err),
        _ => FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EIO.guest_retval()),
    }
}

fn run_with_table_growth<T>(
    region: &carrick_el1_abi::ipc::IpcRegion<'_>,
    table: carrick_el1_abi::ipc::fd::TableId,
    mut op: impl FnMut(
        carrick_el1_abi::ipc::IpcFdAuthority<'_, NativeFdWait>,
    ) -> Result<T, carrick_el1_abi::ipc::fd::Error>,
) -> Result<T, FamilyCompletion> {
    loop {
        let seen = region.ofd_count();
        match op(region.fd(NativeFdWait)) {
            Ok(val) => return Ok(val),
            Err(carrick_el1_abi::ipc::fd::Error::NeedsBacking { descriptors }) => {
                region
                    .ensure_table_capacity(table, descriptors, &NativeFdWait)
                    .map_err(map_ipc_error)?;
            }
            Err(carrick_el1_abi::ipc::fd::Error::NeedsOfds) => {
                region.grow_ofds(seen).map_err(map_ipc_error)?;
            }
            Err(err) => return Err(map_fd_error(err)),
        }
    }
}

impl<
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame,
    Context: DispatchContext,
> El1PendingFamilies<'_, '_, F, C, U, G, Context>
{
    /// The carrier's installed CPU count, from the scheduler zone this call
    /// runs in: the entry's zone venue on ARM, the native source's zone on
    /// x86 (which binds no zone venue yet, #1089). `None` until the carrier
    /// publishes its topology.
    fn carrier_topology(&self) -> Option<usize> {
        match (&self.zone, &self.source) {
            (Some(zone), _) => zone.tables.carrier_cpu_count(),
            (None, Some(source)) => source.zone.carrier_cpu_count(),
            (None, None) => None,
        }
    }

    fn service_origin(&self) -> carrick_core_abi::service::ServiceOrigin {
        use carrick_core_abi::service::ServiceOrigin;
        if self
            .process
            .as_deref()
            .is_some_and(|process| !process.is_root_process())
        {
            ServiceOrigin::Descendant
        } else {
            ServiceOrigin::Initial
        }
    }

    /// Which descriptors this caller's `select` or `pselect6` may name in
    /// the ring's readiness owner; `None` when the owner does not serve the
    /// caller at all. A native owner's table (the x86 root, a fork child) is
    /// the ring's alone. The ARM root's is borrowed from the host, which has
    /// no slot for an object made in ring: the root's select over those
    /// alone is the ring's (#3668, #2678), and every other set keeps its
    /// host route.
    fn select_members(&self) -> Option<ipc::SelectMembers> {
        let process = self.process.as_deref()?;
        if self.frame.crossing_set() == carrick_personality_linux::crossing::HostCrossingSet::X86
            || (!process.is_root_process() && process.owns_descriptor_namespace())
        {
            Some(ipc::SelectMembers::Venue)
        } else if process.is_root_process() {
            Some(ipc::SelectMembers::ZoneOnly)
        } else {
            None
        }
    }

    /// Whether the ring table is the sole owner of this caller's descriptor
    /// namespace (x86 CPL0 root and every forked native child). The ARM root
    /// process shares its host `FileTable` across both the host leader and
    /// ring-born siblings (`is_root_process() == true`), so host-backed
    /// descriptors stay owned by the host table while ring-created objects
    /// (pipes, eventfds, epolls, streams) remain in ring.
    fn owns_ring_descriptor_namespace(&self) -> bool {
        self.process.as_deref().is_some_and(|process| {
            (self.frame.crossing_set() == carrick_personality_linux::crossing::HostCrossingSet::X86
                || !process.is_root_process())
                && process.owns_descriptor_namespace()
        })
    }

    fn native_descriptor_namespace(&self) -> NativeDescriptorNamespace {
        let native = self.owns_ring_descriptor_namespace();
        let Some((venue, task)) = self.ipc.zip(self.task()) else {
            return if native {
                NativeDescriptorNamespace::Native(None)
            } else {
                NativeDescriptorNamespace::Legacy
            };
        };
        if let Some(table) = venue.tables.owned_table_of(task) {
            return NativeDescriptorNamespace::Native(Some(table));
        }
        if native {
            return NativeDescriptorNamespace::Native(venue.tables.table_of(task));
        }
        // A borrowed root table can also own ring-created objects. Keep
        // native tasks' missing-table authority above, while selecting the
        // same constructor and zone-description owner for the live root.
        let table = venue.tables.table_of(task);
        let ordinal = self.frame.canonical_ordinal();
        // close_range names a range, not a descriptor: its first argument
        // classifies nothing, and a borrowed table may mix host slots with
        // ring objects across the range (#2949 review P0-3). It keeps the
        // borrowed table's own route.
        if matches!(
            ordinal,
            carrick_personality_linux::crossing::nr::CLOSE_RANGE
        ) {
            return NativeDescriptorNamespace::Legacy;
        }
        let constructor = matches!(
            ordinal,
            carrick_personality_linux::crossing::nr::PIPE2
                | carrick_personality_linux::crossing::nr::SOCKETPAIR
                | carrick_personality_linux::crossing::nr::EVENTFD2
                | carrick_personality_linux::crossing::nr::EPOLL_CREATE1
                | carrick_personality_linux::crossing::nr::EPOLL_CTL
        );
        let zone_description = table.is_some_and(|raw| {
            venue
                .region
                .fd(NativeFdWait)
                .get(
                    carrick_el1_abi::ipc::fd::TableId::from_raw(raw),
                    carrick_el1_abi::ipc::fd::Fd(self.frame.argument(0).unwrap_or(0) as i32),
                )
                .map_or_else(
                    |error| {
                        error == carrick_fd_core::Error::BadFd
                            && carrick_personality_linux::dispatch::descriptor_ordinal(ordinal)
                    },
                    ipc::is_zone_releasable_backing,
                )
        });
        if constructor || zone_description {
            return NativeDescriptorNamespace::Native(table);
        }
        NativeDescriptorNamespace::Legacy
    }

    fn settle_delegated_release(
        frame: &mut G,
        open_table: &[DelegatedOpenFile],
        task: &CurrentTask,
        release: Option<super::file_table::ReleasedDescription>,
    ) -> Result<(), FamilyCompletion> {
        let Some(release) = release else {
            return Ok(());
        };
        task.linux.mark_pending_host_work();
        let binding = open_table
            .get(release.handle.checked_sub(1).unwrap_or(u32::MAX) as usize)
            .and_then(DelegatedOpenFile::host_object);
        if binding.is_some_and(|b| b.stdio_fd().is_some())
            && !binding
                .is_some_and(|b| frame.release_host_object(b, release.handle, release.incarnation))
        {
            return Err(FamilyCompletion::Complete(
                carrick_syscall_abi::LINUX_EIO.guest_retval(),
            ));
        }
        Ok(())
    }

    /// One owned `close` of `old` in the native descriptor table, shared by
    /// `close` and `close_range`: the table entry, the description's ring
    /// release, this table's record locks on the file, and the delegated
    /// host binding. `Ok(None)` when `old` is not open; `Ok(Some(owed))`
    /// says whether host-owned close effects remain to replay.
    fn close_owned_ipc<Z: carrick_el1_abi::EntryContext>(
        &mut self,
        venue: &ipc::IpcVenue<'_>,
        task: &CurrentTask,
        table: carrick_el1_abi::ipc::fd::TableId,
        file_table: u64,
        old: carrick_el1_abi::ipc::fd::Fd,
        zone: Option<(&carrick_sched_core::ZoneTables<Z>, SlotId)>,
    ) -> Result<Option<bool>, FamilyCompletion> {
        use carrick_el1_abi::ipc::fd::Error;
        let close_effects = match venue.region.fd(NativeFdWait).close_effects(table, old) {
            Ok(effects) => effects,
            Err(Error::BadFd) => return Ok(None),
            Err(err) => return Err(map_fd_error(err)),
        };
        #[cfg(test)]
        close_retire_hold::run(&venue.region, table, old);
        let retired = match close_native_in_ring(&venue.region, table, old) {
            Ok(retired) => retired,
            Err(Error::BadFd) => return Ok(None),
            Err(err) => return Err(map_fd_error(err)),
        };
        ipc::settle_native_release(&venue.region, retired.release, zone, task)
            .map_err(map_ipc_error)?;
        // The file this close retired, read in the same table
        // acquisition: its record locks of this table end
        // (fcntl(2)), whatever another thread did to the number.
        if let Some(file) = retired.file {
            ipc::release_record_locks(&venue.region, zone, task, table, file)
                .map_err(map_ipc_error)?;
        }
        let change =
            super::file_table::close_host_binding(self.fd_map, self.open_table, file_table, old.0);
        Self::settle_delegated_release(
            self.frame,
            self.open_table,
            task,
            change.and_then(|c| c.release),
        )?;
        Ok(Some(!close_effects.is_empty()))
    }

    /// Whether the ring serves `close_range` whole (#2904): `None` serves
    /// it; `Some(Forward)` leaves it unrouted (a counted ENOSYS for a ring
    /// caller), decided before anything changes, in two cases:
    /// - `CLOSE_RANGE_UNSHARE` while another thread shares the table: the
    ///   caller needs a successor table published for it alone, and the
    ///   ring has no per-thread descriptor table yet (unshare(CLONE_FILES)
    ///   is unrouted too, #2930). Alone, the private copy Linux makes would
    ///   be this same table, so the call is a plain range;
    /// - a closing range holding an open descriptor that owes host close
    ///   effects (record locks, an epoll registration, an inotify watch):
    ///   only a host replay runs them, and no venue replays a range
    ///   (#2949 review P0-4), so nothing closes.
    fn close_range_route(
        &self,
        venue: &ipc::IpcVenue<'_>,
        table: carrick_el1_abi::ipc::fd::TableId,
        first: u32,
        last: u32,
        flags: u32,
    ) -> Option<FamilyCompletion> {
        if flags & carrick_abi::LINUX_CLOSE_RANGE_UNSHARE != 0
            && self
                .process
                .as_deref()
                .is_none_or(|process| process.shares_descriptor_namespace())
        {
            return Some(FamilyCompletion::Forward);
        }
        if flags & carrick_abi::LINUX_CLOSE_RANGE_CLOEXEC != 0 {
            return None;
        }
        let fds = venue.region.fd(NativeFdWait);
        let mut cursor = first;
        loop {
            let fd = match fds.next_open(table, cursor, last) {
                Ok(Some(fd)) => fd,
                Ok(None) => return None,
                Err(err) => return Some(map_fd_error(err)),
            };
            match fds.close_effects(table, fd) {
                Ok(effects) if !effects.is_empty() => return Some(FamilyCompletion::Forward),
                Ok(_) | Err(carrick_el1_abi::ipc::fd::Error::BadFd) => {}
                Err(err) => return Some(map_fd_error(err)),
            }
            cursor = (fd.0 as u32).checked_add(1).filter(|next| *next <= last)?;
        }
    }

    /// `close_range(first, last, flags)` (#2904): EINVAL for an inverted
    /// range or an unknown flag, then each open descriptor of the range, in
    /// order, through the one owned `close` (or, under
    /// `CLOSE_RANGE_CLOEXEC`, the `F_SETFD` owner). The walk visits only open
    /// numbers, bounded by the table's storage, whatever `last` is. A number
    /// another thread closes meanwhile is skipped, as Linux's walk does.
    fn close_range_owned_ipc<Z: carrick_el1_abi::EntryContext>(
        &mut self,
        venue: &ipc::IpcVenue<'_>,
        task: &CurrentTask,
        table: carrick_el1_abi::ipc::fd::TableId,
        file_table: u64,
        zone: Option<(&carrick_sched_core::ZoneTables<Z>, SlotId)>,
    ) -> FamilyCompletion {
        let first = self.frame.argument(0).unwrap_or(0) as u32;
        let last = self.frame.argument(1).unwrap_or(0) as u32;
        let flags = self.frame.argument(2).unwrap_or(0) as u32;
        let known = carrick_abi::LINUX_CLOSE_RANGE_UNSHARE | carrick_abi::LINUX_CLOSE_RANGE_CLOEXEC;
        if first > last || flags & !known != 0 {
            return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EINVAL.guest_retval());
        }
        let cloexec = flags & carrick_abi::LINUX_CLOSE_RANGE_CLOEXEC != 0;
        if let Some(done) = self.close_range_route(venue, table, first, last, flags) {
            return done;
        }
        // `owed` is only a close effect a sharer of a description added
        // after the route's scan: the race a plain `close` answers with
        // its replay too.
        let mut owed = false;
        let mut cursor = first;
        loop {
            let fd = match venue.region.fd(NativeFdWait).next_open(table, cursor, last) {
                Ok(Some(fd)) => fd,
                Ok(None) => break,
                Err(err) => return map_fd_error(err),
            };
            if cloexec {
                if let FamilyCompletion::Complete(result) =
                    self.set_owned_cloexec(venue, table, file_table, fd, true)
                    && result < 0
                    && result != carrick_syscall_abi::LINUX_EBADF.guest_retval()
                {
                    return FamilyCompletion::Complete(result);
                }
            } else {
                match self.close_owned_ipc(venue, task, table, file_table, fd, zone) {
                    Ok(Some(effects)) => owed |= effects,
                    Ok(None) => {}
                    Err(done) => return done,
                }
            }
            let Some(next) = (fd.0 as u32).checked_add(1).filter(|next| *next <= last) else {
                break;
            };
            cursor = next;
        }
        if owed {
            FamilyCompletion::CommitOwed(0)
        } else {
            FamilyCompletion::Complete(0)
        }
    }

    fn duplicate_owned_ipc<Z: carrick_el1_abi::EntryContext>(
        &mut self,
        venue: &ipc::IpcVenue<'_>,
        task: &CurrentTask,
        table: carrick_el1_abi::ipc::fd::TableId,
        file_table: u64,
        request: NativeDupRequest,
        zone: Option<(&carrick_sched_core::ZoneTables<Z>, SlotId)>,
    ) -> Result<carrick_el1_abi::ipc::fd::Fd, FamilyCompletion> {
        use super::file_table::HostBindingDupError;
        use carrick_el1_abi::ipc::fd::Error;

        let authority = venue.region.fd(NativeFdWait);
        let (pin, _) = pin_native_in_ring(&venue.region, table, request.old, zone, task)?;
        let reservation =
            match run_with_table_growth(&venue.region, table, |auth| match request.target {
                NativeDupTarget::Lowest(min) => auth.reserve_min(table, min),
                NativeDupTarget::FcntlMin(min) => auth.reserve_dup_min(table, min),
                NativeDupTarget::Exact(fd) => auth.reserve_exact(table, fd),
            }) {
                Ok(reservation) => reservation,
                Err(error) => {
                    let release = unpin_native_in_ring(&venue.region, pin).map_err(map_fd_error)?;
                    ipc::settle_native_release(&venue.region, release, zone, task)
                        .map_err(map_ipc_error)?;
                    return Err(error);
                }
            };
        let new_fd = reservation.fd();
        let mut reservation = Some(reservation);
        let projected = super::file_table::with_host_binding_dup(
            self.fd_map,
            self.open_table,
            file_table,
            request.old.0,
            new_fd.0,
            request.cloexec,
            || {
                let claim = reservation.take().ok_or(Error::InvalidArgument)?;
                #[cfg(test)]
                close_retire_hold::run(&venue.region, table, new_fd);
                match authority.commit_reservation_filtered(
                    claim,
                    &pin,
                    request.cloexec,
                    |description| ipc::can_release_backing_in_ring(&venue.region, description),
                ) {
                    Ok(release) => Ok(release),
                    Err(refused) => {
                        let error = refused.error();
                        reservation = Some(refused.into_reservation());
                        Err(error)
                    }
                }
            },
        );

        let projected = match projected {
            Ok(projected) => Ok(projected),
            Err(HostBindingDupError::Full) => Err(map_fd_error(Error::TooManyFiles)),
            Err(HostBindingDupError::Invalid) => Err(map_fd_error(Error::BadBacking)),
            Err(HostBindingDupError::Mutation(error)) => Err(map_fd_error(error)),
        };
        if let Some(claim) = reservation {
            authority
                .cancel_reservation(claim)
                .map_err(|refused| map_fd_error(refused.error()))?;
        }
        let pin_release = unpin_native_in_ring(&venue.region, pin).map_err(map_fd_error)?;
        ipc::settle_native_release(&venue.region, pin_release, zone, task)
            .map_err(map_ipc_error)?;

        let (retired, delegated_release) = projected?;
        ipc::settle_native_release(&venue.region, retired.release, zone, task)
            .map_err(map_ipc_error)?;
        // dup2(2)/dup3(2) over an open descriptor close it first: the file
        // the commit displaced, read in its own table acquisition, loses
        // this table's record locks (fcntl(2)).
        if let Some(file) = retired.file {
            ipc::release_record_locks(&venue.region, zone, task, table, file)
                .map_err(map_ipc_error)?;
        }
        Self::settle_delegated_release(self.frame, self.open_table, task, delegated_release)?;
        Ok(new_fd)
    }

    /// Metadata snapshots retain the exact description until object work is
    /// complete, then release all locks and the pin before owner copyout.
    #[inline(never)]
    fn serve_pipe_metadata(&mut self) -> FamilyCompletion {
        use crate::ipc;
        use carrick_abi::{
            CARRICK_PRIVATE_X86_FSTAT, CARRICK_PRIVATE_X86_NEWFSTATAT, LINUX_AT_EMPTY_PATH,
            LINUX_AT_FDCWD, LINUX_AT_NO_AUTOMOUNT, LINUX_AT_SYMLINK_NOFOLLOW, LINUX_EBUSY,
            LINUX_EFAULT, LINUX_EINVAL, LINUX_ENOTTY, LINUX_EPERM, LINUX_ESPIPE,
            LINUX_F_SETPIPE_SZ, LINUX_FIOCLEX, LINUX_FIONBIO, LINUX_FIONCLEX, LINUX_FIONREAD,
            LinuxPipeIdentity, LinuxStat, LinuxX8664Stat,
        };
        use carrick_el1_abi::ipc::{
            IpcBacking,
            fd::{Fd, TableId},
        };
        use carrick_personality_linux::crossing::nr;
        use zerocopy::IntoBytes;
        let Some(venue) = self.ipc else {
            return FamilyCompletion::Forward;
        };
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return FamilyCompletion::Forward;
        };
        let NativeDescriptorNamespace::Native(Some(raw)) = self.native_descriptor_namespace()
        else {
            return FamilyCompletion::Forward;
        };
        let table = TableId::from_raw(raw);
        let fd = Fd(self.frame.argument(0).unwrap_or(0) as i32);
        let authority = venue.region.fd(NativeFdWait);
        let zone = self
            .record_source()
            .map(|source| (source.zone, source.slot));
        let ordinal = self.frame.canonical_ordinal();
        let arg = self.frame.argument(1).unwrap_or(0);
        let value = self.frame.argument(2).unwrap_or(0);
        let at = ordinal == nr::NEWFSTATAT || ordinal.raw() == CARRICK_PRIVATE_X86_NEWFSTATAT;
        let flags = self.frame.argument(3).unwrap_or(0);
        // Linux 6.11+ accepts NULL as empty only with AT_EMPTY_PATH.
        let empty_null_path = at && arg == 0 && flags & LINUX_AT_EMPTY_PATH != 0;
        // AT_EMPTY_PATH permits an empty pathname; it does not require one.
        // Cwd queries belong to the path owner even when the path is empty.
        if at && fd.0 == LINUX_AT_FDCWD as i32 {
            return FamilyCompletion::Forward;
        }
        // Linux serves FIOCLEX and FIONCLEX for every open file before the
        // object's own ioctl: they set the descriptor's close-on-exec flag,
        // which the ring's table owns. An O_PATH descriptor admits no ioctl.
        if ordinal == nr::IOCTL && matches!(arg, LINUX_FIOCLEX | LINUX_FIONCLEX) {
            return match authority.getfl(table, fd) {
                Ok((carrick_el1_abi::ipc::fd::AccessMode::Path, _)) => {
                    FamilyCompletion::Complete(carrick_abi::LINUX_EBADF.guest_retval())
                }
                Ok(_) => {
                    let file_table = task.linux.file_table.load(Ordering::Acquire).max(1);
                    self.set_owned_cloexec(venue, table, file_table, fd, arg == LINUX_FIOCLEX)
                }
                Err(error) => map_fd_error(error),
            };
        }
        // Import scalar input before admitting an owned metadata operation.
        // A refused page uses the existing exact-MM copy wait and redispatch;
        // no description, object guard or output has been retained yet.
        let input = if ordinal == nr::IOCTL && arg == LINUX_FIONBIO {
            Some((value, 4))
        } else if at && !empty_null_path {
            Some((arg, 1))
        } else {
            None
        };
        let mut imported = [0u8; 4];
        if let Some((address, len)) = input {
            if !at {
                match authority.get(table, fd) {
                    Ok(description)
                        if matches!(
                            IpcBacking::decode(description.backing),
                            Some(IpcBacking::Pipe { .. } | IpcBacking::Stream { .. })
                        ) => {}
                    Ok(_) => return FamilyCompletion::Forward,
                    Err(error) => return map_fd_error(error),
                }
            }
            let mut copy = file::ValidatedCopy {
                task,
                validator: &file::HardwareValidator,
            };
            match carrick_core::user_copy::UserCopy::copy_in(
                &mut copy,
                &mut imported[..len],
                carrick_guest_arch::UserVa::new(address),
            ) {
                lifecycle::CopyOutcome::Done => {}
                lifecycle::CopyOutcome::Fault => {
                    return FamilyCompletion::Complete(LINUX_EFAULT.guest_retval());
                }
                lifecycle::CopyOutcome::NotYet(request) => {
                    let Some(process) = self.process.as_deref_mut() else {
                        return FamilyCompletion::Forward;
                    };
                    let outcome = process.wait_guest_copy(request);
                    return lifecycle::lifecycle_effect(&outcome);
                }
            }
        }
        // Classify the pathname before validating dirfd: absolute paths ignore
        // it, and all nonempty paths must go through the existing path owner.
        if at && imported[0] != 0 {
            return FamilyCompletion::Forward;
        }
        if at
            && flags & !(LINUX_AT_EMPTY_PATH | LINUX_AT_SYMLINK_NOFOLLOW | LINUX_AT_NO_AUTOMOUNT)
                != 0
        {
            return FamilyCompletion::Complete(LINUX_EINVAL.guest_retval());
        }
        let (pin, description) = match pin_native_in_ring(&venue.region, table, fd, zone, task) {
            Ok(value) => value,
            Err(completion) => return completion,
        };
        let mut output = None;
        let result = (|| {
            // A pipe end, or a stream pair's end (`stream`: its own end).
            let (object, stream) = match IpcBacking::decode(description.backing) {
                Some(IpcBacking::Pipe { object, .. }) => (object, None),
                Some(IpcBacking::Stream { object, end }) => (object, Some(end)),
                _ => return FamilyCompletion::Forward,
            };
            if ordinal == nr::LSEEK {
                return FamilyCompletion::Complete(LINUX_ESPIPE.guest_retval());
            }
            // fcntl(2): F_GETPIPE_SZ and F_SETPIPE_SZ name a pipe.
            if ordinal == nr::FCNTL && stream.is_some() {
                return FamilyCompletion::Complete(carrick_syscall_abi::LINUX_EBADF.guest_retval());
            }
            if ordinal == nr::FCNTL {
                if arg == LINUX_F_SETPIPE_SZ {
                    let requested = value as u32 as i32;
                    if requested < 0 {
                        return FamilyCompletion::Complete(LINUX_EINVAL.guest_retval());
                    }
                    return match venue.region.resize_pipe(
                        object,
                        requested as usize,
                        1024 * 1024,
                        &NativeFdWait,
                        |wake| ipc::notify_native_wake(wake, zone, task),
                    ) {
                        Ok(capacity) => FamilyCompletion::Complete(capacity as i64),
                        Err(carrick_el1_abi::ipc::IpcError::Object(error)) => {
                            FamilyCompletion::Complete(
                                match error {
                                    carrick_el1_abi::ipc::pipe::Error::Busy => LINUX_EBUSY,
                                    carrick_el1_abi::ipc::pipe::Error::Permission => LINUX_EPERM,
                                    _ => LINUX_EINVAL,
                                }
                                .guest_retval(),
                            )
                        }
                        Err(error) => map_ipc_error(error),
                    };
                }
                let mut guard = match venue.region.lock(object, &NativeFdWait) {
                    Ok(g) => g,
                    Err(e) => return map_ipc_error(e),
                };
                return match guard.pipe() {
                    Ok(pipe) => FamilyCompletion::Complete(pipe.capacity() as i64),
                    Err(e) => map_ipc_error(e),
                };
            }
            if ordinal == nr::FSTAT
                || ordinal.raw() == CARRICK_PRIVATE_X86_FSTAT
                || ordinal == nr::NEWFSTATAT
                || ordinal.raw() == CARRICK_PRIVATE_X86_NEWFSTATAT
            {
                if at && flags & LINUX_AT_EMPTY_PATH == 0 {
                    return FamilyCompletion::Forward;
                }
                // Authenticate the live object under the same lock as pipe I/O.
                let guard = match venue.region.lock(object, &NativeFdWait) {
                    Ok(g) => g,
                    Err(e) => return map_ipc_error(e),
                };
                let (index, generation) = (guard.handle().index(), guard.handle().generation());
                let fields = match stream {
                    None => LinuxPipeIdentity::new(index, generation).stat_fields(),
                    Some(end) => carrick_abi::LinuxSocketIdentity::new(
                        index,
                        generation,
                        end == carrick_el1_abi::ipc::StreamEnd::Second,
                    )
                    .stat_fields(),
                };
                drop(guard);
                // x86 legacy and newfstatat both use its native stat layout.
                let bytes = if ordinal.raw() == CARRICK_PRIVATE_X86_FSTAT
                    || ordinal.raw() == CARRICK_PRIVATE_X86_NEWFSTATAT
                {
                    LinuxX8664Stat::from_fields(&fields).as_bytes().to_vec()
                } else {
                    LinuxStat::from_fields(&fields).as_bytes().to_vec()
                };
                output = Some((if at { value } else { arg }, bytes));
                return FamilyCompletion::Complete(0);
            }
            if ordinal == nr::IOCTL {
                match arg {
                    LINUX_FIONREAD => {
                        let count = {
                            let mut guard = match venue.region.lock(object, &NativeFdWait) {
                                Ok(g) => g,
                                Err(e) => return map_ipc_error(e),
                            };
                            // A stream end's receive queue is its peer's lane.
                            let lane = match stream {
                                None => guard.pipe(),
                                Some(end) => guard.stream_lane(end.peer()),
                            };
                            match lane {
                                Ok(pipe) => pipe.unread_bytes() as i32,
                                Err(e) => return map_ipc_error(e),
                            }
                        };
                        output = Some((value, count.to_ne_bytes().to_vec()));
                    }
                    LINUX_FIONBIO => {
                        let mut flags = description.flags;
                        flags.nonblock = i32::from_ne_bytes(imported) != 0;
                        if let Err(e) = authority.set_pinned_flags(&pin, flags) {
                            return map_fd_error(e);
                        }
                    }
                    _ => return FamilyCompletion::Complete(LINUX_ENOTTY.guest_retval()),
                }
                return FamilyCompletion::Complete(0);
            }
            FamilyCompletion::Forward
        })();
        match unpin_native_in_ring(&venue.region, pin) {
            Ok(release) => {
                if let Err(e) = ipc::settle_native_release(&venue.region, release, zone, task) {
                    return map_ipc_error(e);
                }
            }
            Err(e) => return map_fd_error(e),
        }
        if let Some((address, bytes)) = output {
            return complete_poll_copyout(
                self.process.as_deref_mut(),
                task,
                carrick_guest_arch::UserVa::new(address),
                &bytes,
                SyscallResult::new(0),
                (
                    self.counters,
                    self.frame.canonical_ordinal(),
                    core::array::from_fn(|i| self.frame.argument(i).unwrap_or(0)),
                    self.frame.arm_frame_ref().map_or(0, |frame| frame.elr),
                ),
            );
        }
        result
    }

    /// The close-on-exec flag of a ring-owned descriptor, for `F_SETFD` and
    /// `FIOCLEX`/`FIONCLEX`: it belongs to the ring's descriptor table,
    /// whatever object the description names (a pipe, or a host file the
    /// carrier opened for a staged `openat`).
    fn set_owned_cloexec(
        &self,
        venue: &ipc::IpcVenue<'_>,
        table: carrick_el1_abi::ipc::fd::TableId,
        file_table: u64,
        fd: carrick_el1_abi::ipc::fd::Fd,
        cloexec: bool,
    ) -> FamilyCompletion {
        if let Err(err) = venue.region.fd(NativeFdWait).setfd(table, fd, cloexec) {
            return map_fd_error(err);
        }
        if let Some((_, index)) = fd_map_lookup(self.fd_map, file_table, fd.0) {
            if cloexec {
                self.fd_map[index]
                    .fd_flags
                    .fetch_or(super::file_table::GUEST_FD_CLOEXEC, Ordering::Release);
            } else {
                self.fd_map[index]
                    .fd_flags
                    .fetch_and(!super::file_table::GUEST_FD_CLOEXEC, Ordering::Release);
            }
        }
        FamilyCompletion::Complete(0)
    }

    /// One two-descriptor ring constructor: `pipe2` (a pipe's reader and
    /// writer) and `socketpair` (a stream pair's two ends). Both reserve
    /// the pair of slots, create the object, bind its wait lanes, create
    /// the two pinned descriptions and publish them only with the
    /// `int[2]` copyout.
    fn serve_pair_constructor(
        &mut self,
        table: carrick_el1_abi::ipc::fd::TableId,
        pair: IpcPair,
    ) -> FamilyCompletion {
        let Some(venue) = self.ipc else {
            return FamilyCompletion::Forward;
        };
        let create_zone = self
            .zone
            .as_ref()
            .zip(self.frame.slot())
            .map(|(z, slot)| (z.tables, slot));
        let Some(process) = self.process.as_deref_mut() else {
            return FamilyCompletion::Forward;
        };
        serve_ring_pair_constructor(venue.region, table, pair, create_zone, process)
    }

    /// The socket calls of a ring stream pair's end (#2361), answered in
    /// ring as Linux answers them for a connected, unnamed `AF_UNIX`
    /// stream socket. A connected pair cannot bind a path the ring could
    /// resolve, listen, accept or connect again; the ring carries no
    /// ancillary data (`SCM_RIGHTS`, `SCM_CREDENTIALS`), so `sendmsg` and
    /// `recvmsg` are refused with EOPNOTSUPP rather than forwarded.
    fn serve_stream_socket(&mut self) -> FamilyCompletion {
        use carrick_el1_abi::ipc::fd::TableId;
        let Some(venue) = self.ipc else {
            return FamilyCompletion::Forward;
        };
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return FamilyCompletion::Forward;
        };
        let NativeDescriptorNamespace::Native(Some(raw)) = self.native_descriptor_namespace()
        else {
            return FamilyCompletion::Forward;
        };
        let zone = self
            .record_source()
            .map(|source| (source.zone, source.slot));
        let call = RingStreamSocketArgs {
            counters: self.counters,
            canonical_ordinal: self.frame.canonical_ordinal(),
            args: core::array::from_fn(|i| self.frame.argument(i).unwrap_or(0)),
            pc: self.frame.arm_frame_ref().map_or(0, |frame| frame.elr),
        };
        serve_ring_stream_socket(
            &venue.region,
            task,
            TableId::from_raw(raw),
            call,
            zone,
            self.process.as_deref_mut(),
        )
    }

    #[inline(never)]
    fn serve_owned_ipc_descriptor(&mut self) -> FamilyCompletion {
        use carrick_el1_abi::ipc::fd::{AccessMode, Fd, TableId};
        let Some(venue) = self.ipc else {
            return FamilyCompletion::Forward;
        };
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return FamilyCompletion::Forward;
        };
        let NativeDescriptorNamespace::Native(Some(raw)) = self.native_descriptor_namespace()
        else {
            return FamilyCompletion::Forward;
        };
        let table = TableId::from_raw(raw);
        let file_table = task.linux.file_table.load(Ordering::Acquire).max(1);
        let ordinal = self.frame.canonical_ordinal().raw();
        let old = Fd(self.frame.argument(0).unwrap_or(0) as i32);
        let create_zone = self
            .zone
            .as_ref()
            .zip(self.frame.slot())
            .map(|(z, slot)| (z.tables, slot));
        let zone = self
            .record_source()
            .map(|source| (source.zone, source.slot));

        if ipc::LockCall::decode(ordinal, self.frame.argument(1).unwrap_or(u64::MAX)).is_some() {
            return self.ipc_file_lock(table);
        }
        let owner =
            carrick_personality_linux::dispatch::owner_ordinal(self.frame.canonical_ordinal());
        if matches!(
            owner,
            carrick_personality_linux::crossing::nr::IOCTL
                | carrick_personality_linux::crossing::nr::LSEEK
                | carrick_personality_linux::crossing::nr::NEWFSTATAT
                | carrick_personality_linux::crossing::nr::FSTAT
        ) || (owner == carrick_personality_linux::crossing::nr::FCNTL
            && matches!(
                self.frame.argument(1),
                Some(carrick_abi::LINUX_F_GETPIPE_SZ | carrick_abi::LINUX_F_SETPIPE_SZ)
            ))
        {
            return self.serve_pipe_metadata();
        }
        if carrick_personality_linux::dispatch::stream_socket_ordinal(owner) {
            return self.serve_stream_socket();
        }
        match ordinal {
            nr if nr == carrick_personality_linux::crossing::nr::PIPE2.raw() => {
                let flags = self.frame.argument(1).unwrap_or(0) as u32 as u64;
                if flags & !(carrick_syscall_abi::LINUX_O_CLOEXEC | carrick_abi::LINUX_O_NONBLOCK)
                    != 0
                {
                    return FamilyCompletion::Complete(
                        carrick_syscall_abi::LINUX_EINVAL.guest_retval(),
                    );
                }
                self.serve_pair_constructor(
                    table,
                    IpcPair {
                        kind: IpcPairKind::Pipe,
                        nonblock: flags & carrick_abi::LINUX_O_NONBLOCK != 0,
                        cloexec: flags & carrick_syscall_abi::LINUX_O_CLOEXEC != 0,
                        output: self.frame.argument(0).unwrap_or(0),
                    },
                )
            }
            nr if nr == carrick_personality_linux::crossing::nr::SOCKETPAIR.raw() => {
                use carrick_abi::{
                    LINUX_AF_UNIX, LINUX_SOCK_CLOEXEC, LINUX_SOCK_NONBLOCK, LINUX_SOCK_STREAM,
                };
                let domain = self.frame.argument(0).unwrap_or(0) as u32 as i32;
                let kind = self.frame.argument(1).unwrap_or(0) as u32 as i32;
                let protocol = self.frame.argument(2).unwrap_or(0) as u32 as i32;
                // socket(2): the type's flag bits are SOCK_NONBLOCK and
                // SOCK_CLOEXEC; anything else beside the type is EINVAL.
                if kind & !(0xf | LINUX_SOCK_NONBLOCK | LINUX_SOCK_CLOEXEC) != 0 {
                    return FamilyCompletion::Complete(
                        carrick_syscall_abi::LINUX_EINVAL.guest_retval(),
                    );
                }
                // The ring owns an AF_UNIX stream pair (#2361). Other
                // domains and types keep their host crossing.
                if domain != LINUX_AF_UNIX || kind & 0xf != LINUX_SOCK_STREAM {
                    return FamilyCompletion::Forward;
                }
                // unix(7): the protocol is 0 (or PF_UNIX).
                if protocol != 0 && protocol != LINUX_AF_UNIX {
                    return FamilyCompletion::Complete(
                        carrick_abi::LINUX_EPROTONOSUPPORT.guest_retval(),
                    );
                }
                self.serve_pair_constructor(
                    table,
                    IpcPair {
                        kind: IpcPairKind::Stream,
                        nonblock: kind & LINUX_SOCK_NONBLOCK != 0,
                        cloexec: kind & LINUX_SOCK_CLOEXEC != 0,
                        output: self.frame.argument(3).unwrap_or(0),
                    },
                )
            }
            nr if nr == carrick_personality_linux::crossing::nr::EPOLL_CREATE1.raw()
                || nr == carrick_personality_linux::crossing::nr::EVENTFD2.raw() =>
            {
                let eventfd = nr == carrick_personality_linux::crossing::nr::EVENTFD2.raw();
                let flags = self.frame.argument(usize::from(eventfd)).unwrap_or(0) as u32 as u64;
                serve_ring_object_create(
                    &venue.region,
                    table,
                    eventfd,
                    self.frame.argument(0).unwrap_or(0) as u32,
                    flags,
                    create_zone,
                )
            }
            nr if nr == carrick_personality_linux::crossing::nr::EPOLL_CTL.raw() => {
                // A root that owns its descriptor namespace holds its host
                // sockets in this table as its children do (#1906).
                let native_service = self.owns_ring_descriptor_namespace();
                serve_ring_epoll_ctl(
                    &venue.region,
                    task,
                    table,
                    RingEpollCtlArgs {
                        old,
                        op: self.frame.argument(1).unwrap_or(0) as u32 as u64,
                        member_fd: Fd(self.frame.argument(2).unwrap_or(0) as i32),
                        event_address: self.frame.argument(3).unwrap_or(0),
                        arm_scheduler: self.frame.arm_scheduler(),
                        native_service,
                    },
                    zone,
                )
            }
            nr if nr == carrick_personality_linux::crossing::nr::DUP.raw() => {
                let new_fd = match self.duplicate_owned_ipc(
                    venue,
                    task,
                    table,
                    file_table,
                    NativeDupRequest {
                        old,
                        target: NativeDupTarget::Lowest(Fd(0)),
                        cloexec: false,
                    },
                    zone,
                ) {
                    Ok(fd) => fd,
                    Err(done) => return done,
                };
                FamilyCompletion::Complete(i64::from(new_fd.0))
            }
            nr if nr == carrick_personality_linux::crossing::nr::DUP3.raw() => {
                let new = Fd(self.frame.argument(1).unwrap_or(0) as i32);
                let flags = self.frame.argument(2).unwrap_or(0);
                if flags & !carrick_syscall_abi::LINUX_O_CLOEXEC != 0 || old == new {
                    return FamilyCompletion::Complete(
                        carrick_syscall_abi::LINUX_EINVAL.guest_retval(),
                    );
                }
                let cloexec = flags != 0;
                let new_fd = match self.duplicate_owned_ipc(
                    venue,
                    task,
                    table,
                    file_table,
                    NativeDupRequest {
                        old,
                        target: NativeDupTarget::Exact(new),
                        cloexec,
                    },
                    zone,
                ) {
                    Ok(fd) => fd,
                    Err(done) => return done,
                };
                FamilyCompletion::Complete(i64::from(new_fd.0))
            }
            nr if nr == carrick_syscall_abi::CARRICK_PRIVATE_X86_DUP2 => {
                let new = Fd(self.frame.argument(1).unwrap_or(0) as i32);
                if old == new {
                    return match venue.region.fd(NativeFdWait).get(table, old) {
                        Ok(_) => FamilyCompletion::Complete(i64::from(new.0)),
                        Err(error) => map_fd_error(error),
                    };
                }
                match self.duplicate_owned_ipc(
                    venue,
                    task,
                    table,
                    file_table,
                    NativeDupRequest {
                        old,
                        target: NativeDupTarget::Exact(new),
                        cloexec: false,
                    },
                    zone,
                ) {
                    Ok(fd) => FamilyCompletion::Complete(i64::from(fd.0)),
                    Err(done) => done,
                }
            }
            nr if nr == carrick_personality_linux::crossing::nr::CLOSE.raw() => {
                match self.close_owned_ipc(venue, task, table, file_table, old, zone) {
                    Ok(Some(false)) => FamilyCompletion::Complete(0),
                    // The numeric fd is already gone from the one shared
                    // authority. Replay only the host-owned close effects:
                    // the host FileTable observes the shared BadFd as an
                    // idempotent projection and runs its canonical record-lock,
                    // epoll and inotify teardown exactly once.
                    Ok(Some(true)) => FamilyCompletion::CommitOwed(0),
                    Ok(None) => map_fd_error(carrick_el1_abi::ipc::fd::Error::BadFd),
                    Err(done) => done,
                }
            }
            nr if nr == carrick_personality_linux::crossing::nr::CLOSE_RANGE.raw() => {
                self.close_range_owned_ipc(venue, task, table, file_table, zone)
            }
            nr if nr == carrick_personality_linux::crossing::nr::FCNTL.raw() => {
                let cmd = self.frame.argument(1).unwrap_or(u64::MAX);
                let arg = self.frame.argument(2).unwrap_or(0);
                match cmd {
                    carrick_abi::LINUX_F_DUPFD | carrick_abi::LINUX_F_DUPFD_CLOEXEC => {
                        let cloexec = cmd == carrick_abi::LINUX_F_DUPFD_CLOEXEC;
                        let Ok(min) = i32::try_from(arg) else {
                            return FamilyCompletion::Complete(
                                carrick_syscall_abi::LINUX_EINVAL.guest_retval(),
                            );
                        };
                        let min = Fd(min);
                        let new_fd = match self.duplicate_owned_ipc(
                            venue,
                            task,
                            table,
                            file_table,
                            NativeDupRequest {
                                old,
                                target: NativeDupTarget::FcntlMin(min),
                                cloexec,
                            },
                            zone,
                        ) {
                            Ok(fd) => fd,
                            Err(done) => return done,
                        };
                        FamilyCompletion::Complete(i64::from(new_fd.0))
                    }
                    carrick_abi::LINUX_F_GETFD => {
                        match venue.region.fd(NativeFdWait).getfd(table, old) {
                            Ok(cloexec) => FamilyCompletion::Complete(
                                i64::from(cloexec) * (carrick_abi::LINUX_FD_CLOEXEC as i64),
                            ),
                            Err(err) => map_fd_error(err),
                        }
                    }
                    carrick_abi::LINUX_F_SETFD => self.set_owned_cloexec(
                        venue,
                        table,
                        file_table,
                        old,
                        arg & carrick_abi::LINUX_FD_CLOEXEC != 0,
                    ),
                    carrick_abi::LINUX_F_GETFL => {
                        match venue.region.fd(NativeFdWait).getfl(table, old) {
                            Ok((access, flags)) => {
                                let acc = match access {
                                    AccessMode::ReadOnly => carrick_abi::LINUX_O_RDONLY,
                                    AccessMode::WriteOnly => carrick_abi::LINUX_O_WRONLY,
                                    AccessMode::ReadWrite => carrick_abi::LINUX_O_RDWR,
                                    AccessMode::Path => carrick_abi::LINUX_O_PATH,
                                };
                                let out = acc
                                    | (u64::from(flags.append) * carrick_abi::LINUX_O_APPEND)
                                    | (u64::from(flags.nonblock) * carrick_abi::LINUX_O_NONBLOCK)
                                    | (u64::from(flags.asynchronous) * carrick_abi::LINUX_O_ASYNC)
                                    | flags.immutable;
                                FamilyCompletion::Complete(out as i64)
                            }
                            Err(err) => map_fd_error(err),
                        }
                    }
                    carrick_abi::LINUX_F_SETFL => {
                        let (_, mut flags) = match venue.region.fd(NativeFdWait).getfl(table, old) {
                            Ok(pair) => pair,
                            Err(err) => return map_fd_error(err),
                        };
                        flags.append = arg & carrick_abi::LINUX_O_APPEND != 0;
                        flags.nonblock = arg & carrick_abi::LINUX_O_NONBLOCK != 0;
                        flags.asynchronous = arg & carrick_abi::LINUX_O_ASYNC != 0;
                        if let Err(err) = venue.region.fd(NativeFdWait).setfl(table, old, flags) {
                            return map_fd_error(err);
                        }
                        if let Some((handle, index)) = fd_map_lookup(self.fd_map, file_table, old.0)
                            && handle > 0
                            && handle & carrick_el1_abi::FD_HANDLE_INOTIFY_TAG == 0
                            && self.fd_map[index].fd_flags.load(Ordering::Acquire)
                                & FdMapSlot::HOST_VIEW
                                == 0
                            && let Some(open) = self.open_table.get((handle - 1) as usize)
                        {
                            if flags.append {
                                open.flags.fetch_or(
                                    carrick_el1_abi::DELEGATED_FLAG_APPEND,
                                    Ordering::Release,
                                );
                            } else {
                                open.flags.fetch_and(
                                    !carrick_el1_abi::DELEGATED_FLAG_APPEND,
                                    Ordering::Release,
                                );
                            }
                        }
                        FamilyCompletion::Complete(0)
                    }
                    _ => FamilyCompletion::Forward,
                }
            }
            _ => FamilyCompletion::Forward,
        }
    }

    /// No syscall effect has occurred: retain an input refusal through the
    /// same exact-MM preparation used by lifecycle and futex argument reads.
    fn copy_argument(&mut self, dst: &mut [u8], address: u64) -> Result<(), FamilyCompletion>
    where
        F: Fn(u32) -> *mut u8,
    {
        use carrick_core::user_copy::{CopyOutcome, UserCopy};
        match UserCopy::copy_in(self, dst, carrick_guest_arch::UserVa::new(address)) {
            CopyOutcome::Done => Ok(()),
            CopyOutcome::Fault => Err(FamilyCompletion::Complete(
                carrick_syscall_abi::LINUX_EFAULT.guest_retval(),
            )),
            CopyOutcome::NotYet(request) => {
                let outcome = lifecycle::LifecycleNative::wait_guest_copy(self, request);
                Err(carrick_personality_linux::lifecycle::lifecycle_effect(
                    &outcome,
                ))
            }
        }
    }

    /// Name why an `epoll_pwait` or `epoll_pwait2` left the ring before the
    /// IPC owner ran (read and write have their own host-backed routing, not
    /// counted).
    fn note_epoll_leave(&self, ordinal: u64, why: carrick_el1_abi::IpcLeave) {
        if matches!(
            ordinal as usize,
            ipc::SYS_EPOLL_PWAIT | ipc::SYS_EPOLL_PWAIT2
        ) {
            self.counters.ipc_leaves[why as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    // IPC families publish their own frame result; unlike poll, their
    // completion lowering does not install a LifecycleOutcome's return word.
    #[inline(always)]
    fn ipc_input_wait(
        &mut self,
        request: carrick_core::user_copy::GuestCopyRequest,
    ) -> FamilyCompletion {
        let outcome = lifecycle::LifecycleNative::wait_guest_copy(self, request);
        if let lifecycle::LifecycleOutcome::Returned { result, .. } = &outcome {
            self.frame
                .set_result(carrick_guest_arch::NativeReturnWord(result.raw() as u64));
        }
        carrick_personality_linux::lifecycle::lifecycle_effect(&outcome)
    }

    fn ipc_transfer(&mut self) -> FamilyCompletion
    where
        F: Fn(u32) -> *mut u8,
    {
        let ordinal = self.frame.canonical_ordinal().raw();
        let Some(venue) = self.ipc else {
            self.note_epoll_leave(ordinal, carrick_el1_abi::IpcLeave::EpollNoVenue);
            return FamilyCompletion::Forward;
        };
        if !self.frame.arm_scheduler() && self.record_source().is_some() {
            return self.ipc_transfer_native();
        }
        let native_signals = self.process.is_some();
        let counters = self.counters;
        let Some((mut sched, frame, task)) = ipc_execution(
            &mut *self.frame,
            &mut self.zone,
            self.current_tasks,
            counters,
            &mut self.handoff,
        ) else {
            // No execution binding for this entry: an explicit, counted
            // refusal rather than a transfer without a park boundary.
            self.note_epoll_leave(ordinal, carrick_el1_abi::IpcLeave::EpollNoExecution);
            self.frame.record_isa_unsupported_forward();
            return FamilyCompletion::Forward;
        };
        {
            let orig_x0 = frame.x[0];
            let mut user = file::OwnerCopy {
                inner: file::DiagnosedCopy {
                    inner: file::ValidatedCopy {
                        task,
                        validator: &file::HardwareValidator,
                    },
                    diagnostic: file::CopyDiagnostic {
                        counters,
                        ordinal: carrick_syscall_abi::CanonicalNr::new(frame.x[8]),
                        arguments: core::array::from_fn(|i| frame.x[i]),
                        pc: frame.elr,
                        presented: self.process.as_deref().map(|owner| owner.binding()),
                        expected: Some(crate::common_entry::execution_binding(task)),
                    },
                },
                owner: self.process.as_deref_mut(),
                wait: None,
                input_wait: None,
            };
            let (disposition, sigpipe_owed) = ipc::serve_ipc_with_signals(
                &mut sched,
                frame,
                venue,
                &mut user,
                native_signals,
                &mut || false,
            );
            // Admission (eventfd value / iovec headers) has no effects when
            // it leaves for an input fault. Keep the refusal in the same
            // native owner instead of sending an in-zone object to the host.
            if disposition == ipc::IpcServed::Forward
                && let Some(request) = user.input_wait.take()
            {
                frame.x[0] = orig_x0;
                return self.ipc_input_wait(request);
            }
            let result = frame.x[0] as i64;
            if sigpipe_owed {
                raise_native_sigpipe(self.process.as_deref_mut());
            }
            carrick_personality_linux::dispatch::transfer_effect(
                &task.linux,
                orig_x0,
                result,
                disposition,
            )
        }
    }

    /// fcntl(2) record and OFD locks and flock(2) on a native table's file
    /// ([`ipc::serve_file_lock`]), on whichever execution venue runs the
    /// caller. A wait parks as an owned operation on the lock object.
    #[inline(never)]
    fn ipc_file_lock(&mut self, table: carrick_el1_abi::ipc::fd::TableId) -> FamilyCompletion {
        let Some(venue) = self.ipc else {
            return FamilyCompletion::Forward;
        };
        let counters = self.counters;
        let orig_x0 = self.frame.argument(0).unwrap_or(0);
        let arguments: [u64; 6] = core::array::from_fn(|i| self.frame.argument(i).unwrap_or(0));
        let ordinal = self.frame.canonical_ordinal();
        let pc = self.frame.arm_frame_ref().map_or(0, |frame| frame.elr);
        let presented = self.process.as_deref().map(|owner| owner.binding());
        let mut output = None;
        let (task, disposition, input_wait) = if self.frame.arm_scheduler() {
            let current_tasks = self.current_tasks;
            let Some(frame) = self.frame.arm_frame() else {
                return FamilyCompletion::Forward;
            };
            let slot = frame.slot as usize;
            let (Some(zone), Some(task), Some(zslot)) = (
                self.zone.as_mut(),
                current_tasks.get(slot),
                SlotId::from_index(slot),
            ) else {
                return FamilyCompletion::Forward;
            };
            let mut sched = native_scheduler(zone, task, counters, zslot, &mut self.handoff);
            let mut user = file::OwnerCopy {
                inner: file::DiagnosedCopy {
                    inner: file::ValidatedCopy {
                        task,
                        validator: &file::HardwareValidator,
                    },
                    diagnostic: file::CopyDiagnostic {
                        counters,
                        ordinal,
                        arguments,
                        pc,
                        presented,
                        expected: Some(crate::common_entry::execution_binding(task)),
                    },
                },
                owner: self.process.as_deref_mut(),
                wait: None,
                input_wait: None,
            };
            let disposition =
                ipc::serve_file_lock(&mut sched, frame, venue, &mut user, table, &mut output);
            (task, disposition, user.input_wait.take())
        } else {
            let (Some(source), Some(task)) = (
                self.record_source(),
                self.current_tasks.get(self.frame.task_index()),
            ) else {
                return FamilyCompletion::Forward;
            };
            if let Some(process) = self.process.as_deref_mut() {
                process.prepare_object_park();
            }
            let mut native_handoff = None;
            let mut exec = ipc::NativeIpcExecution {
                source,
                task,
                counters,
                handoff: &mut native_handoff,
                frame: core::marker::PhantomData,
            };
            let mut user = file::OwnerCopy {
                inner: file::DiagnosedCopy {
                    inner: file::ValidatedCopy {
                        task,
                        validator: &file::HardwareValidator,
                    },
                    diagnostic: file::CopyDiagnostic {
                        counters,
                        ordinal,
                        arguments,
                        pc,
                        presented,
                        expected: Some(crate::common_entry::execution_binding(task)),
                    },
                },
                owner: self.process.as_deref_mut(),
                wait: None,
                input_wait: None,
            };
            let disposition = ipc::serve_file_lock(
                &mut exec,
                &mut *self.frame,
                venue,
                &mut user,
                table,
                &mut output,
            );
            let input_wait = user.input_wait.take();
            if let Some(receipt) = native_handoff
                && let Some(process) = self.process.as_deref_mut()
            {
                process.store_handoff_receipt(receipt);
            }
            (task, disposition, input_wait)
        };
        if let Some(request) = input_wait {
            return self.ipc_input_wait(request);
        }
        if let Some(output) = output {
            let flock = output.flock;
            return complete_poll_copyout(
                self.process.as_deref_mut(),
                task,
                carrick_guest_arch::UserVa::new(output.address),
                zerocopy::IntoBytes::as_bytes(&flock),
                SyscallResult::new(0),
                (counters, ordinal, arguments, pc),
            );
        }
        let result = self.frame.result().0 as i64;
        carrick_personality_linux::dispatch::transfer_effect(
            &task.linux,
            orig_x0,
            result,
            disposition,
        )
    }

    fn task(&self) -> Option<&CurrentTask> {
        self.current_tasks.get(self.frame.task_index())
    }
}

/// A poll's answer, gathered before its copyout runs (#3093). The gathering
/// frame holds the zone's scheduler view, the owner copy and the host
/// readiness set; the copyout descends into the owner's user write. Returning
/// the answer first keeps the two off one stack.
enum PollAnswer<'a> {
    Done(FamilyCompletion),
    Ring {
        task: &'a CurrentTask,
        output: ipc::PollOutput,
        diagnostic: PollDiagnostic<'a>,
    },
    Array {
        task: &'a CurrentTask,
        address: carrick_guest_arch::UserVa,
        pollfds: alloc::vec::Vec<super::file_table::PollFd>,
        result: SyscallResult,
        diagnostic: PollDiagnostic<'a>,
    },
}

type PollDiagnostic<'a> = (
    &'a Counters,
    carrick_syscall_abi::CanonicalNr,
    [u64; 6],
    u64,
);

impl<
    'a,
    'ipc,
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame,
    Context: DispatchContext,
> El1PendingFamilies<'a, 'ipc, F, C, U, G, Context>
{
    /// The native IPC venue's transfer: gather, then run any poll answer's
    /// copyout once the gathering frame has returned (#3093).
    fn ipc_transfer_native(&mut self) -> FamilyCompletion {
        let answer = self.gather_native_ipc();
        self.complete_poll_answer(answer)
    }

    /// Run a gathered poll answer's copyout, beneath this frame alone.
    fn complete_poll_answer(&mut self, answer: PollAnswer<'a>) -> FamilyCompletion {
        match answer {
            PollAnswer::Done(completion) => completion,
            PollAnswer::Ring {
                task,
                output,
                diagnostic,
            } => complete_ring_poll_output(self.process.as_deref_mut(), task, output, diagnostic),
            PollAnswer::Array {
                task,
                address,
                pollfds,
                result,
                diagnostic,
            } => complete_poll_array(
                self.process.as_deref_mut(),
                task,
                address,
                &pollfds,
                result,
                diagnostic,
            ),
        }
    }

    /// The native IPC venue's work, up to, never including, a poll
    /// answer's copyout: its owner copy and execution view return first.
    #[inline(never)]
    fn gather_native_ipc(&mut self) -> PollAnswer<'a> {
        let current_tasks: &'a [CurrentTask] = self.current_tasks;
        let Some(venue) = self.ipc else {
            let ordinal = self.frame.canonical_ordinal().raw();
            self.note_epoll_leave(ordinal, carrick_el1_abi::IpcLeave::EpollNoVenue);
            return PollAnswer::Done(FamilyCompletion::Forward);
        };
        let (Some(source), Some(task)) = (
            self.record_source(),
            current_tasks.get(self.frame.task_index()),
        ) else {
            let ordinal = self.frame.canonical_ordinal().raw();
            self.note_epoll_leave(ordinal, carrick_el1_abi::IpcLeave::EpollNoExecution);
            return PollAnswer::Done(FamilyCompletion::Forward);
        };
        let counters = self.counters;
        let orig_arg0 = self.frame.argument(0).unwrap_or(0);
        let arguments = core::array::from_fn(|i| self.frame.argument(i).unwrap_or(0));
        let ordinal = self.frame.canonical_ordinal();
        let pc = self.frame.arm_frame_ref().map_or(0, |frame| frame.elr);
        let members = self
            .select_members()
            .unwrap_or(ipc::SelectMembers::ZoneOnly);
        if let Some(process) = self.process.as_deref_mut() {
            process.prepare_object_park();
        }
        let presented = self.process.as_deref().map(|owner| owner.binding());
        let expected = Some(crate::common_entry::execution_binding(task));
        let mut native_handoff = None;
        let mut exec = ipc::NativeIpcExecution {
            source,
            task,
            counters,
            handoff: &mut native_handoff,
            frame: core::marker::PhantomData,
        };
        let mut user = file::OwnerCopy {
            inner: file::DiagnosedCopy {
                inner: file::ValidatedCopy {
                    task,
                    validator: &file::HardwareValidator,
                },
                diagnostic: file::CopyDiagnostic {
                    counters,
                    ordinal,
                    arguments,
                    pc,
                    presented,
                    expected,
                },
            },
            owner: self.process.as_deref_mut(),
            wait: None,
            input_wait: None,
        };
        let mut output = None;
        let mut sigpipe_owed = false;
        let disposition = if ordinal.raw() == 73
            || carrick_personality_linux::dispatch::select_ordinal(ordinal)
        {
            ipc::serve_readiness(
                &mut exec,
                &mut *self.frame,
                venue,
                &mut user,
                &mut output,
                members,
            )
        } else {
            let (disposition, owed) = ipc::serve_ipc_with_signals(
                &mut exec,
                &mut *self.frame,
                venue,
                &mut user,
                presented.is_some(),
                &mut || false,
            );
            sigpipe_owed = owed;
            disposition
        };
        let input_wait = user.input_wait.take();
        if let Some(receipt) = native_handoff
            && let Some(process) = self.process.as_deref_mut()
        {
            process.store_handoff_receipt(receipt);
        }
        if let Some(request) = input_wait {
            return PollAnswer::Done(self.ipc_input_wait(request));
        }
        if let Some(output) = output {
            return PollAnswer::Ring {
                task,
                output,
                diagnostic: (self.counters, ordinal, arguments, pc),
            };
        }
        if sigpipe_owed {
            raise_native_sigpipe(self.process.as_deref_mut());
        }
        let result = self.frame.result().0 as i64;
        PollAnswer::Done(carrick_personality_linux::dispatch::transfer_effect(
            &task.linux,
            orig_arg0,
            result,
            disposition,
        ))
    }

    /// Gather a poll's answer: everything up to, never including, its
    /// copyout. Never inlined, so its frame is not live beneath the copyout
    /// that [`PendingFamilies::poll`] runs once it returns.
    #[inline(never)]
    fn gather_poll(&mut self) -> PollAnswer<'a> {
        let current_tasks: &'a [CurrentTask] = self.current_tasks;
        let zone_wait = self.ipc_poll_transfer();
        if !matches!(zone_wait, PollAnswer::Done(FamilyCompletion::Forward)) {
            return zone_wait;
        }
        if self.frame.has_staged_ring_record()
            || carrick_personality_linux::dispatch::select_ordinal(self.frame.canonical_ordinal())
        {
            // Either readiness_set staged a ReadinessSetCtl record for the
            // carrier (with its PollWait/SelectWait token retained on the task
            // record), or this is select/pselect6 which has no second route:
            // return Forward so the venue publishes the staged record and never
            // falls through to HostReadinessCrossing with an orphaned token.
            return PollAnswer::Done(FamilyCompletion::Forward);
        }
        let Some(task) = current_tasks.get(self.frame.task_index()) else {
            return PollAnswer::Done(FamilyCompletion::Forward);
        };
        let fds_ptr = self.frame.argument(0).unwrap_or(0);
        let nfds = self.frame.argument(1).unwrap_or(0) as usize;
        let timeout_kind = self.frame.poll_timeout_kind();
        let timeout_ms = if matches!(timeout_kind, PollTimeoutKind::Milliseconds) {
            self.frame.argument(2).unwrap_or(0) as i32
        } else {
            let tmo_ptr = self.frame.argument(2).unwrap_or(0);
            if tmo_ptr == 0 {
                -1
            } else {
                let mut ts = [0u8; 16];
                if let Err(completion) = self.copy_argument(&mut ts, tmo_ptr) {
                    return PollAnswer::Done(completion);
                }
                let mut seconds = [0u8; 8];
                let mut nanoseconds = [0u8; 8];
                seconds.copy_from_slice(&ts[..8]);
                nanoseconds.copy_from_slice(&ts[8..]);
                match ppoll_timeout_ms(i64::from_le_bytes(seconds), i64::from_le_bytes(nanoseconds))
                {
                    Ok(milliseconds) => milliseconds,
                    Err(errno) => {
                        return PollAnswer::Done(FamilyCompletion::Complete(errno.guest_retval()));
                    }
                }
            }
        };
        let sig_mask = if matches!(timeout_kind, PollTimeoutKind::Milliseconds) {
            PollSignalMask::Inherit
        } else {
            let mask_ptr = self.frame.argument(3).unwrap_or(0);
            if mask_ptr == 0 {
                PollSignalMask::Inherit
            } else {
                let mut bits = [0u8; 8];
                if self.frame.argument(4).unwrap_or(0) != bits.len() as u64 {
                    return PollAnswer::Done(FamilyCompletion::Complete(
                        carrick_syscall_abi::LINUX_EINVAL.guest_retval(),
                    ));
                }
                if let Err(completion) = self.copy_argument(&mut bits, mask_ptr) {
                    return PollAnswer::Done(completion);
                }
                PollSignalMask::Replace(
                    carrick_signal_core::SignalSet::from_bits(u64::from_le_bytes(bits))
                        .without(carrick_signal_core::policy::Signal::KILL)
                        .without(carrick_signal_core::policy::Signal::STOP),
                )
            }
        };
        if nfds == 0 {
            let mut empty = [];
            return PollAnswer::Done(
                match self
                    .frame
                    .query_host_readiness(&mut empty, timeout_ms, sig_mask)
                {
                    Some(result) => FamilyCompletion::Complete(result),
                    None if timeout_ms == 0 && matches!(sig_mask, PollSignalMask::Inherit) => {
                        FamilyCompletion::Complete(0)
                    }
                    None => FamilyCompletion::Forward,
                },
            );
        }
        let file_table = task
            .linux
            .file_table
            .load(core::sync::atomic::Ordering::Acquire)
            .max(1);
        // Linux compares nfds with the caller's soft RLIMIT_NOFILE only after
        // the timespec and signal mask: EINVAL before the array is touched.
        let Some(limit) = super::file_table::poll_descriptor_limit(self.ipc, file_table) else {
            return PollAnswer::Done(FamilyCompletion::Forward);
        };
        if nfds > limit {
            return PollAnswer::Done(FamilyCompletion::Complete(
                carrick_syscall_abi::LINUX_EINVAL.guest_retval(),
            ));
        }
        // The guest sizes this array: a set the ring heap cannot hold is
        // ENOMEM (poll(2)), never an aborting allocation.
        let mut pollfds = alloc::vec::Vec::new();
        if pollfds.try_reserve_exact(nfds).is_err() {
            return PollAnswer::Done(FamilyCompletion::Complete(
                carrick_syscall_abi::LINUX_ENOMEM.guest_retval(),
            ));
        }
        pollfds.resize(nfds, super::file_table::PollFd::default());
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                pollfds.as_mut_ptr() as *mut u8,
                nfds * core::mem::size_of::<super::file_table::PollFd>(),
            )
        };
        if let Err(completion) = self.copy_argument(bytes, fds_ptr) {
            return PollAnswer::Done(completion);
        }
        let host_entries = super::file_table::host_readiness_entries(
            self.fd_map,
            self.open_table,
            file_table,
            &pollfds,
            self.ipc,
        );
        let Ok(host_entries) = host_entries else {
            return PollAnswer::Done(FamilyCompletion::Complete(
                carrick_syscall_abi::LINUX_ENOMEM.guest_retval(),
            ));
        };
        if let Some(mut entries) = host_entries {
            // The carrier samples the crossing with one host poll. A larger
            // host-bound set than it accepts is left unrouted before any
            // effect; the guest's nfds bound stays its soft RLIMIT_NOFILE.
            if entries.len() > super::file_table::HOST_READINESS_CROSSING_LIMIT {
                return PollAnswer::Done(FamilyCompletion::Forward);
            }
            let already_ready = super::file_table::resolve_poll_with_host_readiness(
                self.fd_map,
                self.open_table,
                self.object_table,
                self.ipc,
                file_table,
                &mut pollfds,
                Some(&entries),
            );
            let Some(already_ready) = already_ready else {
                return PollAnswer::Done(FamilyCompletion::Forward);
            };
            let host_timeout = if already_ready > 0 { 0 } else { timeout_ms };
            if let Some(result) =
                self.frame
                    .query_host_readiness(&mut entries, host_timeout, sig_mask)
            {
                if result < 0 {
                    return PollAnswer::Done(FamilyCompletion::Complete(result));
                }
                let ready = super::file_table::resolve_poll_with_host_readiness(
                    self.fd_map,
                    self.open_table,
                    self.object_table,
                    self.ipc,
                    file_table,
                    &mut pollfds,
                    Some(&entries),
                );
                let Some(ready) = ready else {
                    return PollAnswer::Done(FamilyCompletion::Forward);
                };
                let Some(task) = current_tasks.get(self.frame.task_index()) else {
                    return PollAnswer::Done(FamilyCompletion::Forward);
                };
                return PollAnswer::Array {
                    task,
                    address: carrick_guest_arch::UserVa::new(fds_ptr),
                    pollfds,
                    result: SyscallResult::new(ready as i64),
                    diagnostic: (
                        self.counters,
                        self.frame.canonical_ordinal(),
                        core::array::from_fn(|i| self.frame.argument(i).unwrap_or(0)),
                        self.frame.arm_frame_ref().map_or(0, |frame| frame.elr),
                    ),
                };
            }
        }
        if !matches!(sig_mask, PollSignalMask::Inherit) {
            return PollAnswer::Done(FamilyCompletion::Forward);
        }
        let Some(task) = current_tasks.get(self.frame.task_index()) else {
            return PollAnswer::Done(FamilyCompletion::Forward);
        };
        let ready = super::file_table::resolve_poll(
            self.fd_map,
            self.open_table,
            self.object_table,
            self.ipc,
            file_table,
            &mut pollfds,
        );
        let Some(ready) = ready else {
            return PollAnswer::Done(FamilyCompletion::Forward);
        };
        if ready > 0 || timeout_ms == 0 {
            PollAnswer::Array {
                task,
                address: carrick_guest_arch::UserVa::new(fds_ptr),
                pollfds,
                result: SyscallResult::new(ready as i64),
                diagnostic: (
                    self.counters,
                    self.frame.canonical_ordinal(),
                    core::array::from_fn(|i| self.frame.argument(i).unwrap_or(0)),
                    self.frame.arm_frame_ref().map_or(0, |frame| frame.elr),
                ),
            }
        } else {
            // This venue has no retained readiness wait. Leave the call
            // unrouted before output; clearing a slot and dropping a local
            // continuation cannot authorize a timeout result.
            PollAnswer::Done(FamilyCompletion::Forward)
        }
    }

    fn ipc_poll_transfer(&mut self) -> PollAnswer<'a> {
        if !self.frame.arm_scheduler() {
            return self.gather_native_ipc();
        }
        let Some(venue) = self.ipc else {
            return PollAnswer::Done(FamilyCompletion::Forward);
        };
        let members = self
            .select_members()
            .unwrap_or(ipc::SelectMembers::ZoneOnly);
        let Some(frame) = self.frame.arm_frame() else {
            return PollAnswer::Done(FamilyCompletion::Forward);
        };
        let counters = self.counters;
        let zone = &mut self.zone;
        let current_tasks: &'a [CurrentTask] = self.current_tasks;
        let slot = frame.slot as usize;
        let cur_task = current_tasks.get(slot);
        if let (Some(zone), Some(task), Some(zslot)) =
            (zone.as_mut(), cur_task, SlotId::from_index(slot))
        {
            let orig_x0 = frame.x[0];
            let mut sched = native_scheduler(zone, task, counters, zslot, &mut self.handoff);
            let mut user = file::OwnerCopy {
                inner: file::DiagnosedCopy {
                    inner: file::ValidatedCopy {
                        task,
                        validator: &file::HardwareValidator,
                    },
                    diagnostic: file::CopyDiagnostic {
                        counters,
                        ordinal: carrick_syscall_abi::CanonicalNr::new(frame.x[8]),
                        arguments: core::array::from_fn(|i| frame.x[i]),
                        pc: frame.elr,
                        presented: self.process.as_deref().map(|owner| owner.binding()),
                        expected: Some(crate::common_entry::execution_binding(task)),
                    },
                },
                owner: self.process.as_deref_mut(),
                wait: None,
                input_wait: None,
            };
            let mut output = None;
            let disposition =
                ipc::serve_readiness(&mut sched, frame, venue, &mut user, &mut output, members);
            if let Some(request) = user.input_wait.take() {
                let outcome = lifecycle::LifecycleNative::wait_guest_copy(self, request);
                return PollAnswer::Done(carrick_personality_linux::lifecycle::lifecycle_effect(
                    &outcome,
                ));
            }
            if let Some(output) = output {
                return PollAnswer::Ring {
                    task,
                    output,
                    diagnostic: (
                        self.counters,
                        carrick_syscall_abi::CanonicalNr::new(frame.x[8]),
                        [
                            orig_x0, frame.x[1], frame.x[2], frame.x[3], frame.x[4], frame.x[5],
                        ],
                        frame.elr,
                    ),
                };
            }
            return PollAnswer::Done(carrick_personality_linux::dispatch::transfer_effect(
                &task.linux,
                orig_x0,
                frame.x[0] as i64,
                disposition,
            ));
        }
        PollAnswer::Done(FamilyCompletion::Forward)
    }
}

impl<
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame,
    Context: DispatchContext,
> carrick_personality_linux::sched::SchedVenue for El1PendingFamilies<'_, '_, F, C, U, G, Context>
{
    fn yield_current(&mut self) -> FamilyCompletion {
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return FamilyCompletion::Complete(0);
        };
        if task.linux.has_pending_host_work()
            || task.lifecycle_refs().is_some_and(|(page, control)| {
                page.pending().load().0 != 0 || control.pending().load().0 != 0
            })
        {
            return FamilyCompletion::CompleteWithWork(0);
        }
        if !self.frame.arm_scheduler() {
            // x86 ordinal 24 maps to this shared canonical call. Its process
            // owner rotates the caller behind a runnable sibling, and the
            // lane's scheduler runs the head (#2354).
            let Some(process) = self.process.as_deref_mut().filter(|process| {
                process.binding() == super::common_entry::execution_binding(task)
            }) else {
                return FamilyCompletion::Complete(0);
            };
            return process
                .native_yield()
                .map_or(FamilyCompletion::Complete(0), |outcome| {
                    lifecycle::lifecycle_effect(&outcome)
                });
        }
        let Some(slot) = self.frame.slot() else {
            return FamilyCompletion::Complete(0);
        };
        let Some(zone) = &mut self.zone else {
            return FamilyCompletion::Complete(0);
        };
        let Some(frame) = self.frame.arm_frame() else {
            return FamilyCompletion::Complete(0);
        };
        if zone.tables.yield_turn(slot) == carrick_sched_core::YieldTurn::Keep {
            return FamilyCompletion::Complete(0);
        }
        match native_scheduler(zone, task, self.counters, slot, &mut self.handoff)
            .yield_queued(frame)
        {
            Some(carrick_core::Served::Returned { switched: true }) => {
                FamilyCompletion::Switched(0)
            }
            Some(carrick_core::Served::Returned { switched: false }) => {
                FamilyCompletion::Complete(0)
            }
            Some(carrick_core::Served::Idle) => FamilyCompletion::Suspended,
            // A late scheduler guard or failed handoff must retain the
            // completed syscall while the host settles pending work.
            None => FamilyCompletion::CompleteWithWork(0),
        }
    }
    fn argument(&self, index: usize) -> u64 {
        self.frame.argument(index).unwrap_or(0)
    }
    fn current_pid(&self) -> Option<u32> {
        self.current_tasks
            .get(self.frame.task_index())
            .and_then(|t| t.visible_pid())
    }
    fn pid_exists(&self, pid: u32) -> Option<bool> {
        if self.current_pid() == Some(pid) {
            return Some(true);
        }
        let binding = carrick_personality_linux::lifecycle::LifecycleNative::binding(self)?;
        let process = self.process.as_deref()?;
        if process.binding() != binding {
            return None;
        }
        process.pid_exists(pid)
    }
    fn copy_out(&mut self, dst: carrick_guest_arch::UserVa, src: &[u8]) -> bool {
        #[cfg(test)]
        if let Some(user) = &mut self.lifecycle_user {
            return user.copy_out(dst.raw(), src);
        }
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return false;
        };
        crate::file::UserCopy::copy_out(
            &mut crate::file::ValidatedCopy {
                task,
                validator: &crate::file::HardwareValidator,
            },
            dst.raw(),
            src,
        )
    }
    fn copy_in(&mut self, src: carrick_guest_arch::UserVa, dst: &mut [u8]) -> bool {
        #[cfg(test)]
        if let Some(user) = &mut self.lifecycle_user {
            return user.copy_in(dst, src.raw());
        }
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return false;
        };
        crate::file::UserCopy::copy_in(
            &mut crate::file::ValidatedCopy {
                task,
                validator: &crate::file::HardwareValidator,
            },
            dst,
            src.raw(),
        )
    }
    fn guest_cpu_count(&self) -> usize {
        self.carrier_topology().unwrap_or(0)
    }
    fn current_tid(&self) -> Option<u32> {
        let task = self.current_tasks.get(self.frame.task_index())?;
        let (_, control) = task.lifecycle_refs()?;
        control.visible_tid()
    }
    fn current_cpu(&self) -> Option<u32> {
        match (&self.zone, &self.source) {
            (Some(zone), _) => zone.tables.slot(self.frame.slot()?).bound_cpu(),
            (None, Some(source)) => source.zone.slot(source.slot).bound_cpu(),
            (None, None) => None,
        }
    }
    fn get_affinity(
        &self,
        pid: u32,
    ) -> Result<carrick_core::affinity::CpuAffinity, carrick_syscall_abi::LinuxErrno> {
        let process = self
            .process
            .as_ref()
            .ok_or(carrick_syscall_abi::LINUX_ESRCH)?;
        process.get_affinity(pid)
    }
    fn set_affinity(
        &mut self,
        pid: u32,
        mask: carrick_core::affinity::CpuAffinity,
    ) -> Result<carrick_core::affinity::CpuAffinity, carrick_syscall_abi::LinuxErrno> {
        let process = self
            .process
            .as_deref_mut()
            .ok_or(carrick_syscall_abi::LINUX_ESRCH)?;
        process.set_affinity(pid, mask)
    }
}

impl<
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame,
    Context: DispatchContext,
> PendingFileVenue for El1PendingFamilies<'_, '_, F, C, U, G, Context>
{
    fn ordinal(&self) -> u64 {
        self.frame.canonical_ordinal().raw()
    }
    fn inotify_add(&mut self) -> Option<i64> {
        let fd = self.frame.argument(0)? as i32;
        let wd = self.frame.argument(1)?;
        let mask = self.frame.argument(2)? as u32;
        self.task().and_then(|task| {
            inotify::el1_inotify_add_watch(
                self.file_access(),
                fd,
                wd,
                mask,
                task,
                self.fd_map,
                self.object_table,
                self.inotify_table,
                self.name_cache,
                &file::HardwareValidator,
            )
            .ok()
        })
    }
    fn inotify_remove(&mut self) -> Option<i64> {
        let fd = self.frame.argument(0)? as i32;
        let wd = self.frame.argument(1)? as i32;
        self.task().and_then(|task| {
            inotify::el1_inotify_rm_watch(
                self.file_access(),
                fd,
                wd,
                task,
                self.fd_map,
                self.object_table,
                self.inotify_table,
            )
            .ok()
        })
    }
    fn original_argument0(&self) -> u64 {
        self.frame.argument(0).unwrap_or(0)
    }
    fn task_state(&self) -> Option<&LinuxTaskState> {
        self.task().map(|task| &task.linux)
    }
    fn file_operation(&mut self) -> Option<i64> {
        try_serve_file_syscall(
            self.file_access(),
            self.frame,
            self.frame.canonical_ordinal().raw() as usize,
            self.current_tasks,
            self.fd_map,
            self.object_table,
            self.open_table,
            self.inotify_table,
            &self.cache_lookup,
        )
    }
    fn inotify_read(&mut self) -> Option<i64> {
        let fd = self.frame.argument(0)? as i32;
        let buf = self.frame.argument(1)?;
        let len = self.frame.argument(2)? as usize;
        inotify::el1_inotify_read(
            fd,
            buf,
            len,
            self.task()?,
            self.fd_map,
            self.inotify_table,
            &file::HardwareValidator,
        )
        .ok()
    }
    fn wake_is_owed(&self) -> bool {
        self.inotify_table
            .iter()
            .any(DelegatedInotify::wake_is_owed)
    }
    fn install_result(&mut self, result: SyscallResult) {
        self.frame
            .set_result(carrick_guest_arch::NativeReturnWord(result.raw() as u64));
    }
}
impl<
    F: Fn(u32) -> *mut u8,
    C: sched::ThreadCpu,
    U: sched::UserWord,
    G: GuestDispatchFrame,
    Context: DispatchContext,
> El1PendingFamilies<'_, '_, F, C, U, G, Context>
{
    fn file_access(&self) -> carrick_el1::substrate::file_notification::FileAccess<'_> {
        match (self.zone.as_ref(), self.frame.slot()) {
            (Some(zone), Some(slot)) => {
                carrick_el1::substrate::file_notification::FileAccess::notified(zone.tables, slot)
            }
            _ => {
                #[cfg(any(test, feature = "host-test"))]
                {
                    carrick_el1::substrate::file_notification::FileAccess::SourceFreeModel
                }
                #[cfg(not(any(test, feature = "host-test")))]
                {
                    carrick_el1::substrate::file_notification::FileAccess::Unavailable
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_serve_file_syscall<'a, F, G: SyscallFrame>(
    access: carrick_el1::substrate::file_notification::FileAccess<'a>,
    frame: &G,
    nr: usize,
    current_tasks: &[CurrentTask],
    fd_map: &[FdMapSlot],
    object_table: &'a [DelegatedFile],
    open_table: &[DelegatedOpenFile],
    inotify_table: &[DelegatedInotify],
    cache_lookup: &F,
) -> Option<i64>
where
    F: Fn(u32) -> *mut u8,
{
    let slot = frame.task_index();
    let cur_task = current_tasks.get(slot)?;
    let file_table = cur_task.linux.file_table.load(Ordering::Acquire);
    if file_table == 0 {
        return None;
    }
    let fd = frame.argument(0)? as i32;
    // fd -> open file (this description's offset and flags) -> inode (bytes).
    let (handle, slot_idx) = fd_map_lookup(fd_map, file_table, fd)?;
    if handle == 0 || handle as usize > MAX_ZONE_OPEN_FILES {
        return None;
    }
    let open = open_table.get((handle - 1) as usize)?;
    let inode_handle = open.inode_handle.load(Ordering::Acquire);
    if inode_handle == 0 || inode_handle as usize > MAX_DELEGATED_FILES {
        return None;
    }
    let file = object_table.get((inode_handle - 1) as usize)?;
    if file.state.load(Ordering::Acquire) != DELEGATED_STATE_GUEST {
        return None;
    }
    let file_guard = access.lock(file, inode_handle)?;
    // Re-validate the fd-map slot, the open file and its inode under the
    // inode's lock (which also guards the open-file record).
    let map_slot = fd_map.get(slot_idx)?;
    let slot_incarnation = map_slot.incarnation.load(Ordering::Acquire);
    if slot_incarnation == 0
        || map_slot.handle.load(Ordering::Relaxed) != handle
        || map_slot.fd.load(Ordering::Relaxed) != fd as u32
        || map_slot.file_table.load(Ordering::Relaxed) != file_table
        || slot_incarnation != open.generation.load(Ordering::Acquire)
        || open.inode_handle.load(Ordering::Acquire) != inode_handle
        || !open.is_bound_to(file)
    {
        drop(file_guard);
        return None;
    }

    let cache_ptr = cache_lookup(inode_handle);
    let mut user = file::ValidatedCopy {
        task: cur_task,
        validator: &file::HardwareValidator,
    };
    let args = [frame.argument(1)?, frame.argument(2)?, frame.argument(3)?];
    let zone_file = file::ZoneFile { inode: file, open };
    // SAFETY: the inode is locked and revalidated; `cache_ptr` is its slot.
    let outcome = unsafe {
        serve_locked_file_op(
            &zone_file,
            inotify_table,
            nr,
            args,
            cache_ptr,
            &mut user,
            &TryInstanceLock,
        )
    };
    drop(file_guard);
    outcome.ok()
}

pub use file::{InstanceLockPolicy, TryInstanceLock};

/// Serve one read, write, lseek, pread64 or pwrite64 on a delegated file whose
/// object lock the caller holds, running the single implementation shared by
/// EL1 and the host: lock the marking inotify instances for a write, run the
/// operation, count it, queue IN_MODIFY for each marking watch, release the
/// instances. `args` are the syscall's x1..x3. `Err(Action::Forward)` means
/// this caller cannot serve it exactly (EL1 forwards; the host recalls).
///
/// # Safety
///
/// The caller holds `file`'s lock, has revalidated it as live, and
/// `cache_ptr` is its cache slot.
pub unsafe fn serve_locked_file_op(
    zone_file: &file::ZoneFile<'_>,
    inotify_table: &[DelegatedInotify],
    nr: usize,
    args: [u64; 3],
    cache_ptr: *mut u8,
    user: &mut impl file::UserCopy,
    locks: &impl InstanceLockPolicy,
) -> Result<i64, Action> {
    let event = match nr {
        64 | 68 => file::FileDataEvent::Modify,
        63 | 67 => file::FileDataEvent::Access,
        _ => file::FileDataEvent::None,
    };
    file::with_data_marks(
        zone_file.inode,
        inotify_table,
        event,
        locks,
        Action::Forward,
        |&moved| moved > 0,
        // SAFETY: forwarded from the caller's contract.
        || unsafe {
            match nr {
                62 => file::el1_lseek(zone_file, args[0] as i64, args[1] as u32),
                63 => file::read_with(zone_file, cache_ptr, args[0], args[1] as usize, user),
                64 => file::write_with(zone_file, cache_ptr, args[0], args[1] as usize, user),
                67 => file::pread64_with(
                    zone_file,
                    cache_ptr,
                    args[0],
                    args[1] as usize,
                    args[2] as i64,
                    user,
                ),
                68 => file::pwrite64_with(
                    zone_file,
                    cache_ptr,
                    args[0],
                    args[1] as usize,
                    args[2] as i64,
                    user,
                ),
                _ => Err(Action::Forward),
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::super::native_process_runtime::NativeThreadGroupOwner;
    use super::*;
    use carrick_test_support::GuestUserBuffer;
    use core::sync::atomic::Ordering;

    /// An SVC frame for syscall `nr` whose user pointers are guest user VAs
    /// (the harness check refuses a host pointer in `args`).
    fn svc_frame(nr: u64, args: &[u64]) -> TrapFrame {
        carrick_test_support::assert_guest_args(args);
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            ..TrapFrame::default()
        };
        frame.x[..args.len()].copy_from_slice(args);
        frame.x[8] = nr;
        frame
    }

    #[test]
    fn blocking_poll_without_a_wait_venue_does_not_publish_timeout_output() {
        let tasks = [CurrentTask::new()];
        let counters = Counters::default();
        let polls = GuestUserBuffer::from_value(super::super::file_table::PollFd {
            fd: -1,
            events: 1,
            revents: 0x1234,
        });
        let timeout = GuestUserBuffer::from_values(&[1i64, 0]);
        let mut frame = svc_frame(
            carrick_syscall_abi::nr::PPOLL.raw(),
            &[polls.arg(), 1, timeout.arg()],
        );
        frame.esr = 0;
        let mut pending = El1PendingFamilies {
            futex_argument0: None,
            handoff: None,
            lifecycle_user: None,
            frame: &mut frame,
            counters: &counters,
            current_tasks: &tasks,
            fd_map: &[],
            object_table: &[],
            open_table: &[],
            inotify_table: &[],
            name_cache: &InotifyNameCache::new(),
            zone: None::<Zone<'_, sched::FakeCpu, sched::HardwareUserWord>>,
            ipc: None,
            lifecycle: None,
            process: None::<&mut dyn carrick_personality_linux::lifecycle::ProcessNative>,
            source: None,
            anonymous: None,
            cache_lookup: |_| core::ptr::null_mut(),
        };
        assert_eq!(
            PendingFamilies::poll(&mut pending),
            FamilyCompletion::Forward
        );
        assert_eq!(
            polls.get::<super::super::file_table::PollFd>(0).revents,
            0x1234,
            "an incomplete readiness decision owns no output"
        );
    }

    #[test]
    fn production_trap_frame_routes_ppoll_to_the_poll_family() {
        let tasks = [CurrentTask::new()];
        tasks[0].set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(1),
            5,
        );
        tasks[0].mm.thread_generation.store(1, Ordering::Relaxed);
        let counters = Counters::default();
        let mut frame = TrapFrame::default();
        frame.x[8] = carrick_syscall_abi::nr::PPOLL.raw();
        frame.x[1] = 1025; // EINVAL is owned by poll, before touching a user pointer.
        let action = dispatch_syscall_with_lifecycle(
            &mut frame,
            &counters,
            &tasks,
            &[],
            &[],
            &[],
            &[],
            &InotifyNameCache::new(),
            None::<Zone<'_, sched::FakeCpu, sched::HardwareUserWord>>,
            None,
            None,
            None,
            |_| core::ptr::null_mut(),
        );
        assert_eq!(action, Action::Served);
        assert_eq!(frame.x[0] as i64, -22);
        assert_eq!(counters.served[73].load(Ordering::Relaxed), 1);
        assert_eq!(counters.refused[73].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn native_service_refusals_keep_the_error_in_the_fatal_transport() {
        use super::super::native_process_runtime::NativeProcessError as Error;
        use carrick_el1_abi::EntryBindingFatalReason as Fatal;
        for (error, expected) in [
            (Error::Invalid, Fatal::NativeServiceInvalid),
            (Error::Stale, Fatal::NativeServiceStale),
            (Error::Exhausted, Fatal::NativeServiceExhausted),
            (Error::Fault, Fatal::NativeServiceFault),
            (Error::Unsupported, Fatal::NativeServiceUnsupported),
            (Error::GroupExitCustody, Fatal::NativeServiceGroupExit),
            (Error::Busy, Fatal::NativeServiceBusy),
            (Error::Quarantined, Fatal::NativeServiceQuarantined),
            (Error::NoChild, Fatal::NativeServiceNoChild),
        ] {
            let invariant = native_service_invariant(error);
            let reason = invariant.fatal_reason();
            assert_eq!(reason, expected);
            assert_eq!(Fatal::from_raw(reason as u64), Some(expected));
            assert_eq!(
                std::format!("{invariant:?}"),
                std::format!("NativeService({expected:?})")
            );
        }
    }

    #[test]
    fn native_service_quarantines_name_the_failing_invariant() {
        use super::super::native_process_runtime::{
            NativeProcessError as Error, NativeServiceQuarantine as Quarantine,
        };
        use carrick_el1_abi::EntryBindingFatalReason as Fatal;
        use carrick_sched_core::object_wait::ObjectWaitError as ParkError;
        for (reason, expected) in [
            (
                Quarantine::HandoffAuthentication,
                Fatal::NativeServiceQuarantinedHandoffAuthentication,
            ),
            (
                Quarantine::MemberWaitInstalled,
                Fatal::NativeServiceQuarantinedMemberWaitInstalled,
            ),
            (
                Quarantine::ClaimOverflow,
                Fatal::NativeServiceQuarantinedClaimOverflow,
            ),
            (
                Quarantine::ClosedGateNoExitRow,
                Fatal::NativeServiceQuarantinedClosedGateNoExitRow,
            ),
            (
                Quarantine::DuplicateNoticeQueue,
                Fatal::NativeServiceQuarantinedDuplicateNoticeQueue,
            ),
            (
                Quarantine::DuplicateNoticeCleanup,
                Fatal::NativeServiceQuarantinedDuplicateNoticeCleanup,
            ),
            (
                Quarantine::RetainedServiceMissing,
                Fatal::NativeServiceQuarantinedRetainedServiceMissing,
            ),
            (
                Quarantine::RetainedServiceUnexpectedResume,
                Fatal::NativeServiceQuarantinedRetainedServiceUnexpectedResume,
            ),
            (
                Quarantine::RetainedSignalWaitMissing,
                Fatal::NativeServiceQuarantinedRetainedSignalWaitMissing,
            ),
            (
                Quarantine::RetainedLifecycleMissing,
                Fatal::NativeServiceQuarantinedRetainedLifecycleMissing,
            ),
            (
                Quarantine::RetainedHostCustody,
                Fatal::NativeServiceQuarantinedRetainedHostCustody,
            ),
            (
                Quarantine::RetainedLifecycleOutcome,
                Fatal::NativeServiceQuarantinedRetainedLifecycleOutcome,
            ),
            (
                Quarantine::AdapterOperationTake,
                Fatal::NativeServiceQuarantinedAdapterOperationTake,
            ),
            (
                Quarantine::AdapterOperationRestore,
                Fatal::NativeServiceQuarantinedAdapterOperationRestore,
            ),
            (
                Quarantine::HostCompletionQueue,
                Fatal::NativeServiceQuarantinedHostCompletionQueue,
            ),
            (
                Quarantine::ServiceParkRefused(ParkError::Busy),
                Fatal::NativeServiceQuarantinedServiceParkBusy,
            ),
            (
                Quarantine::ServiceParkRefused(ParkError::Stale),
                Fatal::NativeServiceQuarantinedServiceParkStale,
            ),
            (
                Quarantine::ServiceParkRefused(ParkError::Changed),
                Fatal::NativeServiceQuarantinedServiceParkChanged,
            ),
            (
                Quarantine::ServiceParkRefused(ParkError::Occupied),
                Fatal::NativeServiceQuarantinedServiceParkOccupied,
            ),
            (
                Quarantine::ServiceParkRefused(ParkError::Exhausted),
                Fatal::NativeServiceQuarantinedServiceParkExhausted,
            ),
            (
                Quarantine::NoticeParkRefused(ParkError::Busy),
                Fatal::NativeServiceQuarantinedNoticeParkBusy,
            ),
            (
                Quarantine::NoticeParkRefused(ParkError::Stale),
                Fatal::NativeServiceQuarantinedNoticeParkStale,
            ),
            (
                Quarantine::NoticeParkRefused(ParkError::Changed),
                Fatal::NativeServiceQuarantinedNoticeParkChanged,
            ),
            (
                Quarantine::NoticeParkRefused(ParkError::Occupied),
                Fatal::NativeServiceQuarantinedNoticeParkOccupied,
            ),
            (
                Quarantine::NoticeParkRefused(ParkError::Exhausted),
                Fatal::NativeServiceQuarantinedNoticeParkExhausted,
            ),
            (
                Quarantine::ExecAdoptServiceParked,
                Fatal::NativeServiceQuarantinedExecAdoptServiceParked,
            ),
            (
                Quarantine::TerminalServiceParked,
                Fatal::NativeServiceQuarantinedTerminalServiceParked,
            ),
            (
                Quarantine::OwedForkAbortUnnamedContention,
                Fatal::NativeServiceQuarantinedOwedForkAbortUnnamedContention,
            ),
            (
                Quarantine::ParkResultMissing,
                Fatal::NativeServiceQuarantinedParkResultMissing,
            ),
            (
                Quarantine::RetainOperation,
                Fatal::NativeServiceQuarantinedRetainOperation,
            ),
            (
                Quarantine::RequeueRefused,
                Fatal::NativeServiceQuarantinedRequeueRefused,
            ),
            (
                Quarantine::ReleaseRefused,
                Fatal::NativeServiceQuarantinedReleaseRefused,
            ),
            (
                Quarantine::HandoffReceipt,
                Fatal::NativeServiceQuarantinedHandoffReceipt,
            ),
            (
                Quarantine::NoticePublishDuplicate,
                Fatal::NativeServiceQuarantinedNoticePublishDuplicate,
            ),
            (
                Quarantine::SignalWaitAdapter,
                Fatal::SignalWaitAdapterQuarantine,
            ),
            (
                Quarantine::RetainedServiceControl,
                Fatal::RetainedControlQuarantine,
            ),
        ] {
            let invariant = native_service_invariant(Error::ServiceQuarantined(reason));
            assert_eq!(invariant.fatal_reason(), expected);
            assert_eq!(Fatal::from_raw(expected as u64), Some(expected));
        }
    }

    #[test]
    fn stale_service_diagnostic_distinguishes_owners_without_reclassifying_busy() {
        use super::super::native_process_runtime::{
            NativeProcessError as Error, NativeServicePhase as Phase,
        };
        use carrick_el1_abi::EntryBindingFatalReason as Fatal;
        for (phase, expected) in [
            (Phase::Unspecified, Fatal::NativeServiceStale),
            (Phase::Capability, Fatal::NativeServiceCapStale),
            (Phase::Payload, Fatal::NativeServicePayloadStale),
            (Phase::Member, Fatal::NativeServiceMemberStale),
            (Phase::Birth, Fatal::NativeServiceBirthStale),
            (Phase::Mm, Fatal::NativeServiceMmStale),
            (Phase::Bind, Fatal::NativeServiceBindStale),
            (Phase::Publication, Fatal::NativeServicePublishStale),
            (Phase::Notice, Fatal::NativeServiceNoticeStale),
            (Phase::Park, Fatal::NativeServiceParkStale),
            (Phase::Completion, Fatal::NativeServiceCompleteStale),
            (Phase::Settlement, Fatal::NativeServiceSettleStale),
        ] {
            let reason = native_service_invariant_at(Error::Stale, phase).fatal_reason();
            assert_eq!(reason, expected);
            assert_eq!(Fatal::from_raw(reason as u64), Some(expected));
            assert_eq!(
                native_service_invariant_at(Error::Busy, phase).fatal_reason(),
                Fatal::NativeServiceBusy,
                "diagnostic provenance cannot turn contention into stale identity"
            );
        }
    }

    #[test]
    fn physical_custody_reasons_preserve_fatal_codes_and_debug_text() {
        use PhysicalCustodyInvariant as Custody;
        use carrick_el1_abi::EntryBindingFatalReason as Fatal;
        let cases = [
            (
                Custody::RootExitRefused,
                Fatal::RootExitRefused,
                "root exit crossing refused",
            ),
            (
                Custody::ForkCustodyRefused,
                Fatal::ForkCustodyRefused,
                "admitted fork custody commit refused",
            ),
            (
                Custody::AffinityTopologyMissing,
                Fatal::AffinityTopologyMissing,
                "affinity carrier topology missing after venue admission",
            ),
            (
                Custody::InventoryRollbackFailed,
                Fatal::PhysicalCustody,
                "unexposed physical inventory rollback failed",
            ),
        ];
        for (reason, expected, text) in cases {
            let invariant = NativeInvariant::PhysicalCustody(reason);
            assert_eq!(invariant.fatal_reason(), expected);
            assert_eq!(reason.as_str(), text);
            assert_eq!(
                std::format!("{invariant:?}"),
                std::format!("PhysicalCustody({text:?})")
            );
        }
        use carrick_core_abi::NativeRunFailureReason as Run;
        for reason in [
            Run::X86GroupExitCustody,
            Run::NativeInvalid,
            Run::NativeStale,
            Run::NativeExhausted,
            Run::NativeFault,
            Run::NativeUnsupported,
            Run::NativeBusy,
            Run::NativeQuarantined,
            Run::NativeNoChild,
            Run::BirthSettlement,
            Run::ClaimRollback,
            Run::BornEnqueueRefused,
        ] {
            let custody = Custody::NativeRunFailure(reason);
            let invariant = NativeInvariant::PhysicalCustody(custody);
            assert_eq!(invariant.fatal_reason(), Fatal::PhysicalCustody);
            assert_eq!(custody.as_str(), reason.as_str());
            assert_eq!(
                std::format!("{invariant:?}"),
                std::format!("PhysicalCustody({:?})", reason.as_str())
            );
        }
    }

    #[test]
    fn native_exec_capture_stages_before_releasing_the_ring_lane() {
        let task = CurrentTask::new();
        let path = GuestUserBuffer::from_bytes(b"/bin/static\0");
        let arg = GuestUserBuffer::from_bytes(b"static\0");
        let env = GuestUserBuffer::from_bytes(b"A=B\0");
        let argv = GuestUserBuffer::from_values(&[arg.arg(), 0]);
        let envp = GuestUserBuffer::from_values(&[env.arg(), 0]);
        let frame = svc_frame(221, &[path.arg(), argv.arg(), envp.arg()]);

        let payload = match native_exec_stage(&frame, &task).unwrap() {
            NativeExecStage::Payload(payload) => payload,
            NativeExecStage::Fault(fault) => {
                panic!("resident exec payload faulted at {:?}", fault.address)
            }
            NativeExecStage::Failed(errno) => {
                panic!("resident exec payload failed with {errno:?}")
            }
        };
        let view = carrick_core_abi::service::ExecPayloadView::parse(&payload).unwrap();
        assert_eq!(view.path(), b"/bin/static");
        assert_eq!(view.argv().collect::<alloc::vec::Vec<_>>(), [b"static"]);
        assert_eq!(view.envp().collect::<alloc::vec::Vec<_>>(), [b"A=B"]);
    }

    #[test]
    fn native_host_file_stage_keeps_in_zone_writes_in_ring_and_stages_host_stdout() {
        use carrick_personality_linux::native_host_file::{
            DescriptionAccess, HostFileStage, InZoneKind,
        };
        struct Resident;
        impl file::MemoryValidator for Resident {
            fn writable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
            fn readable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
        }
        let task = CurrentTask::new();
        let bytes = b"bin\nboot\n";
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            ..TrapFrame::default()
        };
        frame.x[8] = 64;
        frame.x[0] = 1;
        frame.x[1] = bytes.as_ptr().addr() as u64;
        frame.x[2] = bytes.len() as u64;
        let table = [3, 4, 5];

        // The same write to an in-zone pipe never builds a host request.
        let mut asked = None;
        assert_eq!(
            native_host_file_stage(
                &frame,
                &task,
                &Resident,
                table,
                carrick_core_abi::service::ServiceOrigin::Descendant,
                |fd| {
                    asked = Some(fd);
                    Some(NativeDescriptor::InZone(InZoneKind::Pipe(
                        carrick_syscall_abi::LinuxPipeIdentity::new(1, 1),
                    )))
                },
                &mut |_| 0
            ),
            Some(HostFileStage::InRing)
        );
        assert_eq!(asked, Some(1), "the caller's own fd is resolved");

        // Host stdout crosses with the caller's bytes and table.
        let Some(HostFileStage::Request {
            mut record,
            output,
            resolves_path,
            map,
            ..
        }) = native_host_file_stage(
            &frame,
            &task,
            &Resident,
            table,
            carrick_core_abi::service::ServiceOrigin::Descendant,
            |_| {
                Some(NativeDescriptor::HostBacked {
                    access: DescriptionAccess::ReadWrite,
                })
            },
            &mut |_| panic!("a write releases no mapping sources"),
        )
        else {
            panic!("a host-backed stdout write crosses");
        };
        assert_eq!(output, None);
        assert_eq!(map, None, "a write stashes no mapping source");
        assert!(!resolves_path);
        let view = carrick_core_abi::host_file::HostFileRequestView::parse(&mut record).unwrap();
        assert_eq!(view.input(), bytes);
        assert_eq!(view.header().table, table);

        // A contended namespace keeps the call's old route, and a non-SVC
        // exit is never a host-file call.
        assert_eq!(
            native_host_file_stage(
                &frame,
                &task,
                &Resident,
                table,
                carrick_core_abi::service::ServiceOrigin::Descendant,
                |_| None,
                &mut |_| 0
            ),
            None
        );
        frame.esr = 0x24 << 26;
        assert_eq!(
            native_host_file_stage(
                &frame,
                &task,
                &Resident,
                table,
                carrick_core_abi::service::ServiceOrigin::Descendant,
                |_| { panic!("a fault never resolves descriptors") },
                &mut |_| 0
            ),
            None
        );
    }

    /// #1906, #2825: ARM's production staging route takes a `pselect6` over
    /// host-backed descriptors to the readiness venue as one select-shaped
    /// set, for a fork child and for the root when the selected descriptor
    /// is a host-backed description of its ring table. A set the venue does
    /// not stage is a counted ENOSYS for a child and keeps the root's host
    /// route. This is the ARM route's host unit witness: the signed HVF
    /// check of both is deferred (#2825).
    #[test]
    fn native_host_file_stage_takes_a_host_socket_pselect6_to_the_venue() {
        use carrick_core_abi::host_file::{
            HostFileOp, HostFileRequestView, POLL_SHAPE_ARG, PollShape,
        };
        use carrick_core_abi::service::ServiceOrigin;
        use carrick_personality_linux::native_host_file::{
            DescriptionAccess, HostFileStage, InZoneKind,
        };
        struct Resident;
        impl file::MemoryValidator for Resident {
            fn writable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
            fn readable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
        }
        let task = CurrentTask::new();
        // `pselect6(4, {3}, NULL, NULL, NULL, NULL)`.
        let read_set = alloc::boxed::Box::new(1u64 << 3);
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            ..TrapFrame::default()
        };
        frame.x[8] = 72;
        frame.x[0] = 4;
        frame.x[1] = core::ptr::from_ref::<u64>(&read_set).addr() as u64;
        let table = [3, 4, 5];
        for origin in [ServiceOrigin::Descendant, ServiceOrigin::Initial] {
            let staged = native_host_file_stage(
                &frame,
                &task,
                &Resident,
                table,
                origin,
                |fd| {
                    assert_eq!(fd, 3, "only the selected descriptor is resolved");
                    Some(NativeDescriptor::HostBacked {
                        access: DescriptionAccess::ReadWrite,
                    })
                },
                &mut |_| 0,
            );
            let Some(HostFileStage::Request { mut record, .. }) = staged else {
                panic!("{origin:?}: a select over a host socket crosses: {staged:?}");
            };
            let view = HostFileRequestView::parse(&mut record).unwrap();
            assert_eq!(view.header().table, table);
            assert_eq!(view.header().op, HostFileOp::Poll);
            assert_eq!(view.header().args[POLL_SHAPE_ARG], PollShape::Select.raw());
        }
        // The selected descriptor is an in-zone pipe: the venue stages
        // nothing. A child's call is a counted ENOSYS, never a host
        // crossing; the root's keeps its existing route. (The readiness
        // owner serves both before this stage is asked: #3668.)
        let pipe = |_| {
            Some(NativeDescriptor::InZone(InZoneKind::Pipe(
                carrick_syscall_abi::LinuxPipeIdentity::new(1, 1),
            )))
        };
        let child = native_host_file_stage(
            &frame,
            &task,
            &Resident,
            table,
            ServiceOrigin::Descendant,
            pipe,
            &mut |_| 0,
        );
        assert!(
            child.is_some() && !matches!(child, Some(HostFileStage::Request { .. })),
            "a child's unstaged select never reaches the host: {child:?}"
        );
        assert_eq!(
            native_host_file_stage(
                &frame,
                &task,
                &Resident,
                table,
                ServiceOrigin::Initial,
                pipe,
                &mut |_| 0,
            ),
            None
        );
        // A descriptor of the root's host table is not in its ring table:
        // the root's select keeps its host route.
        assert_eq!(
            native_host_file_stage(
                &frame,
                &task,
                &Resident,
                table,
                ServiceOrigin::Initial,
                |_| None,
                &mut |_| 0,
            ),
            None
        );
    }

    /// #231: a fork child's `socket(AF_INET, SOCK_STREAM, 0)` is a real host
    /// network crossing. ARM's production staging route for an owned native
    /// SVC stages it as a host-file venue request in the caller's own table;
    /// it never falls through to the unclaimed-call refusal. Red on main:
    /// staging declined it and `native_unstaged_exit` answered counted
    /// ENOSYS.
    #[test]
    fn native_host_file_stage_stages_a_fork_childs_inet_socket() {
        use carrick_personality_linux::native_host_file::HostFileStage;
        struct Resident;
        impl file::MemoryValidator for Resident {
            fn writable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
            fn readable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
        }
        let task = CurrentTask::new();
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            ..TrapFrame::default()
        };
        frame.x[8] = 198;
        frame.x[0] = 2; // AF_INET
        frame.x[1] = 1; // SOCK_STREAM
        let table = [3, 4, 5];
        let staged = native_host_file_stage(
            &frame,
            &task,
            &Resident,
            table,
            carrick_core_abi::service::ServiceOrigin::Descendant,
            |_| panic!("socket names no descriptor"),
            &mut |_| 0,
        );
        let Some(HostFileStage::Request { mut record, .. }) = staged else {
            panic!("a fork child's inet socket crosses to the host network: {staged:?}");
        };
        let view = carrick_core_abi::host_file::HostFileRequestView::parse(&mut record).unwrap();
        assert_eq!(view.header().table, table);
        assert_eq!(
            view.header().op,
            carrick_core_abi::host_file::HostFileOp::NetSyscall
        );
        let call = carrick_core_abi::host_file::NetCall::decode(view.input()).unwrap();
        assert_eq!(call.canonical, 198);
        assert_eq!(call.args[..3], [2, 1, 0]);
        assert!(call.segments().is_empty(), "socket stages no user memory");
        // The run root keeps its host route: its host-task descriptors are
        // the host dispatcher's.
        assert_eq!(
            native_host_file_stage(
                &frame,
                &task,
                &Resident,
                table,
                carrick_core_abi::service::ServiceOrigin::Initial,
                |_| panic!("socket names no descriptor"),
                &mut |_| 0,
            ),
            None
        );
        // A netlink socket is the carrier's too (#1906): the run's
        // synthetic netlink view (netlink accepts SOCK_DGRAM / SOCK_RAW).
        frame.x[0] = 16;
        frame.x[1] = 2;
        let staged = native_host_file_stage(
            &frame,
            &task,
            &Resident,
            table,
            carrick_core_abi::service::ServiceOrigin::Descendant,
            |_| panic!("socket names no descriptor"),
            &mut |_| 0,
        );
        assert!(
            matches!(staged, Some(HostFileStage::Request { .. })),
            "a fork child's netlink socket crosses: {staged:?}"
        );
        // AF_UNIX never crosses: a local socket is a compat-zone object,
        // and the carrier would make it a host one (#2847). It and any
        // other domain (AF_PACKET) have no venue: a counted ENOSYS.
        for domain in [1, 17] {
            frame.x[0] = domain;
            assert_eq!(
                native_host_file_stage(
                    &frame,
                    &task,
                    &Resident,
                    table,
                    carrick_core_abi::service::ServiceOrigin::Descendant,
                    |_| panic!("socket names no descriptor"),
                    &mut |_| 0,
                ),
                None,
                "a fork child's socket of domain {domain} stays unrouted"
            );
        }
    }

    /// #3834: ARM EL1 production staging (`native_host_file_stage`) answers
    /// known-but-unserved socket address families with `EAFNOSUPPORT`,
    /// unsupported protocols within served families (`AF_INET`, `AF_INET6`,
    /// `AF_NETLINK`) with `EPROTONOSUPPORT`, unsupported `AF_NETLINK` socket
    /// types with `ESOCKTNOSUPPORT`, and invalid socket types/flags with
    /// `EINVAL`, while keeping `AF_UNIX`/`AF_PACKET` unrouted (`None`) and
    /// valid carrier sockets crossing as `Request`.
    #[test]
    fn native_host_file_stage_answers_unsupported_socket_families_and_protocols() {
        use carrick_abi::{
            LINUX_AF_ALG, LINUX_AF_BLUETOOTH, LINUX_AF_CAN, LINUX_AF_INET, LINUX_AF_INET6,
            LINUX_AF_NETLINK, LINUX_AF_PACKET, LINUX_AF_QIPCRTR, LINUX_AF_RDS, LINUX_AF_TIPC,
            LINUX_AF_UNIX, LINUX_AF_UNSPEC, LINUX_AF_VSOCK, LINUX_EAFNOSUPPORT, LINUX_EINVAL,
            LINUX_EPROTONOSUPPORT, LINUX_ESOCKTNOSUPPORT, LINUX_IPPROTO_ICMP, LINUX_IPPROTO_ICMPV6,
            LINUX_IPPROTO_SCTP, LINUX_IPPROTO_TCP, LINUX_IPPROTO_UDP, LINUX_SOCK_CLOEXEC,
            LINUX_SOCK_DGRAM, LINUX_SOCK_NONBLOCK, LINUX_SOCK_RAW, LINUX_SOCK_RDM,
            LINUX_SOCK_SEQPACKET, LINUX_SOCK_STREAM,
        };
        use carrick_personality_linux::entry::SyscallResult;
        use carrick_personality_linux::native_host_file::HostFileStage;
        struct Resident;
        impl file::MemoryValidator for Resident {
            fn writable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
            fn readable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
        }
        let stage = |domain: i32, sock_type: i32, proto: i32| {
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                ..TrapFrame::default()
            };
            frame.x[8] = carrick_personality_linux::crossing::nr::SOCKET.raw();
            frame.x[0] = domain as i64 as u64;
            frame.x[1] = sock_type as i64 as u64;
            frame.x[2] = proto as i64 as u64;
            native_host_file_stage(
                &frame,
                &CurrentTask::new(),
                &Resident,
                [3, 4, 5],
                carrick_core_abi::service::ServiceOrigin::Descendant,
                |_| panic!("socket names no descriptor"),
                &mut |_| 0,
            )
        };
        // Known-but-unserved and invalid/out-of-range families -> EAFNOSUPPORT.
        for (domain, sock_type, proto) in [
            (LINUX_AF_UNSPEC, LINUX_SOCK_STREAM, 0),
            (LINUX_AF_RDS, LINUX_SOCK_SEQPACKET, 0),
            (LINUX_AF_CAN, LINUX_SOCK_RAW, 1),
            (LINUX_AF_TIPC, LINUX_SOCK_STREAM, 0),
            (LINUX_AF_BLUETOOTH, LINUX_SOCK_STREAM, 3),
            (LINUX_AF_ALG, LINUX_SOCK_SEQPACKET, 0),
            (LINUX_AF_VSOCK, LINUX_SOCK_STREAM, 0),
            (LINUX_AF_QIPCRTR, LINUX_SOCK_DGRAM, 0),
            (999, LINUX_SOCK_STREAM, 0),
            (-1, LINUX_SOCK_STREAM, 0),
        ] {
            assert_eq!(
                stage(domain, sock_type, proto),
                Some(HostFileStage::Returned(SyscallResult::from_errno(
                    LINUX_EAFNOSUPPORT
                ))),
                "domain={domain} type={sock_type} proto={proto}"
            );
        }
        // Invalid socket type, unknown flags, or negative INET/INET6 protocol -> EINVAL.
        for (domain, sock_type, proto) in [
            (LINUX_AF_CAN, 99, 0),
            (LINUX_AF_INET, 99, 0),
            (LINUX_AF_INET, LINUX_SOCK_STREAM | 0x0100_0000, 0),
            (LINUX_AF_NETLINK, 99, 0),
            (LINUX_AF_INET, LINUX_SOCK_STREAM, -1),
            (LINUX_AF_INET, LINUX_SOCK_DGRAM, -1),
            (LINUX_AF_INET, LINUX_SOCK_RDM, -1),
            (LINUX_AF_INET, LINUX_SOCK_SEQPACKET, -1),
            (LINUX_AF_INET, LINUX_SOCK_RAW, -1),
            (LINUX_AF_INET6, LINUX_SOCK_STREAM, -1),
            (LINUX_AF_INET6, LINUX_SOCK_DGRAM, -1),
            (LINUX_AF_INET6, LINUX_SOCK_RDM, -1),
            (LINUX_AF_INET6, LINUX_SOCK_SEQPACKET, -1),
            (LINUX_AF_INET6, LINUX_SOCK_RAW, -1),
        ] {
            assert_eq!(
                stage(domain, sock_type, proto),
                Some(HostFileStage::Returned(SyscallResult::from_errno(
                    LINUX_EINVAL
                ))),
                "invalid type/proto domain={domain} type={sock_type} proto={proto}"
            );
        }
        // Unsupported protocols within served families -> EPROTONOSUPPORT.
        for (domain, sock_type, proto) in [
            (LINUX_AF_INET, LINUX_SOCK_STREAM, LINUX_IPPROTO_UDP),
            (LINUX_AF_INET, LINUX_SOCK_DGRAM, LINUX_IPPROTO_TCP),
            (LINUX_AF_INET, LINUX_SOCK_DGRAM, LINUX_IPPROTO_ICMPV6),
            (LINUX_AF_INET, LINUX_SOCK_RAW, 0),
            (LINUX_AF_INET6, LINUX_SOCK_STREAM, LINUX_IPPROTO_UDP),
            (LINUX_AF_INET6, LINUX_SOCK_DGRAM, LINUX_IPPROTO_TCP),
            (LINUX_AF_INET6, LINUX_SOCK_DGRAM, LINUX_IPPROTO_ICMP),
            (LINUX_AF_NETLINK, LINUX_SOCK_DGRAM, 99),
            (LINUX_AF_NETLINK, LINUX_SOCK_RAW, -1),
        ] {
            assert_eq!(
                stage(domain, sock_type, proto),
                Some(HostFileStage::Returned(SyscallResult::from_errno(
                    LINUX_EPROTONOSUPPORT
                ))),
                "bad proto domain={domain} type={sock_type} proto={proto}"
            );
        }
        // Unsupported socket types for served families -> ESOCKTNOSUPPORT.
        for (domain, sock_type, proto) in [
            (LINUX_AF_NETLINK, LINUX_SOCK_STREAM, 0),
            (LINUX_AF_NETLINK, LINUX_SOCK_SEQPACKET, 0),
            (LINUX_AF_NETLINK, LINUX_SOCK_RDM, 0),
            (LINUX_AF_INET, LINUX_SOCK_RDM, 0),
            (LINUX_AF_INET6, LINUX_SOCK_RDM, 0),
            (LINUX_AF_INET, LINUX_SOCK_SEQPACKET, 0),
            (LINUX_AF_INET6, LINUX_SOCK_SEQPACKET, 0),
            (LINUX_AF_INET, LINUX_SOCK_SEQPACKET, LINUX_IPPROTO_SCTP),
            (LINUX_AF_INET6, LINUX_SOCK_SEQPACKET, LINUX_IPPROTO_SCTP),
            (LINUX_AF_INET, LINUX_SOCK_SEQPACKET, LINUX_IPPROTO_TCP),
        ] {
            assert_eq!(
                stage(domain, sock_type, proto),
                Some(HostFileStage::Returned(SyscallResult::from_errno(
                    LINUX_ESOCKTNOSUPPORT
                ))),
                "bad socktype domain={domain} type={sock_type} proto={proto}"
            );
        }
        // Valid carrier sockets still stage a venue request (including same-family ICMP/ICMPv6).
        let flags = LINUX_SOCK_NONBLOCK | LINUX_SOCK_CLOEXEC;
        for (domain, sock_type, proto) in [
            (LINUX_AF_INET, LINUX_SOCK_STREAM | flags, 0),
            (LINUX_AF_INET, LINUX_SOCK_STREAM, LINUX_IPPROTO_SCTP),
            (LINUX_AF_INET, LINUX_SOCK_DGRAM, LINUX_IPPROTO_ICMP),
            (LINUX_AF_INET6, LINUX_SOCK_DGRAM | flags, 0),
            (LINUX_AF_INET6, LINUX_SOCK_DGRAM, LINUX_IPPROTO_ICMPV6),
            (LINUX_AF_NETLINK, LINUX_SOCK_DGRAM | flags, 0),
        ] {
            assert!(
                matches!(
                    stage(domain, sock_type, proto),
                    Some(HostFileStage::Request { .. })
                ),
                "valid socket must stage request: domain={domain} type={sock_type} proto={proto}"
            );
        }
        // Owned unrouted domains stay None (counted ENOSYS on native).
        for domain in [LINUX_AF_UNIX, LINUX_AF_PACKET] {
            assert_eq!(stage(domain, LINUX_SOCK_STREAM, 0), None);
        }
    }

    /// #2418: a fork child's resolver message calls are host network
    /// crossings. glibc sends its A and AAAA queries with one `sendmmsg`
    /// and reads answers with `recvmsg`-shaped calls; ARM's production
    /// staging stages each call as one venue request whose segments are the
    /// caller's own headers, iovec arrays, buffers and socket address, at
    /// their user addresses. A receive's buffer is fitted to one record's
    /// data range in the staged iovec copy only. Red before: staging
    /// declined every message call and the child got a counted ENOSYS.
    #[test]
    fn native_host_file_stage_stages_a_fork_childs_resolver_messages() {
        use carrick_core_abi::host_file::{HostFileOp, HostFileRequestView, NetCall, NetSegment};
        use carrick_personality_linux::native_host_file::{
            DescriptionAccess, HostFileStage, NativeDescriptor,
        };
        struct Resident;
        impl file::MemoryValidator for Resident {
            fn writable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
            fn readable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
        }
        let address = |bytes: &[u8]| bytes.as_ptr().addr() as u64;
        let stage = |nr: u64, args: [u64; 4]| {
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                ..TrapFrame::default()
            };
            frame.x[8] = nr;
            frame.x[..4].copy_from_slice(&args);
            let staged = native_host_file_stage(
                &frame,
                &CurrentTask::new(),
                &Resident,
                [3, 4, 5],
                carrick_core_abi::service::ServiceOrigin::Descendant,
                |fd| {
                    assert_eq!(fd, 3);
                    Some(NativeDescriptor::HostBacked {
                        access: DescriptionAccess::ReadWrite,
                    })
                },
                &mut |_| 0,
            );
            let Some(HostFileStage::Request { mut record, .. }) = staged else {
                panic!("a fork child's message call crosses to the host network: {staged:?}");
            };
            let view = HostFileRequestView::parse(&mut record).unwrap();
            assert_eq!(view.header().op, HostFileOp::NetSyscall);
            assert_eq!(view.header().fd, 3);
            let call = NetCall::decode(view.input()).unwrap();
            let staged: Vec<(NetSegment, Option<Vec<u8>>)> = call
                .staged()
                .map(|(segment, bytes)| (segment, bytes.map(<[u8]>::to_vec)))
                .collect();
            (call.canonical, call.args, staged)
        };
        let segment = |bytes: &[u8], input: bool, output: bool| NetSegment {
            address: address(bytes),
            len: bytes.len() as u32,
            input,
            output,
        };
        let word = |value: u64| value.to_le_bytes();
        let iovec = |base: &[u8], len: u64| [word(address(base)), word(len)].concat();

        // sendmmsg(fd, msgs, 2, MSG_NOSIGNAL): two headers, each with one
        // iovec naming its query.
        let (a, aaaa) = (b"A-query".to_vec(), b"AAAA-query".to_vec());
        let iovecs = [iovec(&a, 7), iovec(&aaaa, 10)];
        let mut msgs = vec![0u8; 128];
        for (index, iov) in iovecs.iter().enumerate() {
            let header = &mut msgs[index * 64..];
            header[16..24].copy_from_slice(&word(address(iov)));
            header[24..32].copy_from_slice(&word(1));
        }
        let (canonical, args, staged) = stage(269, [3, address(&msgs), 2, 0x4000]);
        assert_eq!(
            (canonical, args[..4].to_vec()),
            (269, vec![3, address(&msgs), 2, 0x4000])
        );
        // Each header is read; only its `msg_len` is written back.
        assert_eq!(
            staged,
            [
                (segment(&msgs[..64], true, false), Some(msgs[..64].to_vec())),
                (segment(&msgs[56..60], false, true), None),
                (segment(&iovecs[0], true, false), Some(iovecs[0].clone())),
                (segment(&a, true, false), Some(a.clone())),
                (segment(&msgs[64..], true, false), Some(msgs[64..].to_vec())),
                (segment(&msgs[120..124], false, true), None),
                (segment(&iovecs[1], true, false), Some(iovecs[1].clone())),
                (segment(&aaaa, true, false), Some(aaaa.clone())),
            ]
        );

        // recvmsg(fd, &msg, 0) into a 100000-byte buffer with a name: the
        // header is read and its name, control and flag lengths written
        // back, the buffer is fitted to one record's range in the staged
        // iovec copy, and the name is written.
        let buffer = vec![0u8; 100_000];
        let name = vec![0u8; 28];
        let iov = iovec(&buffer, 100_000);
        let mut msg = vec![0u8; 56];
        msg[..8].copy_from_slice(&word(address(&name)));
        msg[8..12].copy_from_slice(&28u32.to_le_bytes());
        msg[16..24].copy_from_slice(&word(address(&iov)));
        msg[24..32].copy_from_slice(&word(1));
        let (canonical, _, staged) = stage(212, [3, address(&msg), 0, 0]);
        assert_eq!(canonical, 212);
        let fitted = iovec(
            &buffer,
            carrick_core_abi::host_file::NET_TRANSFER_MAX_BYTES as u64,
        );
        assert_eq!(
            staged,
            [
                (segment(&msg, true, false), Some(msg.clone())),
                (segment(&msg[8..12], false, true), None),
                (segment(&msg[40..48], false, true), None),
                (segment(&msg[48..52], false, true), None),
                (segment(&iov, true, false), Some(fitted)),
                (
                    segment(
                        &buffer[..carrick_core_abi::host_file::NET_TRANSFER_MAX_BYTES],
                        false,
                        true
                    ),
                    None
                ),
                (segment(&name, false, true), None),
            ]
        );
    }

    /// #2418 review P0-1 and P0-3: ARM's production staging of a fork
    /// child's message calls supplies every range the call writes back
    /// before the crossing (a received header on a page whose copy-on-write
    /// share is unbroken faults writable first), and a later batch entry
    /// that faults stages the entries before it: a refused supply moves
    /// them, as Linux answers the count moved. Red before: the header
    /// crossed unchecked and the later entry's fault was EFAULT.
    #[test]
    fn native_host_file_stage_supplies_a_fork_childs_message_ranges_first() {
        use carrick_core_abi::host_file::{HostFileRequestView, NetCall};
        use carrick_guest_arch::Access;
        use carrick_personality_linux::native_host_file::{
            DescriptionAccess, HostFileStage, NativeDescriptor,
        };
        /// Resident memory but for `hole`, not writable (`write`) or not
        /// readable.
        struct Hole {
            hole: core::ops::Range<u64>,
            write: bool,
        }
        impl Hole {
            fn cut(&self, user_va: u64, len: usize, write: bool) -> usize {
                if write == self.write
                    && user_va < self.hole.end
                    && user_va + len as u64 > self.hole.start
                {
                    return self.hole.start.saturating_sub(user_va) as usize;
                }
                len
            }
        }
        impl file::MemoryValidator for Hole {
            fn writable_bytes(&self, user_va: u64, len: usize) -> usize {
                self.cut(user_va, len, true)
            }
            fn readable_bytes(&self, user_va: u64, len: usize) -> usize {
                self.cut(user_va, len, false)
            }
        }
        let address = |bytes: &[u8]| bytes.as_ptr().addr() as u64;
        let stage = |validator: &Hole, nr: u64, args: [u64; 4]| {
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                ..TrapFrame::default()
            };
            frame.x[8] = nr;
            frame.x[..4].copy_from_slice(&args);
            native_host_file_stage(
                &frame,
                &CurrentTask::new(),
                validator,
                [3, 4, 5],
                carrick_core_abi::service::ServiceOrigin::Descendant,
                |_| {
                    Some(NativeDescriptor::HostBacked {
                        access: DescriptionAccess::ReadWrite,
                    })
                },
                &mut |_| 0,
            )
            .expect("a fork child's message call is staged")
        };
        let word = |value: u64| value.to_le_bytes();
        let buffer = vec![0u8; 32];
        let iov = [word(address(&buffer)), word(32)].concat();
        let mut msgs = vec![0u8; 128];
        for header in msgs.chunks_exact_mut(64) {
            header[16..24].copy_from_slice(&word(address(&iov)));
            header[24..32].copy_from_slice(&word(1));
        }
        let first = address(&msgs);
        // recvmsg: the header's `msg_controllen` is the first field
        // written back (no name): supplied writable first.
        let unwritable = Hole {
            hole: first..first + 64,
            write: true,
        };
        assert_eq!(
            stage(&unwritable, 212, [3, first, 0, 0]),
            HostFileStage::Fault {
                address: first + 40,
                access: Access::Write,
            }
        );
        // sendmmsg of two whose second header is unreadable.
        let unreadable = Hole {
            hole: first + 64..first + 128,
            write: false,
        };
        let staged = stage(&unreadable, 269, [3, first, 2, 0x4000]);
        assert_eq!(staged.fault(), Some((first + 64, Access::Read)));
        let HostFileStage::Request {
            mut record,
            output: Some(_),
            ..
        } = staged.refused()
        else {
            panic!("a refused supply sends the first message alone");
        };
        let view = HostFileRequestView::parse(&mut record).unwrap();
        assert_eq!(NetCall::decode(view.input()).unwrap().args[2], 1);
    }

    /// #1954: an ARM `write`/`writev` whose buffer is readable for 16 bytes
    /// and then unmapped stages the readable prefix behind a supply of the
    /// exact unmapped page, so a refused supply writes 16 bytes (Linux's
    /// short write), never EFAULT.
    #[test]
    fn native_host_file_stage_keeps_a_readable_prefix_before_an_unmapped_page() {
        use carrick_personality_linux::native_host_file::{DescriptionAccess, HostFileStage};
        /// Readable up to `end`, unmapped from there on.
        struct ReadableBelow(u64);
        impl file::MemoryValidator for ReadableBelow {
            fn writable_bytes(&self, _user_va: u64, _len: usize) -> usize {
                0
            }
            fn readable_bytes(&self, user_va: u64, len: usize) -> usize {
                (self.0.saturating_sub(user_va) as usize).min(len)
            }
        }
        #[repr(C, align(4096))]
        struct Page([u8; 4096]);
        let mut page = Box::new(Page([0; 4096]));
        page.0[4080..].copy_from_slice(b"0123456789abcdef");
        let base = page.0.as_ptr().addr() as u64;
        let unmapped = base + 4096;
        // The vector array sits in the readable page too.
        for (at, word) in [base + 4080, 8, base + 4088, 0x100001]
            .into_iter()
            .enumerate()
        {
            page.0[at * 8..at * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        let task = CurrentTask::new();
        let table = [3, 4, 5];
        // aarch64 write(1, base + 4080, 0x100001) and writev(1, iov, 2).
        for (nr, args) in [(64, [1, base + 4080, 0x100001]), (66, [1, base, 2])] {
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                ..TrapFrame::default()
            };
            frame.x[8] = nr;
            frame.x[..3].copy_from_slice(&args);
            let staged = native_host_file_stage(
                &frame,
                &task,
                &ReadableBelow(unmapped),
                table,
                carrick_core_abi::service::ServiceOrigin::Initial,
                |_| {
                    Some(NativeDescriptor::HostBacked {
                        access: DescriptionAccess::ReadWrite,
                    })
                },
                &mut |_| 0,
            )
            .expect("a host-backed write is staged");
            assert_eq!(
                staged.fault(),
                Some((unmapped, carrick_guest_arch::Access::Read)),
                "nr {nr}: supply the unmapped page, not the readable start: {staged:?}"
            );
            let HostFileStage::Request {
                mut record,
                output: None,
                ..
            } = staged.refused()
            else {
                panic!("nr {nr}: a refused supply writes the prefix");
            };
            let view =
                carrick_core_abi::host_file::HostFileRequestView::parse(&mut record).unwrap();
            assert_eq!(view.input(), b"0123456789abcdef", "nr {nr}");
            assert_eq!(view.header().table, table);
        }
    }

    /// #894: Rust std's startup `ppoll` over host-bound fds 0-2 (no events,
    /// zero timeout) from a native child. Its in-ring owner leaves the set
    /// unrouted (only the carrier observes host descriptions); the native
    /// venue must stage it as one readiness snapshot instead of letting it
    /// reach the carrier as a bare crossing that is refused with ENOSYS.
    #[test]
    fn native_mutation_staging_is_child_scoped_and_root_keeps_its_host_route() {
        use carrick_core_abi::service::ServiceOrigin;
        use carrick_personality_linux::native_host_file::{DescriptionAccess, HostFileStage};
        #[repr(align(4096))]
        struct Path([u8; 4096]);
        impl file::MemoryValidator for Path {
            fn readable_bytes(&self, address: u64, len: usize) -> usize {
                let base = self.0.as_ptr().addr() as u64;
                if address < base {
                    0
                } else {
                    (base + 4096).saturating_sub(address).min(len as u64) as usize
                }
            }
            fn writable_bytes(&self, address: u64, len: usize) -> usize {
                self.readable_bytes(address, len)
            }
        }
        let mut path = Path([0; 4096]);
        path.0[..4].copy_from_slice(b"path");
        let pointer = path.0.as_ptr().addr() as u64;
        let cwd = carrick_syscall_abi::LINUX_AT_FDCWD;
        let task = CurrentTask::new();
        for (ordinal, args) in [
            (34, [cwd, pointer, 0o755, 0, 0, 0]),
            (35, [cwd, pointer, 0, 0, 0, 0]),
            (36, [pointer, cwd, pointer, 0, 0, 0]),
            (37, [cwd, pointer, cwd, pointer, 0, 0]),
            (38, [cwd, pointer, cwd, pointer, 0, 0]),
            (276, [cwd, pointer, cwd, pointer, 1, 0]),
            (88, [cwd, pointer, 0, 0, 0, 0]),
            (45, [pointer, 1, 0, 0, 0, 0]),
            (46, [1, 1, 0, 0, 0, 0]),
            // #2206: `mkdir -p`'s fchdir into each created ancestor.
            (50, [3, 0, 0, 0, 0, 0]),
        ] {
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                ..TrapFrame::default()
            };
            frame.x[..6].copy_from_slice(&args);
            frame.x[8] = ordinal;
            let descriptor = |_| {
                Some(NativeDescriptor::HostBacked {
                    access: DescriptionAccess::ReadWrite,
                })
            };
            assert_eq!(
                native_host_file_stage(
                    &frame,
                    &task,
                    &path,
                    [3, 4, 5],
                    ServiceOrigin::Initial,
                    descriptor,
                    &mut |_| 0,
                ),
                None,
                "initial ordinal {ordinal} keeps its host wrapper"
            );
            assert!(
                matches!(
                    native_host_file_stage(
                        &frame,
                        &task,
                        &path,
                        [3, 4, 5],
                        ServiceOrigin::Descendant,
                        descriptor,
                        &mut |_| 0,
                    ),
                    Some(HostFileStage::Request { .. })
                ),
                "child ordinal {ordinal} stages"
            );
        }
    }

    #[test]
    fn native_ppoll_over_host_stdio_crosses_as_a_readiness_snapshot() {
        use carrick_personality_linux::native_host_file::{
            DescriptionAccess, HostFileStage, InZoneKind,
        };
        struct Resident;
        impl file::MemoryValidator for Resident {
            fn writable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
            fn readable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
        }
        let task = CurrentTask::new();
        let mut pollfds = [0u8; 24];
        for (fd, entry) in pollfds.chunks_exact_mut(8).enumerate() {
            entry[..4].copy_from_slice(&(fd as i32).to_le_bytes());
        }
        let timespec = [0u8; 16];
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            ..TrapFrame::default()
        };
        frame.x[8] = carrick_syscall_abi::nr::PPOLL.raw();
        frame.x[0] = pollfds.as_mut_ptr().addr() as u64;
        frame.x[1] = 3;
        frame.x[2] = timespec.as_ptr().addr() as u64;
        frame.x[3] = 0;
        frame.x[4] = 8;
        let table = [3, 4, 5];
        let host = |_| {
            Some(NativeDescriptor::HostBacked {
                access: DescriptionAccess::ReadWrite,
            })
        };
        let Some(HostFileStage::Request {
            mut record,
            output,
            resolves_path,
            map,
            chdir,
        }) = native_host_file_stage(
            &frame,
            &task,
            &Resident,
            table,
            carrick_core_abi::service::ServiceOrigin::Descendant,
            host,
            &mut |_| panic!("a poll releases no mapping sources"),
        )
        else {
            panic!("a host-bound ppoll from a native process must stage a readiness snapshot");
        };
        assert!(!resolves_path && map.is_none() && !chdir);
        let output = output.expect("the pollfd array is the reply");
        assert_eq!(output.address, frame.x[0]);
        assert_eq!(output.len, pollfds.len());
        let view = carrick_core_abi::host_file::HostFileRequestView::parse(&mut record).unwrap();
        assert_eq!(
            view.header().op,
            carrick_core_abi::host_file::HostFileOp::Poll
        );
        assert_eq!(view.header().table, table);
        assert_eq!(
            view.header().args[0],
            carrick_core_abi::host_file::PollWait::Snapshot.raw()
        );
        assert_eq!(view.input(), pollfds);
        // The carrier's snapshot: stderr has hung up.
        let mut reply = pollfds;
        reply[22..24].copy_from_slice(&carrick_syscall_abi::LINUX_POLLHUP.to_le_bytes());
        view.reply(1, &reply).unwrap();
        let result = carrick_personality_linux::native_host_file::completion(&record, Some(output))
            .deliver(&mut |address, bytes| {
                assert_eq!(address, pollfds.as_ptr().addr() as u64);
                pollfds.copy_from_slice(bytes);
                true
            });
        assert_eq!(result.raw(), 1, "readiness, not ENOSYS");
        assert_eq!(pollfds, reply);

        // A mixed set keeps its route: the carrier cannot observe the pipe.
        assert_eq!(
            native_host_file_stage(
                &frame,
                &task,
                &Resident,
                table,
                carrick_core_abi::service::ServiceOrigin::Descendant,
                |fd| Some(if fd == 0 {
                    NativeDescriptor::InZone(InZoneKind::Pipe(
                        carrick_syscall_abi::LinuxPipeIdentity::new(1, 1),
                    ))
                } else {
                    NativeDescriptor::HostBacked {
                        access: DescriptionAccess::ReadWrite,
                    }
                }),
                &mut |_| 0
            ),
            None
        );
    }

    #[test]
    fn native_exec_capture_routes_a_nonresident_argument_to_fault_supply() {
        struct RefusePage(u64);

        impl file::MemoryValidator for RefusePage {
            fn writable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }

            fn readable_bytes(&self, user_va: u64, len: usize) -> usize {
                if user_va & !4095 == self.0 & !4095 {
                    0
                } else {
                    len
                }
            }
        }

        let task = CurrentTask::new();
        let path = b"/bin/static\0";
        let arg = b"static\0";
        let argv = [arg.as_ptr().addr() as u64, 0];
        let envp = [0_u64];
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            ..TrapFrame::default()
        };
        frame.x[8] = 221;
        frame.x[0] = path.as_ptr().addr() as u64;
        frame.x[1] = argv.as_ptr().addr() as u64;
        frame.x[2] = envp.as_ptr().addr() as u64;

        let request = crate::exec_stage::ExecStageRequest {
            call: carrick_core_abi::service::ExecCall::Execve,
            path: frame.x[0],
            argv: frame.x[1],
            envp: frame.x[2],
        };
        let staged = native_exec_stage_request(&task, &RefusePage(frame.x[1]), request).unwrap();
        let NativeExecStage::Fault(fault) = staged else {
            panic!("nonresident argv did not select page supply");
        };
        assert_eq!(fault.address.raw(), frame.x[1]);
        assert_eq!(fault.access, carrick_guest_arch::Access::Read);
        assert_eq!(fault.cause, carrick_guest_arch::FaultCause::Translation);
    }

    #[test]
    fn host_loaded_arm_task_keeps_terminal_calls_on_legacy_route() {
        assert!(
            !arm_process_call_claimed(94, 0, RootExecServer::HostForward, || {
                NativeThreadGroupOwner::Unowned
            }),
            "exit_group"
        );
        assert!(
            !arm_process_call_claimed(93, 0, RootExecServer::HostForward, || {
                NativeThreadGroupOwner::Unowned
            }),
            "exit"
        );
        assert!(
            !arm_process_call_claimed(95, 0, RootExecServer::HostForward, || {
                NativeThreadGroupOwner::Unowned
            }),
            "waitid"
        );
        assert!(
            arm_process_call_claimed(220, 0, RootExecServer::HostForward, || {
                NativeThreadGroupOwner::Unowned
            }),
            "first fork"
        );
        assert!(
            arm_process_call_claimed(94, 0, RootExecServer::HostForward, || {
                NativeThreadGroupOwner::ForkChild
            }),
            "native child exit"
        );
        assert!(
            arm_process_call_claimed(93, 0, RootExecServer::HostForward, || {
                NativeThreadGroupOwner::ForkChild
            }),
            "native thread exit"
        );
        assert!(
            arm_process_call_claimed(95, 0, RootExecServer::HostForward, || {
                NativeThreadGroupOwner::ForkChild
            }),
            "native child waitid"
        );
        // Only a ring-owned fork child's execve is the owner's: a root or
        // host-loaded task execs through the host with its live authority.
        assert!(
            arm_process_call_claimed(221, 0, RootExecServer::HostForward, || {
                NativeThreadGroupOwner::ForkChild
            }),
            "native child execve"
        );
        for owner in [
            NativeThreadGroupOwner::Root,
            NativeThreadGroupOwner::Unowned,
        ] {
            assert!(
                !arm_process_call_claimed(221, 0, RootExecServer::HostForward, || owner),
                "{owner:?} execve"
            );
        }
        // execveat follows execve (#1530): a fork child has no host task,
        // so its execveat is the native owner's, never a host exit.
        assert!(
            arm_process_call_claimed(281, 0, RootExecServer::HostForward, || {
                NativeThreadGroupOwner::ForkChild
            }),
            "native child execveat"
        );
        for owner in [
            NativeThreadGroupOwner::Root,
            NativeThreadGroupOwner::Unowned,
        ] {
            assert!(
                !arm_process_call_claimed(281, 0, RootExecServer::HostForward, || owner),
                "{owner:?} execveat"
            );
        }
        assert!(!arm_process_call_claimed(
            62,
            0,
            RootExecServer::HostForward,
            || panic!("ordinary lseek queried registry")
        ));
    }

    /// The root's exec is the native owner's exactly where its carrier
    /// published a ring venue for it (#4225): soft A64's root leader. HVF
    /// and every carrier without the row keep forwarding it to the host, and
    /// a non-leader root thread on a ring venue is left unrouted.
    #[test]
    fn arm_root_exec_follows_the_published_root_exec_venue() {
        use super::super::native_process_runtime::NativeThreadGroupOwner;
        use carrick_core_abi::carrier_capabilities::{CarrierCapabilities, RootExec};

        let record = |root_exec: RootExec| {
            CarrierCapabilities::decode_from_wire(
                (1 << 16) | (1 << 8) | 1,
                1,
                (root_exec as u64) << 52,
            )
            .expect("decodable record")
        };
        assert_eq!(record(RootExec::Ring).root_exec(), RootExec::Ring);
        assert_eq!(
            RootExecServer::for_arm_capabilities(Some(record(RootExec::Ring)), true),
            RootExecServer::NativeService
        );
        assert_eq!(
            RootExecServer::for_arm_capabilities(Some(record(RootExec::Ring)), false),
            RootExecServer::NoCustody
        );
        for leader in [true, false] {
            assert_eq!(
                RootExecServer::for_arm_capabilities(Some(record(RootExec::HostForward)), leader),
                RootExecServer::HostForward
            );
            assert_eq!(
                RootExecServer::for_arm_capabilities(None, leader),
                RootExecServer::HostForward
            );
        }
        // An unclaimed exec on a ring venue never keeps the host route; a
        // host-forward venue keeps the owner's.
        for owner in [
            NativeThreadGroupOwner::Root,
            NativeThreadGroupOwner::Unowned,
            NativeThreadGroupOwner::ForkChild,
        ] {
            for root in [RootExecServer::NativeService, RootExecServer::NoCustody] {
                assert!(root.is_ring_venue());
                assert_eq!(
                    unclaimed_native_exec(root, owner),
                    UnclaimedNativeSyscall::CountedEnosys,
                    "{root:?} {owner:?}"
                );
            }
            assert!(!RootExecServer::HostForward.is_ring_venue());
            assert_eq!(
                unclaimed_native_exec(RootExecServer::HostForward, owner),
                unclaimed_native_syscall(owner)
            );
        }
        for nr in [221, 281] {
            assert!(arm_process_call_claimed(
                nr,
                0,
                RootExecServer::NativeService,
                || NativeThreadGroupOwner::Root
            ));
            for root in [RootExecServer::HostForward, RootExecServer::NoCustody] {
                assert!(!arm_process_call_claimed(nr, 0, root, || {
                    NativeThreadGroupOwner::Root
                }));
            }
            // A host-loaded task never execs through the ring.
            assert!(!arm_process_call_claimed(
                nr,
                0,
                RootExecServer::NativeService,
                || NativeThreadGroupOwner::Unowned
            ));
        }
    }

    /// `fexecve` from a native fork child (#1530): libc issues
    /// `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`. Before, the owner left
    /// it unclaimed, so it left the guest as a raw host syscall exit with no
    /// host task to serve it, and the carrier died. Now it is claimed, it
    /// stages as the descriptor form of the exec request, and any syscall a
    /// fork child's owner leaves unclaimed is a counted ENOSYS in ring.
    #[test]
    fn native_fork_child_fexecve_is_claimed_staged_and_never_a_host_exit() {
        use super::super::native_process_runtime::NativeThreadGroupOwner;

        // Claimed for the fork child, as the production gate asks it.
        assert!(arm_process_call_claimed(
            281,
            0,
            RootExecServer::HostForward,
            || { NativeThreadGroupOwner::ForkChild }
        ));

        // Staged with the descriptor and flags, and an empty path.
        struct Resident;
        impl file::MemoryValidator for Resident {
            fn writable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
            fn readable_bytes(&self, _user_va: u64, len: usize) -> usize {
                len
            }
        }
        let task = CurrentTask::new();
        let empty = b"\0";
        let arg = b"sh\0";
        let argv = [arg.as_ptr().addr() as u64, 0];
        let envp = [0_u64];
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            ..TrapFrame::default()
        };
        frame.x[8] = 281;
        frame.x[0] = 3;
        frame.x[1] = empty.as_ptr().addr() as u64;
        frame.x[2] = argv.as_ptr().addr() as u64;
        frame.x[3] = envp.as_ptr().addr() as u64;
        frame.x[4] = carrick_abi::LINUX_AT_EMPTY_PATH;
        let request = crate::exec_stage::ExecStageRequest {
            call: carrick_core_abi::service::ExecCall::Execveat {
                dirfd: frame.x[0] as i32,
                flags: frame.x[4] as u32,
            },
            path: frame.x[1],
            argv: frame.x[2],
            envp: frame.x[3],
        };
        let Some(NativeExecStage::Payload(payload)) =
            native_exec_stage_request(&task, &Resident, request)
        else {
            panic!("fexecve did not stage an exec request");
        };
        let view = carrick_core_abi::service::ExecPayloadView::parse(&payload).unwrap();
        assert_eq!(
            view.call(),
            carrick_core_abi::service::ExecCall::Execveat {
                dirfd: 3,
                flags: carrick_abi::LINUX_AT_EMPTY_PATH as u32
            }
        );
        assert!(view.path().is_empty());

        // The one route decision for an unclaimed native syscall: a fork
        // child (no host task) is answered in ring; a root keeps the host.
        assert_eq!(
            unclaimed_native_syscall(NativeThreadGroupOwner::ForkChild),
            UnclaimedNativeSyscall::CountedEnosys
        );
        for owner in [
            NativeThreadGroupOwner::Root,
            NativeThreadGroupOwner::Unowned,
        ] {
            assert_eq!(
                unclaimed_native_syscall(owner),
                UnclaimedNativeSyscall::HostRoute
            );
        }
        let counters = Counters::new();
        assert_eq!(
            refuse_unclaimed_native_syscall(
                &mut frame,
                &counters,
                carrick_core_abi::service::ServiceOrigin::Descendant
            ),
            Action::Served
        );
        assert_eq!(frame.x[0] as i64, -38);
        assert_eq!(counters.refused[281].load(Ordering::Relaxed), 1);
    }

    /// #1941: a fork child's admitted private futex wake always finishes in
    /// ring. A forward of one reaching the final capture is the typed
    /// invariant break, never the counted ENOSYS that lost the child's wake.
    /// An admitted wait may legitimately decline (timed while switched in,
    /// exhausted entry pool) and keeps the counted ENOSYS, as does an
    /// unported futex operation; a root keeps its host route.
    #[test]
    fn native_fork_child_futex_wake_forward_is_an_invariant_break() {
        use super::super::native_process_runtime::NativeThreadGroupOwner;
        use carrick_personality_linux::sched::{
            FUTEX_WAIT_PRIVATE, FUTEX_WAKE_BITSET_PRIVATE, FUTEX_WAKE_PRIVATE,
        };

        let futex = |op: u64, count: u64, mask: u64| {
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                ..TrapFrame::default()
            };
            frame.x[8] = 98;
            frame.x[0] = 0x2d9e18;
            frame.x[1] = op;
            frame.x[2] = count;
            frame.x[5] = mask;
            frame
        };
        let task = CurrentTask::new();
        for mut frame in [
            futex(FUTEX_WAKE_PRIVATE, 1, 0),
            futex(FUTEX_WAKE_BITSET_PRIVATE, 1, u64::from(u32::MAX)),
        ] {
            let counters = Counters::new();
            assert_eq!(
                native_unstaged_exit(
                    &mut frame,
                    &task.linux,
                    Action::Forward,
                    crate::cow_resolver::FaultExit::default(),
                    || NativeThreadGroupOwner::ForkChild,
                    &counters,
                ),
                NativeUnstagedExit::OwnedFamilyForward,
                "op {:#x}",
                frame.x[1]
            );
            assert_eq!(frame.x[0], 0x2d9e18, "no errno written");
            assert_eq!(counters.refused[98].load(Ordering::Relaxed), 0);
            assert_eq!(counters.refused_child[98].load(Ordering::Relaxed), 0);
        }
        assert_eq!(
            NativeInvariant::OwnedFamilyForward.fatal_reason(),
            carrick_el1_abi::EntryBindingFatalReason::OwnedFamilyForward
        );
        assert_eq!(
            carrick_el1_abi::EntryBindingFatalReason::from_raw(
                carrick_el1_abi::EntryBindingFatalReason::OwnedFamilyForward as u64
            ),
            Some(carrick_el1_abi::EntryBindingFatalReason::OwnedFamilyForward)
        );

        // An admitted wait's decline and an operation the family does not
        // serve (FUTEX_REQUEUE_PRIVATE) keep the counted ENOSYS.
        for op in [FUTEX_WAIT_PRIVATE, 128 | 3] {
            let counters = Counters::new();
            let mut frame = futex(op, 1, 0);
            assert_eq!(
                native_unstaged_exit(
                    &mut frame,
                    &task.linux,
                    Action::Forward,
                    crate::cow_resolver::FaultExit::default(),
                    || NativeThreadGroupOwner::ForkChild,
                    &counters,
                ),
                NativeUnstagedExit::Refused(Action::Served),
                "op {op:#x}"
            );
            assert_eq!(frame.x[0] as i64, -38);
            assert_eq!(counters.refused_child[98].load(Ordering::Relaxed), 1);
        }

        // A root keeps its host route for the same call: the plain forward
        // its carrier serves under the process's authority (#4125).
        let counters = Counters::new();
        let mut frame = futex(FUTEX_WAKE_PRIVATE, 1, 0);
        assert_eq!(
            native_unstaged_exit(
                &mut frame,
                &task.linux,
                Action::Forward,
                crate::cow_resolver::FaultExit::default(),
                || NativeThreadGroupOwner::Root,
                &counters,
            ),
            NativeUnstagedExit::Declined
        );
        assert_eq!(counters.refused[98].load(Ordering::Relaxed), 0);
    }

    /// The production order of an owned native entry no stage served
    /// (#1530): the unclaimed-syscall decision runs before the crossing
    /// capture, so a fork child's unclaimed call is one counted in-ring
    /// ENOSYS and never also a carrier crossing. Red if the crossing capture
    /// wins: the fork child's call would park as `Crossing`.
    #[test]
    fn native_fork_child_unclaimed_syscall_is_refused_before_any_crossing() {
        use super::super::native_process_runtime::NativeThreadGroupOwner;
        use carrick_core_abi::service::ServiceOperation;
        use carrick_guest_arch::NativeOrdinal;

        let svc = |nr: u64| {
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                ..TrapFrame::default()
            };
            frame.x[8] = nr;
            frame.x[0] = 0xfeed;
            frame
        };
        let task = CurrentTask::new();

        // A fork child: refused in ring, counted once, no operation.
        let counters = Counters::new();
        let mut frame = svc(451);
        assert_eq!(
            native_unstaged_exit(
                &mut frame,
                &task.linux,
                Action::Forward,
                crate::cow_resolver::FaultExit::default(),
                || NativeThreadGroupOwner::ForkChild,
                &counters,
            ),
            NativeUnstagedExit::Refused(Action::Served)
        );
        assert_eq!(frame.x[0] as i64, -38);
        assert_eq!(counters.refused[451].load(Ordering::Relaxed), 1);
        assert_eq!(counters.refused_child[451].load(Ordering::Relaxed), 1);
        assert_eq!(counters.venue_refused[451].load(Ordering::Relaxed), 0);
        assert_eq!(counters.served[451].load(Ordering::Relaxed), 1);

        // A root's member or an unadmitted task keeps its host route: the
        // plain forward its carrier serves under the process's authority,
        // as x86 CPL0's Forward arm (#4125). Never a `Crossing` service no
        // carrier supplies; the frame is untouched and nothing is counted.
        for owner in [
            NativeThreadGroupOwner::Root,
            NativeThreadGroupOwner::Unowned,
        ] {
            let counters = Counters::new();
            let mut frame = svc(451);
            let exit = native_unstaged_exit(
                &mut frame,
                &task.linux,
                Action::Forward,
                crate::cow_resolver::FaultExit::default(),
                || owner,
                &counters,
            );
            assert_ne!(
                exit,
                NativeUnstagedExit::Operation(ServiceOperation::Crossing {
                    ordinal: NativeOrdinal::new(451)
                }),
                "{owner:?}: a host-routed syscall became a Crossing service no carrier serves"
            );
            assert_eq!(exit, NativeUnstagedExit::Declined, "{owner:?}");
            assert_eq!(frame.x[0], 0xfeed);
            assert_eq!(frame.x[8], 451);
            assert_eq!(counters.refused[451].load(Ordering::Relaxed), 0);
            assert_eq!(counters.venue_refused[451].load(Ordering::Relaxed), 0);
            assert_eq!(counters.served[451].load(Ordering::Relaxed), 0);
        }

        // Not a syscall: a fork child's breakpoint stays its exception
        // service, and the owner is never asked.
        let counters = Counters::new();
        let mut frame = TrapFrame {
            esr: 0x3c << 26,
            ..TrapFrame::default()
        };
        assert!(matches!(
            native_unstaged_exit(
                &mut frame,
                &task.linux,
                Action::Forward,
                crate::cow_resolver::FaultExit::default(),
                || panic!("an exception asks no syscall route"),
                &counters,
            ),
            NativeUnstagedExit::Operation(ServiceOperation::Exception(_))
        ));
    }

    #[test]
    fn refused_native_termination_never_returns_to_el0() {
        assert!(arm_process_refusal_must_abort(94), "exit_group");
        assert!(arm_process_refusal_must_abort(93), "exit");
        assert!(
            !arm_process_refusal_must_abort(260),
            "waitid may report errno"
        );
    }

    #[test]
    fn refused_owned_process_return_retains_one_completed_boundary() {
        let mut frame = TrapFrame::default();
        frame.x[8] = 435;
        frame.x[0] = 0xfeed;
        let tasks = [CurrentTask::new()];
        let counters = Counters::default();
        assert_eq!(
            refuse_owner_process_call(&mut frame, &counters, &tasks),
            Action::ServedWithWork
        );
        assert_eq!(frame.x[0] as i64, -38);
        assert_eq!(tasks[0].linux.orig_arg0.load(Ordering::Relaxed), 0xfeed);
        assert_eq!(
            tasks[0].linux.take_served_boundary(),
            Some(carrick_el1_abi::ServedBoundary::Completed)
        );
        assert_eq!(tasks[0].linux.take_served_boundary(), None);
        assert_eq!(counters.served[435].load(Ordering::Relaxed), 1);
    }

    #[test]
    fn absent_file_venue_forwards_without_answering_from_empty_tables() {
        let mut frame = TrapFrame::default();
        frame.x[0] = 7;
        frame.x[8] = 62; // lseek
        let tasks = [CurrentTask::new()];
        let counters = Counters::default();
        let action = dispatch_syscall_with_lifecycle(
            &mut frame,
            &counters,
            &tasks,
            &[],
            &[],
            &[],
            &[],
            &InotifyNameCache::new(),
            None::<Zone<'_, sched::FakeCpu, sched::HardwareUserWord>>,
            None,
            None,
            None,
            |_| core::ptr::null_mut(),
        );
        assert_eq!(action, Action::Forward);
        assert_eq!(frame.x[0], 7);
        assert_eq!(counters.forwarded[62].load(Ordering::Relaxed), 1);
        assert_eq!(counters.served[62].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn invalid_lifecycle_entry_does_not_publish_result_or_original_argument() {
        use super::super::thread_setup::{LifecycleThread, LifecycleVenue};
        use carrick_el1_abi::{LifecycleHatches, ThreadControlSlot, ThreadLifecyclePage};
        struct Venue {
            page: ThreadLifecyclePage,
            control: ThreadControlSlot,
        }
        impl LifecycleVenue for Venue {
            fn thread<'a>(&'a self, task: &'a CurrentTask) -> Option<LifecycleThread<'a>> {
                task.execution.generation.store(
                    carrick_el1_abi::SnapshotGeneration::from_raw(12),
                    Ordering::Release,
                );
                Some(LifecycleThread {
                    page: &self.page,
                    slot: &self.control,
                })
            }
            fn born_slot(
                &self,
                _: &ThreadLifecyclePage,
                _: carrick_el1_abi::EntryRef,
            ) -> Option<&ThreadControlSlot> {
                None
            }
        }
        for scale in [1, 2, 8] {
            for _ in 0..scale {
                let venue = Venue {
                    page: ThreadLifecyclePage::with_hatches(LifecycleHatches::ON),
                    control: ThreadControlSlot::new(),
                };
                assert!(venue.control.publish_visible_tid(41));
                let tasks = [CurrentTask::new()];
                tasks[0].set(
                    carrick_el1_abi::El1TaskId::from_linux_tid(41),
                    carrick_el1_abi::SnapshotGeneration::from_raw(11),
                    5,
                );
                tasks[0].linux.orig_arg0.store(77, Ordering::Relaxed);
                let counters = Counters::default();
                let mut frame = TrapFrame::default();
                frame.x[0] = 0xfeed;
                frame.x[8] = 178;
                let mut pending = El1PendingFamilies {
                    futex_argument0: None,
                    handoff: None,
                    #[cfg(test)]
                    lifecycle_user: None,
                    frame: &mut frame,
                    counters: &counters,
                    current_tasks: &tasks,
                    fd_map: &[],
                    object_table: &[],
                    open_table: &[],
                    inotify_table: &[],
                    name_cache: &InotifyNameCache::new(),
                    zone: None::<Zone<'_, sched::FakeCpu, sched::HardwareUserWord>>,
                    ipc: None,
                    lifecycle: Some(&venue),
                    process: None::<&mut dyn carrick_personality_linux::lifecycle::ProcessNative>,
                    source: None,
                    anonymous: None,
                    cache_lookup: |_| core::ptr::null_mut(),
                };
                assert_eq!(
                    carrick_personality_linux::dispatch::dispatch(178, u64::MAX, &mut pending),
                    carrick_personality_linux::dispatch::CompletionRoute::InvalidCompletion
                );
                assert_eq!(frame.x[0], 0xfeed);
                assert_eq!(tasks[0].linux.orig_arg0.load(Ordering::Relaxed), 77);
                assert_eq!(counters.served[178].load(Ordering::Relaxed), 0);
                assert_eq!(tasks[0].linux.served_word(), 0);
            }
        }
    }

    #[test]
    fn stale_futex_handoffs_refuse_the_initiating_entry() {
        use carrick_el1_abi::{Claim, ThreadIdentity};
        use carrick_personality_linux::dispatch::CompletionRoute;
        use carrick_sched_core::{BoundedSpin, ExecutionSlot};
        struct StaleUser<'a> {
            zone: &'a ZoneTables,
            record: carrick_sched_core::RecordId,
            identity: ThreadIdentity,
            mutation: u8,
        }
        impl sched::UserWord for StaleUser<'_> {
            fn read_u32(&self, task: &CurrentTask, _: u64) -> Option<u32> {
                let slot = SlotId::new(0);
                match self.mutation {
                    0 => task.execution.generation.store(
                        carrick_el1_abi::SnapshotGeneration::from_raw(12),
                        Ordering::Release,
                    ),
                    1 => {
                        let mm = self.identity.mm;
                        let address = (0x2000..0x2400)
                            .step_by(4)
                            .find(|address| {
                                ZoneTables::bucket_of_with_context(mm, *address)
                                    != ZoneTables::bucket_of_with_context(mm, 0x1000)
                            })
                            .unwrap();
                        let guard = self
                            .zone
                            .lock(
                                ZoneTables::bucket_of_with_context(mm, address),
                                &BoundedSpin(1024),
                            )
                            .unwrap();
                        let sequence = self.zone.next_seq(self.record);
                        self.zone
                            .enqueue(&guard, self.record, sequence, mm, address, u32::MAX, 0)
                            .unwrap();
                        assert!(
                            self.zone
                                .publish_guest_park(&guard, slot, self.record, sequence)
                        );
                        self.zone.clear_current(slot);
                        let mut effects = carrick_sched_core::WakeEffects::default();
                        assert_eq!(
                            self.zone.wake_placed(
                                guard,
                                mm,
                                address,
                                u32::MAX,
                                1,
                                slot,
                                &mut effects
                            ),
                            1
                        );
                        assert!(
                            self.zone
                                .switch_in(slot, &carrick_sched_core::OwedPasses::new())
                                .is_some()
                        );
                    }
                    _ => {
                        self.zone.clear_current(slot);
                        self.zone.free_record(self.record);
                        let replacement = self.zone.alloc_record(self.identity).unwrap();
                        assert!(
                            self.zone
                                .requeue_preempted(
                                    slot,
                                    replacement,
                                    &carrick_sched_core::OwedPasses::new()
                                )
                                .is_queued()
                        );
                        assert!(
                            self.zone
                                .switch_in(slot, &carrick_sched_core::OwedPasses::new())
                                .is_some()
                        );
                    }
                }
                // Bound native idle; no fake family outcome or continuation.
                task.linux.mark_pending_host_work();
                Some(0)
            }
            fn read_u64(&self, _: &CurrentTask, _: u64) -> Option<u64> {
                None
            }
        }
        for scale in [1, 2, 8] {
            for mutation in 0..3 {
                for switched in [false, true] {
                    for _ in 0..scale {
                        // SAFETY: ZoneTables permits zero initialization; the
                        // box owns its lazily committed mapping.
                        let zone =
                            unsafe { carrick_zeroed_pages::ZeroedBox::<ZoneTables>::new_zeroed() };
                        let slot = SlotId::new(0);
                        zone.drive(slot, 3, &carrick_sched_core::OwedPasses::new());
                        zone.publish_slot(slot, 7, None, 0, &carrick_sched_core::OwedPasses::new());
                        let here = ExecutionSlot::zone(slot);
                        zone.occupancy.vacate_any(here);
                        assert!(zone.occupancy.replace(here, 0, 7));
                        zone.enter_guest(slot);
                        let space = zone.spaces.publish_closed(7, 0x7000, 0x7000).unwrap();
                        zone.spaces.open(space);
                        assert!(zone.install_space(slot, 7).is_some());
                        let identity = ThreadIdentity {
                            tid: 41,
                            serial: 1041,
                            mm: 7,
                            file_table: 5,
                            generation: if mutation == 0 { 11 } else { 0 },
                            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                            affinity: 0,
                            lifecycle_page: 0x1000,
                            control_slot: 0x2000,
                        };
                        let record = zone.alloc_record(identity).unwrap();
                        assert!(
                            zone.requeue_preempted(
                                slot,
                                record,
                                &carrick_sched_core::OwedPasses::new()
                            )
                            .is_queued()
                        );
                        assert_eq!(
                            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
                            Some(record)
                        );
                        assert!(matches!(zone.record(record).claim(), Claim::OnCpu { .. }));
                        if switched {
                            let successor = zone
                                .alloc_record(ThreadIdentity {
                                    tid: 42,
                                    serial: 1042,
                                    generation: 12,
                                    ..identity
                                })
                                .unwrap();
                            assert!(
                                zone.requeue_preempted(
                                    slot,
                                    successor,
                                    &carrick_sched_core::OwedPasses::new()
                                )
                                .is_queued()
                            );
                        }
                        let tasks = [CurrentTask::new()];
                        tasks[0].set(
                            carrick_el1_abi::El1TaskId::from_linux_tid(41),
                            carrick_el1_abi::SnapshotGeneration::from_raw(identity.generation),
                            5,
                        );
                        tasks[0].mm.key.store(7, Ordering::Release);
                        tasks[0].mm.thread_generation.store(1041, Ordering::Release);
                        let counters = Counters::default();
                        let mut cpu = sched::FakeCpu::default();
                        let user = StaleUser {
                            zone: &zone,
                            record,
                            identity,
                            mutation,
                        };
                        let mut frame = TrapFrame::default();
                        frame.x[..6].copy_from_slice(&[0x1000, 128, 0, 0, 0, 0]);
                        frame.x[8] = 98;
                        frame.elr = 0x4000;
                        let mut pending = El1PendingFamilies {
                            futex_argument0: None,
                            handoff: None,
                            #[cfg(test)]
                            lifecycle_user: None,
                            frame: &mut frame,
                            counters: &counters,
                            current_tasks: &tasks,
                            fd_map: &[],
                            object_table: &[],
                            open_table: &[],
                            inotify_table: &[],
                            name_cache: &InotifyNameCache::new(),
                            zone: Some(Zone {
                                tables: &zone,
                                cpu: &mut cpu,
                                user: &user,
                            }),
                            ipc: None,
                            lifecycle: None,
                            process: None::<
                                &mut dyn carrick_personality_linux::lifecycle::ProcessNative<
                                    '_,
                                    carrick_el1_abi::Aarch64ParkedContext,
                                >,
                            >,
                            source: None,
                            anonymous: None,
                            cache_lookup: |_| core::ptr::null_mut(),
                        };
                        assert_eq!(
                            carrick_personality_linux::dispatch::dispatch(
                                98,
                                u64::MAX,
                                &mut pending
                            ),
                            CompletionRoute::InvalidCompletion,
                            "mutation={mutation} switched={switched}"
                        );
                        assert_eq!(counters.served[98].load(Ordering::Relaxed), 0);
                        assert_eq!(tasks[0].linux.served_word(), 0);
                    }
                }
            }
        }
    }

    #[test]
    fn allocator_control_requires_test_feature() {
        let mut frame = TrapFrame::default();
        frame.x[8] = carrick_el1_abi::SYS_CARRICK_EL1_CONTROL;
        let counters = Counters::default();
        let action = dispatch_syscall_with_regions(
            &mut frame,
            &counters,
            &[],
            &[],
            &[],
            &[],
            &[],
            &InotifyNameCache::new(),
            None::<Zone<'_, sched::FakeCpu, sched::HardwareUserWord>>,
            |_| core::ptr::null_mut(),
        );
        assert_eq!(action, Action::Served);
        if !cfg!(feature = "allocator-test-control") {
            assert_eq!(frame.x[0] as i64, -38);
            assert_eq!(counters.refused[512].load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn unconfigured_host_aperture_refuses_unported_calls_and_counts() {
        let mut frame = TrapFrame::default();
        let counters = Counters::default();

        frame.x[8] = 64; // write
        let action = dispatch_syscall(&mut frame, &counters);
        assert_eq!(action, Action::Forward);
        assert_eq!(counters.forwarded[64].load(Ordering::Relaxed), 1);
        assert_eq!(counters.served[64].load(Ordering::Relaxed), 0);

        frame.x[8] = 172; // getpid
        let action = dispatch_syscall(&mut frame, &counters);
        assert_eq!(action, Action::Served);
        assert_eq!(frame.x[0] as i64, -38);
        assert_eq!(counters.forwarded[172].load(Ordering::Relaxed), 0);
        assert_eq!(counters.refused[172].load(Ordering::Relaxed), 1);
        assert_eq!(counters.forwarded[64].load(Ordering::Relaxed), 1);

        // Out-of-bounds syscall nr
        frame.x[8] = 999;
        let action = dispatch_syscall(&mut frame, &counters);
        assert_eq!(action, Action::Served);
        assert_eq!(counters.refused[512].load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_concurrent_dispatch_increments() {
        extern crate std;
        let counters = Counters::default();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let mut frame = TrapFrame::default();
                    frame.x[8] = 64; // write
                    for _ in 0..1000 {
                        let action = dispatch_syscall(&mut frame, &counters);
                        assert_eq!(action, Action::Forward);
                    }
                });
            }
        });

        assert_eq!(counters.forwarded[64].load(Ordering::Relaxed), 8000);
    }

    #[test]
    fn test_dispatch_entry_routes_fault_with_high_bits_and_arbitrary_x8() {
        let counters = Counters::default();
        let mut frame = TrapFrame {
            esr: (0xDEAD_BEEF_u64 << 32) | (0x24 << 26) | (1 << 25) | 0x47,
            far: 0x1000_3000,
            x: {
                let mut x = [0u64; 31];
                x[8] = 172; // SYS_getpid
                x
            },
            ..TrapFrame::default()
        };

        let action = dispatch_entry(
            &mut frame,
            &counters,
            &mut crate::cow_resolver::FaultExit::default(),
        );
        assert_eq!(action, Action::Forward);
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 1);
        // Arbitrary x8 is not treated as a syscall
        assert_eq!(counters.forwarded[172].load(Ordering::Relaxed), 0);
        assert_eq!(counters.served[172].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn instruction_abort_reaches_the_owner_fault_dispatch() {
        let counters = Counters::default();
        let mut frame = TrapFrame {
            esr: (0x20 << 26) | 0x07,
            far: 0x6000_1000,
            ..TrapFrame::default()
        };
        assert_eq!(
            dispatch_entry(
                &mut frame,
                &counters,
                &mut crate::cow_resolver::FaultExit::default()
            ),
            Action::Forward
        );
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 1);
    }

    /// #1502: the vector now enters EL1 for every EL0 synchronous
    /// exception. A BRK, an undefined instruction, an alignment or an FP
    /// trap is never a syscall: its x8 is whatever the program left there,
    /// and dispatching it as one would run (and return from) a call the
    /// program never made. It forwards unserved, so a ring-owned process's
    /// native owner captures it as its exception service and a host task's
    /// exception leaves through `hvc #2` exactly as before.
    #[test]
    fn el0_sync_exceptions_forward_without_dispatching_x8() {
        for esr in [
            0x3c << 26 | 0x1234, // brk #0x1234
            1 << 25,             // undefined instruction (EC 0)
            0x22 << 26,          // PC alignment
            0x26 << 26,          // SP alignment
            0x07 << 26,          // FP access
            0x2c << 26,          // FP exception
            0x32 << 26,          // software step
            0x30 << 26,          // hardware breakpoint
        ] {
            let counters = Counters::default();
            let mut frame = TrapFrame {
                esr,
                elr: 0x40_1000,
                x: {
                    let mut x = [0u64; 31];
                    x[8] = 172; // SYS_getpid, as a program might leave it
                    x
                },
                ..TrapFrame::default()
            };
            let action = dispatch_entry(
                &mut frame,
                &counters,
                &mut crate::cow_resolver::FaultExit::default(),
            );
            assert_eq!(action, Action::Forward, "esr={esr:#x}");
            assert_eq!(frame.x[0], 0, "esr={esr:#x}: no call result");
            assert_eq!(frame.elr, 0x40_1000, "esr={esr:#x}: no replay");
            assert_eq!(counters.served[172].load(Ordering::Relaxed), 0);
            assert_eq!(counters.forwarded[172].load(Ordering::Relaxed), 0);
            assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn test_dispatch_entry_routes_irq() {
        let counters = Counters::default();
        let mut frame = TrapFrame {
            esr: 0,
            ..TrapFrame::default()
        };

        let action = dispatch_entry(
            &mut frame,
            &counters,
            &mut crate::cow_resolver::FaultExit::default(),
        );
        assert_eq!(action, Action::Forward);
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_dispatch_entry_routes_syscall() {
        let counters = Counters::default();
        let mut frame = TrapFrame {
            esr: (0xCAFE_0000_u64 << 32) | (0x15 << 26) | (1 << 25), // SVC64
            far: 0,
            x: {
                let mut x = [0u64; 31];
                x[8] = 172; // SYS_getpid
                x
            },
            ..TrapFrame::default()
        };

        let action = dispatch_entry(
            &mut frame,
            &counters,
            &mut crate::cow_resolver::FaultExit::default(),
        );
        assert_eq!(action, Action::Served);
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 0);
        assert_eq!(counters.forwarded[172].load(Ordering::Relaxed), 0);
        assert_eq!(counters.served[172].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn affinity_without_process_authority_uses_counted_refusal() {
        use carrick_personality_linux::dispatch::CompletionRoute;
        let tasks = [CurrentTask::new()];
        tasks[0].set(
            carrick_el1_abi::El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        for (ordinal, pid) in [(122, 0), (122, 41), (123, 0), (123, 41)] {
            let counters = Counters::default();
            let mut mask = 1u64;
            let mut frame = TrapFrame::default();
            frame.x[8] = ordinal;
            frame.x[0] = pid;
            frame.x[1] = 8;
            frame.x[2] = (&mut mask as *mut u64) as u64;
            let route = dispatch_syscall_with_native(
                &mut frame,
                &counters,
                &tasks,
                &[],
                &[],
                &[],
                &[],
                &InotifyNameCache::new(),
                None::<Zone<'_, sched::FakeCpu, sched::HardwareUserWord>>,
                None,
                None,
                None::<&mut dyn lifecycle::ProcessNative<'_, carrick_sched_core::ThreadCtx>>,
                None,
                None,
                |_| core::ptr::null_mut(),
            );
            assert_eq!(route, CompletionRoute::Served);
            assert_eq!(frame.x[0] as i64, -38, "ordinal {ordinal}, pid {pid}");
            assert_eq!(
                counters.refused[ordinal as usize].load(Ordering::Relaxed),
                1
            );
            assert_eq!(counters.served[ordinal as usize].load(Ordering::Relaxed), 0);
            assert_eq!(mask, 1);
        }
    }

    #[test]
    fn el1_sched_venue_carrier_topology_and_missing_authority() {
        use carrick_personality_linux::sched::SchedVenue;

        let zone = unsafe { carrick_zeroed_pages::ZeroedBox::<ZoneTables>::new_zeroed() };
        zone.publish_carrier_cpu_count(4);
        // Executor occupancy is not the installed carrier topology.
        for cpu in 0..4 {
            let slot = SlotId::new(cpu);
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(
                slot,
                1,
                Some(cpu as u32),
                0,
                &carrick_sched_core::OwedPasses::new(),
            );
        }
        assert_eq!(zone.carrier_cpu_count(), Some(4));
        assert_eq!(zone.carrier_affinity_mask(), Some(0x0f));
        zone.publish_slot(
            SlotId::new(3),
            0,
            None,
            0,
            &carrick_sched_core::OwedPasses::new(),
        );
        assert_eq!(zone.carrier_cpu_count(), Some(4));
        assert_eq!(zone.carrier_affinity_mask(), Some(0x0f));

        let counters = Counters::default();
        let mut cpu = sched::FakeCpu::default();
        let tasks = [CurrentTask::new()];
        let mut frame = TrapFrame::default();
        let mut pending = El1PendingFamilies {
            futex_argument0: None,
            handoff: None,
            #[cfg(test)]
            lifecycle_user: None,
            frame: &mut frame,
            counters: &counters,
            current_tasks: &tasks,
            fd_map: &[],
            object_table: &[],
            open_table: &[],
            inotify_table: &[],
            name_cache: &InotifyNameCache::new(),
            zone: Some(Zone {
                tables: &zone,
                cpu: &mut cpu,
                user: &sched::HardwareUserWord,
            }),
            ipc: None,
            lifecycle: None,
            process: None::<
                &mut dyn carrick_personality_linux::lifecycle::ProcessNative<
                    '_,
                    carrick_sched_core::ThreadCtx,
                >,
            >,
            source: None,
            anonymous: None,
            cache_lookup: |_| core::ptr::null_mut(),
        };

        // Venue reports the installed count despite an unpublished executor.
        assert_eq!(pending.guest_cpu_count(), 4);

        // No process authority must decline before interpreting affinity args.
        for ordinal in [122, 123] {
            pending.frame.x[8] = ordinal;
            pending.frame.x[0] = 0;
            pending.frame.x[1] = 8;
            pending.frame.x[2] = 0x2000;
            assert!(PendingFamilies::sched_venue(&mut pending).is_none());
        }
        pending.frame.x[8] = 124;
        assert!(PendingFamilies::sched_venue(&mut pending).is_some());
    }

    #[test]
    fn native_host_file_staging_refusal_is_counted_once() {
        use carrick_personality_linux::native_host_file::{DescriptionAccess, HostFileStage};
        struct Resident;
        impl file::MemoryValidator for Resident {
            fn writable_bytes(&self, _: u64, len: usize) -> usize {
                len
            }
            fn readable_bytes(&self, _: u64, len: usize) -> usize {
                len
            }
        }
        let task = CurrentTask::new();
        let empty = b"\0";
        let ordinal = carrick_personality_linux::crossing::nr::FACCESSAT2.raw();
        let index = ordinal as usize;
        for child in [false, true] {
            let counters = Counters::default();
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                ..TrapFrame::default()
            };
            // Access by fd with AT_EMPTY_PATH is still unstaged.
            frame.x[8] = ordinal;
            frame.x[0] = 3;
            frame.x[1] = empty.as_ptr().addr() as u64;
            frame.x[3] =
                u64::from(carrick_personality_linux::native_host_file::LINUX_AT_EMPTY_PATH);
            let Some(HostFileStage::Returned(result)) = native_host_file_stage(
                &frame,
                &task,
                &Resident,
                [3, 4, 5],
                if child {
                    carrick_core_abi::service::ServiceOrigin::Descendant
                } else {
                    carrick_core_abi::service::ServiceOrigin::Initial
                },
                |_| {
                    Some(NativeDescriptor::HostBacked {
                        access: DescriptionAccess::ReadWrite,
                    })
                },
                &mut |_| panic!("faccessat2 releases no mappings"),
            ) else {
                panic!("descriptor faccessat2 staging must refuse");
            };
            assert_eq!(
                result.raw(),
                carrick_syscall_abi::LINUX_ENOSYS.guest_retval()
            );
            assert_eq!(
                native_host_file_return(
                    result.raw(),
                    carrick_guest_arch::NativeOrdinal::new(frame.x[8]),
                    &counters,
                    || child
                ),
                result.raw()
            );
            let snapshot = counters.copy_snapshot();
            assert_eq!(snapshot.refused[index].load(Ordering::Relaxed), 1);
            assert_eq!(
                snapshot.refused_child[index].load(Ordering::Relaxed),
                u64::from(child)
            );
            assert_eq!(snapshot.venue_refused[index].load(Ordering::Relaxed), 0);
            assert_eq!(snapshot.served[index].load(Ordering::Relaxed), 1);
            // Ordinary staging errors are answers, not refusals.
            native_host_file_return(
                carrick_syscall_abi::LINUX_EBADF.guest_retval(),
                carrick_guest_arch::NativeOrdinal::new(56),
                &counters,
                || child,
            );
            assert_eq!(counters.refused[index].load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn traced_native_exec_is_refused_with_counted_eperm() {
        const SENTINEL_X0: u64 = 0x8000_5a00_0000_2211;
        let task = CurrentTask::new();
        task.publish_ptrace_traced(true);
        let counters = Counters::default();
        // Negative control: non-SVC exceptions (data abort, breakpoint, single
        // step, IRQ) carrying leftover x8 = execve/execveat must never be
        // hijacked as traced exec refusals.
        for esr in [
            (0x24_u64 << 26) | 0x07,
            0x3c_u64 << 26,
            0x32_u64 << 26,
            0_u64,
        ] {
            for ordinal in [221_u64, 281_u64] {
                let mut frame = TrapFrame {
                    esr,
                    ..TrapFrame::default()
                };
                frame.x[0] = SENTINEL_X0;
                frame.x[8] = ordinal;
                assert!(
                    !refuse_traced_native_exec(&mut frame, &task, &counters, || true),
                    "non-SVC esr={esr:#x} with x8={ordinal} must not be refused as traced exec"
                );
                assert_eq!(frame.x[0], SENTINEL_X0, "non-SVC x0 must stay untouched");
                assert_eq!(
                    counters.refused[ordinal as usize].load(Ordering::Relaxed),
                    0
                );
                assert_eq!(counters.served[ordinal as usize].load(Ordering::Relaxed), 0);
            }
        }
        // Positive control: actual SVC #0 (EC = 0x15) execve / execveat on a
        // ptrace-traced native thread is refused with counted -EPERM.
        for ordinal in [221, 281] {
            let mut frame = TrapFrame {
                esr: 0x15 << 26,
                ..TrapFrame::default()
            };
            frame.x[8] = ordinal;
            assert!(refuse_traced_native_exec(
                &mut frame,
                &task,
                &counters,
                || true
            ));
            assert_eq!(
                frame.x[0] as i64,
                carrick_syscall_abi::LINUX_EPERM.guest_retval()
            );
            assert_eq!(
                counters.refused[ordinal as usize].load(Ordering::Relaxed),
                1
            );
            assert_eq!(counters.served[ordinal as usize].load(Ordering::Relaxed), 1);
        }
        task.publish_ptrace_traced(false);
        let mut frame = TrapFrame {
            esr: 0x15 << 26,
            ..TrapFrame::default()
        };
        frame.x[8] = 221;
        assert!(!refuse_traced_native_exec(
            &mut frame,
            &task,
            &counters,
            || true
        ));
    }
}

#[cfg(test)]
mod supply_host_file_stage_tests {
    use super::{StageAccessSupply, SuppliedHostFileStage, supply_host_file_stage};
    use carrick_guest_arch::Access;
    use carrick_personality_linux::native_host_file::HostFileStage;

    const PAGE: u64 = 0x1000;
    // High-bit base so a truncated or sign-extended address cannot pass.
    const BASE: u64 = 0x7fff_8000_0000;

    fn fault(address: u64) -> HostFileStage {
        HostFileStage::Fault {
            address,
            access: Access::Write,
        }
    }

    fn done() -> HostFileStage {
        HostFileStage::Returned(super::SyscallResult::new(7))
    }

    /// #3275: a stage that names one fresh page at a time continues in the
    /// same entry through all of them; nothing reruns.
    #[test]
    fn fresh_pages_are_supplied_in_one_entry_at_increasing_offsets() {
        let pages = 16u64;
        let mut next = 1u64;
        let mut supplied = Vec::new();
        let result = supply_host_file_stage(
            fault(BASE),
            || {
                let stage = if next < pages {
                    fault(BASE + next * PAGE)
                } else {
                    done()
                };
                next += 1;
                Some(stage)
            },
            |address, access| {
                assert_eq!(access, Access::Write);
                supplied.push(address);
                StageAccessSupply::<()>::Supplied
            },
        );
        assert_eq!(result, SuppliedHostFileStage::Staged(done()));
        assert_eq!(
            supplied,
            (0..pages)
                .map(|page| BASE + page * PAGE)
                .collect::<Vec<_>>()
        );
    }

    /// A page that faults again after its supply makes no progress: the
    /// call reruns through its dispatch, after exactly one supply.
    #[test]
    fn a_refault_after_supply_reruns_the_call() {
        let mut supplies = 0;
        let result = supply_host_file_stage(
            fault(BASE + PAGE),
            || Some(fault(BASE + PAGE)),
            |_, _| {
                supplies += 1;
                StageAccessSupply::<()>::Supplied
            },
        );
        assert_eq!(result, SuppliedHostFileStage::Rerun);
        assert_eq!(supplies, 1);
        // Moving backwards is no progress either.
        let result = supply_host_file_stage(
            fault(BASE + PAGE),
            || Some(fault(BASE)),
            |_, _| StageAccessSupply::<()>::Supplied,
        );
        assert_eq!(result, SuppliedHostFileStage::Rerun);
    }

    /// An access the owner must settle leaves with the stage that named it,
    /// and staging stops there.
    #[test]
    fn an_unserved_access_settles_with_its_own_stage() {
        let mut restages = 0;
        let result = supply_host_file_stage(
            fault(BASE),
            || {
                restages += 1;
                Some(fault(BASE + PAGE))
            },
            |address, _| {
                if address == BASE {
                    StageAccessSupply::Supplied
                } else {
                    StageAccessSupply::Settle(0xdead_beef_u32)
                }
            },
        );
        assert_eq!(
            result,
            SuppliedHostFileStage::Settle(fault(BASE + PAGE), 0xdead_beef)
        );
        assert_eq!(restages, 1);
    }

    /// A call that no longer stages after a supply reruns through dispatch.
    #[test]
    fn a_vanished_stage_reruns_the_call() {
        let result = supply_host_file_stage(
            fault(BASE),
            || None,
            |_, _| StageAccessSupply::<()>::Supplied,
        );
        assert_eq!(result, SuppliedHostFileStage::Rerun);
    }

    /// #3781 review P0: a stage that turns `InRing` once its pages were
    /// supplied reruns for the in-ring owner; it is never staged.
    #[test]
    fn a_supplied_stage_that_turns_in_ring_reruns_the_call() {
        let mut restages = 0u64;
        let mut supplied = Vec::new();
        let result = supply_host_file_stage(
            fault(BASE),
            || {
                restages += 1;
                Some(if restages == 1 {
                    fault(BASE + PAGE)
                } else {
                    HostFileStage::InRing
                })
            },
            |address, _| {
                supplied.push(address);
                StageAccessSupply::<()>::Supplied
            },
        );
        assert_eq!(result, SuppliedHostFileStage::Rerun);
        assert_eq!(supplied, [BASE, BASE + PAGE]);
        // An unsupplied `InRing` stage is the ring's own answer.
        let result = supply_host_file_stage(
            HostFileStage::InRing,
            || panic!("no restage"),
            |_, _| -> StageAccessSupply<()> { panic!("no supply") },
        );
        assert_eq!(result, SuppliedHostFileStage::Staged(HostFileStage::InRing));
    }

    /// #3781 review P0, through the shipping ARM SVC-exit decision body: a
    /// `read` whose in-zone destination stages as a fault, is supplied by
    /// the fault owner, and then stages `InRing` re-enters the SVC for the
    /// in-ring owner. Before the fix the decision answered a counted ENOSYS.
    #[test]
    fn arm_decision_reruns_a_supplied_stage_that_turns_in_ring() {
        const SVC_PC: u64 = 0x7fff_a000_1234 & !3;
        let task = carrick_el1_abi::CurrentTask::new();
        let counters = carrick_el1_abi::Counters::new();
        let mut frame = carrick_el1_abi::TrapFrame {
            esr: 0x15 << 26,
            elr: SVC_PC + 4,
            ..Default::default()
        };
        // read(5, BASE + PAGE - 40, 100) on an in-zone pipe.
        frame.x[0] = 5;
        frame.x[1] = BASE + PAGE - 40;
        frame.x[2] = 100;
        frame.x[8] = 63;
        let mut stages = 0u64;
        let mut supplied = Vec::new();
        let decision = super::native_service_decision(
            &mut frame,
            &task,
            carrick_el1_abi::Action::Forward,
            crate::cow_resolver::FaultExit::default(),
            &counters,
            || crate::native_process_runtime::NativeThreadGroupOwner::Root,
            |staged| {
                assert_eq!(
                    staged.x[1],
                    BASE + PAGE - 40,
                    "restaged with the call's words"
                );
                stages += 1;
                Some(match stages {
                    1 => fault(BASE),
                    2 => fault(BASE + PAGE),
                    _ => HostFileStage::InRing,
                })
            },
            |synthetic, _| {
                supplied.push(synthetic.far);
                carrick_el1_abi::Action::Served
            },
        );
        match decision {
            super::NativeServiceDecision::Action(carrick_el1_abi::Action::Served) => {}
            super::NativeServiceDecision::Reply(result) => {
                panic!("a supplied in-ring read was answered in ring: {result}")
            }
            super::NativeServiceDecision::Action(action) => {
                panic!("a supplied in-ring read finished as {action:?}")
            }
            super::NativeServiceDecision::Begin(_) => {
                panic!("a supplied in-ring read published a carrier request")
            }
            super::NativeServiceDecision::Decline => panic!("a supplied in-ring read declined"),
        }
        assert_eq!(supplied, [BASE, BASE + PAGE]);
        assert_eq!(stages, 3);
        assert_eq!(frame.elr, SVC_PC, "the SVC re-enters at its instruction");
        assert_eq!(
            (frame.x[0], frame.x[1], frame.x[2], frame.x[8]),
            (5, BASE + PAGE - 40, 100, 63),
            "every argument survives the rerun"
        );
        assert_eq!(
            counters.served[63].load(core::sync::atomic::Ordering::Relaxed),
            0,
            "no counted ENOSYS refusal"
        );
    }

    /// #4118 Step (c) witness: a non-SVC exception (EL0 Data Abort, Instruction
    /// Abort, Breakpoint, or IRQ) carrying leftover `x8 = 278` (from a prior
    /// `getrandom` call) must never be classified as `NativeServiceStage::Entropy`
    /// or invoke syscall staging. Previously `native_service_decision` matched
    /// `frame.x[8] == 278` without checking `EC == 0x15` (SVC), hijacking a
    /// ring-born sibling's EL0 Data Abort on `0x140000f9010` after `getrandom`
    /// into `begin_entropy_service`, leaving `PortalGrantSlot` occupied and
    /// crashing on the re-fault with `FaultSupplyBroken` (`FaultSupplyLaneOccupied`).
    #[test]
    fn arm_decision_does_not_classify_non_svc_exceptions_with_x8_getrandom_as_entropy() {
        use carrick_core_abi::service::{NativeExceptionKind, ServiceOperation};
        const FAULT_VA: u64 = 0x140_000f_9010;
        const FAULT_PC: u64 = 0x40_03b0;
        let task = carrick_el1_abi::CurrentTask::new();
        let counters = carrick_el1_abi::Counters::new();

        // 1. EL0 Data Abort (EC=0x24, L3 translation fault, read) with x8=278.
        let mut dabt = carrick_el1_abi::TrapFrame {
            esr: 0x9200_0007,
            far: FAULT_VA,
            elr: FAULT_PC,
            ..Default::default()
        };
        dabt.x[0] = FAULT_VA;
        dabt.x[1] = 32;
        dabt.x[2] = 0;
        dabt.x[8] = carrick_personality_linux::crossing::nr::GETRANDOM.raw();
        let decision = super::native_service_decision(
            &mut dabt,
            &task,
            carrick_el1_abi::Action::Forward,
            crate::cow_resolver::FaultExit::default(),
            &counters,
            || crate::native_process_runtime::NativeThreadGroupOwner::Root,
            |_| panic!("non-SVC Data Abort must never enter host_file staging"),
            |_, _| panic!("non-SVC Data Abort must never invoke synthetic stage fault_owner"),
        );
        let super::NativeServiceDecision::Begin(begin) = decision else {
            panic!("expected Begin(Fault) for EL0 Data Abort with x8=278");
        };
        assert!(
            begin.entropy.is_none(),
            "EL0 Data Abort with leftover x8=278 must not stage Entropy"
        );
        assert_eq!(
            begin.operation,
            Some(ServiceOperation::Fault(carrick_guest_arch::FaultInfo {
                address: carrick_guest_arch::UserVa::new(FAULT_VA),
                access: Access::Read,
                cause: carrick_guest_arch::FaultCause::Translation,
            })),
            "EL0 Data Abort must preserve ServiceOperation::Fault so arm_native_service_exit consumes its PortalGrantSlot selection"
        );

        // 2. EL0 Instruction Abort (EC=0x20) with x8=278 -> Fault(Execute), not Entropy.
        let mut iabt = carrick_el1_abi::TrapFrame {
            esr: (0x20_u64 << 26) | 0x07,
            far: FAULT_PC,
            elr: FAULT_PC,
            ..Default::default()
        };
        iabt.x[0] = FAULT_VA;
        iabt.x[1] = 32;
        iabt.x[8] = carrick_personality_linux::crossing::nr::GETRANDOM.raw();
        let super::NativeServiceDecision::Begin(begin) = super::native_service_decision(
            &mut iabt,
            &task,
            carrick_el1_abi::Action::Forward,
            crate::cow_resolver::FaultExit::default(),
            &counters,
            || crate::native_process_runtime::NativeThreadGroupOwner::Root,
            |_| panic!("non-SVC Instruction Abort must never enter host_file staging"),
            |_, _| panic!("non-SVC Instruction Abort must never invoke synthetic fault_owner"),
        ) else {
            panic!("expected Begin(Fault) for EL0 Instruction Abort with x8=278");
        };
        assert!(begin.entropy.is_none());
        assert_eq!(
            begin.operation,
            Some(ServiceOperation::Fault(carrick_guest_arch::FaultInfo {
                address: carrick_guest_arch::UserVa::new(FAULT_PC),
                access: Access::Execute,
                cause: carrick_guest_arch::FaultCause::Translation,
            }))
        );

        // 3. EL0 Breakpoint (EC=0x3c) with x8=278 -> Exception(Breakpoint), not Entropy.
        let mut brk = carrick_el1_abi::TrapFrame {
            esr: 0x3c_u64 << 26,
            elr: FAULT_PC,
            ..Default::default()
        };
        brk.x[0] = FAULT_VA;
        brk.x[1] = 32;
        brk.x[8] = carrick_personality_linux::crossing::nr::GETRANDOM.raw();
        let super::NativeServiceDecision::Begin(begin) = super::native_service_decision(
            &mut brk,
            &task,
            carrick_el1_abi::Action::Forward,
            crate::cow_resolver::FaultExit::default(),
            &counters,
            || crate::native_process_runtime::NativeThreadGroupOwner::Root,
            |_| panic!("non-SVC Breakpoint must never enter host_file staging"),
            |_, _| panic!("non-SVC Breakpoint must never invoke synthetic fault_owner"),
        ) else {
            panic!("expected Begin(Exception) for EL0 Breakpoint with x8=278");
        };
        assert!(begin.entropy.is_none());
        assert_eq!(
            begin.operation,
            Some(ServiceOperation::Exception(
                carrick_core_abi::service::NativeException {
                    kind: NativeExceptionKind::Breakpoint,
                    address: carrick_guest_arch::UserVa::new(FAULT_PC),
                }
            ))
        );

        // 4. IRQ (esr=0, no pending host work) with x8=278 -> Decline, not Entropy.
        let mut irq = carrick_el1_abi::TrapFrame {
            esr: 0,
            elr: FAULT_PC,
            ..Default::default()
        };
        irq.x[0] = FAULT_VA;
        irq.x[1] = 32;
        irq.x[8] = carrick_personality_linux::crossing::nr::GETRANDOM.raw();
        assert!(
            matches!(
                super::native_service_decision(
                    &mut irq,
                    &task,
                    carrick_el1_abi::Action::Forward,
                    crate::cow_resolver::FaultExit::default(),
                    &counters,
                    || crate::native_process_runtime::NativeThreadGroupOwner::Root,
                    |_| panic!("IRQ must never enter host_file staging"),
                    |_, _| panic!("IRQ must never invoke synthetic fault_owner"),
                ),
                super::NativeServiceDecision::Decline
            ),
            "IRQ with leftover x8=278 and no pending host work must Decline"
        );

        // 4b. EL0 Data Abort with leftover x8=openat must never invoke host_file staging.
        let mut dabt_openat = carrick_el1_abi::TrapFrame {
            esr: (0x24_u64 << 26) | 0x07,
            far: FAULT_VA,
            elr: FAULT_PC,
            ..Default::default()
        };
        dabt_openat.x[0] = (-100_i64) as u64;
        dabt_openat.x[1] = FAULT_VA;
        dabt_openat.x[8] = carrick_personality_linux::crossing::nr::OPENAT.raw();
        let super::NativeServiceDecision::Begin(begin) = super::native_service_decision(
            &mut dabt_openat,
            &task,
            carrick_el1_abi::Action::Forward,
            crate::cow_resolver::FaultExit::default(),
            &counters,
            || crate::native_process_runtime::NativeThreadGroupOwner::Root,
            |_| panic!("EL0 Data Abort with leftover x8=openat must never enter host_file staging"),
            |_, _| panic!("EL0 Data Abort with leftover x8=openat must never invoke fault_owner"),
        ) else {
            panic!("expected Begin(Fault) for EL0 Data Abort with x8=openat");
        };
        assert!(begin.entropy.is_none());
        assert!(begin.host_file.is_none());
        assert_eq!(
            begin.operation,
            Some(ServiceOperation::Fault(carrick_guest_arch::FaultInfo {
                address: carrick_guest_arch::UserVa::new(FAULT_VA),
                access: Access::Read,
                cause: carrick_guest_arch::FaultCause::Translation,
            }))
        );

        // 5. Positive control: actual SVC #0 (EC=0x15) with x8=278 stages Entropy.
        let mut svc = carrick_el1_abi::TrapFrame {
            esr: 0x15_u64 << 26,
            elr: FAULT_PC,
            ..Default::default()
        };
        svc.x[0] = FAULT_VA;
        svc.x[1] = 32;
        svc.x[2] = 0;
        svc.x[8] = carrick_personality_linux::crossing::nr::GETRANDOM.raw();
        let super::NativeServiceDecision::Begin(begin) = super::native_service_decision(
            &mut svc,
            &task,
            carrick_el1_abi::Action::Forward,
            crate::cow_resolver::FaultExit::default(),
            &counters,
            || crate::native_process_runtime::NativeThreadGroupOwner::Root,
            |_| panic!("getrandom SVC must stage Entropy, not host_file"),
            |_, _| panic!("getrandom SVC must not invoke synthetic fault_owner"),
        ) else {
            panic!("expected Begin(Entropy) for actual getrandom SVC");
        };
        assert_eq!(
            begin.entropy,
            Some((
                carrick_guest_arch::UserVa::new(FAULT_VA),
                32,
                crate::native_process_runtime::NativeEntropyFlags::from_bits_retain(0),
                carrick_guest_arch::GuestLen::new(32),
            ))
        );
        assert!(begin.operation.is_none());
    }

    /// A stage with no access is returned untouched, with no supply.
    #[test]
    fn a_stage_without_an_access_is_unchanged() {
        let result = supply_host_file_stage(
            done(),
            || panic!("no restage"),
            |_, _| -> StageAccessSupply<()> { panic!("no supply") },
        );
        assert_eq!(result, SuppliedHostFileStage::Staged(done()));
    }
}
