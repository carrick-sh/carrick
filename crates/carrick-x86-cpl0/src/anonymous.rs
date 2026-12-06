// CPL0 binding of the shared Linux anonymous reservation owner and native
// descriptor editor. Physical returns remain journaled for owner settlement.
use carrick_core_abi::service::ServiceOrigin;
use carrick_el1::memory::reservations::{X86Cpl0Zone, shared_x86_cpl0_guest};
use carrick_el1::memory::{AnonymousCall, AnonymousCallView};
use carrick_el1::memory::{X86AnonymousDecode, classify_anonymous_range};
use carrick_el1_abi::BornInZoneSource;
use carrick_el1_abi::CurrentTask;
use carrick_guest_arch::{FrameGpa, GuestLen, RootGpa, UserRange, UserVa};
use carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords;
use carrick_personality_linux::dispatch::FamilyCompletion;
use carrick_personality_linux::entry::{CanonicalCall, SyscallResult};
use carrick_personality_linux::pending_anonymous::{
    DelegatedStep, PendingAnonymousVenue, PermissionStep, RetirementStep,
};
use carrick_sched_core::ParkedContextWords;
use carrick_sched_core::object_wait::ObjectWaitError;
use carrick_sched_core::spaces::notification::SpaceWaitCause;
use carrick_x86_carrier::entry::InitialWords;
pub use carrick_x86_carrier::table_span::{
    admit_context, admit_tables, live_context, live_words, retire_context, working_tables,
};
use core::num::NonZeroU64;
use core::sync::atomic::Ordering;

pub(super) struct X86AnonymousVenue<'a> {
    native: carrick_guest_arch::NativeOrdinal,
    frame: AnonymousCall,
    task: &'a CurrentTask,
    source: BornInZoneSource<'static, ParkedContextWords>,
    saved: ParkedContextWords,
    handoff: Option<carrick_el1_abi::EntryHandoffReceipt<ParkedContextWords>>,
    retry: bool,
    origin: ServiceOrigin,
}
impl<'a> X86AnonymousVenue<'a> {
    pub(super) fn new(
        call: &CanonicalCall,
        task: &'a CurrentTask,
        slot: u32,
        return_pc: u64,
        source: BornInZoneSource<'static, ParkedContextWords>,
        saved: ParkedContextWords,
        origin: ServiceOrigin,
    ) -> Option<Self> {
        let frame = crate::anonymous_call(*call, slot, UserVa::new(return_pc))?;
        Some(Self {
            native: call.native,
            frame,
            task,
            source,
            saved,
            handoff: None,
            retry: false,
            origin,
        })
    }
    pub(super) fn take_retry(&mut self) -> bool {
        core::mem::take(&mut self.retry)
    }
    pub(super) fn original_syscall_number(&self) -> u64 {
        self.saved.syscall_return()
    }
    fn editor(&self) -> Option<(&'static X86Cpl0Zone, X86AnonymousEditor)> {
        let mm = carrick_el1_abi::ReservationMm::new(self.task.mm.key.load(Ordering::Acquire))?;
        let words = live_words(mm)?;
        let zone_address = carrick_el1::isa::x86_kernel_layout().zone.raw();
        // SAFETY: boot retains the compact zone throughout this MM's execution.
        let zone = unsafe { &*(zone_address as *const X86Cpl0Zone) };
        Some((
            zone,
            X86AnonymousEditor {
                words,
                sequence: None,
            },
        ))
    }
}

/// Test images release the synthetic edit holder only after the real
/// suspension has entered the scheduler, matching an external holder's edge.
#[cfg(feature = "test-support")]
pub(super) fn release_injected_edit_wait(
    source: BornInZoneSource<'static, ParkedContextWords>,
    task: &'static CurrentTask,
) {
    let Some(waiter) = crate::test_support::edit_release_owner(source.slot) else {
        return;
    };
    // Either physical scheduler can arrive here. The synthetic holder may
    // release only after the actual waiter has published its park, and only
    // for that waiter: its release reads the waiter's task and record, so a
    // peer's scheduler entry never takes it (#3532).
    if !crate::test_support::take_edit_park(waiter) {
        return;
    }
    let cause = if carrick_core::mm::reservation::release_injected_root_busy() {
        Some(SpaceWaitCause::Reservations)
    } else if carrick_sched_core::spaces::release_injected_editor_busy() {
        Some(SpaceWaitCause::Editor)
    } else if carrick_core::mm::reservation::release_injected_prepared_conflict() {
        Some(SpaceWaitCause::PreparedOverlap)
    } else {
        None
    };
    let Some(cause) = cause else {
        return;
    };
    if crate::test_support::take_caught_signal_on_park() {
        crate::native_process::inject_caught_signal_on_park(source, task);
    }
    publish_injected_release(source, task, cause);
    // The woken member's handler-frame copy finds the editor held: its
    // release follows that copy's own park, through this same function.
    if crate::test_support::take_frame_editor_rehold()
        && !carrick_sched_core::spaces::inject_editor_busy_once()
    {
        carrick_x86_carrier::entry::fatal_boot!();
    }
}

/// Test images: the synthetic editor holder releases right after its
/// refusal, before the refused member enrolls on the owner wait (#2416).
/// True when the editor was held and its release was published.
#[cfg(feature = "test-support")]
pub(super) fn release_injected_editor_now(
    source: BornInZoneSource<'static, ParkedContextWords>,
    task: &'static CurrentTask,
) -> bool {
    carrick_sched_core::spaces::release_injected_editor_busy()
        && publish_injected_release(source, task, SpaceWaitCause::Editor)
}

/// Publish the synthetic holder's release on `task`'s MM, as a real holder's
/// release does.
#[cfg(feature = "test-support")]
fn publish_injected_release(
    source: BornInZoneSource<'static, ParkedContextWords>,
    task: &'static CurrentTask,
    cause: SpaceWaitCause,
) -> bool {
    let mm = task.mm.key.load(Ordering::Acquire);
    let Some(notifications) = NonZeroU64::new(mm)
        .and_then(|mm| source.zone.space_entry(mm))
        .and_then(|entry| entry.live_notifications().ok())
    else {
        return false;
    };
    let venue = carrick_sched_core::spaces::notification::SpaceReleaseVenue {
        zone: source.zone,
        waker: carrick_sched_core::Waker::El1 { slot: source.slot },
        deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
            crate::native_process::release,
        ),
    };
    venue.publish(notifications.reserve(cause));
    true
}

type StagedFileSource = (
    carrick_el1::memory::NativeFileSource,
    crate::rust_alloc::boxed::Box<[u8]>,
);

enum FileSourceAbort {
    Returned(SyscallResult),
    Park(SpaceWaitCause),
    Settle,
}

impl X86AnonymousVenue<'_> {
    fn complete_replay(&self, check_injected_refusal: bool) {
        // A parked edit's token outlives its wake; any terminal or forwarded
        // completion of the replay owns and consumes it (#2975 r31 KVM).
        #[cfg(feature = "test-support")]
        let refused =
            check_injected_refusal && crate::test_support::take_replay_settlement_refusal();
        #[cfg(not(feature = "test-support"))]
        let refused = {
            let _ = check_injected_refusal;
            false
        };
        if refused
            || carrick_core::wait::complete_anonymous_edit_replay(
                self.source.zone,
                self.frame.slot(),
                self.task.mm.key.load(Ordering::Acquire),
            )
            .is_err()
        {
            // The edit is already settled/finished and the refusal is an
            // ownership failure no errno repairs: fatal, as on ARM.
            fatal_reservation();
        }
    }

    fn source(&self, zone: &X86Cpl0Zone) -> Result<Option<StagedFileSource>, FileSourceAbort> {
        use carrick_personality_linux::native_host_file::{
            self, HostFileCall, HostFileStage, NativeMapKey, NativeNamespace,
        };
        let Some(HostFileCall::MapPrivate(key)) = HostFileCall::decode(
            carrick_syscall_abi::CanonicalNr::new(self.frame.canonical().raw()),
            &self.frame.arguments(),
        ) else {
            return Ok(None);
        };
        let slot = self.frame.slot();
        let venue = carrick_el1_linux::ipc::guest_venue(slot.index() as u32).ok_or(
            FileSourceAbort::Returned(SyscallResult::from_errno(carrick_syscall_abi::LINUX_ENOSYS)),
        )?;
        let table = carrick_el1_linux::ipc::native_table(&venue, self.task).ok_or(
            FileSourceAbort::Returned(SyscallResult::from_errno(carrick_syscall_abi::LINUX_ENOSYS)),
        )?;
        let mut resolve = |fd| carrick_el1_linux::ipc::native_descriptor(&venue, table, fd);
        // Before popping source releases or calling `forward_to_host` (which
        // reserves carrier window slots on `MapShared`), preflight reservation
        // placement and offset alignment so `MAP_FIXED_NOREPLACE` over an
        // occupied VA answers `-EEXIST` even when the window slot budget is
        // exhausted (#2975 Codex P0 #3).
        if let Some(carrick_personality_linux::native_host_file::NativeDescriptor::HostBacked {
            access,
        }) = resolve(key.fd)
        {
            let shared =
                key.flags & carrick_personality_linux::native_host_file::LINUX_MAP_SHARED != 0;
            let eacces = !access.readable()
                || (shared
                    && !access.writable()
                    && key.prot & carrick_personality_linux::native_host_file::LINUX_PROT_WRITE
                        != 0);
            if !eacces {
                let is_window = shared && access.writable();
                match carrick_el1::memory::preflight_file_mmap(
                    &self.frame,
                    self.task,
                    carrick_core::wait::space_access(zone, slot, crate::native_process::release),
                    shared_x86_cpl0_guest(),
                    is_window,
                ) {
                    carrick_el1::memory::FileMmapPreflight::Proceed => {}
                    carrick_el1::memory::FileMmapPreflight::Return(errno) => {
                        return Err(FileSourceAbort::Returned(SyscallResult::new(errno)));
                    }
                    carrick_el1::memory::FileMmapPreflight::Park(cause) => {
                        return Err(FileSourceAbort::Park(cause));
                    }
                    carrick_el1::memory::FileMmapPreflight::Settle => {
                        return Err(FileSourceAbort::Settle);
                    }
                }
            }
        }
        let mut releases = |out: &mut [carrick_core_abi::host_file::MapSourceReply]| {
            let mut rows = [(core::num::NonZeroU64::MIN, core::num::NonZeroU64::MIN);
                carrick_core_abi::host_file::MAX_MAP_RELEASES];
            let limit = out.len().min(rows.len());
            let count = carrick_el1::memory::take_native_source_releases(
                self.task,
                carrick_core::wait::space_access(zone, slot, crate::native_process::release),
                shared_x86_cpl0_guest(),
                slot.index() as u32,
                &mut rows[..limit],
            );
            for (dst, (handle, generation)) in out.iter_mut().zip(&rows[..count]) {
                *dst = carrick_core_abi::host_file::MapSourceReply {
                    handle: *handle,
                    generation: *generation,
                };
            }
            count
        };
        let mut stage = |call| {
            carrick_el1_linux::dispatch::stage_native_host_file(
                call,
                self.task,
                &carrick_el1_linux::file::HardwareValidator,
                &mut NativeNamespace {
                    table,
                    resolve: &mut resolve,
                    releases: &mut releases,
                },
            )
        };
        // A shared mapping of a description open for writing has no byte
        // source: this carrier serves it as a shared file window instead,
        // mapping the host file's own pages (#1338).
        let (staged, pages) = match stage(HostFileCall::MapPrivate(key)) {
            None => (
                stage(HostFileCall::MapShared(key)),
                carrick_el1::memory::NativeFileSource::Window
                    as fn(_) -> carrick_el1::memory::NativeFileSource,
            ),
            staged => (
                staged,
                carrick_el1::memory::NativeFileSource::Copied
                    as fn(_) -> carrick_el1::memory::NativeFileSource,
            ),
        };
        match staged {
            Some(HostFileStage::Request {
                record,
                map: Some(staged_key),
                ..
            }) if staged_key == NativeMapKey::of(&self.frame.arguments()) => {
                let frame = carrick_el1::isa::x86::context::native::NativeFrame {
                    rax: carrick_el1_abi::HostFileCrossing::NUMBER,
                    rcx: carrick_el1_abi::HostFileCrossing::FRAME_TAG,
                    rdi: record.as_ptr() as u64,
                    rsi: record.len() as u64,
                    ..Default::default()
                };
                carrick_x86_carrier::entry::forward_to_host(&frame);
                native_host_file::map_source(&record)
                    .map(|reply| {
                        Some((
                            pages(carrick_el1_abi::HostBackingIdentity::new(
                                reply.handle,
                                reply.generation,
                                0,
                            )),
                            record,
                        ))
                    })
                    .map_err(FileSourceAbort::Returned)
            }
            Some(HostFileStage::Returned(result)) => Err(FileSourceAbort::Returned(result)),
            // The venue does not serve this mapping: no source, so the owner
            // leaves it unrouted.
            None => Ok(None),
            _ => Err(FileSourceAbort::Returned(SyscallResult::from_errno(
                carrick_syscall_abi::LINUX_ENOSYS,
            ))),
        }
    }

    /// Release a retained `MapPrivate` or `MapShared` source and roll back any
    /// unshared, uncommitted window slots when `serve_delegated_mapping` did
    /// not commit the mapping into a reservation (#2975 P0 3). Reuses the
    /// already-allocated POD record.
    #[inline(never)]
    fn release_unplaced_file(staged: Option<StagedFileSource>) {
        let Some((source, mut record)) = staged else {
            return;
        };
        let identity = match source {
            carrick_el1::memory::NativeFileSource::Copied(id)
            | carrick_el1::memory::NativeFileSource::Window(id) => id,
        };
        let Some(len) = carrick_core_abi::host_file::record_len(0, 0) else {
            return;
        };
        let Some(slice) = record.get_mut(..len) else {
            return;
        };
        if carrick_core_abi::host_file::encode(
            slice,
            carrick_core_abi::host_file::HostFileHeader {
                op: carrick_core_abi::host_file::HostFileOp::ReleaseWindow,
                table: [0; 3],
                fd: -1,
                flags: 0,
                args: [identity.handle().get(), identity.generation().get(), 0, 0],
            },
            &[],
            0,
        )
        .is_err()
        {
            return;
        }
        let frame = carrick_el1::isa::x86::context::native::NativeFrame {
            rax: carrick_el1_abi::HostFileCrossing::NUMBER,
            rcx: carrick_el1_abi::HostFileCrossing::FRAME_TAG,
            rdi: slice.as_ptr() as u64,
            rsi: slice.len() as u64,
            ..Default::default()
        };
        carrick_x86_carrier::entry::forward_to_host(&frame);
    }
}

impl PendingAnonymousVenue for X86AnonymousVenue<'_> {
    fn original_argument0(&self) -> u64 {
        self.frame.arguments()[0]
    }
    fn task_state(&self) -> Option<&carrick_personality_linux::abi::entry::LinuxTaskState> {
        Some(&self.task.linux)
    }
    fn delegated(&mut self) -> DelegatedStep {
        let Some((zone, mut editor)) = self.editor() else {
            return DelegatedStep::Forward;
        };
        let slot = self.frame.slot();
        let Some(binding) = carrick_el1::isa::x86::context::current_cpu_binding() else {
            return DelegatedStep::Forward;
        };
        // SAFETY: this CPU's binding retains its initialized atomic counters.
        let counters = unsafe { &*(binding.counters_address as *const carrick_el1_abi::Counters) };
        let staged = match self.source(zone) {
            Ok(staged) => staged,
            Err(FileSourceAbort::Returned(result)) => {
                if result.raw() == carrick_syscall_abi::LINUX_ENOSYS.guest_retval() {
                    counters.record_refusal(
                        self.native,
                        self.origin,
                        carrick_el1_abi::RefusalVenue::Ring,
                    );
                }
                self.complete_replay(false);
                return DelegatedStep::Served(result);
            }
            Err(FileSourceAbort::Park(cause)) => {
                return DelegatedStep::Contended(cause);
            }
            Err(FileSourceAbort::Settle) => {
                return DelegatedStep::Settle;
            }
        };
        let file = staged.as_ref().map(|(source, _)| *source);
        let has_file = file.is_some();
        match carrick_el1::memory::serve_delegated_mapping(
            &mut self.frame,
            counters,
            self.task,
            carrick_core::wait::space_access(zone, slot, crate::native_process::release),
            shared_x86_cpl0_guest(),
            &mut editor,
            carrick_el1::memory::NativeMapping {
                file,
                origin: self.origin,
            },
        ) {
            carrick_el1::memory::DelegatedAnonymous::Served => {
                let result = self.frame.result().0 as i64;
                if result < 0 {
                    Self::release_unplaced_file(staged);
                    self.complete_replay(false);
                    return DelegatedStep::Served(SyscallResult::new(result));
                }
                self.complete_replay(true);
                DelegatedStep::Served(SyscallResult::new(result))
            }
            carrick_el1::memory::DelegatedAnonymous::NotDelegated => {
                Self::release_unplaced_file(staged);
                DelegatedStep::NotDelegated
            }
            carrick_el1::memory::DelegatedAnonymous::Contended(cause) => {
                Self::release_unplaced_file(staged);
                #[cfg(feature = "test-support")]
                crate::test_support::arm_metadata_for_reprobe();
                DelegatedStep::Contended(cause)
            }
            carrick_el1::memory::DelegatedAnonymous::Forward if has_file => {
                Self::release_unplaced_file(staged);
                counters.record_refusal(
                    self.native,
                    self.origin,
                    carrick_el1_abi::RefusalVenue::Ring,
                );
                self.complete_replay(false);
                DelegatedStep::Served(SyscallResult::from_errno(carrick_syscall_abi::LINUX_ENOSYS))
            }
            carrick_el1::memory::DelegatedAnonymous::Forward => {
                Self::release_unplaced_file(staged);
                self.complete_replay(false);
                DelegatedStep::Forward
            }
            carrick_el1::memory::DelegatedAnonymous::Settle(_) => {
                Self::release_unplaced_file(staged);
                DelegatedStep::Settle
            }
        }
    }
    fn park_prepared(&mut self) -> Option<FamilyCompletion> {
        None
    }
    fn park_contended(&mut self, _: SpaceWaitCause) -> Option<FamilyCompletion> {
        self.park_anonymous_edit(false)
    }
    fn park_settlement(&mut self) -> Option<FamilyCompletion> {
        // Every x86 MM is ring-owned: its owed returns settle only through
        // the carrier's doorbell.
        self.park_anonymous_edit(true)
    }
    fn take_x86_handoff_receipt(
        &mut self,
    ) -> Option<carrick_core_abi::EntryHandoffReceipt<ParkedContextWords>> {
        self.handoff.take()
    }
    fn permission(&mut self) -> PermissionStep {
        crate::refuse_anonymous_permission(&crate::CARRICK_CPL0_ANONYMOUS_HOOK_REFUSALS)
    }
    fn retirement(&mut self) -> RetirementStep {
        crate::refuse_anonymous_retirement(&crate::CARRICK_CPL0_ANONYMOUS_HOOK_REFUSALS)
    }
    fn install_result(&mut self, result: SyscallResult) {
        self.frame
            .set_result(carrick_guest_arch::NativeReturnWord(result.raw() as u64));
    }
}

impl X86AnonymousVenue<'_> {
    /// Park the unchanged call on its exact MM's release sources, or rerun
    /// it. With `settle`, the first probe rings the owed-return settlement
    /// doorbell after every source was observed (#1369 slice 3).
    fn park_anonymous_edit(&mut self, settle: bool) -> Option<FamilyCompletion> {
        use carrick_core::wait::{
            EditWaitOutcome, ObjectParkRequest, coordinate_anonymous_edit_wait,
            park_object_record_rechecked, space_access,
        };
        use carrick_sched_core::Waker;
        let zone = self.source.zone;
        let slot = self.source.slot;
        let mm = carrick_el1_abi::ReservationMm::new(self.task.mm.key.load(Ordering::Acquire))?;
        let source = zone
            .space_entry(NonZeroU64::new(mm.raw())?)?
            .live_notifications()
            .ok()?;
        let table = shared_x86_cpl0_guest();
        if !table.admitted(zone.spaces.find(mm.raw())?.index(), mm) {
            return None;
        }
        let index = zone.spaces.find(mm.raw())?;
        let access = space_access(zone, slot, crate::native_process::release);
        // Take the retained operation only now that this call is an anonymous
        // edit: any other syscall's operation (a timed poll's park) stays on
        // its record for the call's own owner to resume.
        let origin = self.origin;
        let resumed = zone
            .slot(slot)
            .current()
            .or_else(|| zone.slot(slot).host_record())
            .and_then(|record| {
                carrick_core::wait::take_object_operation(
                    zone,
                    slot,
                    zone.record(record).identity(),
                )
                .ok()
                .flatten()
            });
        let saved = self.saved;
        let task = self.task;
        let frame = &self.frame;
        let mut settle = settle;
        let mut holder = None;
        let outcome = coordinate_anonymous_edit_wait(
            &source,
            resumed,
            || {
                if core::mem::take(&mut settle) {
                    return carrick_el1::memory::drive_return_settlement(
                        task,
                        access,
                        table,
                        slot.index() as u32,
                        |record| {
                            // Test images: hold the claimed doorbell here, so
                            // a sibling's call meets the claim in flight (#3260).
                            #[cfg(feature = "test-support")]
                            crate::test_support::hold_armed_return_settlement(slot, &|| {
                                let _ =
                                    table.lock_in(access, index.index(), mm, slot.index() as u32);
                            });
                            carrick_x86_carrier::entry::cross_return_settlement(
                                carrick_guest_arch::CpuId::new(u32::from(slot.raw())),
                                record,
                            )
                        },
                    )
                    .edit_probe(&mut holder);
                }
                carrick_el1::memory::probe_parked_anonymous_edit(
                    frame,
                    task,
                    access,
                    table,
                    index,
                    mm,
                    slot.index() as u32,
                    origin,
                    &carrick_el1::alloc::GLOBAL_ALLOCATOR,
                )
            },
            |key, snapshot, token| {
                let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None);
                let mut replaced = None;
                let result = park_object_record_rechecked(
                    zone,
                    slot,
                    request,
                    &|effects| crate::native_process::release(zone, Waker::El1 { slot }, effects),
                    || {
                        let record = zone
                            .slot(slot)
                            .current()
                            .or_else(|| zone.slot(slot).host_record())
                            .ok_or(ObjectWaitError::Stale)?;
                        // SAFETY: the executing slot owns its current record until the park publishes.
                        let context = unsafe { zone.record(record).ctx_mut() };
                        replaced = Some((record, *context));
                        *context = saved;
                        Ok((record, false))
                    },
                    || source.still_at(key, snapshot.observed()),
                );
                if result.is_err()
                    && let Some((record, previous)) = replaced
                {
                    // SAFETY: a failed park leaves the same current slot owning this record.
                    *unsafe { zone.record(record).ctx_mut() } = previous;
                }
                result
            },
        );
        // A full owed-return table that no holder could drain: wait on the
        // refusing holder's release instead of rerunning (#1482 P0-1).
        let outcome = match (outcome, holder) {
            (EditWaitOutcome::NoConflict, Some(wait)) => {
                carrick_core::wait::coordinate_holder_release_wait(
                    zone,
                    wait,
                    |key, snapshot, token, still_blocked| {
                        park_saved_context(zone, slot, saved, key, snapshot, token, still_blocked)
                    },
                )
            }
            (outcome, _) => outcome,
        };
        match outcome {
            EditWaitOutcome::Parked(mut parked) => {
                #[cfg(feature = "test-support")]
                crate::test_support::publish_edit_park(slot);
                self.handoff = parked.take_receipt();
                Some(FamilyCompletion::AccountedSuspended)
            }
            EditWaitOutcome::NoConflict | EditWaitOutcome::StaleToken => {
                self.retry = true;
                Some(FamilyCompletion::AccountedComplete(0))
            }
            // A host request closed the park (#3694): the unchanged call
            // leaves for the host as a refused park does, and that exit
            // honours the request.
            EditWaitOutcome::Refused | EditWaitOutcome::HostRequested => {
                #[cfg(feature = "test-support")]
                crate::test_support::record_anonymous_wait_handback();
                None
            }
        }
    }
}

struct X86AnonymousEditor {
    words: InitialWords,
    sequence: Option<carrick_el1::memory::AnonymousEditGeneration>,
}

/// Park the executing record's unchanged syscall context on `key` until its
/// release (a foreign holder's, #1482 P0-1). `still_blocked` rechecks the
/// observed revision under the queue guard; a refused park restores the
/// record's context.
fn park_saved_context<'z>(
    zone: &'z X86Cpl0Zone,
    slot: carrick_sched_core::SlotId,
    saved: ParkedContextWords,
    key: carrick_sched_core::object_wait::ObjectWaitKey,
    snapshot: carrick_sched_core::object_wait::ObjectStateSnapshot,
    token: carrick_sched_core::object_wait::OperationToken,
    still_blocked: &dyn Fn() -> bool,
) -> Result<
    carrick_core::wait::ObjectParked<'z, ParkedContextWords>,
    (
        ObjectWaitError,
        carrick_sched_core::object_wait::OperationToken,
    ),
> {
    let request =
        carrick_core::wait::ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None);
    let mut replaced = None;
    let result = carrick_core::wait::park_object_record_rechecked(
        zone,
        slot,
        request,
        &|effects| {
            crate::native_process::release(zone, carrick_sched_core::Waker::El1 { slot }, effects)
        },
        || {
            let record = zone
                .slot(slot)
                .current()
                .or_else(|| zone.slot(slot).host_record())
                .ok_or(ObjectWaitError::Stale)?;
            // SAFETY: the executing slot owns its current record until the park publishes.
            let context = unsafe { zone.record(record).ctx_mut() };
            replaced = Some((record, *context));
            *context = saved;
            Ok((record, false))
        },
        still_blocked,
    );
    if result.is_err()
        && let Some((record, previous)) = replaced
    {
        // SAFETY: a failed park leaves the same current slot owning this record.
        *unsafe { zone.record(record).ctx_mut() } = previous;
    }
    result
}
impl X86AnonymousEditor {
    fn edit(
        &self,
        register: RootGpa,
        range: UserRange,
        operation: carrick_guest_arch::EditOperation,
    ) -> Result<(), carrick_mmu_core::descriptor_refusal::DescriptorRefusal> {
        use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
        use carrick_mmu_core::x86::descriptor_txn::DescriptorOutcome;
        let context = self.words.context.ok_or(DescriptorRefusal::StaleRoot)?;
        if context.root != register {
            return Err(DescriptorRefusal::StaleRoot);
        }
        // SAFETY: the shared anonymous entry holds the exact MM editor through
        // settlement and binds this operation generation before editing.
        // InitialWords retains its authenticated context.
        let generation = self
            .sequence
            .as_ref()
            .ok_or(DescriptorRefusal::BadEncoding)?;
        match carrick_el1::memory::edit_x86_anonymous(
            &self.words,
            context.root,
            context.mm.raw(),
            generation,
            range,
            operation,
        )? {
            DescriptorOutcome::Applied { .. } => Ok(()),
            DescriptorOutcome::Refused(reason) | DescriptorOutcome::RolledBack(reason) => {
                Err(reason)
            }
            DescriptorOutcome::Indeterminate(_) => fatal_reservation(),
        }
    }
}
impl carrick_el1::memory::AnonymousBackingProbe for X86AnonymousEditor {
    fn bind_operation(&mut self, sequence: carrick_el1_abi::ReservationSequence) {
        self.sequence = carrick_el1::memory::AnonymousEditGeneration::reservation(sequence);
    }
    fn backing(
        &mut self,
        root: carrick_guest_arch::AddressSpaceRegister,
        va: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> carrick_el1::memory::Stage1Backing {
        let root = root.raw();
        let va = va.raw();
        let len = len.raw();
        classify_anonymous_range::<X86AnonymousDecode>(
            &|pa| self.words.load(pa).ok(),
            root,
            va,
            len,
        )
    }
    fn window_backing(
        &mut self,
        root: carrick_guest_arch::AddressSpaceRegister,
        va: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
        windows: &[(u64, u64)],
    ) -> carrick_el1::memory::Stage1Backing {
        carrick_el1::memory::classify_window_range::<X86AnonymousDecode>(
            &|pa| self.words.load(pa).ok(),
            root.raw(),
            va.raw(),
            len.raw(),
            windows,
        )
    }
    fn stock_span(
        &mut self,
        mm: carrick_el1_abi::ReservationMm,
        va: carrick_guest_arch::UserVa,
    ) -> Option<carrick_guest_arch::UserRange> {
        let mm = mm.raw();
        let va = va.raw();
        let page = carrick_el1::isa::frame_grant_residency_guest().lookup(mm, va)?;
        UserRange::checked(
            UserVa::new(page.identity.semantic_base),
            GuestLen::new(page.identity.len),
        )
    }
}
impl carrick_el1::memory::AnonymousPermissionEditor for X86AnonymousEditor {
    fn bind_resident_edit(&mut self, generation: carrick_el1::memory::AnonymousEditGeneration) {
        self.sequence = Some(generation);
    }
    fn protect_and_invalidate(
        &mut self,
        root: carrick_guest_arch::AddressSpaceRegister,
        edit: carrick_mmu_core::aarch64::GuestPermissionEdit,
    ) -> Result<(), carrick_mmu_core::aarch64::GuestPermissionEditError> {
        let root = root.raw();
        self.edit(
            RootGpa::page_aligned(FrameGpa::new(root))
                .ok_or(carrick_mmu_core::aarch64::GuestPermissionEditError::NotPrivateAnonymous)?,
            UserRange::checked(UserVa::new(edit.va), GuestLen::new(edit.len))
                .ok_or(carrick_mmu_core::aarch64::GuestPermissionEditError::NotPrivateAnonymous)?,
            carrick_guest_arch::EditOperation::Protect {
                permissions: carrick_guest_arch::EditPermissions {
                    readable: edit.readable,
                    writable: edit.writable,
                    executable: edit.executable,
                    user: edit.readable || edit.writable || edit.executable,
                },
                ceiling: edit.cow_ceiling,
                absent: edit.absent,
            },
        )
        .map_err(|_| carrick_mmu_core::aarch64::GuestPermissionEditError::NotPrivateAnonymous)
    }
    fn protect_window_and_invalidate(
        &mut self,
        root: carrick_guest_arch::AddressSpaceRegister,
        edit: carrick_mmu_core::aarch64::GuestPermissionEdit,
    ) -> Result<(), carrick_mmu_core::aarch64::GuestPermissionEditError> {
        use carrick_mmu_core::aarch64::GuestPermissionEditError;
        use carrick_mmu_core::x86::descriptor_txn::DescriptorOutcome;
        let register = RootGpa::page_aligned(FrameGpa::new(root.raw()))
            .ok_or(GuestPermissionEditError::NotPrivateAnonymous)?;
        let range = UserRange::checked(UserVa::new(edit.va), GuestLen::new(edit.len))
            .ok_or(GuestPermissionEditError::NotPrivateAnonymous)?;
        let context = self
            .words
            .context
            .filter(|context| context.root == register)
            .ok_or(GuestPermissionEditError::NotPrivateAnonymous)?;
        let generation = self
            .sequence
            .as_ref()
            .ok_or(GuestPermissionEditError::NotPrivateAnonymous)?;
        match carrick_el1::memory::protect_x86_window(
            &self.words,
            context.root,
            context.mm.raw(),
            generation,
            range,
            &edit,
        ) {
            DescriptorOutcome::Applied { .. } => Ok(()),
            DescriptorOutcome::Refused(_) | DescriptorOutcome::RolledBack(_) => {
                Err(GuestPermissionEditError::NotPrivateAnonymous)
            }
            DescriptorOutcome::Indeterminate(_) => fatal_reservation(),
        }
    }
}
impl carrick_el1::memory::AnonymousRetirementEditor for X86AnonymousEditor {
    fn bind_resident_edit(&mut self, generation: carrick_el1::memory::AnonymousEditGeneration) {
        self.sequence = Some(generation);
    }
    fn retire_and_invalidate(
        &mut self,
        mm: carrick_el1_abi::ReservationMm,
        root: carrick_guest_arch::AddressSpaceRegister,
        va: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> Result<(), carrick_mmu_core::aarch64::GuestRetirementError> {
        let root = root.raw();
        let va = va.raw();
        let len = len.raw();
        let residency = carrick_el1::memory::begin_guest_residency_retirement(mm, va, len)?;
        self.edit(
            RootGpa::page_aligned(FrameGpa::new(root))
                .ok_or(carrick_mmu_core::aarch64::GuestRetirementError::NotPrivateAnonymous)?,
            UserRange::checked(UserVa::new(va), GuestLen::new(len))
                .ok_or(carrick_mmu_core::aarch64::GuestRetirementError::NotPrivateAnonymous)?,
            carrick_guest_arch::EditOperation::Unmap,
        )
        .map_err(|_| carrick_mmu_core::aarch64::GuestRetirementError::NotPrivateAnonymous)?;
        if !residency.commit() {
            return Err(carrick_mmu_core::aarch64::GuestRetirementError::RollbackFailed);
        }
        Ok(())
    }
    fn unmap_window_and_invalidate(
        &mut self,
        root: carrick_guest_arch::AddressSpaceRegister,
        va: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> Result<(), carrick_mmu_core::aarch64::GuestRetirementError> {
        use carrick_mmu_core::aarch64::GuestRetirementError;
        use carrick_mmu_core::x86::descriptor_txn::DescriptorOutcome;
        let register = RootGpa::page_aligned(FrameGpa::new(root.raw()))
            .ok_or(GuestRetirementError::BadRange)?;
        let range = UserRange::checked(va, len).ok_or(GuestRetirementError::BadRange)?;
        let context = self
            .words
            .context
            .filter(|context| context.root == register)
            .ok_or(GuestRetirementError::BadRange)?;
        let generation = self
            .sequence
            .as_ref()
            .ok_or(GuestRetirementError::BadRange)?;
        // A window page has no residency row (its `MapAlias` publication
        // names none), so there is nothing to retire beside the leaf.
        match carrick_el1::memory::unmap_x86_window(
            &self.words,
            context.root,
            context.mm.raw(),
            generation,
            range,
        ) {
            DescriptorOutcome::Applied { .. } => Ok(()),
            DescriptorOutcome::Refused(_) | DescriptorOutcome::RolledBack(_) => {
                Err(GuestRetirementError::NotPrivateAnonymous)
            }
            DescriptorOutcome::Indeterminate(_) => fatal_reservation(),
        }
    }
    fn grow_residency(&mut self) -> bool {
        carrick_el1::memory::grow_guest_residency()
    }
}

/// What a user #PF that met MM contention does next (#2420, folded from
/// #2263's x86 owner-fault park).
pub(super) enum ContendedFault {
    Parked,
    /// A host request on this running record closed the park (#3694), so
    /// the record left the CPU for its run queue with the fault's context.
    /// Its next run retries the unchanged access.
    Requeued,
    Rerun,
    Refused,
}

/// Honour a host request that closed a fault's park (#3694).
///
/// A requester on another CPU moves this running record `OnCpu ->
/// OnCpuRequested` without the queue lock, and that claim refuses every new
/// park until the record leaves the CPU. That is contention, not a broken
/// invariant: nothing was enrolled and the access is unchanged. The record
/// takes the fault's context to its run queue, exactly as a preempted thread
/// does, which is the exit the requester waits for. Its next run faults
/// again and parks or completes.
fn requeue_host_requested_fault(
    zone: &X86Cpl0Zone,
    slot: carrick_sched_core::SlotId,
    context: &ParkedContextWords,
) -> ContendedFault {
    let Some(record) = zone
        .slot(slot)
        .current()
        .or_else(|| zone.slot(slot).host_record())
    else {
        return ContendedFault::Refused;
    };
    // SAFETY: the faulting slot owns its running record until the requeue
    // publishes it.
    let saved = unsafe { zone.record(record).ctx_mut() };
    let previous = *saved;
    *saved = *context;
    let passes = carrick_sched_core::OwedPasses::new();
    let queued = zone.requeue_preempted(slot, record, &passes).is_queued();
    carrick_el1::substrate::sched::object_wait::deliver_owed_passes(zone, slot, passes);
    if !queued {
        // SAFETY: a refused requeue leaves this slot owning the record.
        *unsafe { zone.record(record).ctx_mut() } = previous;
        return ContendedFault::Refused;
    }
    #[cfg(feature = "test-support")]
    crate::test_support::record_host_requested_fault_requeue();
    ContendedFault::Requeued
}

/// Park an unchanged user #PF on its MM holder's release. The waiter enrolls
/// before probing, probes once, and either publishes the saved fault context
/// or reruns immediately when the release raced enrollment.
pub(super) fn park_contended_fault(
    task: &CurrentTask,
    slot: carrick_sched_core::SlotId,
    cause: SpaceWaitCause,
    context: &ParkedContextWords,
) -> ContendedFault {
    use carrick_core::wait::{
        EditWaitOutcome, ObjectParkRequest, coordinate_anonymous_edit_wait,
        park_object_record_rechecked, space_access,
    };
    use carrick_sched_core::Waker;
    use carrick_sched_core::spaces::EditAdmissionRefusal;
    if !matches!(
        cause,
        SpaceWaitCause::Reservations | SpaceWaitCause::Editor | SpaceWaitCause::Gate
    ) {
        return ContendedFault::Refused;
    }
    let source = carrick_x86_carrier::native_execution::source(slot);
    let zone = source.zone;
    let Some(mm) = carrick_el1_abi::ReservationMm::new(task.mm.key.load(Ordering::Acquire)) else {
        return ContendedFault::Refused;
    };
    let Some(lease) = NonZeroU64::new(mm.raw())
        .and_then(|key| zone.space_entry(key))
        .and_then(|entry| entry.live_notifications().ok())
    else {
        return ContendedFault::Refused;
    };
    let table = shared_x86_cpl0_guest();
    let Some(index) = zone.spaces.find(mm.raw()) else {
        return ContendedFault::Refused;
    };
    let owner = carrick_sched_core::EditorHolder::from_slot(slot);
    if !table.admitted(index.index(), mm) {
        return ContendedFault::Refused;
    }
    let access = space_access(zone, slot, crate::native_process::release);
    // The key the probe named for the park that published, if any.
    let parked_key = core::cell::Cell::new(None);
    let outcome = coordinate_anonymous_edit_wait(
        &lease,
        None,
        || {
            match table.lock_in(access, index.index(), mm, slot.index() as u32) {
                Ok(root) => drop(root),
                Err(carrick_el1::memory::reservations::Refusal::Busy) => {
                    return Some(Some(SpaceWaitCause::Reservations));
                }
                Err(_) => return Some(None),
            }
            match zone
                .spaces
                .try_begin_edit_cause(index, mm.raw(), owner, access.venue())
            {
                Ok(editor) => {
                    drop(editor);
                    Some(None)
                }
                Err(EditAdmissionRefusal::Editor) => Some(Some(SpaceWaitCause::Editor)),
                // As the owner fault path: a closed target waits on its
                // gate key until it opens or its source publishes terminal.
                Err(EditAdmissionRefusal::Gate | EditAdmissionRefusal::Closed) => {
                    Some(Some(SpaceWaitCause::Gate))
                }
                Err(EditAdmissionRefusal::Stale) => None,
            }
        },
        |key, snapshot, fallback| {
            let Some(token) = carrick_sched_core::object_wait::OperationToken::metadata_request(
                snapshot.observed().revision().max(1),
            ) else {
                return Err((ObjectWaitError::Stale, fallback));
            };
            let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None);
            let mut replaced = None;
            let result = park_object_record_rechecked(
                zone,
                slot,
                request,
                &|effects| crate::native_process::release(zone, Waker::El1 { slot }, effects),
                || {
                    let record = zone
                        .slot(slot)
                        .current()
                        .or_else(|| zone.slot(slot).host_record())
                        .ok_or(ObjectWaitError::Stale)?;
                    // SAFETY: the faulting slot owns its current record until
                    // the park publishes.
                    let saved = unsafe { zone.record(record).ctx_mut() };
                    replaced = Some((record, *saved));
                    *saved = *context;
                    Ok((record, false))
                },
                || {
                    #[cfg(feature = "test-support")]
                    crate::test_support::hold_fault_park_for_host_request(zone, slot);
                    lease.still_at(key, snapshot.observed())
                },
            );
            if result.is_err()
                && let Some((record, previous)) = replaced
            {
                // SAFETY: failed publication leaves this slot owning the record.
                *unsafe { zone.record(record).ctx_mut() } = previous;
            } else {
                parked_key.set(Some(key));
            }
            result
        },
    );
    match outcome {
        EditWaitOutcome::Parked(_) => {
            #[cfg(feature = "test-support")]
            crate::test_support::publish_edit_park(slot);
            if parked_key.get().is_some_and(|key| key != lease.key(cause))
                && let Some(binding) = carrick_el1::isa::x86::context::current_cpu_binding()
            {
                // SAFETY: this CPU's binding retains its initialized atomic counters.
                let counters =
                    unsafe { &*(binding.counters_address as *const carrick_el1_abi::Counters) };
                counters
                    .fault_parks_on_probed_cause
                    .fetch_add(1, Ordering::Relaxed);
            }
            ContendedFault::Parked
        }
        EditWaitOutcome::NoConflict | EditWaitOutcome::StaleToken => ContendedFault::Rerun,
        EditWaitOutcome::HostRequested => requeue_host_requested_fault(zone, slot, context),
        EditWaitOutcome::Refused => ContendedFault::Refused,
    }
}

/// Park a fault continuation on the exact object queue named by a typed owner
/// receipt. Unlike an MM-only contention cause, this also preserves the
/// carrier reservation-pool and member host-readiness queue identities.
pub(super) fn park_owner_fault_wait(
    task: &CurrentTask,
    slot: carrick_sched_core::SlotId,
    wait: carrick_el1_abi::PortalOwnerWait,
    context: &ParkedContextWords,
) -> ContendedFault {
    use carrick_core::wait::{ObjectParkRequest, park_object_record_rechecked};
    use carrick_el1_abi::PortalWaitCause;
    use carrick_sched_core::Waker;
    use carrick_sched_core::object_wait::{
        ObjectStateSnapshot, ObjectWaitError, ObjectWaitKey, OperationToken,
    };

    let source = carrick_x86_carrier::native_execution::source(slot);
    let zone = source.zone;
    let Some(mm) = carrick_el1_abi::ReservationMm::new(task.mm.key.load(Ordering::Acquire)) else {
        return ContendedFault::Refused;
    };
    if wait.handle().mm() != mm {
        return ContendedFault::Refused;
    }
    let record = match zone
        .slot(slot)
        .current()
        .or_else(|| zone.slot(slot).host_record())
    {
        Some(record) => record,
        None => return ContendedFault::Refused,
    };
    let (key, snapshot) = match wait.cause() {
        PortalWaitCause::ReservationPool => {
            let key = ObjectWaitKey::reservation_pool(wait.handle().carrier());
            // SAFETY: the carrier receipt sampled this exact pool queue before
            // the failed non-consuming probe.
            let snapshot =
                unsafe { ObjectStateSnapshot::taken_under_owner_state_lock(key, wait.revision()) };
            (key, snapshot)
        }
        PortalWaitCause::HostReadiness => {
            let Some(key) = ObjectWaitKey::native_host_ready(zone.record_ref(record)) else {
                return ContendedFault::Refused;
            };
            // SAFETY: HostReadiness receipts carry this member queue's epoch,
            // sampled before the carrier found its object not ready.
            let snapshot =
                unsafe { ObjectStateSnapshot::taken_under_owner_state_lock(key, wait.revision()) };
            (key, snapshot)
        }
        _ => {
            let Ok(enrollment) =
                carrick_core_abi::wait::PortalWaitEnrollment::for_owner(zone, wait.handle(), wait)
            else {
                return ContendedFault::Refused;
            };
            (enrollment.key(), enrollment.observed_snapshot())
        }
    };
    let Some(token) = OperationToken::metadata_request(wait.revision().max(1)) else {
        return ContendedFault::Refused;
    };
    let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None);
    let mut replaced = None;
    let result = park_object_record_rechecked(
        zone,
        slot,
        request,
        &|effects| crate::native_process::release(zone, Waker::El1 { slot }, effects),
        || {
            let current = zone
                .slot(slot)
                .current()
                .or_else(|| zone.slot(slot).host_record())
                .ok_or(ObjectWaitError::Stale)?;
            // SAFETY: the faulting slot owns its current record until this
            // publication commits.
            let saved = unsafe { zone.record(current).ctx_mut() };
            replaced = Some((current, *saved));
            *saved = *context;
            Ok((current, false))
        },
        || {
            #[cfg(feature = "test-support")]
            crate::test_support::hold_fault_park_for_host_request(zone, slot);
            task.mm.key.load(Ordering::Acquire) == mm.raw()
        },
    );
    match result {
        Ok(_) => {
            #[cfg(feature = "test-support")]
            crate::test_support::publish_edit_park(slot);
            ContendedFault::Parked
        }
        Err((ObjectWaitError::Changed, _)) => {
            if let Some((record, previous)) = replaced {
                // SAFETY: failed publication leaves this slot owning record.
                *unsafe { zone.record(record).ctx_mut() } = previous;
            }
            ContendedFault::Rerun
        }
        Err((ObjectWaitError::HostRequested, _)) => {
            if let Some((record, previous)) = replaced {
                // SAFETY: failed publication leaves this slot owning record.
                *unsafe { zone.record(record).ctx_mut() } = previous;
            }
            requeue_host_requested_fault(zone, slot, context)
        }
        Err(_) => {
            if let Some((record, previous)) = replaced {
                // SAFETY: failed publication leaves this slot owning record.
                *unsafe { zone.record(record).ctx_mut() } = previous;
            }
            ContendedFault::Refused
        }
    }
}

fn fatal_reservation() -> ! {
    carrick_x86_carrier::entry::fatal_boot!()
}
