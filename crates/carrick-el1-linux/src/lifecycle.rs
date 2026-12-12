//! Native context and scheduler hooks for the shared Linux lifecycle owner.
extern crate alloc;
use super::dispatch::{El1PendingFamilies, GuestDispatchFrame, native_scheduler};
use super::sched::{ThreadCpu, UserWord};
pub use super::thread_setup::{GuestLifecycleVenue, LifecycleVenue, guest_venue};
use carrick_el1_abi::EntryMmKey;
use carrick_el1_abi::{
    Aarch64ParkedContext, Claim, EntryRef, LifecycleDecline, RecordRef, ThreadControlSlot,
    ThreadIdentity, ThreadLifecyclePage,
};
use carrick_guest_arch::UserVa;
use carrick_personality_linux::abi::entry::LinuxTaskState;
use carrick_personality_linux::abi::entry::SyscallResult;
use carrick_personality_linux::entry::aarch64_child_vdso_identity;
pub use carrick_personality_linux::lifecycle::*;
pub use carrick_personality_linux::thread::{LifecycleThread, SYS_SET_ROBUST_LIST};

#[cfg(test)]
type RawExitBeforeCommitHook = std::vec::Vec<(usize, std::boxed::Box<dyn FnOnce() + Send>)>;
#[cfg(test)]
static RAW_EXIT_BEFORE_COMMIT_HOOK: carrick_el1::lock::SpinLock<RawExitBeforeCommitHook> =
    carrick_el1::lock::SpinLock::new(std::vec::Vec::new());

#[cfg(test)]
pub(super) fn install_raw_exit_before_commit_hook(
    page: &ThreadLifecyclePage,
    hook: std::boxed::Box<dyn FnOnce() + Send>,
) {
    let page_address = page as *const _ as usize;
    let mut hooks = RAW_EXIT_BEFORE_COMMIT_HOOK.lock();
    hooks.retain(|(existing, _)| *existing != page_address);
    hooks.push((page_address, hook));
}

impl<
    'a,
    'ipc,
    F: Fn(u32) -> *mut u8,
    C: ThreadCpu,
    U: UserWord,
    G: GuestDispatchFrame,
    Context: super::dispatch::DispatchContext,
> El1PendingFamilies<'a, 'ipc, F, C, U, G, Context>
{
    fn record_copy_refusal(
        &self,
        address: UserVa,
        len: usize,
        write: bool,
        reason: carrick_el1_abi::CopyRefusalReason,
    ) {
        let diagnostic = crate::file::CopyDiagnostic {
            counters: self.counters,
            ordinal: self.frame.canonical_ordinal(),
            arguments: core::array::from_fn(|i| self.frame.argument(i).unwrap_or(0)),
            pc: self.frame.arm_frame_ref().map_or(0, |frame| frame.elr),
            presented: self.process.as_deref().map(|venue| venue.binding()),
            expected: LifecycleNative::binding(self),
        };
        diagnostic.record_copy_failure(
            address,
            carrick_guest_arch::GuestLen::new(len as u64),
            if write {
                carrick_guest_arch::Access::Write
            } else {
                carrick_guest_arch::Access::Read
            },
            reason,
        );
    }

    /// The current native process venue, if it is bound to the calling task.
    /// Outlined: its binding comparison is shared by every lifecycle and
    /// clock call, and the EL1 image is size-bounded.
    #[inline(never)]
    pub(crate) fn process_venue(&mut self) -> Option<&mut (dyn ProcessNative<'ipc, Context> + 'a)> {
        let binding = LifecycleNative::binding(self)?;
        let venue = self.process.as_deref_mut()?;
        (venue.binding() == binding).then_some(venue)
    }

    /// Whether a copy this entry could not make is the memory owner's to
    /// finish ("not yet"), or already the answer (EFAULT). The owner must be
    /// bound to the caller and must reach its MM: a venue whose owner can't
    /// write that MM (the soft carrier's unadmitted root) would only refuse
    /// the copy again, as a broken invariant instead of EFAULT.
    #[inline(never)]
    fn copy_owner_reaches(&mut self) -> bool {
        self.process_venue()
            .is_some_and(|venue| venue.owner_reaches_memory())
    }

    /// The venue that serves this caller's clocks in ring. The ARM root can
    /// still have an embedder-controlled ClockDomain, so it keeps its legacy
    /// dispatch until that domain is available in ring.
    #[inline(never)]
    fn clock_venue(&mut self) -> Option<&mut (dyn ProcessNative<'ipc, Context> + 'a)> {
        let isa = LifecycleNative::guest_isa(self);
        let venue = self.process_venue()?;
        (isa != carrick_guest_arch::GuestIsa::Aarch64 || !venue.is_root_process()).then_some(venue)
    }

    fn run_ready_after_native_transfer(&mut self, outcome: &mut LifecycleOutcome) {
        if let LifecycleOutcome::Transferred { progress, .. } = outcome
            && matches!(progress, carrick_core::Served::Idle)
        {
            let task_index = self.frame.task_index();
            let slot = self.frame.slot();
            if let (Some(zone), true) = (self.zone.as_mut(), self.frame.arm_frame().is_some()) {
                let task = self.current_tasks.get(task_index).unwrap_or_else(|| {
                    super::dispatch::invalid_completion(
                        super::dispatch::NativeInvariant::EntryBinding,
                    )
                });
                let slot = slot.unwrap_or_else(|| {
                    super::dispatch::invalid_completion(
                        super::dispatch::NativeInvariant::EntryBinding,
                    )
                });
                // Ready work runs from the entry, never under this transfer
                // (#3093); the progress stays the released slot's Idle.
                native_scheduler(zone, task, self.counters, slot, &mut self.handoff)
                    .defer_run_ready();
            }
        }
    }
}

impl<
    F: Fn(u32) -> *mut u8,
    C: ThreadCpu,
    U: UserWord,
    G: GuestDispatchFrame,
    Context: super::dispatch::DispatchContext,
> UserCopy for El1PendingFamilies<'_, '_, F, C, U, G, Context>
{
    fn copy_in(&mut self, dst: &mut [u8], src: UserVa) -> CopyOutcome {
        #[cfg(test)]
        if let Some(user) = &mut self.lifecycle_user {
            return CopyOutcome::from_completed(user.copy_in(dst, src.raw()));
        }
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return CopyOutcome::Fault;
        };
        let copied = crate::file::ValidatedCopy {
            task,
            validator: &crate::file::HardwareValidator,
        }
        .copy_in_diagnosed(dst, src.raw());
        match copied {
            Ok(()) => CopyOutcome::Done,
            Err(reason) => {
                let owner = self.copy_owner_reaches();
                self.record_copy_refusal(src, dst.len(), false, reason);
                if owner {
                    CopyOutcome::NotYet(GuestCopyRequest {
                        address: src,
                        len: carrick_guest_arch::GuestLen::new(dst.len() as u64),
                        access: carrick_guest_arch::Access::Read,
                    })
                } else {
                    CopyOutcome::Fault
                }
            }
        }
    }

    fn copy_out(&mut self, dst: UserVa, src: &[u8]) -> CopyOutcome {
        #[cfg(test)]
        if let Some(user) = &mut self.lifecycle_user {
            return CopyOutcome::from_completed(user.copy_out(dst.raw(), src));
        }
        // The native physical adapter reports only whole-copy completion.
        // A multi-page attempt can commit a prefix before an owner wait, so
        // give its cursor to the retained output owner before writing a byte.
        if !self.frame.arm_scheduler()
            && src.len() > 4096 - (dst.raw() as usize & 4095)
            && self.process_venue().is_some()
        {
            return CopyOutcome::NotYet(GuestCopyRequest {
                address: dst,
                len: carrick_guest_arch::GuestLen::new(src.len() as u64),
                access: carrick_guest_arch::Access::Write,
            });
        }
        if !self.frame.arm_scheduler()
            && let Some(result) = self
                .process_venue()
                .and_then(|venue| venue.copy_out_owned(dst, src))
        {
            return match result {
                Ok(()) => CopyOutcome::Done,
                Err(OwnedCopyError::Fault) => CopyOutcome::Fault,
                Err(OwnedCopyError::Wait(_) | OwnedCopyError::Unavailable) => {
                    CopyOutcome::NotYet(GuestCopyRequest {
                        address: dst,
                        len: carrick_guest_arch::GuestLen::new(src.len() as u64),
                        access: carrick_guest_arch::Access::Write,
                    })
                }
            };
        }
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return CopyOutcome::Fault;
        };
        let copied = crate::file::ValidatedCopy {
            task,
            validator: &crate::file::HardwareValidator,
        }
        .copy_out_diagnosed(dst.raw(), src);
        match copied {
            Ok(()) => CopyOutcome::Done,
            Err(reason) => {
                let owner = self.copy_owner_reaches();
                self.record_copy_refusal(dst, src.len(), true, reason);
                if owner {
                    CopyOutcome::NotYet(GuestCopyRequest {
                        address: dst,
                        len: carrick_guest_arch::GuestLen::new(src.len() as u64),
                        access: carrick_guest_arch::Access::Write,
                    })
                } else {
                    CopyOutcome::Fault
                }
            }
        }
    }
}

impl<
    'a,
    'ipc,
    F: Fn(u32) -> *mut u8,
    C: ThreadCpu,
    U: UserWord,
    G: GuestDispatchFrame,
    Context: super::dispatch::DispatchContext,
> LifecycleNative<'a> for El1PendingFamilies<'a, 'ipc, F, C, U, G, Context>
{
    fn monotonic_counter(
        &mut self,
    ) -> Option<(
        carrick_guest_arch::CounterTick,
        carrick_guest_arch::CounterFrequency,
    )> {
        self.clock_venue()?.monotonic_counter()
    }

    fn realtime_counter(
        &mut self,
    ) -> Option<carrick_personality_linux::lifecycle::RealtimeCounter> {
        self.clock_venue()?.realtime_counter()
    }

    fn cpu_clock_nanos(
        &mut self,
        clock: carrick_syscall_abi::LinuxCpuClock,
    ) -> Option<Result<u64, carrick_syscall_abi::LinuxErrno>> {
        self.clock_venue()?.cpu_clock_nanos(clock)
    }

    fn process_tms(&mut self) -> Option<carrick_syscall_abi::LinuxTms> {
        self.clock_venue()?.process_tms()
    }

    fn wait_guest_copy(&mut self, request: GuestCopyRequest) -> LifecycleOutcome {
        let diagnostic = crate::file::CopyDiagnostic {
            counters: self.counters,
            ordinal: self.frame.canonical_ordinal(),
            arguments: core::array::from_fn(|i| self.frame.argument(i).unwrap_or(0)),
            pc: self.frame.arm_frame_ref().map_or(0, |frame| frame.elr),
            presented: self.process.as_deref().map(|venue| venue.binding()),
            expected: LifecycleNative::binding(self),
        };
        let venue = self.process_venue().unwrap_or_else(|| {
            super::dispatch::invalid_completion(super::dispatch::NativeInvariant::EntryBinding)
        });
        let mut outcome = venue.wait_guest_copy_observed(request, &mut |refusal| {
            use carrick_personality_linux::lifecycle::InputPreparationRefusal;
            diagnostic.record(
                request.address,
                request.len,
                request.access,
                match refusal {
                    InputPreparationRefusal::Fault => {
                        carrick_el1_abi::CopyRefusalReason::OwnerFault
                    }
                    InputPreparationRefusal::OwnerBusy => {
                        carrick_el1_abi::CopyRefusalReason::OwnerBusy
                    }
                    InputPreparationRefusal::OwnerDependency => {
                        carrick_el1_abi::CopyRefusalReason::OwnerDependency
                    }
                },
            );
        });
        if matches!(outcome, LifecycleOutcome::Redispatch) {
            self.frame.restart_syscall();
            if let (Some(frame), Some(binding)) = (self.frame.arm_frame_ref(), diagnostic.presented)
            {
                self.counters.record_syscall_frame(
                    carrick_el1_abi::SyscallFrameSource::OwnerInputRedispatch,
                    frame,
                    binding,
                );
            }
        }
        self.run_ready_after_native_transfer(&mut outcome);
        outcome
    }
    fn finish_signal_output(
        &mut self,
        address: UserVa,
        bytes: alloc::vec::Vec<u8>,
        work: bool,
    ) -> LifecycleOutcome {
        let venue = self.process_venue().unwrap_or_else(|| {
            super::dispatch::invalid_completion(super::dispatch::NativeInvariant::EntryBinding)
        });
        let mut outcome = venue.complete_copyout(address, bytes, SyscallResult::new(0));
        if let LifecycleOutcome::Returned { work: owed, .. } = &mut outcome {
            *owed |= work;
        }
        self.run_ready_after_native_transfer(&mut outcome);
        outcome
    }
    fn finish_time_output(
        &mut self,
        records: [Option<(UserVa, alloc::vec::Vec<u8>)>; 2],
        result: SyscallResult,
    ) -> LifecycleOutcome {
        let venue = self.process_venue().unwrap_or_else(|| {
            super::dispatch::invalid_completion(super::dispatch::NativeInvariant::EntryBinding)
        });
        let mut outcome = match records {
            [Some(first), Some(second)] => {
                venue.complete_copyout_spans(alloc::vec![first, second], result)
            }
            [Some((address, bytes)), None] | [None, Some((address, bytes))] => {
                venue.complete_copyout(address, bytes, result)
            }
            [None, None] => LifecycleOutcome::Returned {
                result,
                work: false,
            },
        };
        self.run_ready_after_native_transfer(&mut outcome);
        outcome
    }

    fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
        match self.frame.crossing_set() {
            carrick_personality_linux::crossing::HostCrossingSet::Aarch64 => {
                carrick_guest_arch::GuestIsa::Aarch64
            }
            carrick_personality_linux::crossing::HostCrossingSet::X86 => {
                carrick_guest_arch::GuestIsa::X86_64
            }
        }
    }

    #[track_caller]
    fn fail_lifecycle(&mut self, reason: carrick_core_abi::NativeRunFailureReason) -> ! {
        let cause = reason.at_caller();
        let binding = LifecycleNative::binding(self).unwrap_or_else(|| {
            super::dispatch::invalid_completion(super::dispatch::NativeInvariant::EntryBinding)
        });
        super::native_run_failure::complete_native_run_failure(binding, cause)
    }
    fn prepare_thread_birth(&mut self) -> ThreadBirthAdmission {
        let admission = self
            .process_venue()
            .map_or(ThreadBirthAdmission::Unmanaged, |venue| {
                venue.prepare_thread_birth()
            });
        match admission {
            ThreadBirthAdmission::Owned(mut outcome) => {
                // "Not now" answered within this entry (a capacity miss whose
                // carrier round completed inline, #2734): the clone reruns,
                // so its frame goes back onto the syscall instruction, as for
                // the unmanaged pool's wait below.
                if matches!(outcome, LifecycleOutcome::Redispatch) {
                    self.frame.restart_syscall();
                }
                self.run_ready_after_native_transfer(&mut outcome);
                ThreadBirthAdmission::Owned(outcome)
            }
            admission => admission,
        }
    }
    fn await_unmanaged_thread_stock(&mut self) -> Option<LifecycleOutcome> {
        let mut outcome = self.process_venue()?.await_unmanaged_thread_stock()?;
        if matches!(outcome, LifecycleOutcome::Redispatch) {
            self.frame.restart_syscall();
        }
        self.run_ready_after_native_transfer(&mut outcome);
        Some(outcome)
    }
    fn lifecycle_admission_settled(&mut self) -> Result<(), i64> {
        if let Some(venue) = self.process_venue() {
            venue.lifecycle_admission_settled()?;
        }
        Ok(())
    }
    fn process_fork(&mut self, child_tid: ProcessForkChildTid) -> Option<LifecycleOutcome> {
        let mut outcome = super::native_fork_refusal::observe_process_venue(self.process_venue())?
            .fork(child_tid);
        // A suspended vfork parent parked: run its child (queued here) next.
        self.run_ready_after_native_transfer(&mut outcome);
        if matches!(&outcome, LifecycleOutcome::Returned { result, .. } if result.raw() > 0) {
            let task_index = self.frame.task_index();
            if let (Some(slot), Some(zone)) = (self.frame.slot(), self.zone.as_mut())
                && let Some(task) = self.current_tasks.get(task_index)
            {
                native_scheduler(zone, task, self.counters, slot, &mut self.handoff)
                    .arm_published_runnable();
            }
        }
        Some(outcome)
    }
    fn process_wait4(
        &mut self,
        pid: ProcessWaitPid,
        status: UserVa,
        options: LinuxWaitOptions,
        rusage: UserVa,
    ) -> Option<LifecycleOutcome> {
        let mut outcome = self.process_venue()?.wait4(pid, status, options, rusage);
        // A wait whose output page was supplied inline reruns, having
        // consumed nothing (#3326): its frame goes back onto the syscall
        // instruction, as a rerun clone's does.
        if matches!(outcome, LifecycleOutcome::Redispatch) {
            self.frame.restart_syscall();
        }
        self.run_ready_after_native_transfer(&mut outcome);
        Some(outcome)
    }
    fn process_waitid(
        &mut self,
        id: ProcessWaitId,
        info: UserVa,
        options: LinuxWaitOptions,
    ) -> Option<LifecycleOutcome> {
        let mut outcome = self.process_venue()?.waitid(id, info, options);
        // As wait4: an inline-supplied output reruns the call (#3326).
        if matches!(outcome, LifecycleOutcome::Redispatch) {
            self.frame.restart_syscall();
        }
        if let LifecycleOutcome::Transferred { progress, .. } = &mut outcome
            && matches!(progress, carrick_core::Served::Idle)
        {
            let task_index = self.frame.task_index();
            let slot = self.frame.slot();
            if let (Some(zone), true) = (self.zone.as_mut(), self.frame.arm_frame().is_some()) {
                let task = self.current_tasks.get(task_index).unwrap_or_else(|| {
                    super::dispatch::invalid_completion(
                        super::dispatch::NativeInvariant::EntryBinding,
                    )
                });
                let slot = slot.unwrap_or_else(|| {
                    super::dispatch::invalid_completion(
                        super::dispatch::NativeInvariant::EntryBinding,
                    )
                });
                // Ready work runs from the entry, never under this transfer
                // (#3093); the progress stays the released slot's Idle.
                native_scheduler(zone, task, self.counters, slot, &mut self.handoff)
                    .defer_run_ready();
            }
        }
        Some(outcome)
    }
    fn process_exit_group(&mut self, status: u8) -> Option<LifecycleOutcome> {
        Some(self.process_venue()?.exit_group(status))
    }
    fn retire_closing_thread_exit(&mut self) -> Option<LifecycleOutcome> {
        self.process_venue()?.retire_closing_thread_exit()
    }
    fn await_exit_reservation(
        &mut self,
    ) -> Option<carrick_personality_linux::lifecycle::ExitReservationWait> {
        use carrick_personality_linux::lifecycle::ExitReservationWait;
        let wait = self.process_venue()?.await_exit_reservation()?;
        Some(match wait {
            ExitReservationWait::Parked(mut outcome) => {
                self.run_ready_after_native_transfer(&mut outcome);
                ExitReservationWait::Parked(outcome)
            }
            ExitReservationWait::ProbeOnce => ExitReservationWait::ProbeOnce,
        })
    }
    fn retire_sole_surviving_raw_exit(&mut self, status: u8) -> Option<LifecycleOutcome> {
        self.process_venue()?.retire_sole_surviving_raw_exit(status)
    }
    fn exit_reservation_released(
        &mut self,
        notification: carrick_core::terminal::TerminalNotification,
    ) {
        if let Some(venue) = self.process_venue() {
            venue.publish_exit_reservation_notification(notification);
            return;
        }
        let Some(zone) = &self.zone else {
            return;
        };
        let Some(slot) = self.frame.slot() else {
            return;
        };
        super::native_process_runtime::publish_terminal_notification(
            &notification,
            zone.tables,
            slot,
            &carrick_sched_core::ShortLockSpin,
        );
    }
    fn process_exit_binding(&self) -> Option<carrick_core_abi::ExecutionBinding> {
        let binding = LifecycleNative::binding(self)?;
        if !binding.issued() {
            return None;
        }
        let thread = LifecycleNative::thread(self)?;
        let _entry = thread.slot.entry()?;
        let tid = thread.slot.visible_tid()?;
        if tid == LifecycleNative::process_pid(self)? {
            return None;
        }
        let venue = self.process.as_deref()?;
        (venue.binding() == binding && venue.has_thread(tid)).then_some(binding)
    }

    fn publish_born(&mut self, mut birth: ThreadBirth<'a, '_>) -> Result<(), i64> {
        let mut process = self.process.take();
        let result = if let Some(venue) = process.as_deref_mut() {
            if Some(venue.binding()) != LifecycleNative::binding(self) {
                Err(carrick_personality_linux::identity::ESRCH)
            } else if let Some(caller_tid) = birth.caller_tid {
                venue.thread_spawned(caller_tid, birth.child_tid, &mut || birth.record())
            } else {
                Err(carrick_personality_linux::identity::ESRCH)
            }
        } else {
            birth.record()
        };
        self.process = process;
        result?;
        // Credentials and Born are committed under the graph guard. Runnable
        // publication takes scheduler locks only after that guard is dropped.
        // The shared clone owner emits admission settlement only after this
        // enqueue. A terminal close wins against a prepublication claimant
        // under the graph guard; that caller instead rolls back live/claim
        // custody before publishing the settlement wake. Born is published,
        // so a refused enqueue is not a clone failure: fail closed (#1100).
        if self.enqueue_born(birth.record) == BornEnqueue::Refused {
            self.fail_lifecycle(carrick_core_abi::NativeRunFailureReason::BornEnqueueRefused);
        }
        Ok(())
    }
    fn thread_exited(&mut self, verdict: carrick_core::terminal::RetirementVerdict) {
        if let Some(venue) = self.process_venue() {
            venue.retire_thread_verdict(verdict);
            return;
        }
        // Admission may precede registration of the root owner. Its later
        // Closing wait belongs to the lifecycle page, not this optional venue.
        if let carrick_core::terminal::RetirementVerdict::RetireThread {
            notification: Some(notification),
            ..
        } = verdict
        {
            let Some(zone) = &self.zone else {
                self.fail_lifecycle(carrick_core_abi::NativeRunFailureReason::BirthSettlement);
            };
            let Some(slot) = self.frame.slot() else {
                self.fail_lifecycle(carrick_core_abi::NativeRunFailureReason::BirthSettlement);
            };
            super::native_process_runtime::publish_terminal_notification(
                &notification,
                zone.tables,
                slot,
                &carrick_sched_core::ShortLockSpin,
            );
        }
    }
    fn leader_exit_venue(&mut self) -> carrick_personality_linux::lifecycle::LeaderExitVenue {
        self.process_venue().map_or(
            carrick_personality_linux::lifecycle::LeaderExitVenue::Host,
            |venue| venue.leader_exit_venue(),
        )
    }
    fn route_host_thread_exit(
        &mut self,
        verdict: carrick_core::terminal::RetirementVerdict,
    ) -> bool {
        self.process_venue()
            .is_some_and(|venue| venue.route_host_thread_exit(verdict))
    }
    fn arguments(&self) -> [u64; 6] {
        [
            self.frame.argument(0).unwrap_or(0),
            self.frame.argument(1).unwrap_or(0),
            self.frame.argument(2).unwrap_or(0),
            self.frame.argument(3).unwrap_or(0),
            self.frame.argument(4).unwrap_or(0),
            self.frame.argument(5).unwrap_or(0),
        ]
    }
    fn binding(&self) -> Option<carrick_el1_abi::ExecutionBinding> {
        self.current_tasks
            .get(self.frame.task_index())
            .map(super::common_entry::execution_binding)
    }
    fn process_pid(&self) -> Option<u32> {
        self.current_tasks
            .get(self.frame.task_index())?
            .visible_pid()
    }
    fn visible_tid(&self) -> Option<u32> {
        let binding = LifecycleNative::binding(self)?;
        let process = self.process.as_deref()?;
        if process.binding() != binding {
            return None;
        }
        self.thread()?.slot.visible_tid()
    }
    fn task_state(&self) -> Option<&'a LinuxTaskState> {
        self.current_tasks
            .get(self.frame.task_index())
            .map(|task| &task.linux)
    }
    fn thread(&self) -> Option<LifecycleThread<'a>> {
        self.lifecycle?
            .thread(self.current_tasks.get(self.frame.task_index())?)
    }
    fn register_robust_list(&self, head: u64, len: u64) -> Option<SyscallResult> {
        use super::thread_setup::{RobustListHead, RobustListLen, RobustListSlot};
        let task = self.current_tasks.get(self.frame.task_index())?;
        let thread = self.lifecycle?.thread(task)?;
        carrick_personality_linux::thread::set_robust_list(
            thread.page,
            RobustListSlot::new(thread.slot, self.frame.robust_publications()),
            RobustListHead::new(head),
            RobustListLen::new(len),
        )
        .linux_result()
        .map(SyscallResult::new)
    }
    fn born_slot(
        &self,
        page: &ThreadLifecyclePage,
        entry: EntryRef,
    ) -> Option<&'a ThreadControlSlot> {
        self.lifecycle?.born_slot(page, entry)
    }
    fn carrier_capabilities(
        &self,
    ) -> Option<carrick_core_abi::carrier_capabilities::CarrierCapabilities> {
        // The dispatch zone, or the zone the admitted process entry was
        // born in: one carrier publishes one record to both.
        match (&self.zone, &self.source) {
            (Some(zone), _) => zone.tables.carrier_capabilities(),
            (None, Some(source)) => source.zone.carrier_capabilities(),
            (None, None) => None,
        }
    }
    fn record_decline(&self, reason: LifecycleDecline) {
        self.counters.record_lifecycle_decline(reason);
    }
    fn has_scheduler(&self) -> bool {
        (self.frame.arm_scheduler() && self.zone.is_some() && self.frame.slot().is_some())
            || (self.source.is_some()
                && self
                    .process
                    .as_deref()
                    .is_some_and(|venue| Some(venue.binding()) == LifecycleNative::binding(self)))
    }
    fn can_prepare_child(&self, stack: UserVa, tls: Option<UserVa>) -> bool {
        if self.frame.arm_frame_ref().is_some() || self.frame.can_capture_thread_child(stack, tls) {
            true
        } else {
            self.frame.record_isa_unsupported_forward();
            false
        }
    }
    fn user_sp(&mut self) -> Option<UserVa> {
        if let Some(sp) = self.frame.user_sp() {
            return Some(sp);
        }
        let zone = self.zone.as_mut()?;
        let mut scratch = Aarch64ParkedContext::ZERO;
        zone.cpu.save(self.frame.arm_frame()?, &mut scratch);
        Some(UserVa::new(scratch.native.sp_el0))
    }
    fn affinity(&self) -> Option<u64> {
        Some(LifecycleNative::thread(self)?.slot.affinity().words()[0])
    }
    fn allocate_record(
        &mut self,
        identity: ThreadIdentity,
    ) -> Result<RecordRef, carrick_sched_core::Exhausted> {
        if !self.frame.arm_scheduler()
            && let Some(source) = self.source
        {
            return source
                .zone
                .alloc_record(identity)
                .map(|id| source.zone.record_ref(id));
        }
        let zone = self
            .zone
            .as_ref()
            .ok_or(carrick_sched_core::Exhausted)?
            .tables;
        zone.alloc_record(identity)
            .map(|id| zone.record_ref(id))
            .map_err(|_| carrick_sched_core::Exhausted)
    }
    fn retain_native_birth(&mut self, record: RecordRef, control: &ThreadControlSlot) -> bool {
        if self
            .process_venue()
            .is_none_or(|venue| venue.bind_thread_birth(record, control).is_err())
        {
            return false;
        }
        // The native process runtime is this birth's only issuer: it commits
        // the record issued and native-owned before it is published, so its
        // first entry is an ordinary issued admission (#1100).
        if !self.frame.arm_scheduler()
            && let Some(source) = self.source
        {
            return source.zone.record(record.id).incarnation() == record.incarnation
                && source.zone.issue_native_birth(record.id);
        }
        self.zone.as_ref().is_some_and(|zone| {
            zone.tables.record(record.id).incarnation() == record.incarnation
                && zone.tables.issue_native_birth(record.id)
        })
    }
    fn release_native_birth(&mut self, record: RecordRef, control: &ThreadControlSlot) -> bool {
        if !self.frame.arm_scheduler()
            && let Some(source) = self.source
        {
            let Some(key) = carrick_sched_core::object_wait::ObjectWaitKey::native_service(record)
            else {
                return false;
            };
            return source.zone.record(record.id).incarnation() == record.incarnation
                && control.zone_record() == Some(record)
                && control
                    .reset_for_host_birth(carrick_el1_abi::BlockedMask(0))
                    .is_ok()
                && source
                    .zone
                    .unbind_object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    })
                    .is_ok();
        }
        let Some(zone) = &self.zone else {
            return false;
        };
        let Some(key) = carrick_sched_core::object_wait::ObjectWaitKey::native_service(record)
        else {
            return false;
        };
        if zone.tables.record(record.id).incarnation() != record.incarnation
            || control.zone_record() != Some(record)
        {
            return false;
        }
        // This exact record has never been enqueued or executed. No request
        // or waiter can retain either binding yet.
        control
            .reset_for_host_birth(carrick_el1_abi::BlockedMask(0))
            .is_ok()
            && zone
                .tables
                .unbind_object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                    crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                })
                .is_ok()
    }
    fn free_record(&mut self, record: RecordRef) {
        if !self.frame.arm_scheduler()
            && let Some(source) = self.source
        {
            if source.zone.record(record.id).incarnation() == record.incarnation {
                source.zone.free_record(record.id);
            }
            return;
        }
        if let Some(zone) = &self.zone
            && zone.tables.record(record.id).incarnation() == record.incarnation
        {
            zone.tables.free_record(record.id);
        }
    }
    fn prepare_child(&mut self, record: RecordRef, context: ChildContext) {
        if !self.frame.arm_scheduler()
            && let Some(source) = self.source
        {
            let retained = source.zone.record(record.id);
            if retained.incarnation() != record.incarnation || retained.claim() != Claim::Free {
                self.fail_lifecycle(carrick_core_abi::NativeRunFailureReason::BirthSettlement);
            }
            let record = retained;
            // SAFETY: the birth owner exclusively owns this unpublished record.
            if !Context::capture_thread_child(
                self.frame,
                unsafe { &mut *record.ctx_mut() },
                &context,
            ) {
                self.fail_lifecycle(carrick_core_abi::NativeRunFailureReason::BirthSettlement);
            }
            return;
        }
        let Some(zone) = &mut self.zone else {
            return;
        };
        let rec = zone.tables.record(record.id);
        if rec.incarnation() != record.incarnation {
            return;
        }
        let caller_address = self
            .frame
            .slot()
            .and_then(|slot| {
                let lane = zone.tables.slot(slot);
                lane.current().or_else(|| lane.host_record())
            })
            .filter(|&caller| caller != record.id)
            .and_then(|caller| {
                // SAFETY: the running/host record on this slot is exclusively
                // owned by the current trap frame during clone preparation.
                unsafe { (*zone.tables.record(caller).ctx_mut()).address_context() }
            })
            .filter(|address| address.mm.raw().get() == rec.identity().mm);
        let record = rec;
        // SAFETY: this exact new record is unpublished and exclusively owned by this birth.
        let ctx = unsafe { record.ctx_mut() };
        *ctx = match caller_address {
            Some(address) => {
                Aarch64ParkedContext::from_parts(carrick_sched_core::ThreadCtx::ZERO, address)
            }
            None => Aarch64ParkedContext::ZERO,
        };
        let Some(frame) = self.frame.arm_frame() else {
            super::dispatch::invalid_completion(
                super::dispatch::NativeInvariant::MissingNativeFrame,
            );
        };
        zone.cpu.save(frame, ctx);
        ctx.native.x[0] = context.result.raw() as u64;
        ctx.native.sp_el0 = context.stack.raw();
        if let Some(tls) = context.tls {
            ctx.native.tpidr_el0 = tls.raw();
        }
        ctx.native.tpidrro_el0 =
            aarch64_child_vdso_identity(ctx.native.tpidrro_el0, context.visible_tid);
    }
    fn enqueue_born(&mut self, record: RecordRef) -> BornEnqueue {
        if !self.frame.arm_scheduler() {
            return self
                .process_venue()
                .map_or(BornEnqueue::Refused, |venue| venue.enqueue_thread(record));
        }
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return BornEnqueue::Refused;
        };
        let Some(slot) = self.frame.slot() else {
            return BornEnqueue::Refused;
        };
        let Some(zone) = &self.zone else {
            return BornEnqueue::Refused;
        };
        let retained = zone.tables.record(record.id);
        if retained.incarnation() != record.incarnation {
            return BornEnqueue::Refused;
        }
        let native_owned = retained.has_native_execution_owner();
        // A native-owned birth is its process owner's to retain before any
        // CPU can select it, as on x86. The scheduler switch-in publishes
        // only the record's thread identity; the namespace PID comes from
        // the owner's resume checkpoint, which an unregistered record skips.
        // A vCPU last loaded with another process kept that PID, and the
        // birth's first entry was refused as Stale (#1958). A host-managed
        // birth is adopted by its host task at first entry instead.
        if native_owned && let Some(venue) = self.process_venue() {
            let queued = venue.enqueue_thread(record);
            if queued == BornEnqueue::Queued
                && let Some(zone) = self.zone.as_mut()
            {
                // ARM's first-entry timer obligation, as for fork publication.
                native_scheduler(zone, task, self.counters, slot, &mut self.handoff)
                    .arm_published_runnable();
            }
            return queued;
        }
        let Some(zone) = &mut self.zone else {
            return BornEnqueue::Refused;
        };
        native_scheduler(zone, task, self.counters, slot, &mut self.handoff)
            .enqueue_born(record.id)
            .into()
    }
    fn exit_record(&self) -> Option<ExitRecord> {
        if !self.frame.arm_scheduler()
            && let Some(source) = self.source
        {
            let (id, loaded_home) = exit_record_id(source.zone, source.slot)?;
            let record = source.zone.record(id);
            return Some(ExitRecord {
                reference: source.zone.record_ref(id),
                identity: record.identity(),
                home: source.zone.slot(source.slot).host_record() == Some(id),
                loaded_home,
                unadopted: record.is_unadopted_birth() || record.has_native_execution_owner(),
                on_cpu: runs_on_slot(record, source.slot, loaded_home),
                needs_host: record.needs_host(),
                cancelled: record.is_cancelled(),
                object_operation: record.has_object_operation(),
            });
        }
        let zone = self.zone.as_ref()?.tables;
        let slot = self.frame.slot()?;
        let (id, loaded_home) = exit_record_id(zone, slot)?;
        let record = zone.record(id);
        Some(ExitRecord {
            reference: zone.record_ref(id),
            identity: record.identity(),
            home: zone.slot(slot).host_record() == Some(id),
            loaded_home,
            // No host thread adopts a native-owned execution either (#1100).
            unadopted: record.is_unadopted_birth() || record.has_native_execution_owner(),
            on_cpu: runs_on_slot(record, slot, loaded_home),
            needs_host: record.needs_host(),
            cancelled: record.is_cancelled(),
            object_operation: record.has_object_operation(),
        })
    }
    fn wake_child_tid(&mut self, mm: EntryMmKey, address: UserVa) -> bool {
        if !self.frame.arm_scheduler() {
            return self
                .process_venue()
                .is_some_and(|venue| venue.wake_thread_join(mm, address));
        }
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return false;
        };
        let Some(slot) = self.frame.slot() else {
            return false;
        };
        let Some(zone) = &mut self.zone else {
            return false;
        };
        let Some(key) = carrick_personality_linux::sched::MmFutexKey::shared_private(address)
        else {
            return true;
        };
        native_scheduler(zone, task, self.counters, slot, &mut self.handoff).wake_word(
            match self.frame.arm_frame() {
                Some(frame) => frame,
                None => return false,
            },
            mm.raw(),
            key.scheduler_address(),
            carrick_personality_linux::thread::CHILD_TID_WAKE_MASK,
            carrick_personality_linux::thread::CHILD_TID_WAKE_COUNT,
        );
        true
    }
    fn release_current(
        &mut self,
        record: RecordRef,
        retirement: carrick_core::terminal::ZoneRetirement<'_, '_>,
    ) -> bool {
        if !self.frame.arm_scheduler() {
            return self
                .process_venue()
                .is_some_and(|venue| venue.retire_thread_current(record, retirement));
        }
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return false;
        };
        let Some(zone) = &mut self.zone else {
            return false;
        };
        let Some(slot) = self.frame.slot() else {
            return false;
        };
        if zone.tables.live(record).is_none() {
            return false;
        }
        let passes = carrick_sched_core::OwedPasses::new();
        self.handoff = retirement
            .retire_current(
                carrick_core::entry::binding(&task.execution, &task.mm),
                carrick_el1_abi::BornInZoneSource {
                    zone: zone.tables,
                    slot,
                },
                record.id,
                &passes,
            )
            .ok();
        // The retirement's releases owe idle scans their passes; this vCPU's
        // scheduler sends them.
        crate::dispatch::native_scheduler(zone, task, self.counters, slot, &mut self.handoff)
            .send_owed_passes(passes);
        #[cfg(test)]
        if self.handoff.is_some() {
            let page_address =
                task.metadata
                    .lifecycle_page
                    .load(core::sync::atomic::Ordering::Acquire) as usize;
            let hook = {
                let mut hooks = RAW_EXIT_BEFORE_COMMIT_HOOK.lock();
                hooks
                    .iter()
                    .position(|(page, _)| *page == page_address)
                    .map(|index| hooks.swap_remove(index).1)
            };
            if let Some(hook) = hook {
                hook();
            }
        }
        self.handoff.is_some()
    }
    fn run_next(&mut self, timeout_result: SyscallResult) -> (carrick_core::Served, SyscallResult) {
        if !self.frame.arm_scheduler() {
            return (carrick_core::Served::Idle, SyscallResult::new(0));
        }
        let Some(task) = self.current_tasks.get(self.frame.task_index()) else {
            return (
                carrick_core::Served::Idle,
                SyscallResult::new(self.frame.result().0 as i64),
            );
        };
        let Some(slot) = self.frame.slot() else {
            return (
                carrick_core::Served::Idle,
                SyscallResult::new(self.frame.result().0 as i64),
            );
        };
        let Some(zone) = &mut self.zone else {
            return (
                carrick_core::Served::Idle,
                SyscallResult::new(self.frame.result().0 as i64),
            );
        };
        if self.frame.arm_frame().is_none() {
            super::dispatch::invalid_completion(
                super::dispatch::NativeInvariant::MissingNativeFrame,
            );
        }
        // The next thread runs from the entry, never under the exit (#3093).
        let served = native_scheduler(zone, task, self.counters, slot, &mut self.handoff)
            .defer_run_next(timeout_result.raw() as u64);
        (served, SyscallResult::new(self.frame.result().0 as i64))
    }
    fn result(&self) -> SyscallResult {
        SyscallResult::new(self.frame.result().0 as i64)
    }
    fn set_result(&mut self, result: SyscallResult) {
        self.frame
            .set_result(carrick_guest_arch::NativeReturnWord(result.raw() as u64));
    }
}

impl<
    'a,
    'ipc,
    F: Fn(u32) -> *mut u8,
    C: ThreadCpu,
    U: UserWord,
    G: GuestDispatchFrame,
    Context: super::dispatch::DispatchContext,
> carrick_personality_linux::identity::IdentityNative<'a>
    for El1PendingFamilies<'a, 'ipc, F, C, U, G, Context>
{
    fn arguments(&self) -> [u64; 6] {
        [
            self.frame.argument(0).unwrap_or(0),
            self.frame.argument(1).unwrap_or(0),
            self.frame.argument(2).unwrap_or(0),
            self.frame.argument(3).unwrap_or(0),
            self.frame.argument(4).unwrap_or(0),
            self.frame.argument(5).unwrap_or(0),
        ]
    }
    fn visible_tid(&self) -> Option<u32> {
        let binding = LifecycleNative::binding(self)?;
        let process = self.process.as_deref()?;
        if process.binding() != binding {
            return None;
        }
        self.thread()?.slot.visible_tid()
    }
    fn set_clear_child_tid(&mut self, address: u64) -> bool {
        // Registration and the positive tid are required by libc raise/abort.
        // CPL0 exit custody (shared-cpl0-thread-exit-clear-tid) still owes
        // exit-time clearing and the futex wake; ARM already honours both.
        let Some(thread) = self.thread() else {
            return false;
        };
        thread.slot.set_clear_child_tid(address);
        true
    }
    #[inline(never)]
    fn robust_list_for(&self, tid: i32) -> Result<(u64, u32), i64> {
        let thread = self
            .thread()
            .ok_or(carrick_personality_linux::identity::ESRCH)?;
        let cur_tid = thread.slot.visible_tid().unwrap_or(0);
        if tid == 0 || tid as u32 == cur_tid {
            return Ok(thread.slot.robust_list());
        }
        let target_tid = tid as u32;
        if let Some(process) = self.process.as_deref() {
            if Some(process.binding()) != LifecycleNative::binding(self) {
                return Err(carrick_personality_linux::identity::ESRCH);
            }
            return process.read_robust_list(target_tid, &mut |page, entry| {
                self.born_slot(page, entry)
                    .map(ThreadControlSlot::robust_list)
            });
        }
        if let Some(entry_ref) = thread.page.entry_ref_for_visible_tid(target_tid)
            && let Some(child_slot) = self.born_slot(thread.page, entry_ref)
        {
            return Ok(child_slot.robust_list());
        }
        Err(carrick_personality_linux::identity::ESRCH)
    }
    fn process_identity(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::identity::ProcessIdentityVenue> {
        let binding = LifecycleNative::binding(self)?;
        let tid = carrick_personality_linux::lifecycle::LifecycleNative::visible_tid(self)?;
        let process = self.process.as_deref_mut()?;
        if process.binding() != binding {
            return None;
        }
        process.set_calling_tid(tid);
        process.as_identity_venue()
    }
}

impl<
    'a,
    'ipc,
    F: Fn(u32) -> *mut u8,
    C: ThreadCpu,
    U: UserWord,
    G: GuestDispatchFrame,
    Context: super::dispatch::DispatchContext,
> carrick_personality_linux::sysinfo::SysinfoNative<'a>
    for El1PendingFamilies<'a, 'ipc, F, C, U, G, Context>
{
    fn arguments(&self) -> [u64; 6] {
        [
            self.frame.argument(0).unwrap_or(0),
            self.frame.argument(1).unwrap_or(0),
            self.frame.argument(2).unwrap_or(0),
            self.frame.argument(3).unwrap_or(0),
            self.frame.argument(4).unwrap_or(0),
            self.frame.argument(5).unwrap_or(0),
        ]
    }
    fn process_sysinfo(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::sysinfo::ProcessSysinfoVenue> {
        let binding = LifecycleNative::binding(self)?;
        let tid = carrick_personality_linux::lifecycle::LifecycleNative::visible_tid(self)?;
        let process = self.process.as_deref_mut()?;
        if process.binding() != binding {
            return None;
        }
        process.set_calling_tid(tid);
        process.as_sysinfo_venue()
    }
}

impl<
    'a,
    'ipc,
    F: Fn(u32) -> *mut u8,
    C: ThreadCpu,
    U: UserWord,
    G: GuestDispatchFrame,
    Context: super::dispatch::DispatchContext,
> carrick_personality_linux::ipc::IpcNative<'a>
    for El1PendingFamilies<'a, 'ipc, F, C, U, G, Context>
{
    fn arguments(&self) -> [u64; 6] {
        [
            self.frame.argument(0).unwrap_or(0),
            self.frame.argument(1).unwrap_or(0),
            self.frame.argument(2).unwrap_or(0),
            self.frame.argument(3).unwrap_or(0),
            self.frame.argument(4).unwrap_or(0),
            self.frame.argument(5).unwrap_or(0),
        ]
    }
    fn process_ipc(&mut self) -> Option<&mut dyn carrick_personality_linux::ipc::ProcessIpcVenue> {
        let binding = LifecycleNative::binding(self)?;
        let tid = carrick_personality_linux::lifecycle::LifecycleNative::visible_tid(self);
        let process = self.process.as_deref_mut()?;
        if process.binding() != binding {
            return None;
        }
        if let Some(tid) = tid {
            process.set_calling_tid(tid);
        }
        process.as_ipc_venue()
    }
    fn guest_isa(&self) -> carrick_guest_arch::GuestIsa {
        carrick_personality_linux::dispatch::PendingFamilies::guest_isa(self)
    }
}

impl<
    'a,
    'ipc,
    F: Fn(u32) -> *mut u8,
    C: ThreadCpu,
    U: UserWord,
    G: GuestDispatchFrame,
    Context: super::dispatch::DispatchContext,
> carrick_personality_linux::signal::SignalNative<'a>
    for El1PendingFamilies<'a, 'ipc, F, C, U, G, Context>
{
    fn wait_guest_copy(
        &mut self,
        request: GuestCopyRequest,
    ) -> carrick_personality_linux::signal::SignalOutcome {
        signal_copy_outcome(LifecycleNative::wait_guest_copy(self, request))
    }
    fn finish_signal_output(
        &mut self,
        address: UserVa,
        bytes: alloc::vec::Vec<u8>,
    ) -> carrick_personality_linux::signal::SignalOutcome {
        signal_copy_outcome(LifecycleNative::finish_signal_output(
            self, address, bytes, false,
        ))
    }
    fn arguments(&self) -> [u64; 6] {
        [
            self.frame.argument(0).unwrap_or(0),
            self.frame.argument(1).unwrap_or(0),
            self.frame.argument(2).unwrap_or(0),
            self.frame.argument(3).unwrap_or(0),
            self.frame.argument(4).unwrap_or(0),
            self.frame.argument(5).unwrap_or(0),
        ]
    }

    fn process_signals(
        &mut self,
    ) -> Option<&mut dyn carrick_personality_linux::signal::ProcessSignals> {
        self.process.as_deref_mut().and_then(|p| p.signal_venue())
    }

    fn current_blocked(&self) -> carrick_signal_core::policy::SigBlockMask {
        let bits = self.thread().map(|t| t.slot.blocked().0).unwrap_or(0);
        carrick_signal_core::policy::SigBlockMask::blocking_all_of(
            carrick_signal_core::SignalSet::from_bits(bits),
        )
    }

    fn set_current_blocked(&mut self, mask: carrick_signal_core::policy::SigBlockMask) {
        if let Some(thread) = self.thread() {
            let new_mask =
                carrick_personality_linux::abi::thread::BlockedMask(mask.signals().bits());
            let _ = thread
                .slot
                .store_blocked_then_read_pending(new_mask, thread.slot.pending());
        }
    }

    fn set_current_altstack(&mut self, stack: carrick_personality_linux::abi::thread::AltStack) {
        if let Some(thread) = self.thread() {
            thread.slot.write_altstack(stack);
        }
    }

    fn current_pid(&self) -> u32 {
        self.process_pid().unwrap_or(0)
    }

    fn current_tid(&self) -> u32 {
        self.visible_tid()
            .or_else(|| self.process_pid())
            .unwrap_or(0)
    }

    fn restore_signal_frame(
        &mut self,
    ) -> Result<
        carrick_personality_linux::signal::RestoredSignalFrame,
        carrick_syscall_abi::LinuxErrno,
    > {
        let task_idx = self.frame.task_index();
        let Some(task) = self.current_tasks.get(task_idx) else {
            return Err(carrick_personality_linux::abi::signal::LINUX_EFAULT);
        };
        let mut copy = LinuxUserCopy(crate::file::ValidatedCopy {
            task,
            validator: &crate::file::HardwareValidator,
        });
        // An ARM thread returns through its scheduler CPU, which holds the
        // stack and FP/SIMD state its trap frame lacks: the vector's CPU in
        // the image, a witness's CPU on the host, one path for both.
        #[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
        if let Some(arm_frame) = self.frame.arm_frame() {
            let Some(zone) = self.zone.as_mut() else {
                return Err(carrick_personality_linux::abi::signal::LINUX_ENOSYS);
            };
            return crate::arm_signal::restore_live_arm_signal_frame(
                zone.cpu, arm_frame, &mut copy,
            );
        }
        self.frame.restore_signal_frame(&mut copy)
    }
}

pub(crate) fn signal_copy_outcome(
    outcome: LifecycleOutcome,
) -> carrick_personality_linux::signal::SignalOutcome {
    use carrick_personality_linux::signal::SignalOutcome;
    match outcome {
        LifecycleOutcome::Redispatch => SignalOutcome::Restored,
        LifecycleOutcome::Returned { result, work } => SignalOutcome::Returned { result, work },
        LifecycleOutcome::Transferred { progress, result } => {
            SignalOutcome::Transferred { progress, result }
        }
        LifecycleOutcome::HostCustody => {
            super::dispatch::invalid_completion(super::dispatch::NativeInvariant::EntryBinding)
        }
    }
}

/// The Linux lifecycle user-copy interface over a neutral validated copy.
pub struct LinuxUserCopy<T>(pub T);

impl<T: crate::file::UserCopy> carrick_personality_linux::lifecycle::UserCopy for LinuxUserCopy<T> {
    fn copy_out(
        &mut self,
        dst: carrick_guest_arch::UserVa,
        src: &[u8],
    ) -> carrick_core::user_copy::CopyOutcome {
        carrick_core::user_copy::CopyOutcome::from_completed(crate::file::UserCopy::copy_out(
            &mut self.0,
            dst.raw(),
            src,
        ))
    }

    fn copy_in(
        &mut self,
        dst: &mut [u8],
        src: carrick_guest_arch::UserVa,
    ) -> carrick_core::user_copy::CopyOutcome {
        carrick_core::user_copy::CopyOutcome::from_completed(crate::file::UserCopy::copy_in(
            &mut self.0,
            dst,
            src.raw(),
        ))
    }
}

#[cfg(test)]
#[path = "lifecycle/tests.rs"]
pub(crate) mod tests;

/// The record a raw `exit` on `slot` retires: the switched-in record, or,
/// with none switched in, the slot's host-loaded home record (the CPL0 run
/// root on its lease). `true` names the loaded home.
fn exit_record_id<C: carrick_core_abi::EntryContext>(
    zone: &carrick_sched_core::ZoneTables<C>,
    slot: carrick_sched_core::SlotId,
) -> Option<(carrick_sched_core::RecordId, bool)> {
    match zone.slot(slot).current() {
        Some(id) => Some((id, false)),
        None => zone.slot(slot).host_record().map(|id| (id, true)),
    }
}

/// Whether the exiting record is the one this slot runs now: a switched-in
/// record holds its `OnCpu` claim; the loaded home record holds none and is
/// homed on this slot, as `release_host_home_with` requires.
fn runs_on_slot<C: carrick_core_abi::EntryContext>(
    record: &carrick_sched_core::ZoneRecord<C>,
    slot: carrick_sched_core::SlotId,
    loaded_home: bool,
) -> bool {
    if loaded_home {
        record.claim() == Claim::Free && record.home() == Some(slot)
    } else {
        matches!(record.claim(), Claim::OnCpu { slot: owner, .. } if owner == slot)
    }
}
