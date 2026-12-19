//! Native scheduler execution over the sole resident process owner.

#![cfg(all(target_os = "none", target_arch = "x86_64"))]

use crate::native_process::leave_space;
use carrick_core::wait::{GatedSwitchIn, admit_gated_switch_in};
use carrick_el1::isa::x86::{self, context};
use carrick_guest_arch::MmuBackend;
use carrick_sched_core::{IdleVenue, SlotId};
use carrick_x86_carrier::entry::{NativeFrame, notify_work};
use carrick_x86_carrier::entry::{fatal_boot, user_fault_gate};
use carrick_x86_carrier::native_execution::{publish_root_exit, task};
use core::sync::atomic::Ordering;

use crate::linux_personality::{
    complete_root_exit, complete_run_failure, deliver_signal_on_syscall_return,
};
use crate::native_process;

/// Run a queued record or sleep under the shared queue's lost-wakeup guard.
/// A guest wait releases its record and installed-space membership before
/// this function selects another runnable task or enters architectural HLT.
pub fn schedule(slot: SlotId) -> ! {
    // Nothing that reaches the scheduler returns through a user #PF entry
    // frame: a fault parked on an owner resumes from its record, and a fault
    // ended by a fatal signal resumes nowhere (#2792). Every such path ends
    // the fault's custody of this CPU here, before another task runs on it.
    if let Some(binding) = carrick_el1::isa::x86::context::current_cpu_binding() {
        carrick_x86_carrier::entry::leave_user_page_fault(binding);
    }
    let source = carrick_x86_carrier::native_execution::source(slot);
    let current = task();
    if let Ok(now) = carrick_guest_arch::InterruptBackend::counter(&mut x86::X86Backend) {
        source.zone.cpu_leave_slot(slot, now);
    }
    #[cfg(feature = "test-support")]
    crate::test_support::order_peer_entry_at_edit_park(slot, current);
    #[cfg(feature = "test-support")]
    crate::anonymous::release_injected_edit_wait(source, current);
    #[cfg(feature = "test-support")]
    crate::test_support::pass_peer_entry_at_edit_park(slot);
    #[cfg(feature = "test-support")]
    crate::test_support::signal_parked_member(source, current);
    #[cfg(feature = "test-support")]
    crate::test_support::owe_peer_resched_at_park(slot);
    #[cfg(feature = "test-support")]
    crate::test_support::release_birth_on_park(source);
    #[cfg(feature = "test-support")]
    crate::test_support::release_fork_commit_on_park(source);
    #[cfg(feature = "test-support")]
    crate::test_support::release_fork_cow_editor_on_park(source);
    settle_current_work(current);
    'schedule: loop {
        // One neutral idle pass (#3061): drain, read, publish IdleWfi,
        // recheck the durable words, halt. The switch-in tail below is this
        // venue's own.
        let mut venue = X86Idle {
            source,
            slot,
            current,
            deadline: None,
        };
        let selected = match carrick_sched_core::idle_pass(source.zone, slot, &mut venue) {
            carrick_sched_core::IdlePass::Took(selected) => Some(selected),
            carrick_sched_core::IdlePass::Again => None,
            // This venue never leaves for a host: it has no executor.
            carrick_sched_core::IdlePass::Leave(_) => fatal_boot!(),
        };
        if let Some(selected) = selected {
            let record = source.zone.record_ref(selected.record());
            if let Ok(now) = carrick_guest_arch::InterruptBackend::counter(&mut x86::X86Backend) {
                source.zone.cpu_bind_record(slot, record, now);
            }
            let runtime = native_process::runtime_for_record(source.zone, record);
            // SAFETY: switch_in_full transferred this exact record to this slot.
            let Some(mut state) = (unsafe { runtime.record_binding(record) }) else {
                if let Ok(now) = carrick_guest_arch::InterruptBackend::counter(&mut x86::X86Backend)
                {
                    source.zone.cpu_leave_slot(slot, now);
                }
                let _ = source.zone.commit_switch_in(slot, selected);
                source.zone.clear_current(slot);
                continue;
            };
            let identity = source.zone.record(selected.record()).identity();
            #[cfg(feature = "test-support")]
            crate::test_support::raise_gate_at_switch_in(
                source,
                &selected,
                state.address.mm.raw().get(),
            );
            // Resuming the MM already installed here, with its grant open and
            // CR3 on its root, needs no detour through the maintenance root
            // (the context install reloads CR3 once). Anything else leaves
            // CR3 for the maintenance root before the install publishes the
            // slot's word: a raised gate's refusal vacates the word, and a
            // vacated word under a live child root would let the slot's
            // absence be proven while it still crosses on that root (#3249).
            let mm_raw = state.address.mm.raw().get();
            let keep = carrick_x86_carrier::native_execution::keeps_installed_space(source, mm_raw);
            if !keep {
                leave_space(source);
            }
            // A raised Gate (the host's exclusion of this MM) refuses the
            // install: this is "not now". The record's wait is already over,
            // so it parks on the Gate's release keeping everything it resumes
            // with, and its next switch-in resumes as this one would have.
            let selected_record = selected.record();
            let selected_result = match admit_gated_switch_in(
                source.zone,
                slot,
                state.address.mm.raw(),
                selected,
                &|effects| {
                    native_process::release(
                        source.zone,
                        carrick_sched_core::Waker::El1 { slot },
                        effects,
                    )
                },
                || keep || source.zone.install_space(slot, mm_raw).is_some(),
            ) {
                GatedSwitchIn::Ready(result) => result,
                GatedSwitchIn::Parked => {
                    #[cfg(feature = "test-support")]
                    crate::test_support::observe_gate_refused_park(source, state.address.root);
                    continue 'schedule;
                }
                GatedSwitchIn::Refused(_unsettled) => fatal_boot!(),
            };
            settle_current_work(current);
            current.set(
                carrick_el1_abi::El1TaskId::from_linux_tid(
                    i32::try_from(identity.tid).unwrap_or_else(|_| fatal_boot!()),
                ),
                carrick_el1_abi::SnapshotGeneration::from_raw(identity.generation),
                identity.file_table,
            );
            current
                .mm
                .key
                .store(state.address.mm.raw().get(), Ordering::Release);
            current
                .mm
                .thread_generation
                .store(identity.serial, Ordering::Release);
            current.publish_visible_pid(state.visible_pid);
            current.publish_lifecycle(identity.lifecycle_page, identity.control_slot);
            if x86::X86Backend.install_context(state.address).is_err() {
                fatal_boot!();
            }
            let mut words = state.words;
            #[cfg(feature = "test-support")]
            crate::test_support::observe_resumed_position(&words);
            let mut service = native_process::Service::new(current, slot);
            native_process::drain_external_ingress(source, &mut service)
                .unwrap_or_else(|_| fatal_boot!());
            let mut suspended = false;
            {
                let _copy_gate = user_fault_gate::install();
                let mut entry = runtime
                    .enter_registered(
                        native_process::registry(),
                        source,
                        current,
                        state.address,
                        &words,
                        &mut service,
                    )
                    .unwrap_or_else(|_| fatal_boot!());
                match entry
                    .resume_checkpoint(|entry| {
                        use carrick_el1_linux::native_process_runtime::{
                            NativeFailure, NativeResume,
                        };
                        let position =
                            entry.resume_context().saved_syscall_pc().ok_or_else(|| {
                                NativeFailure::Quarantined.run_failure_reason().at_caller()
                            })?;
                        let native = context::context_words::into_native(
                            *entry.resume_context(),
                            state.address,
                        )
                        .map_err(|_| NativeFailure::Quarantined.run_failure_reason().at_caller())?;
                        let mut frame = context::context_words::syscall_frame_from_native(
                            &native,
                            state.address,
                            position,
                        )
                        .map_err(|_| NativeFailure::Quarantined.run_failure_reason().at_caller())?;
                        let mut machine =
                            crate::linux_personality::X86SignalMachine::new(state.address, current);
                        match deliver_signal_on_syscall_return(
                            current,
                            entry,
                            &mut frame,
                            &native.xsave,
                            &mut machine,
                        ) {
                            None => {
                                *entry.resume_context_mut() = context::context_words::from_native(
                                    &context::context_words::from_syscall(
                                        &frame,
                                        state.address,
                                        native.fs_base,
                                        native.gs_base,
                                        &native.xsave,
                                    )
                                    .map_err(|_| {
                                        NativeFailure::Quarantined.run_failure_reason().at_caller()
                                    })?,
                                    carrick_guest_arch::SyscallReturnFrame::syscall_position(
                                        &frame,
                                    )
                                    .ok_or_else(|| {
                                        NativeFailure::Quarantined.run_failure_reason().at_caller()
                                    })?,
                                );
                                Ok(None)
                            }
                            Some(
                                carrick_el1_linux::signal_delivery::SignalReturnRoute::Suspended,
                            ) => Ok(Some(NativeResume::Left(entry.take_root_exit()))),
                            Some(_) => {
                                Err(NativeFailure::Quarantined.run_failure_reason().at_caller())
                            }
                        }
                    })
                    .unwrap_or_else(|reason| complete_run_failure(current, reason))
                {
                    carrick_el1_linux::native_process_runtime::NativeResume::Returned(result) => {
                        words.set_syscall_return(result.raw() as u64)
                    }
                    carrick_el1_linux::native_process_runtime::NativeResume::Left(root_exit) => {
                        if let Ok(now) =
                            carrick_guest_arch::InterruptBackend::counter(&mut x86::X86Backend)
                        {
                            source.zone.cpu_leave_slot(slot, now);
                        }
                        if let Some(status) = root_exit {
                            publish_root_exit(current, status.to_termination_status());
                        }
                        #[cfg(feature = "test-support")]
                        crate::anonymous::release_injected_edit_wait(source, current);
                        settle_current_work(current);
                        leave_space(source);
                        continue;
                    }
                    carrick_el1_linux::native_process_runtime::NativeResume::NoPending => {
                        // SAFETY: switch_in_full still gives this slot the
                        // exact record; a resumed fault/metadata wait clears
                        // its token here and preserves user RAX.
                        let metadata_resume = unsafe {
                            source
                                .zone
                                .record(selected_record)
                                .consume_metadata_operation()
                        };
                        // SAFETY: switch_in_full still gives this slot the
                        // exact record; its exec commit rewrote the context.
                        match unsafe { runtime.record_binding(record) } {
                            // A committed exec replaced the record's image:
                            // enter the successor's saved entry state on
                            // its own address space. The predecessor's
                            // syscall has no return word.
                            Some(replaced) if replaced.address != state.address => {
                                if x86::X86Backend.install_context(replaced.address).is_err() {
                                    fatal_boot!();
                                }
                                words = replaced.words;
                                state = replaced;
                            }
                            Some(_) => {
                                if !metadata_resume && let Some(result) = selected_result {
                                    words.set_syscall_return(result);
                                }
                            }
                            None => fatal_boot!(),
                        }
                    }
                    // A typed saved retry already names its x86 syscall
                    // instruction; the parked context needs no further edit.
                    carrick_el1_linux::native_process_runtime::NativeResume::RetrySavedSyscall => {}
                    // Preparation completed without generating entropy. Re-enter
                    // the saved x86 SYSCALL with its original arguments. The
                    // context records the rewind, so a preemption before the
                    // instruction runs cannot have it rewound again (#2851).
                    carrick_el1_linux::native_process_runtime::NativeResume::RetrySyscall => {
                        carrick_guest_arch::ProcessContext::restart_syscall(&mut words);
                    }
                    carrick_el1_linux::native_process_runtime::NativeResume::Invalid => {
                        fatal_boot!()
                    }
                }
                if !suspended {
                    let position = words.saved_syscall_pc().unwrap_or_else(|| fatal_boot!());
                    let native = context::context_words::into_native(words, state.address)
                        .unwrap_or_else(|_| fatal_boot!());
                    let mut frame = context::context_words::syscall_frame_from_native(
                        &native,
                        state.address,
                        position,
                    )
                    .unwrap_or_else(|_| fatal_boot!());
                    let mut machine =
                        crate::linux_personality::X86SignalMachine::new(state.address, current);
                    if let Some(route) = deliver_signal_on_syscall_return(
                        current,
                        &mut entry,
                        &mut frame,
                        &native.xsave,
                        &mut machine,
                    ) {
                        match route {
                            carrick_el1_linux::signal_delivery::SignalReturnRoute::Suspended => {
                                suspended = true
                            }
                            refused => fatal_boot!(refused),
                        }
                    }
                    words = context::context_words::from_native(
                        &context::context_words::from_syscall(
                            &frame,
                            state.address,
                            native.fs_base,
                            native.gs_base,
                            &native.xsave,
                        )
                        .unwrap_or_else(|_| fatal_boot!()),
                        carrick_guest_arch::SyscallReturnFrame::syscall_position(&frame)
                            .unwrap_or_else(|| fatal_boot!()),
                    );
                }
                if let Some(status) = entry.take_root_exit() {
                    complete_root_exit(current, status);
                }
            }
            if suspended {
                if let Ok(now) = carrick_guest_arch::InterruptBackend::counter(&mut x86::X86Backend)
                {
                    source.zone.cpu_leave_slot(slot, now);
                }
                #[cfg(feature = "test-support")]
                crate::anonymous::release_injected_edit_wait(source, current);
                settle_current_work(current);
                continue;
            }
            carrick_x86_carrier::native_execution::migrate(slot);
            let zone = source.zone;
            match unsafe {
                context::resume_parked(words, state.address, || {
                    // `resume_parked` installed this CPU's address context
                    // (flushing CR3 and advancing `served[slot]`). Wake any
                    // peer parked on vacated-slot shootdown settlement before
                    // returning to user mode, and ring the host work that
                    // wake marks on this CPU's task (#4223): nothing after
                    // this point reaches a host boundary.
                    let settled = carrick_x86_carrier::settle_user_return(
                        || Ok::<(), core::convert::Infallible>(()),
                        || carrick_el1::isa::x86::interrupt::has_shootdown_drained(slot.index()),
                        || native_process::notify_drained_shootdowns(slot),
                        || current.linux.has_pending_host_work(),
                        || notify_work(&NativeFrame::default()),
                    );
                    match settled {
                        Ok(()) => {}
                        Err(never) => match never {},
                    }
                    if let Ok(now) =
                        carrick_guest_arch::InterruptBackend::counter(&mut x86::X86Backend)
                    {
                        zone.cpu_enter_user(slot, Some(record), now);
                    }
                    arm_slice(zone, slot);
                    // The return to user is the last-chance delivery point
                    // (#3083): the migration's kicks above may have owed an
                    // IPI, and a still-busy ICR is waited out here.
                    carrick_el1::isa::x86::interrupt::deliver_owed_resched_before_user(
                        carrick_el1::isa::x86::interrupt::UserReturn::Resume,
                    );
                })
            } {
                Ok(never) => match never {},
                Err(_) => fatal_boot!(),
            }
        }
    }
}

/// The x86 CPL0 mechanics of one neutral idle pass
/// ([`carrick_sched_core::idle_pass`]).
struct X86Idle {
    source: carrick_el1_abi::BornInZoneSource<'static, carrick_sched_core::ParkedContextWords>,
    slot: SlotId,
    current: &'static carrick_el1_abi::CurrentTask,
    /// The timed-park deadline [`IdleVenue::prepare_sleep`] armed the timer
    /// for; [`IdleVenue::end_pass`] disarms it.
    deadline: Option<u64>,
}

impl IdleVenue for X86Idle {
    fn drain(&mut self) {
        // Drain any APIC timer or reschedule vector latched while IF was
        // masked on the outgoing thread before selecting and preparing the
        // next one; xAPIC IA32_TSC_DEADLINE latches IRR on expiry and
        // WRMSR(0) does not clear an already-pending IRR bit.
        unsafe {
            core::arch::asm!("sti", "nop", "cli", options(nomem, nostack));
        }
        // Each pass is a delivery point for the reschedule IPIs this CPU
        // owes after a busy ICR (#3083); the HLT never sleeps owing one.
        let _ = carrick_el1::isa::x86::interrupt::deliver_owed_resched(
            carrick_el1::isa::x86::interrupt::DeliveryPoint::Idle,
        );
    }

    fn leaves_for_host(&mut self) -> bool {
        false
    }

    fn expire_timers(&mut self) {
        expire_timers(self.slot);
        // A process alarm this expiry claimed (#3821), or a host signal the
        // host published while this CPU halted and then woke it for (#3862),
        // is raised here, before the pass scans for work: the members it
        // interrupts are queued and the scan below takes them, so an
        // all-parked process wakes on time.
        if self
            .source
            .zone
            .signal_ingress_owed(carrick_el1::isa::signal_ingress_guest().is_empty())
        {
            let mut service = native_process::Service::new(self.current, self.slot);
            native_process::drain_external_ingress(self.source, &mut service)
                .unwrap_or_else(|_| fatal_boot!());
        }
    }

    fn deliver(&mut self, passes: carrick_sched_core::OwedPasses) {
        carrick_el1::substrate::sched::object_wait::deliver_owed_passes(
            self.source.zone,
            self.slot,
            passes,
        );
    }

    fn leaves_for_executor(&self) -> bool {
        false
    }

    fn keep_polling(&mut self) -> bool {
        false
    }

    fn prepare_sleep(&mut self) {
        let (source, slot) = (self.source, self.slot);
        if let Ok(now) = carrick_guest_arch::InterruptBackend::counter(&mut x86::X86Backend) {
            source.zone.cpu_leave_slot(slot, now);
        }
        settle_current_work(self.current);
        leave_space(source);
        self.deadline = source.zone.hardware_deadline(slot);
        if let Some(dl) = self.deadline {
            let mut backend = carrick_el1::isa::x86::X86Backend;
            set_slot_timer(source.zone, slot, &mut backend, Some(dl));
        }
    }

    fn sleep_published(&mut self) {}

    fn recheck_refuses(&mut self) -> bool {
        false
    }

    fn host_work_pending(&self) -> bool {
        self.current.linux.has_pending_host_work()
    }

    fn owed_kicks_sent(&mut self) -> bool {
        // A reschedule IPI this CPU still owes another (its ICR was busy,
        // #3083) is resent here; one still busy keeps this CPU awake for
        // another pass, so it never sleeps owing a wake.
        carrick_el1::isa::x86::interrupt::deliver_owed_resched(
            carrick_el1::isa::x86::interrupt::DeliveryPoint::Idle,
        )
    }

    fn halt(&mut self) {
        unsafe {
            core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack));
        }
    }

    fn rejoin(&mut self) {
        self.source.zone.leave_idle(self.slot);
    }

    fn end_pass(&mut self) {
        if self.deadline.take().is_some() {
            let next = self.source.zone.hardware_deadline(self.slot);
            let mut backend = carrick_el1::isa::x86::X86Backend;
            set_slot_timer(self.source.zone, self.slot, &mut backend, next);
        }
    }

    #[cfg_attr(not(feature = "test-support"), allow(unused_variables))]
    fn stop(&mut self, point: carrick_sched_core::IdleStop) {
        #[cfg(feature = "test-support")]
        {
            use carrick_sched_core::IdleStop;
            let (source, slot, current) = (self.source, self.slot, self.current);
            match point {
                IdleStop::AfterDrain => {
                    crate::test_support::hold_idle_scan(slot);
                    crate::test_support::hold_bank_window_on_peer(slot);
                    if crate::test_support::peer_release_pending(slot) {
                        crate::anonymous::release_injected_edit_wait(source, current);
                    }
                    crate::test_support::lower_injected_gate(source, slot);
                }
                IdleStop::BeforeScan => crate::test_support::order_after_idle_read(slot, current),
                IdleStop::IdlePublished => {
                    crate::test_support::order_before_idle_hlt(slot, current)
                }
                IdleStop::AfterFinalRecheck => {
                    crate::test_support::park_after_idle_recheck(slot);
                    crate::test_support::order_after_idle_recheck(slot, current);
                }
            }
        }
    }
}

/// Work published during resume is still owned by this task. The host work
/// handler consumes both flags and drains global queues before slot handoff.
fn settle_current_work(current: &carrick_el1_abi::CurrentTask) {
    carrick_x86_carrier::settle_owed_before_switch(
        current,
        || current.linux.has_pending_host_work(),
        || notify_work(&NativeFrame::default()),
    );
}

/// Consume the shared timer claim; hardware only supplies a counter interrupt.
/// A user-origin interrupt rotates in [`crate::linux_personality::signal_irq_return`]
/// when a runnable head is available (arming the next slice immediately before
/// `iretq`), or re-arms the ongoing slice there when queued work is contended.
pub fn expire_signal_timer(slot: SlotId) {
    if native_process::is_admitted() {
        expire_timers(slot);
    }
}

fn expire_timers(slot: SlotId) {
    use carrick_guest_arch::InterruptBackend;
    if !native_process::is_admitted() {
        return;
    }
    let zone = carrick_x86_carrier::native_execution::source(slot).zone;
    // The parks a stepped-away slot lent (#3563): x86 has no host deadline
    // server, so a CPU in the guest serves each one its thread may run on.
    zone.adopt_carrier_deadlines(slot);
    let mut backend = x86::X86Backend;
    let now = backend.counter().unwrap_or_else(|_| fatal_boot!());
    let retry_ticks = ticks(&mut backend, TIMER_RETRY_NS);
    let passes = carrick_sched_core::OwedPasses::new();
    let mut effects = carrick_sched_core::WakeEffects::default();
    let deadline = zone.expire_timer_and_rearm(
        slot,
        now.raw(),
        carrick_personality_linux::sched::ETIMEDOUT_RESULT,
        retry_ticks,
        &|owned| {
            carrick_el1::substrate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
        },
        &passes,
        &mut effects,
    );
    carrick_el1::substrate::sched::object_wait::deliver_owed_passes(zone, slot, passes);
    // A thread a host claim overtook went to the host: this CPU owes the
    // boundary that hands it over (#3191).
    if effects != carrick_sched_core::WakeEffects::default() {
        carrick_el1::substrate::sched::object_wait::deliver_wake_effects(zone, slot, effects);
    }
    set_slot_timer(zone, slot, &mut backend, deadline);
}

fn set_slot_timer(
    zone: &carrick_el1::memory::reservations::X86Cpl0Zone,
    slot: SlotId,
    backend: &mut x86::X86Backend,
    deadline: Option<u64>,
) {
    use carrick_guest_arch::{CounterTick, Deadline, InterruptBackend};
    let cval = deadline.map(|ticks| ticks.max(1));
    backend
        .arm_timer(cval.map(|ticks| Deadline(CounterTick::new(ticks))))
        .unwrap_or_else(|_| fatal_boot!());
    zone.slot(slot).set_timer_cval(cval.unwrap_or(0));
}

/// A thread has completed return preparation on `slot`: start its slice when
/// others wait behind it, and arm the CPU's timer for the earlier of the
/// slot's timed park and that slice's end (the shared slice policy, #2360).
/// Any user-origin interrupt with a runnable head rotates the running thread
/// ([`crate::linux_personality::signal_irq_return`]); without this deadline
/// a thread that never parks, such as a syscall poller, keeps the queued
/// one off this CPU indefinitely (#2306).
pub(crate) fn arm_slice(
    zone: &'static carrick_el1::memory::reservations::X86Cpl0Zone,
    slot: SlotId,
) {
    program_slice(zone, slot, true);
}

/// Re-arm `slot`'s ongoing slice across a non-rotating user-origin interrupt
/// while work remains queued (matching ARM's `Sched::program_timer(true)`).
pub(crate) fn rearm_slice(
    zone: &'static carrick_el1::memory::reservations::X86Cpl0Zone,
    slot: SlotId,
) {
    program_slice(zone, slot, false);
}

fn program_slice(
    zone: &'static carrick_el1::memory::reservations::X86Cpl0Zone,
    slot: SlotId,
    restart: bool,
) {
    use carrick_guest_arch::InterruptBackend;
    let queued = zone.slot(slot).queued() != 0;
    let timer_deadline = zone.hardware_deadline(slot);
    if !queued && timer_deadline.is_none() {
        return;
    }
    let mut backend = x86::X86Backend;
    let now = backend.counter().unwrap_or_else(|_| fatal_boot!()).raw();
    let retry_ticks = ticks(&mut backend, TIMER_RETRY_NS);
    let deadline = if queued {
        let slice_ticks = ticks(&mut backend, carrick_sched_core::PREEMPT_SLICE_NS);
        if restart {
            zone.slot(slot).restart_slice(now);
        }
        with_slice(zone, slot, now, slice_ticks, retry_ticks, timer_deadline)
    } else {
        timer_deadline.map(|cval| {
            if cval <= now {
                now.saturating_add(retry_ticks)
            } else {
                cval
            }
        })
    };
    set_slot_timer(zone, slot, &mut backend, deadline);
}

/// `deadline`, or the running thread's slice end when that is earlier. A
/// deadline already past is retried shortly rather than at once.
fn with_slice(
    zone: &carrick_el1::memory::reservations::X86Cpl0Zone,
    slot: SlotId,
    now: u64,
    slice_ticks: u64,
    retry_ticks: u64,
    deadline: Option<u64>,
) -> Option<u64> {
    let want = match zone.slice_end(slot, now, slice_ticks) {
        Some(slice_end) => Some(deadline.map_or(slice_end, |deadline| deadline.min(slice_end))),
        None => deadline,
    };
    want.map(|cval| {
        if cval <= now {
            now.saturating_add(retry_ticks)
        } else {
            cval
        }
    })
}

/// A retried deadline: one millisecond.
const TIMER_RETRY_NS: u64 = 1_000_000;

fn ticks(backend: &mut x86::X86Backend, ns: u64) -> u64 {
    use carrick_guest_arch::InterruptBackend;
    let hz = backend
        .frequency()
        .unwrap_or_else(|_| fatal_boot!())
        .raw()
        .get();
    u64::try_from(u128::from(hz) * u128::from(ns) / 1_000_000_000).unwrap_or(u64::MAX)
}
