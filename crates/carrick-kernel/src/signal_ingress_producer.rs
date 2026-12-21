//! Owned host publication into the shared native signal ingress.

use carrick_core_abi::{EntryEventIdentity, ExecutionBinding};
use carrick_el1_abi::{
    ExternalSignalRecord, ExternalSignalSource, Lifecycle, SignalIngressAdmission,
    SignalIngressQueue,
};
use carrick_personality_linux::signal::policy::Signal;
use carrick_sched_core::RecordRef;

/// Exact host observation of one ring-serving native member. Its construction
/// comes from a captured KernelContext, not from a numeric Linux tid lookup.
#[derive(Clone, Copy)]
pub struct HostIngressTarget {
    binding: ExecutionBinding,
    record: RecordRef,
    bridge_thread: carrick_hal::ThreadId,
    process_id: carrick_core_abi::EntryTaskKey,
    process_birth: carrick_core_abi::BirthSerial,
}

/// The control slot a ring member's owner actually reads, for one exact
/// execution binding (#3258). The ingress record names the zone record that
/// control committed, so a target built from any other slot (the host
/// thread's arena slot on x86) would name no ring owner at all.
#[derive(Clone, Copy)]
pub struct RingOwnerControl<'a> {
    binding: ExecutionBinding,
    control: &'a carrick_personality_linux::abi::thread::ThreadControlSlot,
}

impl<'a> RingOwnerControl<'a> {
    /// Lanes whose host thread control is the ring's own storage: the
    /// carrier maps the arena slot into the guest's dynamic metadata
    /// (`CarrierLifecycleMappings`, HVF and the soft AArch64 carrier), so the
    /// owner registration commits on this very slot.
    pub fn shared_host_slot(context: &'a crate::kernel::KernelContext) -> Option<Self> {
        Some(Self {
            binding: context_binding(context)?,
            control: context.thread().control_slot(),
        })
    }

    /// Construct a control reference from an explicit execution binding and
    /// thread control slot (for example, retained x86 CPL0 supervisor metadata).
    pub const fn from_parts(
        binding: ExecutionBinding,
        control: &'a carrick_personality_linux::abi::thread::ThreadControlSlot,
    ) -> Self {
        Self { binding, control }
    }
}

/// The exact execution binding of a context's thread, if it is issued.
fn context_binding(context: &crate::kernel::KernelContext) -> Option<ExecutionBinding> {
    let thread = context.thread();
    let execution_generation = thread.execution_state().generation()?;
    let binding = ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(thread.key().tid.raw() as u64),
        generation: carrick_core_abi::SnapshotGeneration::from_raw(execution_generation.raw()),
        mm: carrick_core_abi::EntryMmKey::from_raw(context.shared().mm().id().raw()),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(
            thread.key().serial.raw(),
        ),
    };
    binding.issued().then_some(binding)
}

impl HostIngressTarget {
    /// A lane whose host slot is the ring's own (see
    /// [`RingOwnerControl::shared_host_slot`]).
    pub fn from_context(context: &crate::kernel::KernelContext) -> Option<Self> {
        Self::for_ring_owner(context, RingOwnerControl::shared_host_slot(context)?)
    }

    /// The target for `context`'s thread, through the control its ring owner
    /// uses. The owner's binding must be this exact thread's: a different
    /// task loaded on the CPU, or a stale generation, names no target.
    pub fn for_ring_owner(
        context: &crate::kernel::KernelContext,
        owner: RingOwnerControl<'_>,
    ) -> Option<Self> {
        if !context.lifecycle_page().gate().serves_ring() {
            return None;
        }
        let thread = context.thread();
        let binding = context_binding(context)?;
        if owner.binding != binding {
            return None;
        }
        let control = owner.control;
        if !control.native_signal_owner() {
            return None;
        }
        Some(Self {
            binding,
            record: control.zone_record()?,
            bridge_thread: thread.registry_id(),
            process_id: carrick_core_abi::EntryTaskKey::from_raw(
                context.task().key().id.raw() as u64
            ),
            process_birth: carrick_core_abi::BirthSerial::of_task(context.task().key().serial),
        })
    }

    /// CPL0's retained native binding and the host execution lease have
    /// separate generations. Authenticate the loaded host lease, then keep
    /// the retained binding for the native registry's event identity.
    pub fn for_retained_ring_owner(
        context: &crate::kernel::KernelContext,
        owner: RingOwnerControl<'_>,
        loaded_generation: crate::kernel::objects::ExecutionGeneration,
    ) -> Option<Self> {
        // A stopped CPL0 guest owns a separate control slot. Clear stale
        // readiness first; only the authenticated retained owner may publish
        // its native pending snapshot to this host thread.
        context
            .thread()
            .set_retained_native_pending_mirror(carrick_el1_abi::PendingSignals(0));
        if !context.lifecycle_page().gate().serves_ring() {
            return None;
        }
        let host = context_binding(context)?;
        if host.generation.raw() != loaded_generation.raw()
            || owner.binding.task != host.task
            || owner.binding.mm != host.mm
            || owner.binding.thread_generation != host.thread_generation
            || !owner.binding.issued()
            || !owner.control.native_signal_owner()
        {
            return None;
        }
        let record = owner.control.zone_record()?;
        context
            .thread()
            .set_retained_native_pending_mirror(owner.control.pending().load());
        Some(Self {
            binding: owner.binding,
            record,
            bridge_thread: context.thread().registry_id(),
            process_id: carrick_core_abi::EntryTaskKey::from_raw(
                context.task().key().id.raw() as u64
            ),
            process_birth: carrick_core_abi::BirthSerial::of_task(context.task().key().serial),
        })
    }

    /// The host bridge's registry key for this target's thread.
    pub const fn bridge_thread(self) -> carrick_hal::ThreadId {
        self.bridge_thread
    }

    #[cfg(test)]
    fn thread_event(
        self,
        generation: carrick_el1_abi::SignalEventGeneration,
        signal: Signal,
        source: ExternalSignalSource,
    ) -> ExternalSignalRecord {
        ExternalSignalRecord::new(
            EntryEventIdentity::from_binding(self.binding),
            self.binding,
            self.record,
            generation,
            signal,
            source,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostIngressStep {
    Idle,
    Published,
    Parked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostIngressError {
    EventGenerationExhausted,
    InvalidBridgeSignal(i32),
    InZoneTargetUnavailable,
    RealtimeInZoneSignal,
}

/// What a carrier lane owes before entering the guest when a host signal may
/// have arrived after the boundary's ingress publication (#3380).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostSignalEntryAction {
    /// No unconsumed host signal is pending for this thread (or one is already
    /// parked in the producer awaiting queue capacity).
    Enter,
    /// An authenticated ring owner is present and an unconsumed host signal is
    /// pending: `signal_pending_at_entry` loops back to `publish` before
    /// entering the guest (`entering_loaded` ignores this variant because the
    /// entry kick is already armed and `signal_pending_at_entry` handles it).
    RepublishBeforeEntry,
    /// No authenticated ring owner is present at this boundary (for example,
    /// before initial native admission or during a seqlock update), yet an
    /// unconsumed host signal is pending: mark `pending_host_work` on this
    /// slot before entering so the guest returns at its next ring syscall or
    /// park boundary instead of spinning forever with the one-shot pump kick
    /// already spent.
    MarkPendingHostWorkAndEnter,
}

/// The exact event survives queue fullness in this executor. Each boundary
/// tries at most one publication, so full admission never spins or consumes
/// another signal from the bridge while the first remains owned here.
#[derive(Default)]
pub struct HostSignalIngressProducer {
    pending: Option<SignalIngressAdmission>,
}

impl HostSignalIngressProducer {
    pub const fn new() -> Self {
        Self { pending: None }
    }

    pub fn pending_event(&self) -> Option<ExternalSignalRecord> {
        self.pending.as_ref().map(SignalIngressAdmission::event)
    }

    /// Decide what the carrier owes before entering the guest once its entry
    /// kick is armed.
    pub fn entry_action(
        &self,
        target: Option<HostIngressTarget>,
        bridge_thread: carrick_hal::ThreadId,
        host_signal: &dyn carrick_hal::HostSignalBridge,
    ) -> HostSignalEntryAction {
        if self.pending.is_some() {
            return HostSignalEntryAction::Enter;
        }
        let tid = target.map_or(bridge_thread, HostIngressTarget::bridge_thread);
        if !host_signal.has_unblocked_pending_for(tid.raw(), carrick_abi::SigBlockMask::NONE) {
            return HostSignalEntryAction::Enter;
        }
        if target.is_some() {
            HostSignalEntryAction::RepublishBeforeEntry
        } else {
            HostSignalEntryAction::MarkPendingHostWorkAndEnter
        }
    }

    /// Admit an exact-thread standard signal without consuming payload-ring
    /// capacity. The retained control bit is the admission receipt: duplicate
    /// standard signals merge there before the syscall result is published.
    pub fn publish_in_zone_standard(
        &self,
        context: &crate::kernel::KernelContext,
        signal: Signal,
    ) -> Result<HostIngressStep, HostIngressError> {
        HostIngressTarget::from_context(context)
            .ok_or(HostIngressError::InZoneTargetUnavailable)?;
        context
            .thread()
            .control_slot()
            .post_in_zone_standard_signal(signal)
            .map_err(|_| HostIngressError::RealtimeInZoneSignal)?;
        Ok(HostIngressStep::Published)
    }

    pub fn publish<const N: usize>(
        &mut self,
        queue: &SignalIngressQueue<N>,
        target: Option<HostIngressTarget>,
        take_bridge_signal: impl FnOnce(i32) -> Option<carrick_hal::PendingSignalEvent>,
    ) -> Result<HostIngressStep, HostIngressError> {
        if let Some(pending) = self.pending.take() {
            if queue.drain_generation() == pending.observed_drain() {
                self.pending = Some(pending);
                return Ok(HostIngressStep::Parked);
            }
            if let Err(pending) = pending.retry(queue) {
                self.pending = Some(pending);
                return Ok(HostIngressStep::Parked);
            }
            return Ok(HostIngressStep::Published);
        }
        let Some(target) = target else {
            return Ok(HostIngressStep::Idle);
        };
        let Some(bridge_event) = take_bridge_signal(target.bridge_thread.raw()) else {
            return Ok(HostIngressStep::Idle);
        };
        let generation = queue
            .issue_event_generation()
            .ok_or(HostIngressError::EventGenerationExhausted)?;
        let signum = bridge_event.signum;
        let signal =
            Signal::from_number(signum).ok_or(HostIngressError::InvalidBridgeSignal(signum))?;
        let (source, timer) = match bridge_event.origin {
            carrick_hal::PendingSignalOrigin::Host => (
                ExternalSignalSource::Terminal,
                carrick_el1_abi::ExternalSignalTimerInfo::default(),
            ),
            carrick_hal::PendingSignalOrigin::IntervalTimer => (
                ExternalSignalSource::IntervalTimer,
                carrick_el1_abi::ExternalSignalTimerInfo::default(),
            ),
            carrick_hal::PendingSignalOrigin::PosixTimer(info) => (
                ExternalSignalSource::PosixTimer,
                carrick_el1_abi::ExternalSignalTimerInfo {
                    id: info.id,
                    overrun: info.overrun,
                    value: info.value,
                },
            ),
        };
        let mut event = ExternalSignalRecord::new(
            EntryEventIdentity::from_binding(target.binding),
            target.binding,
            target.record,
            generation,
            signal,
            source,
        )
        .with_timer_info(timer);
        if bridge_event.scope == carrick_hal::PendingSignalScope::Process {
            event = event.for_process(target.process_id, target.process_birth);
        }
        match queue.admit(event) {
            Ok(()) => Ok(HostIngressStep::Published),
            Err(pending) => {
                // A guest drain may have raced the full observation before
                // it could see the backpressure marker. Retry once in that
                // case; later drains request the host boundary explicitly.
                if queue.drain_generation() != pending.observed_drain() {
                    match pending.retry(queue) {
                        Ok(()) => return Ok(HostIngressStep::Published),
                        Err(pending) => self.pending = Some(pending),
                    }
                } else {
                    self.pending = Some(pending);
                }
                Ok(HostIngressStep::Parked)
            }
        }
    }
}

#[cfg(test)]
struct HostSignalBridgeGuard {
    test_name: &'static str,
}

#[cfg(test)]
impl HostSignalBridgeGuard {
    fn acquire(test_name: &'static str) -> Self {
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

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_core_abi::{
        BirthSerial, EntryEventIdentity, EntryMmKey, EntryTaskKey, EntryThreadGeneration,
        ExecutionBinding, SnapshotGeneration,
    };
    use carrick_el1_abi::{
        ExternalProcessTarget, ExternalSignalRecord, ExternalSignalSource, SignalEventGeneration,
        SignalIngressQueue,
    };
    use carrick_personality_linux::signal::policy::Signal;
    use carrick_sched_core::{RecordId, RecordRef, process::TaskSerial};
    use core::num::NonZeroU64;

    #[test]
    fn serial_retained_cpl0_pending_kill_wakes_production_owner_wait() {
        use crate::kernel::continuation::test_support::{bootstrap, capture, publish};
        use crate::kernel::continuation::{
            BlockedContinuation, CarrierWaitService, ContinuationEvent, OwnerWaitCancellation,
            ZoneWait,
        };
        use crate::kernel::scheduler::Scheduler;
        use carrick_personality_linux::abi::thread::{NativePendingCustody, ThreadControlSlot};
        use std::future::Future;
        use std::sync::Arc;
        use std::task::{Context, Poll, Waker};

        let (kernel, context) = bootstrap(15_466);
        let generation = publish(&context, 0x466);
        let host = context.thread().control_slot();
        let host_custody = carrick_core::lifecycle::MemberControlCustody::retain(host).unwrap();
        host_custody.commit_registration();
        host_custody.commit_native_signal_owner();

        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let retained_ptr = region.as_mut_ptr().cast::<ThreadControlSlot>();
        // SAFETY: TestEl1Region is aligned, large enough, and lives through the
        // retained control custody and this enrollment witness.
        unsafe { retained_ptr.write(ThreadControlSlot::new()) };
        // SAFETY: the initialized slot is owned by this test region.
        let retained = unsafe { &*retained_ptr };
        retained.bind_zone_record(RecordRef {
            id: RecordId::from_raw(7).unwrap(),
            incarnation: 1,
        });
        let custody =
            Arc::new(carrick_core::lifecycle::MemberControlCustody::retain(retained).unwrap());
        custody.commit_registration();
        custody.commit_native_signal_owner();
        let native = NativePendingCustody::try_admit(Arc::clone(&custody)).unwrap();
        let kill = carrick_el1_abi::PendingSignals(1u64 << (carrick_abi::LINUX_SIGKILL - 1));
        native.replace_from_locked_queue(kill);
        assert_eq!(host.pending().load().0, 0, "host slot must remain distinct");

        let binding = context_binding(&context).unwrap();
        assert!(
            HostIngressTarget::for_retained_ring_owner(
                &context,
                RingOwnerControl::from_parts(binding, retained),
                generation,
            )
            .is_some()
        );
        let wait = ZoneWait::for_test_placeholder(carrick_el1_abi::RecordRef::PLACEHOLDER, 1);
        let continuation =
            BlockedContinuation::from_killable_owner_zone_park(capture(&context, generation), wait);
        let service = CarrierWaitService::new(Arc::new(Scheduler::new(Arc::clone(&kernel))));
        let mut registration = service.prepare_registration(&continuation);
        let token = registration.wake_token();
        service.enroll(&mut registration).unwrap();
        let mut event = Box::pin(service.event(token));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(
            event.as_mut().poll(&mut cx),
            Poll::Ready(Ok(ContinuationEvent::OwnerCancelled(
                OwnerWaitCancellation::NativeFatal
            ))),
            "retained pending SIGKILL must cancel the enrolled owner wait",
        );
    }

    #[test]
    fn host_target_requires_native_signal_domain_after_zone_binding() {
        use crate::kernel::continuation::test_support::publish;

        let bootstrap = crate::kernel::RootBootstrap::for_reference_model(
            100,
            carrick_hal::ThreadId::synthetic_for_tests(217),
            "ingress-owner".to_owned(),
        )
        .unwrap();
        let (_kernel, context) = crate::kernel::Kernel::bootstrap_root(bootstrap).unwrap();
        assert_eq!(publish(&context, 0x700).raw(), 1);
        let control = context.thread().control_slot();
        control.bind_zone_record(RecordRef {
            id: RecordId::from_raw(4).unwrap(),
            incarnation: 9,
        });
        assert!(HostIngressTarget::from_context(&context).is_none());
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        assert!(HostIngressTarget::from_context(&context).is_none());
        custody.commit_native_signal_owner();
        let target = HostIngressTarget::from_context(&context).unwrap();
        assert_eq!(target.binding.task.raw(), 100);
        assert_eq!(target.binding.generation.raw(), 1);
        assert_eq!(target.bridge_thread.raw(), 217);
        assert_eq!(
            target.process_birth,
            BirthSerial::of_task(context.task().key().serial)
        );
        assert_ne!(target.binding.generation.raw(), target.process_birth.raw());
    }

    #[test]
    fn full_ingress_merges_two_exact_thread_sigpipes_without_aborting() {
        use crate::kernel::continuation::test_support::publish;

        let bootstrap = crate::kernel::RootBootstrap::for_reference_model(
            109,
            carrick_hal::ThreadId::synthetic_for_tests(227),
            "in-zone-sigpipe".to_owned(),
        )
        .unwrap();
        let (_kernel, context) = crate::kernel::Kernel::bootstrap_root(bootstrap).unwrap();
        assert_eq!(publish(&context, 0x709).raw(), 1);
        let control = context.thread().control_slot();
        let record = RecordRef {
            id: RecordId::from_raw(4).unwrap(),
            incarnation: 9,
        };
        control.bind_zone_record(record);
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        let target = HostIngressTarget::from_context(&context).unwrap();
        let queue = SignalIngressQueue::<2>::new();
        let producer = HostSignalIngressProducer::new();

        for signal in [Signal::ALRM, Signal::CHLD] {
            let generation = queue.issue_event_generation().unwrap();
            queue
                .admit(target.thread_event(generation, signal, ExternalSignalSource::Terminal))
                .unwrap();
        }
        assert!(
            queue
                .admit(target.thread_event(
                    queue.issue_event_generation().unwrap(),
                    Signal::PIPE,
                    ExternalSignalSource::Terminal,
                ))
                .is_err()
        );

        assert_eq!(
            producer
                .publish_in_zone_standard(&context, Signal::PIPE)
                .unwrap(),
            HostIngressStep::Published
        );
        assert_eq!(
            producer
                .publish_in_zone_standard(&context, Signal::PIPE)
                .unwrap(),
            HostIngressStep::Published
        );
        assert!(producer.pending_event().is_none());
        let pending = control.take_in_zone_standard_signals();
        assert!(pending.contains(Signal::PIPE));
        assert_eq!(pending.lowest(), Some(Signal::PIPE.number()));
        assert!(pending.without(Signal::PIPE).is_empty());
        assert_eq!(queue.take().unwrap().signal(), Signal::ALRM);
        assert_eq!(queue.take().unwrap().signal(), Signal::CHLD);
        assert!(queue.take().is_none());
    }

    #[test]
    fn serial_host_process_event_queued_across_exec_keeps_task_serial() {
        use crate::kernel::continuation::test_support::publish;
        let _signal_guard = HostSignalBridgeGuard::acquire(
            "serial_host_process_event_queued_across_exec_keeps_task_serial",
        );

        let bootstrap = crate::kernel::RootBootstrap::for_reference_model(
            101,
            carrick_hal::ThreadId::synthetic_for_tests(218),
            "queued-exec-signal".to_owned(),
        )
        .unwrap();
        let (kernel, context) = crate::kernel::Kernel::bootstrap_root(bootstrap).unwrap();
        assert_eq!(publish(&context, 0x701).raw(), 1);
        let control = context.thread().control_slot();
        control.bind_zone_record(RecordRef {
            id: RecordId::from_raw(4).unwrap(),
            incarnation: 9,
        });
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        let queue = SignalIngressQueue::<2>::new();
        let mut producer = HostSignalIngressProducer::new();
        carrick_signal_linux::publish_process_signal(2);
        assert_eq!(
            producer
                .publish(
                    &queue,
                    HostIngressTarget::from_context(&context),
                    carrick_signal_linux::take_pending_event_for,
                )
                .unwrap(),
            HostIngressStep::Published
        );
        let before = context.task().key();
        let prepared = kernel.prepare_exec(&context, None).unwrap();
        let replacement = kernel.commit_exec(prepared, None).unwrap();
        let queued = queue.take().unwrap();
        let expected_birth = BirthSerial::of_task(replacement.task().key().serial);
        assert_eq!(replacement.task().key().serial, before.serial);
        assert_eq!(queued.binding().generation.raw(), 1);
        assert_eq!(queued.process_birth(), Some(expected_birth));
        assert_ne!(queued.binding().generation.raw(), expected_birth.raw());
        assert_eq!(
            queued.process_id().raw(),
            replacement.task().key().id.raw() as u64
        );
        assert_eq!(
            queued.process_target(),
            ExternalProcessTarget::new(
                EntryTaskKey::from_raw(replacement.task().key().id.raw() as u64),
                expected_birth,
            )
        );
        assert_eq!(
            queued.scope(),
            carrick_el1_abi::ExternalSignalScope::Process
        );
    }

    #[test]
    fn serial_host_ingress_target_tracks_two_members_across_successive_execution_generations() {
        use crate::kernel::ClonePlan;
        use crate::kernel::continuation::test_support::publish;
        use crate::kernel::objects::ExecutorId;
        use carrick_abi::LinuxCloneFlags;
        let _signal_guard = HostSignalBridgeGuard::acquire(
            "serial_host_ingress_target_tracks_two_members_across_successive_execution_generations",
        );

        let bootstrap = crate::kernel::RootBootstrap::for_reference_model(
            102,
            carrick_hal::ThreadId::synthetic_for_tests(219),
            "ingress-generations".to_owned(),
        )
        .unwrap();
        let (kernel, first) = crate::kernel::Kernel::bootstrap_root(bootstrap).unwrap();
        let second = kernel
            .reserve_thread_clone(
                &first,
                ClonePlan::from_flags(
                    LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
                )
                .unwrap(),
                None,
            )
            .unwrap()
            .prepare(carrick_hal::ThreadId::synthetic_for_tests(220))
            .unwrap()
            .commit()
            .unwrap()
            .into_context()
            .unwrap();
        let child = kernel
            .reserve_fork(
                &first,
                ClonePlan::from_flags(LinuxCloneFlags::empty()).unwrap(),
                "ingress-child".to_owned(),
                None,
            )
            .unwrap()
            .prepare_reference(carrick_hal::ThreadId::synthetic_for_tests(221))
            .unwrap()
            .commit()
            .unwrap()
            .into_parts()
            .unwrap()
            .0;

        let bind_native = |context: &crate::kernel::KernelContext,
                           raw_id: u32,
                           incarnation: u64| {
            let record = RecordRef {
                id: RecordId::from_raw(raw_id).unwrap(),
                incarnation,
            };
            let control = context.thread().control_slot();
            control.bind_zone_record(record);
            let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
            custody.commit_registration();
            custody.commit_native_signal_owner();
            record
        };
        let first_record = bind_native(&first, 4, 9);
        let second_record = bind_native(&second, 5, 11);
        let child_record = bind_native(&child, 6, 13);

        assert!(
            HostIngressTarget::from_context(&first).is_none(),
            "uninitialized thread has no live execution snapshot generation"
        );

        assert_eq!(publish(&first, 0x701).raw(), 1);
        assert_eq!(publish(&second, 0x702).raw(), 1);
        assert_eq!(publish(&child, 0x703).raw(), 1);

        let advance_generation = |context: &crate::kernel::KernelContext| {
            let thread = context.thread();
            let executor = ExecutorId::for_transitional_thread(thread.registry_id()).unwrap();
            let lease = thread.claim_runnable(executor).unwrap();
            thread.begin_switch_out(&lease).unwrap();
            thread.yield_from_executor(lease).unwrap();
            thread.execution_state().generation().unwrap()
        };

        // Advance first member to generation 2 and second member to generation 3
        // while both share the parent's durable task serial; forked child is at
        // generation 1 with a distinct durable task serial.
        assert_eq!(advance_generation(&first).raw(), 2);
        assert_eq!(advance_generation(&second).raw(), 2);
        assert_eq!(advance_generation(&second).raw(), 3);
        assert_eq!(second.task().key().serial, first.task().key().serial);
        assert_ne!(child.task().key().serial, first.task().key().serial);
        assert_ne!(first.task().key().serial.raw(), 2);
        assert_ne!(second.task().key().serial.raw(), 3);
        assert_ne!(child.task().key().serial.raw(), 1);

        let queue = SignalIngressQueue::<4>::new();
        let mut producer = HostSignalIngressProducer::new();

        for (context, record, expected_gen) in [
            (&first, first_record, 2u64),
            (&second, second_record, 3u64),
            (&child, child_record, 1u64),
        ] {
            let tid = context.thread().key().tid.raw();
            carrick_signal_linux::publish_pending_for(context.thread().registry_id().raw(), 10);
            assert_eq!(
                producer
                    .publish(
                        &queue,
                        HostIngressTarget::from_context(context),
                        carrick_signal_linux::take_pending_event_for,
                    )
                    .unwrap(),
                HostIngressStep::Published
            );
            let event = queue.take().unwrap();
            assert_eq!(event.scope(), carrick_el1_abi::ExternalSignalScope::Thread);
            assert_eq!(event.process_id(), EntryTaskKey::from_raw(0));
            assert_eq!(event.process_birth(), None);
            assert_eq!(event.process_target(), None);
            let live_binding = ExecutionBinding {
                task: EntryTaskKey::from_raw(tid as u64),
                generation: SnapshotGeneration::from_raw(expected_gen),
                mm: EntryMmKey::from_raw(context.shared().mm().id().raw()),
                thread_generation: EntryThreadGeneration::from_raw(
                    context.thread().key().serial.raw(),
                ),
            };
            assert_eq!(event.binding(), live_binding);
            assert!(event.matches_live(
                EntryEventIdentity::from_binding(live_binding),
                live_binding,
                record,
            ));
            let stale_binding = ExecutionBinding {
                generation: SnapshotGeneration::from_raw(expected_gen.saturating_sub(1).max(99)),
                ..live_binding
            };
            assert!(!event.matches_live(
                EntryEventIdentity::from_binding(stale_binding),
                stale_binding,
                record,
            ));
        }

        carrick_signal_linux::publish_process_signal(2);
        assert_eq!(
            producer
                .publish(
                    &queue,
                    HostIngressTarget::from_context(&second),
                    carrick_signal_linux::take_pending_event_for,
                )
                .unwrap(),
            HostIngressStep::Published
        );
        let proc_event = queue.take().unwrap();
        let expected_birth = BirthSerial::of_task(second.task().key().serial);
        assert_eq!(
            proc_event.scope(),
            carrick_el1_abi::ExternalSignalScope::Process
        );
        assert_eq!(proc_event.binding().generation.raw(), 3);
        assert_eq!(proc_event.process_birth(), Some(expected_birth));
        assert_ne!(proc_event.binding().generation.raw(), expected_birth.raw());
    }

    #[test]
    fn full_external_ingress_parks_exact_signal_and_continues_after_drain() {
        let queue = SignalIngressQueue::<2>::new();
        let binding = ExecutionBinding {
            task: EntryTaskKey::from_raw(41),
            generation: SnapshotGeneration::from_raw(11),
            mm: EntryMmKey::from_raw(301),
            thread_generation: EntryThreadGeneration::from_raw(101),
        };
        let record = RecordRef {
            id: RecordId::from_raw(4).unwrap(),
            incarnation: 9,
        };
        let event = |generation| {
            ExternalSignalRecord::new(
                EntryEventIdentity::from_binding(binding),
                binding,
                record,
                SignalEventGeneration::new(NonZeroU64::new(generation).unwrap()),
                Signal::from_number(2).unwrap(),
                ExternalSignalSource::Terminal,
            )
        };
        queue.admit(event(1)).unwrap();
        queue.admit(event(2)).unwrap();
        let target = HostIngressTarget {
            binding,
            record,
            bridge_thread: carrick_hal::ThreadId::synthetic_for_tests(41),
            process_id: EntryTaskKey::from_raw(41),
            process_birth: BirthSerial::of_task(TaskSerial::from_raw_u64(5).unwrap()),
        };
        let mut producer = HostSignalIngressProducer::new();
        let mut consumed = 0;
        assert_eq!(
            producer
                .publish(&queue, Some(target), |_| {
                    consumed += 1;
                    Some(carrick_hal::PendingSignalEvent {
                        signum: 2,
                        scope: carrick_hal::PendingSignalScope::Thread,
                        origin: carrick_hal::PendingSignalOrigin::Host,
                    })
                })
                .unwrap(),
            HostIngressStep::Parked
        );
        assert_eq!(consumed, 1);
        assert_eq!(
            producer.pending_event().map(|record| record.signal()),
            Some(Signal::from_number(2).unwrap())
        );
        assert_eq!(
            producer
                .publish(&queue, Some(target), |_| panic!("bridge dequeued twice"))
                .unwrap(),
            HostIngressStep::Parked
        );
        assert_eq!(queue.take(), Some(event(1)));
        assert_eq!(
            producer
                .publish(&queue, Some(target), |_| panic!("bridge dequeued twice"))
                .unwrap(),
            HostIngressStep::Published
        );
        assert!(producer.pending_event().is_none());
        assert_eq!(queue.take(), Some(event(2)));
        let delivered = queue.take().unwrap();
        assert_eq!(delivered.signal(), Signal::from_number(2).unwrap());
        assert_eq!(delivered.binding(), binding);
        assert_eq!(delivered.record(), record);
        assert_eq!(
            delivered.scope(),
            carrick_el1_abi::ExternalSignalScope::Thread
        );
        assert_eq!(delivered.process_birth(), None);
        assert!(queue.take().is_none());
    }

    #[test]
    fn serial_host_process_sigint_keeps_process_scope_through_producer() {
        let _signal_guard = HostSignalBridgeGuard::acquire(
            "serial_host_process_sigint_keeps_process_scope_through_producer",
        );
        let queue = SignalIngressQueue::<2>::new();
        let binding = ExecutionBinding {
            task: EntryTaskKey::from_raw(61),
            generation: SnapshotGeneration::from_raw(1),
            mm: EntryMmKey::from_raw(301),
            thread_generation: EntryThreadGeneration::from_raw(101),
        };
        let process_birth = BirthSerial::of_task(TaskSerial::from_raw_u64(5).unwrap());
        let target = HostIngressTarget {
            binding,
            record: RecordRef {
                id: RecordId::from_raw(4).unwrap(),
                incarnation: 9,
            },
            bridge_thread: carrick_hal::ThreadId::synthetic_for_tests(61),
            process_id: EntryTaskKey::from_raw(61),
            process_birth,
        };
        carrick_signal_linux::publish_process_signal(2);
        let mut producer = HostSignalIngressProducer::new();
        assert_eq!(
            producer
                .publish(
                    &queue,
                    Some(target),
                    carrick_signal_linux::take_pending_event_for
                )
                .unwrap(),
            HostIngressStep::Published
        );
        let sigint = queue.take().unwrap();
        assert_eq!(
            sigint.scope(),
            carrick_el1_abi::ExternalSignalScope::Process
        );
        assert_eq!(sigint.binding().generation.raw(), 1);
        assert_eq!(sigint.process_birth(), Some(process_birth));
        assert_ne!(sigint.binding().generation.raw(), process_birth.raw());

        let timer = carrick_signal_linux::PendingTimerInfo {
            id: 9,
            overrun: 2,
            value: 0x1234,
        };
        carrick_signal_linux::publish_process_timer_signal(14, Some(timer));
        assert_eq!(
            producer
                .publish(
                    &queue,
                    Some(target),
                    carrick_signal_linux::take_pending_event_for
                )
                .unwrap(),
            HostIngressStep::Published
        );
        let event = queue.take().unwrap();
        assert_eq!(event.scope(), carrick_el1_abi::ExternalSignalScope::Process);
        assert_eq!(event.binding().generation.raw(), 1);
        assert_eq!(event.process_birth(), Some(process_birth));
        assert_eq!(event.source(), ExternalSignalSource::PosixTimer);
        assert_eq!(event.timer_info().id, timer.id);
        assert_eq!(event.timer_info().overrun, timer.overrun);
        assert_eq!(event.timer_info().value, timer.value);
    }

    /// #3380: a host signal pending when no authenticated ring-owner target is
    /// visible at entry must request `MarkPendingHostWorkAndEnter`, while a
    /// visible target requests `RepublishBeforeEntry`, and no pending signal
    /// (or a parked event / foreign thread signal) enters normally.
    #[test]
    fn entry_action_marks_pending_host_work_when_signal_waits_without_ring_owner() {
        struct FixedBridge {
            pending_tid: Option<i32>,
        }
        impl carrick_hal::HostSignalBridge for FixedBridge {
            fn has_unblocked_pending_for(
                &self,
                tid: i32,
                _block_mask: carrick_abi::SigBlockMask,
            ) -> bool {
                self.pending_tid == Some(tid)
            }
            fn claim_pending_in_for(&self, _tid: i32, _eligible: carrick_abi::SigSet) -> bool {
                false
            }
            fn take_pending_for(&self, _tid: i32) -> i32 {
                carrick_hal::NO_PENDING_SIGNAL
            }
            fn take_pending_in_for(&self, _tid: i32, _wait_set: carrick_abi::SigSet) -> i32 {
                carrick_hal::NO_PENDING_SIGNAL
            }
            fn publish_pending_for(&self, _tid: i32, _signum: i32) {}
            fn publish_process_signal(&self, _signum: i32) {}
            fn last_sender_for(&self, _signum: i32) -> i32 {
                0
            }
            fn raise_for_self(&self, _signum: i32) {}
            fn wake_all_waiters(&self) {}
            fn ensure_host_handler(&self, _linux_signum: i32) {}
            fn set_host_ignore(&self, _linux_signum: i32) {}
            fn set_host_default(&self, _linux_signum: i32) {}
            fn reset_routed_handlers_after_execve(&self, _ignored: carrick_abi::SigSet) {}
            fn xsig_enqueue(
                &self,
                _target_host_pid: i32,
                _signum: i32,
                _code: i32,
                _sender_ns_pid: i32,
                _sender_uid: u32,
                _value: i64,
                _target_ns_tid: i32,
            ) -> bool {
                false
            }
            fn xsig_nudge(&self, _target_host_pid: i32) {}
            fn xsig_drain_for_self(&self) -> Vec<(i32, i32, i32, u32, i64, i32)> {
                Vec::new()
            }
            fn host_to_linux_signum(&self, host_signum: i32) -> i32 {
                host_signum
            }
            fn linux_to_host_signum(&self, linux_signum: i32) -> i32 {
                linux_signum
            }
        }

        let thread = carrick_hal::ThreadId::synthetic_for_tests(61);
        let foreign = carrick_hal::ThreadId::synthetic_for_tests(62);
        let target = HostIngressTarget {
            binding: ExecutionBinding {
                task: EntryTaskKey::from_raw(61),
                generation: SnapshotGeneration::from_raw(1),
                mm: EntryMmKey::from_raw(1),
                thread_generation: EntryThreadGeneration::from_raw(61),
            },
            record: RecordRef {
                id: RecordId::from_raw(4).unwrap(),
                incarnation: 9,
            },
            bridge_thread: thread,
            process_id: EntryTaskKey::from_raw(61),
            process_birth: BirthSerial::of_task(TaskSerial::from_raw_u64(5).unwrap()),
        };

        let mut producer = HostSignalIngressProducer::new();
        let empty = FixedBridge { pending_tid: None };
        assert_eq!(
            producer.entry_action(None, thread, &empty),
            HostSignalEntryAction::Enter
        );
        assert_eq!(
            producer.entry_action(Some(target), thread, &empty),
            HostSignalEntryAction::Enter
        );

        let for_thread = FixedBridge {
            pending_tid: Some(thread.raw()),
        };
        assert_eq!(
            producer.entry_action(None, thread, &for_thread),
            HostSignalEntryAction::MarkPendingHostWorkAndEnter
        );
        assert_eq!(
            producer.entry_action(Some(target), thread, &for_thread),
            HostSignalEntryAction::RepublishBeforeEntry
        );
        // Negative witness: a signal pending only for a foreign thread must not
        // request work or republication on this thread.
        assert_eq!(
            producer.entry_action(None, foreign, &for_thread),
            HostSignalEntryAction::Enter
        );

        // Negative witness: once an event is already parked in the producer
        // awaiting queue space, `entry_action` enters normally.
        let queue: SignalIngressQueue<2> = SignalIngressQueue::new();
        for _ in 0..2 {
            let fill = ExternalSignalRecord::new(
                EntryEventIdentity::from_binding(target.binding),
                target.binding,
                target.record,
                queue.issue_event_generation().unwrap(),
                Signal::from_number(15).unwrap(),
                ExternalSignalSource::Terminal,
            );
            queue.admit(fill).unwrap();
        }
        assert_eq!(
            producer
                .publish(&queue, Some(target), |_| {
                    Some(carrick_hal::PendingSignalEvent {
                        signum: 15,
                        scope: carrick_hal::PendingSignalScope::Process,
                        origin: carrick_hal::PendingSignalOrigin::Host,
                    })
                })
                .unwrap(),
            HostIngressStep::Parked
        );
        assert_eq!(
            producer.entry_action(Some(target), thread, &for_thread),
            HostSignalEntryAction::Enter
        );
        assert_eq!(
            producer.entry_action(None, thread, &for_thread),
            HostSignalEntryAction::Enter
        );
    }
}
