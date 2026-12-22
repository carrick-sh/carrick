//! A process-exit owner retains its exact continuation across host requests.
use super::{add_service_sibling, native_exec_fixture, words};
use crate::native_process_runtime::NativeResume;
use carrick_el1_abi::{BornInZoneSource, ExecutionBinding, Lifecycle};
use carrick_personality_linux::lifecycle::{LifecycleOutcome, LinuxWaitStatus, ProcessNative};

/// Exact native report retained for the VM-free executor adapter.
#[derive(Debug)]
pub struct NativeTerminalFailure {
    pub binding: ExecutionBinding,
    pub cause: carrick_core_abi::NativeRunFailureCause,
}

/// Terminal exit status together with the stopped fixture slot's real
/// occupancy words for `SettledIdleSlot::admit_source`.
#[derive(Debug, Clone, Copy)]
pub struct NativeTerminalOutcome {
    pub status: LinuxWaitStatus,
    pub slot: carrick_el1_abi::SlotId,
    pub current: Option<carrick_el1_abi::RecordId>,
    pub installed: u64,
}

/// Run two real native members through terminal park, handback and exit.
/// Only physical memory service is substituted by the enclosing host fixture.
pub fn run() -> Result<LinuxWaitStatus, NativeTerminalFailure> {
    run_with_idle_slot().map(|outcome| outcome.status)
}

/// Same as [`run`], also returning the fixture's real stopped slot occupancy
/// words so the host executor test double authenticates through the shared
/// idle proof issuer.
pub fn run_with_idle_slot() -> Result<NativeTerminalOutcome, NativeTerminalFailure> {
    let fixture = native_exec_fixture();
    let sibling = add_service_sibling(&fixture, None);
    assert!(sibling.service_ticket.is_none());
    let live_members = fixture.page.live();
    assert_eq!(live_members, 2);
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                fixture.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new()),
        Some(fixture.record.id)
    );
    // Model a running native record's self-yield request (§2.1 rule 1;
    // external claim_for_host(Control) is refused).
    let generation = fixture.zone.record(fixture.record.id).identity().generation;
    let proof = fixture
        .zone
        .self_yield_proof(fixture.slot, fixture.record, generation)
        .expect("running record mints self-yield proof");
    assert!(matches!(
        fixture.zone.claim_self_yield(&proof),
        carrick_sched_core::HostClaim::El1Held { .. }
    ));
    let mut service = fixture.service();
    let saved = words(fixture.address);
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    assert!(matches!(
        owner.exit_group(0),
        LifecycleOutcome::Transferred { .. }
    ));
    if let Some(cause) = owner.take_run_failure() {
        return Err(NativeTerminalFailure {
            binding: owner.binding,
            cause,
        });
    }
    let owner_record_exists = fixture.zone.live(fixture.record).is_some();
    assert!(owner_record_exists);
    assert!(owner.take_handoff_receipt().is_some());
    drop(owner);
    let live_members = fixture.page.live();
    assert_eq!(live_members, 1);
    assert!(sibling.control.host_exit_requested());
    // A requested group exit has not yet retired this exact sibling.
    assert_eq!(
        carrick_core::terminal::missing_zone_continuation(
            sibling.control,
            sibling.control.host_birth_identity().unwrap(),
            sibling.control.host_birth_identity(),
            sibling.record,
            sibling.control.zone_record(),
        ),
        carrick_core::terminal::MissingContinuationVerdict::InvariantViolation
    );

    let mut sibling_service = fixture.service();
    let mut member = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling.slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    assert!(matches!(
        member.exit_group(9),
        LifecycleOutcome::Transferred { .. }
    ));
    if let Some(cause) = member.take_run_failure() {
        return Err(NativeTerminalFailure {
            binding: member.binding,
            cause,
        });
    }
    assert!(member.take_handoff_receipt().is_some());
    drop(member);
    let live_members = fixture.page.live();
    assert_eq!(live_members, 0);
    let sibling_record_retired = fixture.zone.live(sibling.record).is_none();
    assert!(sibling_record_retired);
    use carrick_core::terminal::{MissingContinuationVerdict, missing_zone_continuation};
    let birth = sibling.control.host_birth_identity().unwrap();
    assert_eq!(
        missing_zone_continuation(
            sibling.control,
            birth,
            Some(birth),
            sibling.record,
            sibling.control.zone_record(),
        ),
        MissingContinuationVerdict::Terminal
    );
    // A recycled/foreign binding cannot borrow this member's terminal receipt.
    assert_eq!(
        missing_zone_continuation(
            sibling.control,
            birth,
            Some(birth),
            fixture.record,
            sibling.control.zone_record(),
        ),
        MissingContinuationVerdict::InvariantViolation
    );
    assert_eq!(
        missing_zone_continuation(
            sibling.control,
            birth,
            fixture.control.host_birth_identity(),
            sibling.record,
            sibling.control.zone_record(),
        ),
        MissingContinuationVerdict::InvariantViolation
    );

    // The existing host handback reloads a fresh home record and renews its
    // retained native registry binding before entering the owner checkpoint.
    let record = fixture
        .zone
        .take_service_head(fixture.slot, &carrick_sched_core::OwedPasses::new())
        .unwrap();
    assert_eq!(record, fixture.record);
    let identity = fixture.zone.record(record.id).identity();
    fixture.zone.free_record(record.id);
    let home = fixture.zone.current_or_new(fixture.slot, identity).unwrap();
    fixture
        .registry
        .rehome_entry(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            fixture.page,
            fixture.control,
        )
        .unwrap()
        .unwrap();
    assert_ne!(fixture.zone.record_ref(home), record);
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    let resumed = owner
        .resume_checkpoint(|_| Ok(None))
        .map_err(|cause| NativeTerminalFailure {
            binding: owner.binding,
            cause,
        })?;
    assert_eq!(owner.take_run_failure(), None);
    let NativeResume::Left(Some(status)) = resumed else {
        panic!("terminal owner did not publish its status");
    };
    Ok(NativeTerminalOutcome {
        status,
        slot: fixture.slot,
        current: fixture.zone.slot(fixture.slot).current(),
        installed: fixture.zone.installed_space(fixture.slot),
    })
}

#[cfg(test)]
#[test]
fn exit_group_host_request_before_terminal_park_retains_owner() {
    assert_eq!(run().unwrap(), LinuxWaitStatus::exited(0));
}

#[cfg(test)]
#[test]
fn run_failed_never_mints_terminal_load_authority() {
    let fixture = native_exec_fixture();
    let _sibling = add_service_sibling(&fixture, None);
    assert_eq!(fixture.page.live(), 2);
    let mut service = fixture.service();
    let saved = words(fixture.address);
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    owner.run_failed(carrick_core_abi::NativeRunFailureReason::NativeQuarantined);
    assert_eq!(
        owner.take_run_failure().map(|cause| cause.reason),
        Some(carrick_core_abi::NativeRunFailureReason::NativeQuarantined)
    );
    assert!(fixture.zone.live(fixture.record).is_none());
    let birth = fixture.control.host_birth_identity().unwrap();
    assert_eq!(
        carrick_core::terminal::missing_zone_continuation(
            fixture.control,
            birth,
            Some(birth),
            fixture.record,
            fixture.control.zone_record(),
        ),
        carrick_core::terminal::MissingContinuationVerdict::InvariantViolation,
        "run_failed cleanup must never mint ordinary terminal authority"
    );
}

#[cfg(test)]
#[test]
fn losing_entryless_exit_group_publishes_terminal_before_record_release() {
    use super::super::PendingCloseOperation;
    use carrick_sched_core::object_wait::OwnerEntry;
    let fixture = native_exec_fixture();
    let sibling = add_service_sibling(&fixture, None);
    assert_eq!(fixture.page.live(), 2);
    assert!(fixture.control.entry().is_none());
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                fixture.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new()),
        Some(fixture.record.id)
    );
    let saved = words(fixture.address);
    let mut sibling_service = fixture.service();
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling.slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    owner
        .begin_closing(PendingCloseOperation::Exit {
            status: LinuxWaitStatus::exited(0),
            entry: OwnerEntry::Syscall,
        })
        .unwrap();
    let mut service = fixture.service();
    let mut loser = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    let (page, channel) = loser
        .begin_closing(PendingCloseOperation::Exit {
            status: LinuxWaitStatus::exited(9),
            entry: OwnerEntry::Exception,
        })
        .unwrap();
    // Model a running native record's self-yield request (§2.1 rule 1;
    // external claim_for_host(Control) is refused).
    let generation = fixture.zone.record(fixture.record.id).identity().generation;
    let proof = fixture
        .zone
        .self_yield_proof(fixture.slot, fixture.record, generation)
        .expect("running record mints self-yield proof");
    assert!(matches!(
        fixture.zone.claim_self_yield(&proof),
        carrick_sched_core::HostClaim::El1Held { .. }
    ));
    assert!(
        loser
            .park_pending_exit(page, &channel, OwnerEntry::Exception)
            .unwrap()
            .is_some()
    );
    assert!(fixture.zone.live(fixture.record).is_none());
    let birth = fixture.control.host_birth_identity().unwrap();
    assert_eq!(
        carrick_core::terminal::missing_zone_continuation(
            fixture.control,
            birth,
            Some(birth),
            fixture.record,
            fixture.control.zone_record(),
        ),
        carrick_core::terminal::MissingContinuationVerdict::Terminal,
        "losing entry-less caller released its saved continuation without terminal custody"
    );
    assert_eq!(
        fixture.page.live(),
        0,
        "each of the two callers owns one live unit"
    );
}

#[cfg(test)]
#[test]
fn losing_pool_exit_group_does_not_reserve_membership_twice() {
    use super::super::PendingCloseOperation;
    use carrick_sched_core::object_wait::OwnerEntry;
    let fixture = native_exec_fixture();
    let sibling = add_service_sibling(&fixture, None);
    assert_eq!(fixture.page.live(), 2);
    assert!(
        fixture
            .zone
            .requeue_preempted(
                sibling.slot,
                sibling.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(sibling.slot, &carrick_sched_core::OwedPasses::new()),
        Some(sibling.record.id)
    );
    assert!(fixture.zone.live(sibling.record).is_some());
    let saved = words(fixture.address);
    let mut service = fixture.service();
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    owner
        .begin_closing(PendingCloseOperation::Exit {
            status: LinuxWaitStatus::exited(0),
            entry: OwnerEntry::Syscall,
        })
        .unwrap();
    let mut sibling_service = fixture.service();
    let mut loser = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling.slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    let (page, channel) = loser
        .begin_closing(PendingCloseOperation::Exit {
            status: LinuxWaitStatus::exited(9),
            entry: OwnerEntry::Syscall,
        })
        .unwrap();
    assert_eq!(page.live(), 0);
    assert!(
        loser
            .park_pending_exit(page, &channel, OwnerEntry::Syscall)
            .unwrap()
            .is_some()
    );
    assert!(fixture.zone.live(sibling.record).is_none());
    let graph_cleanup =
        carrick_core::terminal::reserve_host_thread_exit_membership(page, sibling.control)
            .expect("losing caller already consumed its exact membership");
    graph_cleanup
        .retire_published(
            sibling.control.entry().unwrap(),
            sibling.control,
            &carrick_core::lifecycle::RegistryWriteHeld::for_test(),
        )
        .unwrap();
    assert_eq!(page.live(), 0);
}

#[cfg(test)]
#[test]
fn losing_exit_group_keeps_host_reserved_membership_and_live_record() {
    use super::super::PendingCloseOperation;
    use carrick_sched_core::object_wait::OwnerEntry;
    let fixture = native_exec_fixture();
    let _ = super::super::host_test_support::take_terminal_vacates();
    let sibling = add_service_sibling(&fixture, None);
    assert_eq!(fixture.page.live(), 2);
    assert!(
        fixture
            .zone
            .requeue_preempted(
                sibling.slot,
                sibling.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(sibling.slot, &carrick_sched_core::OwedPasses::new()),
        Some(sibling.record.id)
    );
    assert!(fixture.zone.live(sibling.record).is_some());
    let installed = fixture.zone.installed_space(sibling.slot);
    assert_ne!(
        installed, 0,
        "the switched-in sibling runs in its process space"
    );
    let saved = words(fixture.address);
    let mut service = fixture.service();
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    owner
        .begin_closing(PendingCloseOperation::Exit {
            status: LinuxWaitStatus::exited(0),
            entry: OwnerEntry::Syscall,
        })
        .unwrap();
    let host =
        carrick_core::terminal::reserve_host_thread_exit_membership(fixture.page, sibling.control)
            .unwrap();
    assert_eq!(fixture.page.live(), 0);
    let mut sibling_service = fixture.service();
    let mut loser = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling.slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    let (page, channel) = loser
        .begin_closing(PendingCloseOperation::Exit {
            status: LinuxWaitStatus::exited(9),
            entry: OwnerEntry::Exception,
        })
        .unwrap();
    assert!(matches!(
        loser
            .park_pending_exit(page, &channel, OwnerEntry::Exception)
            .unwrap(),
        Some(LifecycleOutcome::HostCustody)
    ));
    assert!(fixture.zone.live(sibling.record).is_some());
    assert_eq!(
        super::super::host_test_support::take_terminal_vacates(),
        0,
        "host custody must keep the installed process translation live"
    );
    assert_eq!(
        fixture.zone.installed_space(sibling.slot),
        installed,
        "host custody keeps the slot's space occupancy with its translation"
    );
    assert_eq!(page.live(), 0);
    assert!(
        host.commit_zone_retirement(&carrick_core::lifecycle::RegistryWriteHeld::for_test())
            .retire_published(
                sibling.control.entry().unwrap(),
                sibling.control,
                &carrick_core::lifecycle::RegistryWriteHeld::for_test()
            )
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        loser
            .park_pending_exit(page, &channel, OwnerEntry::Exception)
            .unwrap(),
        Some(LifecycleOutcome::Transferred { .. })
    ));
    assert!(fixture.zone.live(sibling.record).is_none());
    assert_eq!(super::super::host_test_support::take_terminal_vacates(), 1);
    assert_eq!(
        fixture.zone.installed_space(sibling.slot),
        0,
        "the released member's slot holds no process space"
    );
    assert_eq!(page.live(), 0);
}

#[cfg(test)]
#[test]
fn retiring_host_issued_sibling_refuses_tgkill_with_esrch() {
    use carrick_personality_linux::signal::{
        ProcessSignals, SignalInfo, SignalRequest, SignalThreadSelector,
    };
    let fixture = native_exec_fixture();
    let sibling = super::add_signal_sibling(&fixture, None, true);
    assert_eq!(fixture.page.live(), 2);
    let _reserved =
        carrick_core::terminal::reserve_host_thread_exit_membership(fixture.page, sibling.control)
            .unwrap();
    let saved = words(fixture.address);
    let mut service = fixture.service();
    let mut sender = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    assert_eq!(
        sender.tgkill(
            SignalThreadSelector::from_abi(41),
            SignalThreadSelector::from_abi(42),
            SignalRequest::Probe,
            SignalInfo::Generated(None),
        ),
        Err(carrick_syscall_abi::LINUX_ESRCH),
    );
}

#[cfg(test)]
struct RawExitStatusFrame(
    carrick_personality_linux::crossing::HostCrossingSet,
    carrick_sched_core::SlotId,
    u64,
);

#[cfg(test)]
impl carrick_personality_linux::dispatch::SyscallFrame for RawExitStatusFrame {
    fn canonical_ordinal(&self) -> carrick_syscall_abi::CanonicalNr {
        carrick_syscall_abi::CanonicalNr::new(carrick_personality_linux::lifecycle::SYS_EXIT as u64)
    }
    fn argument(&self, index: usize) -> Option<u64> {
        Some(if index == 0 { self.2 } else { 0 })
    }
    fn result(&self) -> carrick_guest_arch::NativeReturnWord {
        carrick_guest_arch::NativeReturnWord(0)
    }
    fn set_result(&mut self, _: carrick_guest_arch::NativeReturnWord) {}
    fn slot(&self) -> Option<carrick_sched_core::SlotId> {
        Some(self.1)
    }
    fn task_index(&self) -> usize {
        0
    }
    fn user_sp(&self) -> Option<super::UserVa> {
        Some(super::UserVa::new(0x8000))
    }
}

#[cfg(test)]
impl crate::dispatch::GuestDispatchFrame for RawExitStatusFrame {
    fn restart_syscall(&mut self) {}
    fn native_number(&self) -> carrick_guest_arch::NativeOrdinal {
        carrick_guest_arch::NativeOrdinal::new(match self.0 {
            carrick_personality_linux::crossing::HostCrossingSet::X86 => 60,
            carrick_personality_linux::crossing::HostCrossingSet::Aarch64 => 93,
        })
    }
    fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet {
        self.0
    }
    fn arm_frame(&mut self) -> Option<&mut carrick_el1_abi::TrapFrame> {
        None
    }
    fn arm_frame_ref(&self) -> Option<&carrick_el1_abi::TrapFrame> {
        None
    }
    fn arm_scheduler(&self) -> bool {
        false
    }
    fn robust_publications(&self) -> Option<&core::sync::atomic::AtomicU64> {
        None
    }
}

#[cfg(test)]
fn arm_syscall_words(
    address: super::AddressContext<super::RootGpa>,
) -> carrick_sched_core::Aarch64ParkedContext {
    let mut native = carrick_el1_abi::ThreadCtx::ZERO;
    native.pc = 0x40_0004;
    native.sp_el0 = 0x80_0000;
    carrick_sched_core::Aarch64ParkedContext::from_parts(native, address)
}

#[cfg(test)]
fn spawn_born_sibling<C: super::ProcessContext + 'static>(
    fixture: &super::NativeSignalFixture<C>,
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) -> (
    &'static carrick_el1_abi::CurrentTask,
    &'static carrick_el1_abi::ThreadControlSlot,
    carrick_sched_core::SlotId,
    carrick_sched_core::RecordRef,
) {
    use carrick_el1_abi::{BornRecord, EntryIdentity, Lifecycle, ThreadIdentity};
    use core::sync::atomic::Ordering;

    let slot = carrick_sched_core::SlotId::new(1);
    let tid = 42_u32;
    let serial = 102_u64;
    let affinity = 1_u64 << 1;
    let zone = fixture.zone;
    zone.drive(slot, 2, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(
        slot,
        1,
        Some(1),
        affinity,
        &carrick_sched_core::OwedPasses::new(),
    );
    zone.enter_guest(slot);
    zone.install_space(slot, 1).unwrap();

    let control = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
    let birth =
        carrick_core_abi::BirthSerial::of_task(super::TaskSerial::from_raw_u64(serial).unwrap());
    let entry = fixture
        .page
        .stock(
            0,
            EntryIdentity {
                tid,
                visible_tid: tid,
                thread_serial: serial,
                birth,
                uid_credit: 0,
            },
        )
        .unwrap();
    fixture
        .page
        .bind_control_address(entry, control as *const _ as u64)
        .unwrap();
    control
        .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
        .unwrap();
    assert!(control.publish_visible_tid(tid));
    control.publish_host_birth_identity(
        carrick_core::terminal::ThreadBirthIdentity::from_parts(
            carrick_core_abi::EntryTaskKey::from_raw(u64::from(tid)),
            birth,
            carrick_core_abi::EntryThreadGeneration::from_raw(serial),
        )
        .unwrap(),
    );
    let claim = fixture.page.claim(entry).unwrap();
    fixture
        .page
        .record_born(
            claim,
            BornRecord {
                caller_task: 41,
                caller_serial: 101,
                clone_flags: 0x0001_0000,
                clear_child_tid: 0,
                blocked: carrick_el1_abi::BlockedMask(0),
            },
        )
        .unwrap();
    fixture.page.thread_born().unwrap();
    fixture.page.publish(entry).unwrap();

    let task = Box::leak(Box::new(carrick_el1_abi::CurrentTask::new()));
    task.set(
        carrick_el1_abi::El1TaskId::from_linux_tid(tid as i32),
        carrick_core_abi::SnapshotGeneration::from_raw(serial),
        5,
    );
    task.mm.key.store(1, Ordering::Release);
    task.mm.thread_generation.store(serial, Ordering::Release);
    task.publish_visible_pid(41);
    task.publish_root_generation(fixture.address.generation);
    task.publish_lifecycle(fixture.page as *const _ as u64, control as *const _ as u64);
    zone.namespace()
        .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
            ns.reserve_exact(tid as i32, super::ClaimKind::Thread)
                .unwrap();
        });

    let record_id = zone
        .alloc_record(ThreadIdentity {
            tid: u64::from(tid),
            serial,
            mm: 1,
            file_table: 5,
            generation: serial,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity,
            lifecycle_page: fixture.page as *const _ as u64,
            control_slot: control as *const _ as u64,
        })
        .unwrap();
    assert!(zone.mark_native_owned(record_id));
    // SAFETY: newly allocated unpublished fixture record.
    unsafe {
        *zone.record(record_id).ctx_mut() = make_words(fixture.address);
    }
    assert!(
        zone.requeue_preempted(slot, record_id, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        record_id
    );
    let record = zone.record_ref(record_id);
    control.bind_zone_record(record);
    fixture
        .registry
        .register_thread(
            BornInZoneSource { zone, slot },
            task,
            fixture.address,
            fixture.page,
            control,
        )
        .unwrap();
    assert!(zone.mark_native_owned(record_id));
    (task, control, slot, record)
}

/// #2932: when peer A holds a refundable reservation inside `serve_exit`'s
/// `clear_child_tid` copy, the leader's raw `SYS_exit(38)` must not promote to
/// `exit_group` while peer A's reservation can still roll back. Instead it
/// parks on reservation release; once peer A commits its exit, the woken
/// leader reruns `SYS_exit(38)` and retires the process as the sole survivor.
#[cfg(test)]
fn refundable_peer_commit_wakes_parked_raw_exit_to_retire_process<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_personality_linux::dispatch::{CompletionRoute, dispatch};
    use core::sync::atomic::{AtomicBool, Ordering};

    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (sibling_task, sibling_control, sibling_slot, sibling_record) =
        spawn_born_sibling(fixture, make_words);
    assert!(fixture.zone.mark_native_owned(fixture.record.id));
    sibling_control.set_clear_child_tid(0x4000);
    assert_eq!(fixture.page.live(), 2);

    struct SingleVenue<'a> {
        page: &'a carrick_el1_abi::ThreadLifecyclePage,
        control: &'a carrick_el1_abi::ThreadControlSlot,
    }
    impl crate::thread_setup::LifecycleVenue for SingleVenue<'_> {
        fn thread<'a>(
            &'a self,
            _: &'a carrick_el1_abi::CurrentTask,
        ) -> Option<carrick_personality_linux::thread::LifecycleThread<'a>> {
            Some(carrick_personality_linux::thread::LifecycleThread {
                page: self.page,
                slot: self.control,
            })
        }
        fn born_slot(
            &self,
            _: &carrick_el1_abi::ThreadLifecyclePage,
            _: carrick_el1_abi::EntryRef,
        ) -> Option<&carrick_el1_abi::ThreadControlSlot> {
            None
        }
    }

    let leader_parked = std::sync::Arc::new(AtomicBool::new(false));
    let leader_parked_hook = leader_parked.clone();
    super::set_before_signal_copy_hook(Box::new(move |address| {
        assert_eq!(address, super::UserVa::new(0x4000));
        assert_eq!(fixture.page.live(), 1);

        let counters = carrick_el1_abi::Counters::new();
        let names = carrick_el1_abi::InotifyNameCache::new();
        let venue = SingleVenue {
            page: fixture.page,
            control: fixture.control,
        };
        let mut service = fixture.service();
        let mut entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        let route = {
            let mut frame = RawExitStatusFrame(isa, fixture.slot, 38);
            let mut pending: crate::dispatch::El1PendingFamilies<
                '_,
                '_,
                _,
                crate::sched::FakeCpu,
                crate::sched::HardwareUserWord,
                _,
                C,
            > = crate::dispatch::El1PendingFamilies {
                futex_argument0: None,
                handoff: None,
                lifecycle_user: None,
                frame: &mut frame,
                counters: &counters,
                current_tasks: core::slice::from_ref(fixture.task),
                fd_map: &[],
                object_table: &[],
                open_table: &[],
                inotify_table: &[],
                name_cache: &names,
                zone: None,
                ipc: None,
                lifecycle: Some(&venue),
                process: Some(entry.as_mut()),
                source: Some(BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                }),
                anonymous: None,
                cache_lookup: |_| core::ptr::null_mut(),
            };
            dispatch(
                carrick_syscall_abi::CanonicalNr::new(
                    carrick_personality_linux::lifecycle::SYS_EXIT as u64,
                )
                .raw(),
                u64::MAX,
                &mut pending,
            )
        };
        assert_eq!(route, CompletionRoute::Suspended);
        assert_eq!(
            fixture.page.gate(),
            carrick_el1_abi::GateState::Open,
            "leader raw exit promoted to exit_group while sibling's reservation was refundable"
        );
        assert!(entry.take_root_exit().is_none());
        assert!(entry.take_handoff_receipt().is_none());
        assert!(fixture.zone.slot(fixture.slot).current().is_none());
        assert!(entry.take_run_failure().is_none());
        assert!(matches!(
            fixture.zone.record(fixture.record.id).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        leader_parked_hook.store(true, Ordering::Release);
    }));

    let counters_a = carrick_el1_abi::Counters::new();
    let names_a = carrick_el1_abi::InotifyNameCache::new();
    let venue_a = SingleVenue {
        page: fixture.page,
        control: sibling_control,
    };
    let mut service_a = fixture.service();
    service_a.waker_slot = sibling_slot;
    service_a.tid_words.insert((1, 0x4000), 42);
    let mut entry_a = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            },
            sibling_task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut service_a,
        )
        .unwrap();
    {
        let mut frame_a = RawExitStatusFrame(isa, sibling_slot, 0);
        let mut pending_a: crate::dispatch::El1PendingFamilies<
            '_,
            '_,
            _,
            crate::sched::FakeCpu,
            crate::sched::HardwareUserWord,
            _,
            C,
        > = crate::dispatch::El1PendingFamilies {
            futex_argument0: None,
            handoff: None,
            lifecycle_user: None,
            frame: &mut frame_a,
            counters: &counters_a,
            current_tasks: core::slice::from_ref(sibling_task),
            fd_map: &[],
            object_table: &[],
            open_table: &[],
            inotify_table: &[],
            name_cache: &names_a,
            zone: None,
            ipc: None,
            lifecycle: Some(&venue_a),
            process: Some(entry_a.as_mut()),
            source: Some(BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            }),
            anonymous: None,
            cache_lookup: |_| core::ptr::null_mut(),
        };
        assert_eq!(
            dispatch(
                carrick_syscall_abi::CanonicalNr::new(
                    carrick_personality_linux::lifecycle::SYS_EXIT as u64,
                )
                .raw(),
                u64::MAX,
                &mut pending_a,
            ),
            CompletionRoute::Suspended,
        );
    }
    assert!(leader_parked.load(Ordering::Acquire));
    assert_eq!(fixture.page.gate(), carrick_el1_abi::GateState::Open);
    assert!(entry_a.take_root_exit().is_none());
    assert!(entry_a.take_run_failure().is_none());
    drop(entry_a);
    assert!(fixture.zone.live(sibling_record).is_none());
    assert_eq!(fixture.page.live(), 1);
    assert_eq!(
        fixture.zone.slot(fixture.slot).queued(),
        1,
        "sibling reservation commit must wake parked leader raw exit"
    );

    fixture.zone.install_space(fixture.slot, 1).unwrap();
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        fixture.record.id
    );
    // SAFETY: `fixture.record` was just selected on `fixture.slot`.
    let saved_leader = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    let mut service_leader = fixture.service();
    let mut entry_leader = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved_leader,
            &mut service_leader,
        )
        .unwrap();
    let resumed = entry_leader.resume_checkpoint(|_| Ok(None)).unwrap();
    assert!(matches!(
        resumed,
        NativeResume::RetrySyscall | NativeResume::RetrySavedSyscall
    ));
    drop(entry_leader);

    let counters_final = carrick_el1_abi::Counters::new();
    let names_final = carrick_el1_abi::InotifyNameCache::new();
    let venue_final = SingleVenue {
        page: fixture.page,
        control: fixture.control,
    };
    let mut entry_leader = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved_leader,
            &mut service_leader,
        )
        .unwrap();
    {
        let mut frame_final = RawExitStatusFrame(isa, fixture.slot, 38);
        let mut pending_final: crate::dispatch::El1PendingFamilies<
            '_,
            '_,
            _,
            crate::sched::FakeCpu,
            crate::sched::HardwareUserWord,
            _,
            C,
        > = crate::dispatch::El1PendingFamilies {
            futex_argument0: None,
            handoff: None,
            lifecycle_user: None,
            frame: &mut frame_final,
            counters: &counters_final,
            current_tasks: core::slice::from_ref(fixture.task),
            fd_map: &[],
            object_table: &[],
            open_table: &[],
            inotify_table: &[],
            name_cache: &names_final,
            zone: None,
            ipc: None,
            lifecycle: Some(&venue_final),
            process: Some(entry_leader.as_mut()),
            source: Some(BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            }),
            anonymous: None,
            cache_lookup: |_| core::ptr::null_mut(),
        };
        assert_eq!(
            dispatch(
                carrick_syscall_abi::CanonicalNr::new(
                    carrick_personality_linux::lifecycle::SYS_EXIT as u64,
                )
                .raw(),
                u64::MAX,
                &mut pending_final,
            ),
            CompletionRoute::Suspended,
        );
    }
    assert_eq!(fixture.page.gate(), carrick_el1_abi::GateState::Closed);
    assert_eq!(
        entry_leader.take_root_exit(),
        Some(LinuxWaitStatus::exited(38))
    );
    assert!(entry_leader.take_handoff_receipt().is_none());
    assert!(entry_leader.take_run_failure().is_none());
    assert!(fixture.zone.live(fixture.record).is_none());
    assert_eq!(fixture.page.live(), 0);
}

#[cfg(test)]
#[test]
fn refundable_peer_commit_wakes_parked_raw_exit_to_retire_process_x86() {
    super::ENTRYLESS_RETIREMENT.with(|owner| owner.set(super::EntrylessRetirement::Ring));
    refundable_peer_commit_wakes_parked_raw_exit_to_retire_process::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
    );
    super::ENTRYLESS_RETIREMENT.with(|owner| owner.set(super::EntrylessRetirement::HostThread));
}

#[cfg(test)]
#[test]
fn refundable_peer_commit_wakes_parked_raw_exit_to_retire_process_aarch64() {
    refundable_peer_commit_wakes_parked_raw_exit_to_retire_process::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
    );
}

/// The one-thread lifecycle venue a raw-exit witness dispatches through.
#[cfg(test)]
struct RawExitVenue<'a> {
    page: &'a carrick_el1_abi::ThreadLifecyclePage,
    control: &'a carrick_el1_abi::ThreadControlSlot,
}

#[cfg(test)]
impl crate::thread_setup::LifecycleVenue for RawExitVenue<'_> {
    fn thread<'a>(
        &'a self,
        _: &'a carrick_el1_abi::CurrentTask,
    ) -> Option<carrick_personality_linux::thread::LifecycleThread<'a>> {
        Some(carrick_personality_linux::thread::LifecycleThread {
            page: self.page,
            slot: self.control,
        })
    }
    fn born_slot(
        &self,
        _: &carrick_el1_abi::ThreadLifecyclePage,
        _: carrick_el1_abi::EntryRef,
    ) -> Option<&carrick_el1_abi::ThreadControlSlot> {
        None
    }
}

/// Dispatch one raw `exit(status)` through the production personality
/// dispatch, with `process` as the member's native process venue.
#[cfg(test)]
pub(super) fn dispatch_raw_exit<'ipc, C>(
    source: BornInZoneSource<'static, C>,
    task: &'static carrick_el1_abi::CurrentTask,
    page: &'static carrick_el1_abi::ThreadLifecyclePage,
    control: &'static carrick_el1_abi::ThreadControlSlot,
    process: &mut dyn ProcessNative<'ipc, C>,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
    status: u64,
) -> carrick_personality_linux::dispatch::CompletionRoute
where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
{
    let counters = carrick_el1_abi::Counters::new();
    let names = carrick_el1_abi::InotifyNameCache::new();
    let venue = RawExitVenue { page, control };
    let mut frame = RawExitStatusFrame(isa, source.slot, status);
    let mut pending: crate::dispatch::El1PendingFamilies<
        '_,
        'ipc,
        _,
        crate::sched::FakeCpu,
        crate::sched::HardwareUserWord,
        _,
        C,
    > = crate::dispatch::El1PendingFamilies {
        futex_argument0: None,
        handoff: None,
        lifecycle_user: None,
        frame: &mut frame,
        counters: &counters,
        current_tasks: core::slice::from_ref(task),
        fd_map: &[],
        object_table: &[],
        open_table: &[],
        inotify_table: &[],
        name_cache: &names,
        zone: None,
        ipc: None,
        lifecycle: Some(&venue),
        process: Some(process),
        source: Some(source),
        anonymous: None,
        cache_lookup: |_| core::ptr::null_mut(),
    };
    carrick_personality_linux::dispatch::dispatch(
        carrick_syscall_abi::CanonicalNr::new(
            carrick_personality_linux::lifecycle::SYS_EXIT as u64,
        )
        .raw(),
        u64::MAX,
        &mut pending,
    )
}

/// #2974 review P0-2: a nonfinal raw exit whose `release_current` refuses
/// before any scheduler rollback restores its refundable live unit. A peer
/// raw exit parked on that reservation must be woken by that restoration:
/// a deferred wake that nothing drains leaves the peer parked with the
/// lifecycle gate open forever.
#[cfg(test)]
fn refused_nonfinal_release_wakes_parked_raw_exit<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_personality_linux::dispatch::CompletionRoute;
    use core::sync::atomic::{AtomicBool, Ordering};

    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (sibling_task, sibling_control, sibling_slot, sibling_record) =
        spawn_born_sibling(fixture, make_words);
    assert!(fixture.zone.mark_native_owned(fixture.record.id));
    sibling_control.set_clear_child_tid(0x4000);
    assert_eq!(fixture.page.live(), 2);

    let leader_parked = std::sync::Arc::new(AtomicBool::new(false));
    let leader_parked_hook = leader_parked.clone();
    super::set_before_signal_copy_hook(Box::new(move |address| {
        assert_eq!(address, super::UserVa::new(0x4000));
        // The sibling holds the refundable live unit: the leader is at the
        // floor and parks on the reservation's release.
        assert_eq!(fixture.page.live(), 1);
        let mut service = fixture.service();
        let mut entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        assert_eq!(
            dispatch_raw_exit(
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.page,
                fixture.control,
                entry.as_mut(),
                isa,
                38,
            ),
            CompletionRoute::Suspended
        );
        assert!(entry.take_run_failure().is_none());
        assert!(matches!(
            fixture.zone.record(fixture.record.id).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        // The sibling's exact record stops being its lane's current one
        // before release: `retire_current` refuses ahead of the scheduler's
        // commit or rollback, with its membership still reserved.
        fixture.zone.clear_current(sibling_slot);
        leader_parked_hook.store(true, Ordering::Release);
    }));

    let mut service_a = fixture.service();
    service_a.waker_slot = sibling_slot;
    service_a.tid_words.insert((1, 0x4000), 42);
    let mut entry_a = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            },
            sibling_task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut service_a,
        )
        .unwrap();
    let _ = dispatch_raw_exit(
        BornInZoneSource {
            zone: fixture.zone,
            slot: sibling_slot,
        },
        sibling_task,
        fixture.page,
        sibling_control,
        entry_a.as_mut(),
        isa,
        0,
    );
    assert!(leader_parked.load(Ordering::Acquire));
    assert!(entry_a.take_run_failure().is_none());
    drop(entry_a);
    assert!(
        fixture.zone.live(sibling_record).is_some(),
        "the refused release keeps the sibling's record"
    );
    assert_eq!(
        fixture.page.live(),
        2,
        "the refused release restores the sibling's live unit"
    );
    assert_eq!(fixture.page.gate(), carrick_el1_abi::GateState::Open);
    assert_eq!(
        fixture.zone.slot(fixture.slot).queued(),
        1,
        "a refused nonfinal release must wake the raw exit parked on its reservation"
    );
}

#[cfg(test)]
#[test]
fn refused_nonfinal_release_wakes_parked_raw_exit_x86() {
    super::ENTRYLESS_RETIREMENT.with(|owner| owner.set(super::EntrylessRetirement::Ring));
    refused_nonfinal_release_wakes_parked_raw_exit::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
    );
    super::ENTRYLESS_RETIREMENT.with(|owner| owner.set(super::EntrylessRetirement::HostThread));
}

#[cfg(test)]
#[test]
fn refused_nonfinal_release_wakes_parked_raw_exit_aarch64() {
    refused_nonfinal_release_wakes_parked_raw_exit::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
    );
}

/// #2974 review P0-1: a raw `exit` never returns to user mode (`_exit(2)`),
/// so a raw exit woken from its reservation park is still exiting. A caught
/// signal pending when it resumes must not run its handler there: a
/// detached thread may already have unmapped its own stack. The shared
/// user-return gate both ISAs run after a resumed retry leaves the saved
/// `exit` untouched, and the rerun `exit` retires the process with its own
/// status rather than the handler running in the middle of exit.
#[cfg(test)]
fn resumed_raw_exit_runs_no_pending_signal_handler<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
    super::HostArmSignalMachine:
        crate::signal_delivery::SignalMachine<C, Backend = super::HostArmBackend>,
{
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, Signal};
    use core::sync::atomic::{AtomicBool, Ordering};
    use zerocopy::IntoBytes;

    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (sibling_task, sibling_control, sibling_slot, sibling_record) =
        spawn_born_sibling(fixture, make_words);
    assert!(fixture.zone.mark_native_owned(fixture.record.id));
    sibling_control.set_clear_child_tid(0x4000);
    assert_eq!(fixture.page.live(), 2);

    let leader_parked = std::sync::Arc::new(AtomicBool::new(false));
    let leader_parked_hook = leader_parked.clone();
    super::set_before_signal_copy_hook(Box::new(move |address| {
        assert_eq!(address, super::UserVa::new(0x4000));
        assert_eq!(fixture.page.live(), 1);
        let mut service = fixture.service();
        let mut entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        assert_eq!(
            dispatch_raw_exit(
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.page,
                fixture.control,
                entry.as_mut(),
                isa,
                38,
            ),
            CompletionRoute::Suspended
        );
        assert!(entry.take_run_failure().is_none());
        leader_parked_hook.store(true, Ordering::Release);
    }));

    let mut service_a = fixture.service();
    service_a.waker_slot = sibling_slot;
    service_a.tid_words.insert((1, 0x4000), 42);
    let mut entry_a = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            },
            sibling_task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut service_a,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            },
            sibling_task,
            fixture.page,
            sibling_control,
            entry_a.as_mut(),
            isa,
            0,
        ),
        CompletionRoute::Suspended
    );
    assert!(leader_parked.load(Ordering::Acquire));
    assert!(entry_a.take_run_failure().is_none());
    drop(entry_a);
    assert!(fixture.zone.live(sibling_record).is_none());
    assert_eq!(fixture.zone.slot(fixture.slot).queued(), 1);

    fixture.zone.install_space(fixture.slot, 1).unwrap();
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        fixture.record.id
    );
    // SAFETY: `fixture.record` was just selected on `fixture.slot`.
    let saved_leader = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    let mut service_leader = fixture.service();
    let mut entry_leader = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved_leader,
            &mut service_leader,
        )
        .unwrap();
    // A caught SIGUSR1 is pending for the parked exit's thread when it
    // resumes, as Go's preemption signal or a SIGCHLD can be.
    let usr1 = Signal::from_number(10).unwrap();
    let handler = Action {
        disposition: Disposition::Handler(HandlerAddress(0x40_0100)),
        ..Default::default()
    };
    carrick_personality_linux::signal::ProcessSignals::rt_sigaction(
        &mut *entry_leader,
        usr1,
        Some(handler),
    )
    .unwrap();
    fixture
        .runtime
        .current_signals(fixture.task)
        .unwrap()
        .enqueue_thread(fixture.record, usr1, None);

    let resumed = entry_leader.resume_checkpoint(|_| Ok(None)).unwrap();
    assert!(matches!(
        resumed,
        NativeResume::RetrySyscall | NativeResume::RetrySavedSyscall
    ));
    // The user-return gate a resumed retry passes through on x86 CPL0 and on
    // ARM EL1 before the saved `exit` instruction runs again.
    assert!(
        !entry_leader.signal_checkpoint_needed(),
        "an exiting thread owes no signal checkpoint"
    );
    let mut frame = carrick_el1_abi::TrapFrame {
        elr: 0x40_0000,
        ..Default::default()
    };
    frame.x[0] = 38;
    frame.x[8] = 93;
    let before = frame;
    let fp = carrick_syscall_abi::LinuxFpsimdContext::empty();
    let route = crate::signal_delivery::deliver_signal_on_syscall_return(
        fixture.task,
        fixture.control,
        &mut entry_leader,
        &mut frame,
        fp.as_bytes(),
        &mut super::HostArmSignalMachine {
            backend: super::HostArmBackend,
        },
    );
    assert_eq!(route, None);
    assert_eq!(
        (frame.elr, frame.x[0], frame.x[8]),
        (before.elr, before.x[0], before.x[8]),
        "a resumed raw exit must rerun as exit, never enter a signal handler"
    );
    assert!(entry_leader.take_run_failure().is_none());
    drop(entry_leader);

    let mut entry_leader = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved_leader,
            &mut service_leader,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.page,
            fixture.control,
            entry_leader.as_mut(),
            isa,
            38,
        ),
        CompletionRoute::Suspended
    );
    assert_eq!(fixture.page.gate(), carrick_el1_abi::GateState::Closed);
    assert_eq!(
        entry_leader.take_root_exit(),
        Some(LinuxWaitStatus::exited(38)),
        "the rerun exit retires the process with its own status"
    );
    assert!(entry_leader.take_run_failure().is_none());
    assert_eq!(fixture.page.live(), 0);
}

#[cfg(test)]
#[test]
fn resumed_raw_exit_runs_no_pending_signal_handler_x86() {
    super::ENTRYLESS_RETIREMENT.with(|owner| owner.set(super::EntrylessRetirement::Ring));
    resumed_raw_exit_runs_no_pending_signal_handler::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
    );
    super::ENTRYLESS_RETIREMENT.with(|owner| owner.set(super::EntrylessRetirement::HostThread));
}

#[cfg(test)]
#[test]
fn resumed_raw_exit_runs_no_pending_signal_handler_aarch64() {
    resumed_raw_exit_runs_no_pending_signal_handler::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
    );
}

/// #3799: if a sibling closes the thread group (e.g. `begin_closing(Exec)` or
/// `Exit`) after a vfork parent samples `channel.generation` or before it
/// reaches `park_continuation`, `park_continuation` MUST interrupt the
/// `PendingChildContinuation::Vfork` park before enqueueing on the wait queue
/// (otherwise `begin_closing`'s channel wake already ran and the thread would
/// deadlock forever, stalling the sibling's exec/exit drain).
#[cfg(test)]
fn a_closing_group_interrupts_vfork_park_before_enqueue<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
    super::HostArmSignalMachine:
        crate::signal_delivery::SignalMachine<C, Backend = super::HostArmBackend>,
{
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (sibling_task, _sibling_control, sibling_slot, _sibling_record) =
        spawn_born_sibling(fixture, make_words);
    assert_eq!(fixture.page.live(), 2);

    // Register a live vfork loan owned by the process so `vfork_wait_for`
    // attempts to park in `park_continuation`.
    let child_pid = 4242u32;
    let child_key = carrick_core::TaskKey {
        id: carrick_personality_linux::identity::task_id_from_linux_pid(child_pid as i32).unwrap(),
        serial: carrick_core::TaskSerial::from_raw_u64(1).unwrap(),
    };
    let lender_mm = carrick_el1_abi::ReservationMm::new(fixture.address.mm.raw().get()).unwrap();
    {
        let mut graph = fixture.runtime.graph.lock();
        let lender_key = graph.root_key;
        graph
            .vfork_loans
            .lend_on(lender_key, lender_mm, child_key)
            .unwrap();
    }

    // Leader initiates thread-group close before the ring-born worker thread
    // calls `vfork_wait_for`, so `begin_closing`'s channel wake has already
    // fired.
    let saved_leader = make_words(fixture.address);
    let mut leader_service = fixture.service();
    let mut leader_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved_leader,
            &mut leader_service,
        )
        .unwrap();
    let _ = leader_entry
        .begin_closing(super::PendingCloseOperation::Exit {
            status: LinuxWaitStatus::exited(0),
            entry: super::OwnerEntry::Syscall,
        })
        .unwrap();
    drop(leader_entry);

    // The vforking worker thread enters `vfork_wait_for` after `begin_closing`
    // has already bumped the channel generation: it must see
    // `terminal_user_return_owed()` in `park_continuation` and return
    // `Returned` instead of parking in `Transferred`, then retire immediately
    // at `resume_terminal_user_return()`.
    let saved_worker = make_words(fixture.address);
    let mut worker_service = fixture.service();
    let mut worker_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            },
            sibling_task,
            fixture.address,
            &saved_worker,
            &mut worker_service,
        )
        .unwrap();
    assert!(worker_entry.terminal_user_return_owed());
    let outcome = worker_entry.vfork_wait_for(child_key, child_pid).unwrap();
    assert!(
        matches!(outcome, LifecycleOutcome::Returned { .. }),
        "a closing thread group must interrupt vfork park instead of parking forever"
    );
    assert!(
        worker_entry.resume_terminal_user_return().is_some(),
        "interrupted vfork worker must retire before returning to user mode"
    );
    assert_eq!(
        fixture.page.live(),
        0,
        "both the closing leader and the interrupted vfork worker have retired"
    );
}

#[cfg(test)]
#[test]
fn a_closing_group_interrupts_vfork_park_before_enqueue_x86() {
    a_closing_group_interrupts_vfork_park_before_enqueue::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[cfg(test)]
#[test]
fn a_closing_group_interrupts_vfork_park_before_enqueue_aarch64() {
    a_closing_group_interrupts_vfork_park_before_enqueue::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_syscall_words);
}

#[cfg(test)]
struct RingEntrylessModeGuard(super::EntrylessRetirement);

#[cfg(test)]
impl RingEntrylessModeGuard {
    fn enter() -> Self {
        Self(
            super::ENTRYLESS_RETIREMENT
                .with(|owner| owner.replace(super::EntrylessRetirement::Ring)),
        )
    }
}

#[cfg(test)]
impl Drop for RingEntrylessModeGuard {
    fn drop(&mut self) {
        super::ENTRYLESS_RETIREMENT.with(|owner| owner.set(self.0));
    }
}

/// #3984: when an entryless ring-owned leader's nonfinal raw `exit(5)` is in
/// flight (between reserving its membership/admission and committing, e.g. right
/// around its clear-child-tid copy and wake), a sibling calling `exit_group(7)`
/// snapshots the leader in `adopted_members` and parks on the process exit wait
/// (`WaitChannel::address`). The close must not settle while the leader is still
/// in flight, and once the leader commits its in-ring retirement it must satisfy
/// the `Adopted` receipt and wake the closer to publish status 7.
#[cfg(test)]
fn ring_leader_in_flight_raw_exit_settles_sibling_exit_group<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_personality_linux::dispatch::CompletionRoute;
    use core::sync::atomic::{AtomicBool, Ordering};

    let _mode = RingEntrylessModeGuard::enter();
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (sibling_task, _sibling_control, sibling_slot, sibling_record) =
        spawn_born_sibling(fixture, make_words);
    assert!(fixture.control.entry().is_none());
    fixture.control.set_clear_child_tid(0x4000);
    assert_eq!(fixture.page.live(), 2);

    let closer_parked = std::sync::Arc::new(AtomicBool::new(false));
    let closer_parked_hook = closer_parked.clone();
    super::set_before_signal_copy_hook(Box::new(move |address| {
        assert_eq!(address, super::UserVa::new(0x4000));
        assert_eq!(fixture.page.live(), 1);
        let mut sibling_service = fixture.service();
        let mut sibling_entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: sibling_slot,
                },
                sibling_task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut sibling_service,
            )
            .unwrap();
        assert!(matches!(
            sibling_entry.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(sibling_entry.take_run_failure().is_none());
        assert_eq!(
            sibling_entry.take_root_exit(),
            None,
            "exit_group must wait while the entryless leader's raw exit is still in flight"
        );
        assert!(matches!(
            fixture.zone.record(sibling_record.id).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        closer_parked_hook.store(true, Ordering::Release);
    }));

    *fixture.runtime.retire_before_unregister_hook.lock() = Some(Box::new(move || {
        assert_eq!(
            fixture.zone.slot(sibling_slot).queued(),
            0,
            "no wake before unregister"
        );
        assert!(matches!(
            fixture.zone.record(sibling_record.id).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
    }));

    let mut leader_service = fixture.service();
    leader_service.waker_slot = fixture.slot;
    leader_service.tid_words.insert((1, 0x4000), 41);
    let mut leader_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut leader_service,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.page,
            fixture.control,
            leader_entry.as_mut(),
            isa,
            5,
        ),
        CompletionRoute::Suspended
    );
    assert!(closer_parked.load(Ordering::Acquire));
    assert!(leader_entry.take_run_failure().is_none());
    assert_eq!(leader_entry.take_root_exit(), None);
    drop(leader_entry);
    assert!(
        fixture.zone.live(fixture.record).is_none(),
        "the entryless ring leader retired its record"
    );
    assert_eq!(
        fixture.zone.slot(sibling_slot).queued(),
        1,
        "committing the entryless leader's raw exit must wake the parked exit_group owner"
    );

    assert_eq!(
        fixture
            .zone
            .switch_in(sibling_slot, &carrick_sched_core::OwedPasses::new()),
        Some(sibling_record.id)
    );
    // SAFETY: `sibling_record` was just selected on `sibling_slot`.
    let saved_sibling = unsafe { fixture.runtime.record_binding(sibling_record) }
        .unwrap()
        .words;
    let mut sibling_service = fixture.service();
    let mut sibling_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            },
            sibling_task,
            fixture.address,
            &saved_sibling,
            &mut sibling_service,
        )
        .unwrap();
    let resumed = sibling_entry.resume_checkpoint(|_| Ok(None));
    let resume_kind = match &resumed {
        Ok(NativeResume::NoPending) => "NoPending",
        Ok(NativeResume::RetrySavedSyscall) => "RetrySavedSyscall",
        Ok(NativeResume::RetrySyscall) => "RetrySyscall",
        Ok(NativeResume::Returned(_)) => "Returned",
        Ok(NativeResume::Left(None)) => "Left(None)",
        Ok(NativeResume::Left(Some(_))) => "Left(Some)",
        Ok(NativeResume::Invalid) => "Invalid",
        Err(_) => "Err",
    };
    assert!(
        matches!(resumed, Ok(NativeResume::Left(Some(status))) if status == LinuxWaitStatus::exited(7)),
        "unexpected resumed close outcome: {resume_kind}"
    );
    assert!(sibling_entry.take_run_failure().is_none());
    assert_eq!(
        sibling_entry.take_root_exit(),
        None,
        "resumed close delivered its status exactly once in Left(Some)"
    );
}

#[cfg(test)]
#[test]
fn ring_leader_in_flight_raw_exit_settles_sibling_exit_group_x86() {
    ring_leader_in_flight_raw_exit_settles_sibling_exit_group::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
    );
}

#[cfg(test)]
#[test]
fn ring_leader_in_flight_raw_exit_settles_sibling_exit_group_aarch64() {
    ring_leader_in_flight_raw_exit_settles_sibling_exit_group::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
    );
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Removal {
    Exact,
    MissingIndex,
    ForeignRegistration,
}

/// #3984 / #4060 (L4d): if a sibling calls `exit_group(7)` after the entryless
/// ring leader committed its raw `exit(5)` in `serve_exit` (on either its
/// loaded `Home` proof or its `Switched` proof) but before
/// `retire_thread_identity` unregistered it from `NativeProcessRegistry`,
/// `exit_group(7)` must stay parked. Only exact registry removal may publish
/// the ring retirement.
#[cfg(test)]
fn ring_leader_committed_raw_exit_before_unregister_settles_sibling_exit_group<C, B>(
    switched: bool,
    removal: Removal,
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_core::lifecycle::MemberControl;
    use carrick_personality_linux::dispatch::CompletionRoute;
    use core::sync::atomic::{AtomicBool, Ordering};

    let _mode = RingEntrylessModeGuard::enter();
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (sibling_task, _sibling_control, sibling_slot, sibling_record) =
        spawn_born_sibling(fixture, make_words);
    assert!(fixture.control.entry().is_none());
    assert_eq!(fixture.page.live(), 2);
    if switched {
        let passes = carrick_sched_core::OwedPasses::new();
        assert!(
            fixture
                .zone
                .requeue_preempted(fixture.slot, fixture.record.id, &passes)
                .is_queued()
        );
        assert_eq!(
            fixture.zone.switch_in(fixture.slot, &passes),
            Some(fixture.record.id)
        );
        assert_eq!(
            fixture.zone.slot(fixture.slot).current(),
            Some(fixture.record.id)
        );
    } else {
        assert_eq!(fixture.zone.slot(fixture.slot).current(), None);
        assert_eq!(
            fixture.zone.slot(fixture.slot).host_record(),
            Some(fixture.record.id)
        );
    }
    assert_eq!(
        fixture
            .zone
            .exit_release(fixture.slot)
            .unwrap()
            .vacates_home(),
        !switched
    );

    let retirement = fixture
        .registry
        .state
        .lock()
        .members
        .values()
        .find(|member| member.record == fixture.record)
        .unwrap()
        .retirement
        .clone();

    let observed = retirement.clone();
    let closed_at_boundary = std::sync::Arc::new(AtomicBool::new(false));
    let closed_at_boundary_hook = closed_at_boundary.clone();
    *fixture.runtime.raw_exit_after_commit_hook.lock() = Some(Box::new(move || {
        // Observe the actual release boundary, before the registry write.
        assert_eq!(fixture.zone.slot(fixture.slot).current(), None);
        assert_eq!(fixture.zone.slot(fixture.slot).host_record(), None);
        assert!(fixture.control.exit_custody().exit_claimed_or_terminal());
        assert!(carrick_core::entry::terminal_matches(
            carrick_core::entry::binding(&fixture.task.execution, &fixture.task.mm),
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            carrick_sched_core::TerminalPhase::PendingRetirement,
        ));
        assert_ne!(fixture.zone.record_ref(fixture.record.id), fixture.record);
        assert!(observed.receipt().is_none());
        assert!(observed.registration.lock().is_some());
        assert!(
            fixture
                .registry
                .state
                .lock()
                .members
                .values()
                .any(|m| m.record == fixture.record)
        );
        let mut sibling_service = fixture.service();
        let mut sibling_entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: sibling_slot,
                },
                sibling_task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut sibling_service,
            )
            .unwrap();
        assert!(matches!(
            sibling_entry.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(sibling_entry.take_run_failure().is_none());
        assert_eq!(
            sibling_entry.take_root_exit(),
            None,
            "exit_group must not settle before exact leader unregister"
        );
        assert!(matches!(
            fixture.zone.record(sibling_record.id).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        assert_eq!(fixture.zone.slot(sibling_slot).queued(), 0);
        match removal {
            Removal::Exact => {}
            Removal::MissingIndex => {
                let mut state = fixture.registry.state.lock();
                let key = *state
                    .members
                    .iter()
                    .find(|(_, m)| m.record == fixture.record)
                    .unwrap()
                    .0;
                state.records.retain(|_, owner| *owner != key);
            }
            Removal::ForeignRegistration => {
                // Same fixture identity, different control allocation and registration.
                let foreign = super::native_exec_fixture_for::<C, B>(make_words);
                let other = foreign
                    .registry
                    .state
                    .lock()
                    .members
                    .values()
                    .find(|m| m.record == foreign.record)
                    .unwrap()
                    .retirement
                    .clone();
                let token = other.registration.lock().take().unwrap();
                *observed.registration.lock() = Some(token);
            }
        }
        closed_at_boundary_hook.store(true, Ordering::Release);
    }));

    let mut leader_service = fixture.service();
    let mut leader_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut leader_service,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.page,
            fixture.control,
            leader_entry.as_mut(),
            isa,
            5,
        ),
        CompletionRoute::Suspended
    );
    assert!(closed_at_boundary.load(Ordering::Acquire));
    if removal != Removal::Exact {
        assert!(retirement.receipt().is_none());
        assert_eq!(leader_entry.take_root_exit(), None);
        assert_eq!(
            fixture.zone.slot(sibling_slot).queued(),
            0,
            "no close notification"
        );
        assert!(matches!(
            fixture.zone.record(sibling_record.id).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        {
            let graph = fixture.runtime.graph.lock();
            let pending = graph.pending.exit(&graph.root_key).expect("no settlement");
            assert!(pending.wake.is_some());
            assert!(pending.readiness(fixture.page).unwrap().is_err());
        }
        assert!(
            fixture
                .registry
                .state
                .lock()
                .members
                .values()
                .any(|m| m.record == fixture.record),
            "refusal retains the registered row"
        );
        assert!(
            retirement.registration.lock().is_some(),
            "refusal retains the token"
        );
        assert_eq!(
            leader_entry.take_run_failure().map(|f| f.reason),
            Some(carrick_core_abi::NativeRunFailureReason::NativeQuarantined)
        );
        return;
    }
    assert!(leader_entry.take_run_failure().is_none());
    assert_eq!(leader_entry.take_root_exit(), None);
    drop(leader_entry);
    assert!(
        retirement.receipt().is_some(),
        "exact leader unregister must publish ring retirement"
    );
    {
        let graph = fixture.runtime.graph.lock();
        let pending = graph
            .pending
            .exit(&graph.root_key)
            .expect("close still pending");
        let verdict = pending.readiness(fixture.page).expect("close has custody");
        assert!(
            verdict.is_ok(),
            "post-unregister readiness: {:?}",
            verdict.err()
        );
    }
    assert!(
        !fixture
            .registry
            .state
            .lock()
            .members
            .values()
            .any(|member| member.record == fixture.record),
        "leader registry row must be removed before the close wakes"
    );
    assert_eq!(fixture.zone.slot(sibling_slot).queued(), 1);
    assert_eq!(
        fixture
            .zone
            .switch_in(sibling_slot, &carrick_sched_core::OwedPasses::new()),
        Some(sibling_record.id)
    );
    // SAFETY: the scheduler selected this exact record on the sibling slot.
    let saved = unsafe { fixture.runtime.record_binding(sibling_record) }
        .unwrap()
        .words;
    let mut sibling_service = fixture.service();
    let mut sibling_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            },
            sibling_task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    let resumed = sibling_entry.resume_checkpoint(|_| Ok(None));
    let resume_kind = match &resumed {
        Ok(NativeResume::NoPending) => "NoPending",
        Ok(NativeResume::RetrySavedSyscall) => "RetrySavedSyscall",
        Ok(NativeResume::RetrySyscall) => "RetrySyscall",
        Ok(NativeResume::Returned(_)) => "Returned",
        Ok(NativeResume::Left(None)) => "Left(None)",
        Ok(NativeResume::Left(Some(_))) => "Left(Some)",
        Ok(NativeResume::Invalid) => "Invalid",
        Err(_) => "Err",
    };
    assert!(
        matches!(resumed, Ok(NativeResume::Left(Some(status))) if status == LinuxWaitStatus::exited(7)),
        "unexpected resumed close outcome: {resume_kind}; run failure: {:?}",
        sibling_entry.take_run_failure()
    );
    assert!(sibling_entry.take_run_failure().is_none());
    assert_eq!(
        sibling_entry.take_root_exit(),
        None,
        "resumed close delivered its status exactly once in Left(Some)"
    );
}

#[cfg(test)]
#[test]
fn ring_leader_committed_raw_exit_before_unregister_settles_sibling_exit_group_x86() {
    for switched in [false, true] {
        ring_leader_committed_raw_exit_before_unregister_settles_sibling_exit_group::<
            super::ParkedContextWords,
            carrick_mmu_core::x86::owner_mmu::X86Mmu,
        >(
            switched,
            Removal::Exact,
            words,
            carrick_personality_linux::crossing::HostCrossingSet::X86,
        );
    }
}

#[cfg(test)]
#[test]
fn ring_leader_committed_raw_exit_before_unregister_settles_sibling_exit_group_aarch64() {
    for switched in [false, true] {
        ring_leader_committed_raw_exit_before_unregister_settles_sibling_exit_group::<
            carrick_sched_core::Aarch64ParkedContext,
            carrick_mmu_core::owner_mmu::Aarch64Mmu,
        >(
            switched,
            Removal::Exact,
            arm_syscall_words,
            carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        );
    }
}

#[cfg(test)]
#[test]
fn ring_leader_refused_removal_leaves_close_parked_x86() {
    for fault in [Removal::MissingIndex, Removal::ForeignRegistration] {
        ring_leader_committed_raw_exit_before_unregister_settles_sibling_exit_group::<
            super::ParkedContextWords,
            carrick_mmu_core::x86::owner_mmu::X86Mmu,
        >(
            false,
            fault,
            words,
            carrick_personality_linux::crossing::HostCrossingSet::X86,
        );
    }
}

#[cfg(test)]
#[test]
fn ring_leader_refused_removal_leaves_close_parked_aarch64() {
    for fault in [Removal::MissingIndex, Removal::ForeignRegistration] {
        ring_leader_committed_raw_exit_before_unregister_settles_sibling_exit_group::<
            carrick_sched_core::Aarch64ParkedContext,
            carrick_mmu_core::owner_mmu::Aarch64Mmu,
        >(
            false,
            fault,
            arm_syscall_words,
            carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        );
    }
}

/// #4060 (L4d): when the ring leader's slot release fails (a `Home` proof
/// whose record was claimed, or a `Switched` proof whose current slot was
/// cleared even while `host_record` still names it), nothing is committed:
/// no `ZoneTerminal`, no close receipt, no notification, no settlement, and
/// the leader's registry row and registration token remain intact.
#[cfg(test)]
fn ring_leader_failed_release_leaves_close_parked<C, B>(
    switched: bool,
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_core::lifecycle::MemberControl;
    use carrick_personality_linux::dispatch::CompletionRoute;
    use core::sync::atomic::{AtomicBool, Ordering};

    let _mode = RingEntrylessModeGuard::enter();
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (sibling_task, _sibling_control, sibling_slot, sibling_record) =
        spawn_born_sibling(fixture, make_words);
    assert!(fixture.control.entry().is_none());
    fixture.control.set_clear_child_tid(0x4000);
    assert_eq!(fixture.page.live(), 2);
    let passes = carrick_sched_core::OwedPasses::new();
    if switched {
        assert!(
            fixture
                .zone
                .requeue_preempted(fixture.slot, fixture.record.id, &passes)
                .is_queued()
        );
        assert_eq!(
            fixture.zone.switch_in(fixture.slot, &passes),
            Some(fixture.record.id)
        );
    }
    assert_eq!(
        fixture
            .zone
            .exit_release(fixture.slot)
            .unwrap()
            .vacates_home(),
        !switched
    );

    let retirement = fixture
        .registry
        .state
        .lock()
        .members
        .values()
        .find(|member| member.record == fixture.record)
        .unwrap()
        .retirement
        .clone();

    let perturbed = std::sync::Arc::new(AtomicBool::new(false));
    let perturbed_hook = perturbed.clone();
    super::set_before_signal_copy_hook(Box::new(move |address| {
        assert_eq!(address, super::UserVa::new(0x4000));
        // Park a sibling close while the leader's raw exit is in flight.
        let mut sibling_service = fixture.service();
        let mut sibling_entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: sibling_slot,
                },
                sibling_task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut sibling_service,
            )
            .unwrap();
        assert!(matches!(
            sibling_entry.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(sibling_entry.take_run_failure().is_none());
        assert_eq!(sibling_entry.take_root_exit(), None);
        assert!(matches!(
            fixture.zone.record(sibling_record.id).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        // Now invalidate the minted slot release proof before `release_current`.
        let hook_passes = carrick_sched_core::OwedPasses::new();
        if switched {
            // `host_record` still points at `fixture.record.id`, but clearing
            // `current` invalidates the `Switched` proof with no fallback to home.
            fixture.zone.clear_current(fixture.slot);
            assert_eq!(fixture.zone.slot(fixture.slot).current(), None);
            assert_eq!(
                fixture.zone.slot(fixture.slot).host_record(),
                Some(fixture.record.id)
            );
        } else {
            // Requeuing the home record claims it away from `Claim::Free`.
            assert!(
                fixture
                    .zone
                    .requeue_preempted(fixture.slot, fixture.record.id, &hook_passes)
                    .is_queued()
            );
        }
        perturbed_hook.store(true, Ordering::Release);
    }));

    let mut leader_service = fixture.service();
    leader_service.waker_slot = fixture.slot;
    leader_service.tid_words.insert((1, 0x4000), 41);
    let mut leader_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut leader_service,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.page,
            fixture.control,
            leader_entry.as_mut(),
            isa,
            5,
        ),
        CompletionRoute::InvalidCompletion,
        "a refused slot release on an entryless ring leader must fail closed, never commit or forward"
    );
    assert_eq!(
        leader_entry.take_run_failure().map(|f| f.reason),
        Some(carrick_core_abi::NativeRunFailureReason::NativeQuarantined)
    );
    assert!(perturbed.load(Ordering::Acquire));
    assert_eq!(
        fixture.zone.record_ref(fixture.record.id),
        fixture.record,
        "the exiting record's incarnation is unchanged"
    );
    assert!(
        !fixture.control.exit_custody().exit_claimed_or_terminal(),
        "failed release must not claim or publish ZoneTerminal"
    );
    assert!(
        !carrick_core::entry::terminal_matches(
            carrick_core::entry::binding(&fixture.task.execution, &fixture.task.mm),
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            carrick_sched_core::TerminalPhase::PendingRetirement,
        ),
        "failed release must not publish slot terminal"
    );
    assert!(
        retirement.receipt().is_none(),
        "failed release must mint no close receipt"
    );
    assert_eq!(leader_entry.take_root_exit(), None);
    assert_eq!(
        fixture.zone.slot(sibling_slot).queued(),
        0,
        "failed release must not wake the parked closer"
    );
    assert!(matches!(
        fixture.zone.record(sibling_record.id).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));
    {
        let graph = fixture.runtime.graph.lock();
        let pending = graph.pending.exit(&graph.root_key).expect("no settlement");
        assert!(pending.wake.is_some());
        assert!(pending.readiness(fixture.page).unwrap().is_err());
    }
    assert!(
        fixture
            .registry
            .state
            .lock()
            .members
            .values()
            .any(|m| m.record == fixture.record),
        "failed release retains the registered row"
    );
    assert!(
        retirement.registration.lock().is_some(),
        "failed release retains the registration token"
    );
}

#[cfg(test)]
#[test]
fn ring_leader_failed_release_leaves_close_parked_x86() {
    for switched in [false, true] {
        ring_leader_failed_release_leaves_close_parked::<
            super::ParkedContextWords,
            carrick_mmu_core::x86::owner_mmu::X86Mmu,
        >(
            switched,
            words,
            carrick_personality_linux::crossing::HostCrossingSet::X86,
        );
    }
}

#[cfg(test)]
#[test]
fn ring_leader_failed_release_leaves_close_parked_aarch64() {
    for switched in [false, true] {
        ring_leader_failed_release_leaves_close_parked::<
            carrick_sched_core::Aarch64ParkedContext,
            carrick_mmu_core::owner_mmu::Aarch64Mmu,
        >(
            switched,
            arm_syscall_words,
            carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        );
    }
}

/// #4022: a worker's raw `exit` leaves `resources.members` and drops the
/// graph before it removes its registry row. The leader's `exit_group` on
/// another CPU then finds no live member, closes the group and removes every
/// registry row of the process. The worker's later exact removal finds its
/// row already retired by that close: the close settled the worker's
/// retirement, so the worker must not quarantine the run (carrier `RunFailed`
/// exit 125 on hosted KVM, `cpl0_thread_stock`).
#[cfg(test)]
fn worker_raw_exit_after_group_close_unregister_is_settled<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
    close_group: bool,
    keep_record_index: bool,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use core::sync::atomic::{AtomicBool, Ordering};

    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (sibling_task, sibling_control, sibling_slot, sibling_record) =
        spawn_born_sibling(fixture, make_words);
    assert_eq!(fixture.page.live(), 2);
    assert!(
        fixture
            .registry
            .state
            .lock()
            .members
            .values()
            .any(|member| member.record == sibling_record),
        "the worker starts registered"
    );

    let closed = std::sync::Arc::new(AtomicBool::new(false));
    let closed_hook = closed.clone();
    *fixture.runtime.retire_before_unregister_hook.lock() = Some(Box::new(move || {
        if !close_group {
            // Negative control: the process stays registered, but the
            // worker's member row alone has vanished. That index fault must
            // still quarantine the run.
            let mut state = fixture.registry.state.lock();
            let key = state
                .members
                .iter()
                .find_map(|(key, member)| (member.record == sibling_record).then_some(*key))
                .expect("worker row before the fault");
            let process = state.members[&key].process;
            state.members.remove(&key);
            if keep_record_index {
                // The process index is gone too, but the record index still
                // files this worker: no group close removed it.
                state.by_process.retain(|(_, owner), _| *owner != process);
            }
            drop(state);
            closed_hook.store(true, Ordering::Release);
            return;
        }
        let mut leader_service = fixture.service();
        let mut leader_entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut leader_service,
            )
            .unwrap();
        let _ = leader_entry.exit_group(7);
        assert!(
            leader_entry.take_run_failure().is_none(),
            "the leader's close itself is healthy"
        );
        drop(leader_entry);
        let state = fixture.registry.state.lock();
        assert!(
            !state
                .members
                .values()
                .any(|member| member.record == sibling_record),
            "the group close must have removed the worker's registry row first"
        );
        drop(state);
        closed_hook.store(true, Ordering::Release);
    }));

    let mut worker_service = fixture.service();
    let mut worker_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            },
            sibling_task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut worker_service,
        )
        .unwrap();
    let _ = dispatch_raw_exit(
        BornInZoneSource {
            zone: fixture.zone,
            slot: sibling_slot,
        },
        sibling_task,
        fixture.page,
        sibling_control,
        worker_entry.as_mut(),
        isa,
        0,
    );
    assert!(
        closed.load(Ordering::Acquire),
        "the leader's close ran between member removal and registry removal"
    );
    let failure = worker_entry.take_run_failure();
    if close_group {
        assert!(
            failure.is_none(),
            "a worker whose row the group close already retired must not fail the run: {failure:?}"
        );
    } else {
        assert!(
            failure.is_some(),
            "a registered process missing the worker's row must quarantine the run"
        );
    }
}

#[cfg(test)]
#[test]
fn worker_raw_exit_after_group_close_unregister_is_settled_x86() {
    worker_raw_exit_after_group_close_unregister_is_settled::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        true,
        false,
    );
}

#[cfg(test)]
#[test]
fn worker_raw_exit_with_registered_process_missing_row_quarantines_x86() {
    worker_raw_exit_after_group_close_unregister_is_settled::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
        false,
    );
}

#[cfg(test)]
#[test]
fn worker_raw_exit_after_group_close_unregister_is_settled_aarch64() {
    worker_raw_exit_after_group_close_unregister_is_settled::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        true,
        false,
    );
}

#[cfg(test)]
#[test]
fn worker_raw_exit_with_registered_process_missing_row_quarantines_aarch64() {
    worker_raw_exit_after_group_close_unregister_is_settled::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
        false,
    );
}

#[cfg(test)]
#[test]
fn worker_raw_exit_with_record_index_still_filed_quarantines_x86() {
    worker_raw_exit_after_group_close_unregister_is_settled::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
        true,
    );
}

#[cfg(test)]
#[test]
fn worker_raw_exit_with_record_index_still_filed_quarantines_aarch64() {
    worker_raw_exit_after_group_close_unregister_is_settled::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
        true,
    );
}

/// #3984: an entryless ring leader's raw `exit` racing a sibling's native
/// `execve` drain both (a) backs out of nonfinal raw exit into the closing
/// checkpoint when the gate is already closed (leaving `clear_child_tid`
/// untouched and waking the draining exec owner), and (b) wakes a draining
/// exec owner that began while the leader's raw exit was already in flight.
///
/// #4022: with `fold`, a sibling's real `NativeProcessRegistry::for_entry`
/// runs `fold_host_receipts` inside the backed-out leader's
/// `retire_closing_member`,
/// after its host retirement is published. The fold must mint the exact
/// ring receipt the draining exec owner's `PendingExit` waits on, and the
/// leader's own unregister must settle on that fold, never quarantine.
#[cfg(test)]
fn ring_leader_raw_exit_settles_sibling_exec_drain<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
    in_flight: bool,
    fold: SiblingFold,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_personality_linux::dispatch::CompletionRoute;
    use core::sync::atomic::Ordering;

    let _mode = RingEntrylessModeGuard::enter();
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let sibling = super::add_ring_born_exec_sibling(fixture);
    assert!(fixture.control.entry().is_none());
    fixture.control.set_clear_child_tid(0x4000);
    assert_eq!(fixture.page.live(), 2);

    let start_exec_drain = move || {
        let sibling_source = BornInZoneSource {
            zone: fixture.zone,
            slot: sibling.slot,
        };
        let mut sibling_service = fixture.service();
        {
            let mut entry = fixture
                .runtime
                .enter_registered(
                    fixture.registry,
                    sibling_source,
                    sibling.task,
                    fixture.address,
                    &(fixture.make_words)(fixture.address),
                    &mut sibling_service,
                )
                .unwrap();
            assert!(matches!(
                entry.begin_exec_service(
                    super::test_exec_payload(b"/bin/static"),
                    None,
                    super::NativeServiceCall::new(
                        carrick_guest_arch::NativeOrdinal::new(221),
                        &carrick_el1_abi::Counters::new(),
                    ),
                ),
                Ok(NativeResume::Left(None))
            ));
            assert!(entry.take_handoff_receipt().is_some());
        }
        let successor_mm = super::publish_test_exec_reply_for(
            fixture,
            sibling.task,
            sibling.control,
            sibling.slot,
            71,
            0xa0_0000,
            false,
        );
        assert_eq!(
            fixture
                .zone
                .switch_in(sibling.slot, &carrick_sched_core::OwedPasses::new()),
            Some(sibling.record.id)
        );
        // SAFETY: `sibling.record` was selected on `sibling.slot`.
        let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
            .unwrap()
            .words;
        {
            let mut entry = fixture
                .runtime
                .enter_registered(
                    fixture.registry,
                    sibling_source,
                    sibling.task,
                    fixture.address,
                    &saved,
                    &mut sibling_service,
                )
                .unwrap();
            assert!(matches!(
                entry.resume_checkpoint(|_| Ok(None)),
                Ok(NativeResume::Left(None))
            ));
            assert!(entry.take_run_failure().is_none());
        }
        assert!(matches!(
            fixture.zone.record(sibling.record.id).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
        successor_mm
    };

    assert!(!in_flight || fold == SiblingFold::None);
    let folded = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
    let reused_marker = std::sync::Arc::new(std::sync::Mutex::new(None));
    let newer =
        (fold == SiblingFold::BeforeUnregisterSlotReuse).then(|| born_unregistered_member(fixture));
    if fold != SiblingFold::None {
        let sibling_task = sibling.task;
        let sibling_slot = sibling.slot;
        let folded_hook = folded.clone();
        let reused_hook = reused_marker.clone();
        let fold_now = move || {
            let leader_record = fixture.record;
            let filed = || {
                fixture
                    .registry
                    .state
                    .lock()
                    .members
                    .values()
                    .any(|member| member.record == leader_record)
            };
            assert!(filed(), "the leader row is still filed before the fold");
            let process = fixture
                .registry
                .state
                .lock()
                .members
                .values()
                .find_map(|member| (member.record == leader_record).then_some(member.process))
                .unwrap();
            let leader_record_key = super::NativeProcessRegistry::<
                super::AddressContext<super::RootGpa>,
                C,
            >::record_key(fixture.zone, leader_record);
            let leader_key = *fixture
                .registry
                .state
                .lock()
                .records
                .get(&leader_record_key)
                .unwrap();
            let in_graph = || {
                fixture
                    .runtime
                    .graph
                    .lock()
                    .owner
                    .task(process)
                    .unwrap()
                    .native()
                    .resources()
                    .members
                    .iter()
                    .any(|member| member.record == leader_record)
            };
            if fold == SiblingFold::AfterCommitRecordsFault {
                // The injected index fault: the record index loses the
                // leader while the member and process indexes still file it.
                assert!(
                    fixture
                        .registry
                        .state
                        .lock()
                        .records
                        .remove(&leader_record_key)
                        .is_some()
                );
                assert!(in_graph(), "the leader is a graph member before the fold");
            }
            // The production sibling entry: it folds every member whose
            // exact host retirement is already published.
            let mut fold_service = fixture.service();
            fixture
                .runtime
                .enter_registered(
                    fixture.registry,
                    BornInZoneSource {
                        zone: fixture.zone,
                        slot: sibling_slot,
                    },
                    sibling_task,
                    fixture.address,
                    &(fixture.make_words)(fixture.address),
                    &mut fold_service,
                )
                .expect("the sibling is still registered");
            if fold == SiblingFold::AfterCommitRecordsFault {
                assert!(
                    filed(),
                    "a fold leaves a row whose indexes disagree filed for its own lane"
                );
                assert!(
                    in_graph(),
                    "a fold retires nothing from the graph before the row is proven exact"
                );
                assert!(fixture.registry.state.lock().folded.is_empty());
            } else {
                assert!(!filed(), "the sibling entry folded the retiring leader");
            }
            if fold == SiblingFold::BeforeUnregisterStaleRecord {
                // The fold's marker stands, but the record index files the
                // leader's record again: the indexes disagree.
                fixture
                    .registry
                    .state
                    .lock()
                    .records
                    .insert(leader_record_key, leader_key);
            }
            if fold == SiblingFold::BeforeUnregisterSlotReuse {
                *reused_hook.lock().unwrap() = Some(fold_ring_retiring_member_on_reused_slot(
                    fixture,
                    process,
                    leader_record,
                    newer.expect("born before the close"),
                    sibling_task,
                    sibling_slot,
                ));
            }
            folded_hook.store(true, Ordering::Release);
        };
        match fold {
            // After the leader published its host retirement and before
            // `retire_thread_identity` takes the graph lock.
            SiblingFold::AfterCommit | SiblingFold::AfterCommitRecordsFault => {
                *fixture.runtime.raw_exit_after_commit_hook.lock() = Some(Box::new(fold_now));
            }
            // After `retire_thread_identity` dropped the graph lock and
            // before its `unregister_member` takes the registry lock.
            SiblingFold::BeforeUnregister
            | SiblingFold::BeforeUnregisterSlotReuse
            | SiblingFold::BeforeUnregisterStaleRecord => {
                *fixture.runtime.retire_before_unregister_hook.lock() = Some(Box::new(fold_now));
            }
            SiblingFold::None => unreachable!(),
        }
    }

    let successor_mm = if in_flight {
        let holder = std::sync::Arc::new(std::sync::Mutex::new(None));
        let holder_hook = holder.clone();
        super::set_before_signal_copy_hook(Box::new(move |address| {
            assert_eq!(address, super::UserVa::new(0x4000));
            *holder_hook.lock().unwrap() = Some(start_exec_drain());
        }));
        let mut leader_service = fixture.service();
        leader_service.waker_slot = fixture.slot;
        leader_service.tid_words.insert((1, 0x4000), 41);
        let mut leader_entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut leader_service,
            )
            .unwrap();
        assert_eq!(
            dispatch_raw_exit(
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.page,
                fixture.control,
                leader_entry.as_mut(),
                isa,
                5,
            ),
            CompletionRoute::Suspended
        );
        assert!(leader_entry.take_run_failure().is_none());
        let mm = holder.lock().unwrap().expect("exec drain started in hook");
        let resume_slot = [fixture.slot, sibling.slot]
            .into_iter()
            .find(|slot| fixture.zone.slot(*slot).queued() != 0)
            .expect("retiring the in-flight entryless leader must wake the parked exec owner");
        assert_eq!(
            fixture
                .zone
                .switch_in(resume_slot, &carrick_sched_core::OwedPasses::new()),
            Some(sibling.record.id)
        );
        if fixture.zone.installed_space(resume_slot) != 1 {
            fixture.zone.install_space(resume_slot, 1).unwrap();
        }
        // SAFETY: `sibling.record` was selected on `resume_slot`.
        let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
            .unwrap()
            .words;
        let mut sibling_service = fixture.service();
        let mut sibling_entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: resume_slot,
                },
                sibling.task,
                fixture.address,
                &saved,
                &mut sibling_service,
            )
            .unwrap();
        assert!(matches!(
            sibling_entry.resume_checkpoint(|_| Ok(None)),
            Ok(NativeResume::NoPending)
        ));
        assert!(sibling_entry.take_run_failure().is_none());
        mm
    } else {
        // Run the leader's raw `exit` at `closing_race_hook` right after
        // `begin_closing(Exec)` closed the gate and published `PendingExit`,
        // BEFORE `interrupt_member_record` marks the leader record cancelled:
        // `begin_entryless_exit` alone must observe the closed gate, skip
        // `clear_child_tid`, and retire through the closing checkpoint.
        let ran_before_cancel = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
        let ran_before_cancel_hook = ran_before_cancel.clone();
        let leader_failure = std::sync::Arc::new(std::sync::Mutex::new(None));
        let leader_failure_hook = leader_failure.clone();
        *fixture.runtime.pool_control_hook.lock() = Some(Box::new(move || {
            *fixture.runtime.closing_race_hook.lock() = Some(Box::new(move || {
                assert!(
                    !fixture.zone.record(fixture.record.id).is_cancelled(),
                    "leader raw exit runs before interrupt_member_record cancels the record"
                );
                let mut leader_service = fixture.service();
                leader_service.waker_slot = fixture.slot;
                leader_service.tid_words.insert((1, 0x4000), 41);
                let mut leader_entry = fixture
                    .runtime
                    .enter_registered(
                        fixture.registry,
                        BornInZoneSource {
                            zone: fixture.zone,
                            slot: fixture.slot,
                        },
                        fixture.task,
                        fixture.address,
                        &(fixture.make_words)(fixture.address),
                        &mut leader_service,
                    )
                    .unwrap();
                assert_eq!(
                    dispatch_raw_exit(
                        BornInZoneSource {
                            zone: fixture.zone,
                            slot: fixture.slot,
                        },
                        fixture.task,
                        fixture.page,
                        fixture.control,
                        leader_entry.as_mut(),
                        isa,
                        5,
                    ),
                    CompletionRoute::Suspended
                );
                *leader_failure_hook.lock().unwrap() = leader_entry.take_run_failure();
                assert_eq!(
                    leader_service.tid_words.get(&(1, 0x4000)).copied(),
                    Some(41),
                    "a closed gate must refuse nonfinal raw exit before clear_child_tid writes"
                );
                ran_before_cancel_hook.store(true, Ordering::Release);
            }));
        }));
        let sibling_source = BornInZoneSource {
            zone: fixture.zone,
            slot: sibling.slot,
        };
        let mut sibling_service = fixture.service();
        {
            let mut entry = fixture
                .runtime
                .enter_registered(
                    fixture.registry,
                    sibling_source,
                    sibling.task,
                    fixture.address,
                    &(fixture.make_words)(fixture.address),
                    &mut sibling_service,
                )
                .unwrap();
            assert!(matches!(
                entry.begin_exec_service(
                    super::test_exec_payload(b"/bin/static"),
                    None,
                    super::NativeServiceCall::new(
                        carrick_guest_arch::NativeOrdinal::new(221),
                        &carrick_el1_abi::Counters::new(),
                    ),
                ),
                Ok(NativeResume::Left(None))
            ));
            assert!(entry.take_handoff_receipt().is_some());
        }
        let mm = super::publish_test_exec_reply_for(
            fixture,
            sibling.task,
            sibling.control,
            sibling.slot,
            71,
            0xa0_0000,
            false,
        );
        assert_eq!(
            fixture
                .zone
                .switch_in(sibling.slot, &carrick_sched_core::OwedPasses::new()),
            Some(sibling.record.id)
        );
        // SAFETY: `sibling.record` was selected on `sibling.slot`.
        let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
            .unwrap()
            .words;
        let mut entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                sibling_source,
                sibling.task,
                fixture.address,
                &saved,
                &mut sibling_service,
            )
            .unwrap();
        let resumed = entry.resume_checkpoint(|_| Ok(None));
        assert!(ran_before_cancel.load(Ordering::Acquire));
        assert_eq!(
            folded.load(Ordering::Acquire),
            fold != SiblingFold::None,
            "the sibling fold ran in its window"
        );
        let leader_failure = leader_failure.lock().unwrap().take();
        if matches!(
            fold,
            SiblingFold::AfterCommitRecordsFault | SiblingFold::BeforeUnregisterStaleRecord
        ) {
            // A true index fault is still classified by the leader's own
            // lane: the run fails closed instead of parking forever.
            assert_eq!(
                leader_failure.map(|failure| failure.reason),
                Some(carrick_core_abi::NativeRunFailureReason::NativeQuarantined),
                "{fold:?}: a records-index fault around a sibling fold must quarantine the run"
            );
            return;
        }
        // Both failure modes of the fold race in one bounded verdict: a
        // spurious index-fault quarantine of the retiring leader, and an exec
        // owner left parked (`Left(None)`) because no ring receipt was minted.
        assert!(
            leader_failure.is_none() && matches!(resumed, Ok(NativeResume::NoPending)),
            "{fold:?}: leader_failure={leader_failure:?} exec_owner_resumed={}",
            match &resumed {
                Ok(NativeResume::NoPending) => "NoPending",
                Ok(NativeResume::Left(None)) => "Left(None): parked, never woken",
                Ok(_) => "other resume",
                Err(_) => "run failure",
            }
        );
        assert!(entry.take_run_failure().is_none());
        // The leader's own lane consumed the fold's marker in either window:
        // none outlives the member to misclassify a reused record's row.
        let state = fixture.registry.state.lock();
        if let Some(reused) = reused_marker.lock().unwrap().take() {
            // The newer member on the reused slot never ran its own lane
            // here: exactly its marker is left, and the leader's is gone.
            assert!(
                state.folded.len() == 1 && state.folded.holds(reused),
                "{fold:?}: the reused slot's marker must be the only one left"
            );
            drop(state);
            // Its lane never comes back in this run: the marker leaves with
            // its process.
            let process = fixture.runtime.graph.lock().root_key;
            fixture
                .registry
                .unregister_process(&fixture.runtime, process);
            assert!(
                fixture.registry.state.lock().folded.is_empty(),
                "{fold:?}: a fold marker outlived its process"
            );
            return;
        } else {
            assert!(
                state.folded.is_empty(),
                "{fold:?}: a fold marker outlived the retired leader"
            );
        }
        drop(state);
        mm
    };

    assert_eq!(
        sibling.task.mm.key.load(Ordering::Acquire),
        successor_mm.raw(),
        "exec owner must fold the retired leader and adopt the successor MM"
    );
}

/// Where a sibling's `for_entry` folds the retiring leader (#4022).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SiblingFold {
    None,
    AfterCommit,
    BeforeUnregister,
    /// As `AfterCommit`, with the leader's record index entry removed
    /// before the fold: a true index fault.
    AfterCommitRecordsFault,
    /// As `BeforeUnregister`, with the leader's record index entry filed
    /// again after the fold: a true index fault beside a fold marker.
    BeforeUnregisterStaleRecord,
    /// As `BeforeUnregister`; then a newer ring-retiring member on the
    /// leader's reused record slot is folded inside the same window.
    BeforeUnregisterSlotReuse,
}

/// #4022 round 3: a third thread born on the lifecycle page before the
/// close begins. It holds no record and no registry row yet.
#[cfg(test)]
fn born_unregistered_member<C: super::ProcessContext + 'static>(
    fixture: &super::NativeSignalFixture<C>,
) -> (
    super::ExecutionBinding,
    &'static carrick_el1_abi::ThreadControlSlot,
) {
    use carrick_el1_abi::Lifecycle;

    let binding = super::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(43),
        generation: carrick_core_abi::SnapshotGeneration::UNISSUED,
        mm: carrick_core_abi::EntryMmKey::from_raw(1),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(103),
    };
    let control = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
    control
        .reset_for_host_birth(carrick_el1_abi::BlockedMask(0))
        .unwrap();
    assert!(control.publish_visible_tid(43));
    control.publish_host_birth_identity(
        carrick_core::terminal::ThreadBirthIdentity::from_parts(
            binding.task,
            carrick_core_abi::BirthSerial::of_task(super::TaskSerial::from_raw_u64(13).unwrap()),
            binding.thread_generation,
        )
        .unwrap(),
    );
    let born = fixture.page.reserve_host_birth().unwrap();
    Lifecycle::thread_born(fixture.page).unwrap();
    assert!(
        fixture
            .page
            .publish_host_birth(born, control.host_birth_identity().unwrap())
    );
    (binding, control)
}

/// #4022 round 3: admit that third member on the retiring leader's freed
/// record slot (a newer incarnation from the real zone allocator), commit
/// its exit in ring through the losing-member sequence, publish its exact
/// host retirement, and let the sibling's production entry fold it. Returns
/// the fold marker that newer member is owed.
#[cfg(test)]
fn fold_ring_retiring_member_on_reused_slot<C>(
    fixture: &'static super::NativeSignalFixture<C>,
    process: super::TaskKey,
    leader_record: carrick_sched_core::RecordRef,
    (binding, control): (
        super::ExecutionBinding,
        &'static carrick_el1_abi::ThreadControlSlot,
    ),
    sibling_task: &'static carrick_el1_abi::CurrentTask,
    sibling_slot: carrick_sched_core::SlotId,
) -> super::fold_marker::RingFoldMarker
where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
{
    type Registry<C> =
        super::NativeProcessRegistry<'static, super::AddressContext<super::RootGpa>, C>;
    let birth = control.host_birth_identity().unwrap();

    // The leader's `retire_zone_current` freed its record before its lane
    // reached the registry: the allocator hands the slot out again.
    let record = fixture
        .zone
        .alloc_record(carrick_sched_core::ThreadIdentity {
            tid: 43,
            serial: 103,
            mm: 1,
            file_table: 5,
            generation: 0,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0b11,
            lifecycle_page: fixture.page as *const _ as u64,
            control_slot: control as *const _ as u64,
        })
        .unwrap();
    let record = fixture.zone.record_ref(record);
    assert_eq!(record.id, leader_record.id, "the freed slot is reused");
    assert!(
        record.incarnation > leader_record.incarnation,
        "a reused slot carries a newer incarnation"
    );
    control.bind_zone_record(record);

    let key = super::NativeExecutionKey::new(fixture.zone, binding, fixture.address).unwrap();
    let record_key = Registry::<C>::record_key(fixture.zone, record);
    let carrier = core::ptr::from_ref(fixture.zone).addr();
    {
        let mut state = fixture.registry.state.lock();
        state.members.insert(
            key,
            super::NativeOwnerMember {
                runtime: fixture.runtime.clone(),
                process,
                address: fixture.address,
                record,
                control: super::Arc::new(
                    carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap(),
                ),
                retirement: super::Arc::new(super::RingMemberRetirement::registered(control)),
            },
        );
        state.records.insert(record_key, key);
        state
            .by_process
            .get_mut(&(carrier, process))
            .unwrap()
            .1
            .push(key);
    }

    // The member commits its exit in ring and publishes its exact host
    // retirement, as `join_close_as_losing_member` does.
    let identity = carrick_core::terminal::ThreadTerminalIdentity::from_exit(
        binding,
        None,
        carrick_sched_core::process::TerminationStatus::exited(0),
    )
    .unwrap();
    let custody = carrick_core::terminal::TerminalCustody::<
        carrick_core::terminal::Thread,
        carrick_core::terminal::Live,
    >::admitted(identity)
    .begin();
    let Ok((custody, mut membership)) = custody.reserve_member(fixture.page, control) else {
        panic!("the newer member reserves its exit membership");
    };
    custody
        .commit_zone_membership(control, &mut membership)
        .unwrap();
    membership.publish();
    fixture
        .page
        .publish_exact_host_retirement(control, birth.retirement());

    let mut fold_service = fixture.service();
    fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: sibling_slot,
            },
            sibling_task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut fold_service,
        )
        .expect("the sibling is still registered");
    assert!(
        !fixture.registry.state.lock().members.contains_key(&key),
        "the sibling entry folded the newer member on the reused slot"
    );
    super::fold_marker::RingFoldMarker::of(process, record_key)
}

/// #4022 window 1: the sibling folds after the leader published its host
/// retirement and before `retire_thread_identity` takes the graph lock.
#[cfg(test)]
#[test]
fn ring_leader_raw_exit_folded_after_commit_settles_exec_drain_x86() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
        SiblingFold::AfterCommit,
    );
}

#[cfg(test)]
#[test]
fn ring_leader_raw_exit_folded_after_commit_settles_exec_drain_aarch64() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
        SiblingFold::AfterCommit,
    );
}

/// #4022 window 2: the sibling folds after `retire_thread_identity` dropped
/// the graph lock and before its `unregister_member` takes the registry lock.
#[cfg(test)]
#[test]
fn ring_leader_raw_exit_folded_before_unregister_settles_exec_drain_x86() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
        SiblingFold::BeforeUnregister,
    );
}

#[cfg(test)]
#[test]
fn ring_leader_raw_exit_folded_before_unregister_settles_exec_drain_aarch64() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
        SiblingFold::BeforeUnregister,
    );
}

#[cfg(test)]
#[test]
fn ring_leader_raw_exit_settles_sibling_exec_drain_x86() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
        SiblingFold::None,
    );
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        true,
        SiblingFold::None,
    );
}

#[cfg(test)]
#[test]
fn ring_leader_raw_exit_settles_sibling_exec_drain_aarch64() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
        SiblingFold::None,
    );
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        true,
        SiblingFold::None,
    );
}

/// #4022 round 3: a record slot reused by a newer retiring member inside the
/// leader's window must not take the leader's fold marker.
#[cfg(test)]
#[test]
fn ring_leader_raw_exit_folded_then_slot_reused_settles_exec_drain_x86() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
        SiblingFold::BeforeUnregisterSlotReuse,
    );
}

#[cfg(test)]
#[test]
fn ring_leader_raw_exit_folded_then_slot_reused_settles_exec_drain_aarch64() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
        SiblingFold::BeforeUnregisterSlotReuse,
    );
}

/// #4022 round 3: a true records-index fault met by a sibling's fold still
/// quarantines on the leader's own lane; the fold retires nothing first.
#[cfg(test)]
#[test]
fn ring_leader_raw_exit_fold_over_records_fault_quarantines_x86() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
        SiblingFold::AfterCommitRecordsFault,
    );
}

#[cfg(test)]
#[test]
fn ring_leader_raw_exit_fold_over_records_fault_quarantines_aarch64() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
        SiblingFold::AfterCommitRecordsFault,
    );
}

/// #4022 round 3: a fold marker beside a record index that still files the
/// leader is an index fault, not a settled fold.
#[cfg(test)]
#[test]
fn ring_leader_raw_exit_folded_with_stale_record_index_quarantines_x86() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
        SiblingFold::BeforeUnregisterStaleRecord,
    );
}

#[cfg(test)]
#[test]
fn ring_leader_raw_exit_folded_with_stale_record_index_quarantines_aarch64() {
    ring_leader_raw_exit_settles_sibling_exec_drain::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
        SiblingFold::BeforeUnregisterStaleRecord,
    );
}

/// #4022 round 3: a member the host retired has no lane of its own coming
/// back, so the fold that removes its row leaves no marker behind.
#[cfg(test)]
fn host_retired_member_fold_leaves_no_marker<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let sibling = super::add_ring_born_exec_sibling(fixture);
    let filed = || {
        fixture
            .registry
            .state
            .lock()
            .members
            .values()
            .any(|member| member.record == sibling.record)
    };
    assert!(filed());
    let birth = super::member_host_identity(fixture.page, sibling.control).unwrap();
    fixture
        .page
        .publish_exact_host_retirement(sibling.control, birth.retirement());
    let mut fold_service = fixture.service();
    fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut fold_service,
        )
        .expect("the leader is registered");
    assert!(
        !filed(),
        "the leader's entry folded the host-retired member"
    );
    assert!(
        fixture.registry.state.lock().folded.is_empty(),
        "a host-retired member's fold must leave no marker"
    );
}

#[cfg(test)]
#[test]
fn host_retired_member_fold_leaves_no_marker_x86() {
    host_retired_member_fold_leaves_no_marker::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[cfg(test)]
#[test]
fn host_retired_member_fold_leaves_no_marker_aarch64() {
    host_retired_member_fold_leaves_no_marker::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_syscall_words);
}

/// #4170 P0-1 EL1 witness (both ISAs): when a non-root process exits while a
/// contending `SpaceEditor` holds its retiring MM, `exit_with_status` closes
/// the space gate, parks the exit owner on `SpaceWaitCause::Editor` in
/// `zone.object_wait` (releasing its execution slot; never host polling), stays
/// unselectable while the editor is held, and once the editor drops, wakes,
/// validates its `OperationToken`, reruns `exit_with_status`, and calls
/// `retire_mm` cleanly.
#[cfg(test)]
fn exit_quiesces_held_space_editor_via_object_wait<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let mm_raw = fixture.address.mm.raw().get();
    let root_raw = fixture.address.root.address().raw();
    // Mark this process non-root so exit owns MM retirement.
    let elsewhere = carrick_sched_core::process::TaskKey {
        id: carrick_sched_core::process::TaskId::from_registry_allocation(
            core::num::NonZeroI32::new(999).unwrap(),
        ),
        serial: carrick_sched_core::process::TaskSerial::from_raw_u64(999).unwrap(),
    };
    fixture.runtime.graph.lock().root_key = elsewhere;
    // Publish the child space entry and admit notifications for SpaceWaitCause::Editor.
    let space_index = fixture.zone.spaces.find(mm_raw).unwrap_or_else(|| {
        let idx = fixture
            .zone
            .spaces
            .publish_closed(mm_raw, root_raw, root_raw)
            .expect("publish child space");
        fixture.zone.spaces.open(idx);
        idx
    });
    let space_entry = fixture
        .zone
        .space_entry(core::num::NonZeroU64::new(mm_raw).unwrap())
        .expect("space entry present");
    let _ = space_entry.admit_notifications(
        core::num::NonZeroU64::MIN,
        &carrick_sched_core::BoundedSpin(0),
        &|effects| {
            let _ = effects.defer_handbacks();
        },
    );
    // Hold a real contending SpaceEditor whose drop delivers wakes to the zone.
    let deliver =
        |zone: &carrick_sched_core::ZoneTables<C>,
         _: carrick_sched_core::Waker,
         effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>| {
            crate::sched::object_wait::deliver_completion(zone, fixture.slot, effects);
        };
    let access = carrick_sched_core::spaces::notification::SpaceAccess::notified(
        carrick_sched_core::spaces::notification::SpaceReleaseVenue {
            zone: fixture.zone,
            waker: carrick_sched_core::Waker::El1 { slot: fixture.slot },
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
                &deliver,
            ),
        },
    );
    let held_editor = access
        .try_begin_edit(
            space_index,
            mm_raw,
            carrick_sched_core::EditorHolder::from_slot(carrick_guest_arch::SlotId::new(1)),
        )
        .expect("acquire contending SpaceEditor");

    let _ = super::take_vfork_venue();
    let saved = make_words(fixture.address);
    let mut service = fixture.service();
    {
        let mut owner = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &saved,
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            owner.exit_group(0),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(owner.take_run_failure().is_none());
        assert!(
            owner.take_handoff_receipt().is_some(),
            "parking on SpaceWaitCause::Editor must release execution capacity with a handoff receipt"
        );
    }
    assert!(
        fixture.zone.slot(fixture.slot).current().is_none(),
        "exiting owner must release its CPU slot while parked on SpaceWaitCause::Editor"
    );
    assert!(
        fixture.zone.spaces.is_open(mm_raw),
        "quiesce_exit_mm_editor parks with the gate open: its owner installs the MM again (#4226)"
    );
    assert!(
        super::take_vfork_venue().retires.is_empty(),
        "retire_mm must not run while SpaceEditor is still held"
    );
    assert!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .is_none(),
        "parked exit owner must stay unselectable while SpaceEditor is held"
    );

    // Dropping SpaceEditor publishes SpaceWaitCause::Editor and wakes the exit owner.
    drop(held_editor);
    let woken = fixture
        .zone
        .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
        .expect("SpaceEditor::drop must wake the parked exit owner");
    assert_eq!(woken, fixture.record.id);
    // SAFETY: `switch_in` handed this selected record exclusively to this lane.
    let resumed_words = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    {
        let mut owner = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &resumed_words,
                &mut service,
            )
            .unwrap();
        let outcome = owner
            .resume_pending_lifecycle()
            .expect("woken exit owner must resume pending exit");
        assert!(matches!(outcome, LifecycleOutcome::Transferred { .. }));
        assert!(owner.take_run_failure().is_none());
    }
    assert_eq!(
        super::take_vfork_venue().retires,
        [mm_raw],
        "woken exit owner must retire its MM cleanly once SpaceEditor dropped"
    );
}

#[cfg(test)]
#[test]
fn exit_quiesces_held_space_editor_via_object_wait_x86() {
    exit_quiesces_held_space_editor_via_object_wait::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[cfg(test)]
#[test]
fn exit_quiesces_held_space_editor_via_object_wait_aarch64() {
    exit_quiesces_held_space_editor_via_object_wait::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_syscall_words);
}

/// #4226 witness (both ISAs): an exit owner parked on its MM's
/// `SpaceWaitCause::Editor` releases its CPU, and that CPU then leaves the
/// MM's address space (an idle CPU vacates to the maintenance root, or one
/// switching to another process installs that process's space). When the
/// editor drops, the woken owner must be able to run again: its own exit
/// still has to reinstall that MM to retire it. A space closed by the park
/// is never installed again ([`carrick_sched_core::VacatedSpace::Retiring`]),
/// so the woken owner sat at the head of its slot's run queue needing an
/// executor that cannot run a native record: the slot spun in its idle loop
/// forever (the KVM owed-return-table stalls of #4197 and #4226). The
/// #4170 witness above kept the fixture's slot installed on the MM across
/// the park, which hid this.
#[cfg(test)]
fn exit_editor_wait_owner_reinstalls_its_space_after_its_cpu_left_it<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let mm_raw = fixture.address.mm.raw().get();
    let root_raw = fixture.address.root.address().raw();
    // Non-root: this exit owns its MM's retirement.
    let elsewhere = carrick_sched_core::process::TaskKey {
        id: carrick_sched_core::process::TaskId::from_registry_allocation(
            core::num::NonZeroI32::new(999).unwrap(),
        ),
        serial: carrick_sched_core::process::TaskSerial::from_raw_u64(999).unwrap(),
    };
    fixture.runtime.graph.lock().root_key = elsewhere;
    let space_index = fixture.zone.spaces.find(mm_raw).unwrap_or_else(|| {
        let idx = fixture
            .zone
            .spaces
            .publish_closed(mm_raw, root_raw, root_raw)
            .expect("publish child space");
        fixture.zone.spaces.open(idx);
        idx
    });
    let space_entry = fixture
        .zone
        .space_entry(core::num::NonZeroU64::new(mm_raw).unwrap())
        .expect("space entry present");
    let _ = space_entry.admit_notifications(
        core::num::NonZeroU64::MIN,
        &carrick_sched_core::BoundedSpin(0),
        &|effects| {
            let _ = effects.defer_handbacks();
        },
    );
    let deliver =
        |zone: &carrick_sched_core::ZoneTables<C>,
         _: carrick_sched_core::Waker,
         effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>| {
            crate::sched::object_wait::deliver_completion(zone, fixture.slot, effects);
        };
    let access = carrick_sched_core::spaces::notification::SpaceAccess::notified(
        carrick_sched_core::spaces::notification::SpaceReleaseVenue {
            zone: fixture.zone,
            waker: carrick_sched_core::Waker::El1 { slot: fixture.slot },
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
                &deliver,
            ),
        },
    );
    // Another CPU's editor holds the exiting process's MM.
    let held_editor = access
        .try_begin_edit(
            space_index,
            mm_raw,
            carrick_sched_core::EditorHolder::from_slot(carrick_guest_arch::SlotId::new(1)),
        )
        .expect("acquire contending SpaceEditor");

    let _ = super::take_vfork_venue();
    let saved = make_words(fixture.address);
    let mut service = fixture.service();
    {
        let mut owner = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &saved,
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            owner.exit_group(0),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(owner.take_run_failure().is_none());
        assert!(
            owner.take_handoff_receipt().is_some(),
            "the exit owner parks on its MM's editor and releases its CPU"
        );
    }
    assert!(fixture.zone.slot(fixture.slot).current().is_none());
    // The released CPU leaves the MM, as every CPU that idles or switches
    // to another process does. The space must stay installable: its owner
    // has not retired it.
    assert_eq!(
        fixture.zone.release_space(fixture.slot),
        carrick_sched_core::VacatedSpace::Open,
        "the editor wait retired its owner's MM before the owner ran again"
    );
    assert_eq!(fixture.zone.installed_space(fixture.slot), 0);

    drop(held_editor);
    assert!(
        !fixture.zone.head_needs_host(fixture.slot),
        "the woken exit owner needs an executor that cannot run it"
    );
    let woken = fixture
        .zone
        .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
        .expect("the CPU that left the MM must run the woken exit owner");
    assert_eq!(woken, fixture.record.id);
    assert!(
        fixture.zone.install_space(fixture.slot, mm_raw).is_some(),
        "the woken exit owner must reinstall its own MM"
    );
    // SAFETY: `switch_in` handed this selected record exclusively to this lane.
    let resumed_words = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    {
        let mut owner = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &resumed_words,
                &mut service,
            )
            .unwrap();
        let outcome = owner
            .resume_pending_lifecycle()
            .expect("woken exit owner must resume pending exit");
        assert!(matches!(outcome, LifecycleOutcome::Transferred { .. }));
        assert!(owner.take_run_failure().is_none());
    }
    assert_eq!(
        super::take_vfork_venue().retires,
        [mm_raw],
        "the woken exit owner retires its MM"
    );
}

#[cfg(test)]
#[test]
fn exit_editor_wait_owner_reinstalls_its_space_after_its_cpu_left_it_x86() {
    exit_editor_wait_owner_reinstalls_its_space_after_its_cpu_left_it::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[cfg(test)]
#[test]
fn exit_editor_wait_owner_reinstalls_its_space_after_its_cpu_left_it_aarch64() {
    exit_editor_wait_owner_reinstalls_its_space_after_its_cpu_left_it::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_syscall_words);
}

/// #4170 P0-1 negative witness (both ISAs): if the `OperationToken` on a woken
/// `editor_wait` exit record is stripped or has a mismatched generation,
/// `resume_pending_lifecycle` refuses it as `Stale` and never retires the MM.
#[cfg(test)]
fn exit_resume_refuses_mismatched_editor_wait_token<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    foreign: bool,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let mm_raw = fixture.address.mm.raw().get();
    let root_raw = fixture.address.root.address().raw();
    let elsewhere = carrick_sched_core::process::TaskKey {
        id: carrick_sched_core::process::TaskId::from_registry_allocation(
            core::num::NonZeroI32::new(999).unwrap(),
        ),
        serial: carrick_sched_core::process::TaskSerial::from_raw_u64(999).unwrap(),
    };
    fixture.runtime.graph.lock().root_key = elsewhere;
    let space_index = fixture.zone.spaces.find(mm_raw).unwrap_or_else(|| {
        let idx = fixture
            .zone
            .spaces
            .publish_closed(mm_raw, root_raw, root_raw)
            .expect("publish child space");
        fixture.zone.spaces.open(idx);
        idx
    });
    let space_entry = fixture
        .zone
        .space_entry(core::num::NonZeroU64::new(mm_raw).unwrap())
        .expect("space entry present");
    let _ = space_entry.admit_notifications(
        core::num::NonZeroU64::MIN,
        &carrick_sched_core::BoundedSpin(0),
        &|effects| {
            let _ = effects.defer_handbacks();
        },
    );
    let deliver =
        |zone: &carrick_sched_core::ZoneTables<C>,
         _: carrick_sched_core::Waker,
         effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>| {
            crate::sched::object_wait::deliver_completion(zone, fixture.slot, effects);
        };
    let held_editor = carrick_sched_core::spaces::notification::SpaceAccess::notified(
        carrick_sched_core::spaces::notification::SpaceReleaseVenue {
            zone: fixture.zone,
            waker: carrick_sched_core::Waker::El1 { slot: fixture.slot },
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
                &deliver,
            ),
        },
    )
    .try_begin_edit(
        space_index,
        mm_raw,
        carrick_sched_core::EditorHolder::from_slot(carrick_guest_arch::SlotId::new(1)),
    )
    .expect("acquire contending SpaceEditor");

    let _ = super::take_vfork_venue();
    let saved = make_words(fixture.address);
    let mut service = fixture.service();
    {
        let mut owner = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &saved,
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            owner.exit_group(0),
            LifecycleOutcome::Transferred { .. }
        ));
    }
    drop(held_editor);
    let woken = fixture
        .zone
        .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
        .expect("SpaceEditor::drop wakes exit owner");
    assert_eq!(woken, fixture.record.id);
    let identity = fixture.zone.record(fixture.record.id).identity();
    let token = carrick_core::wait::take_object_operation(fixture.zone, fixture.slot, identity)
        .unwrap()
        .expect("parked exit retained its editor_wait token");
    if foreign {
        let planted = carrick_sched_core::object_wait::OperationToken::new(
            token.index(),
            token.generation().wrapping_add(1).max(1),
        )
        .unwrap();
        carrick_core::wait::restore_object_operation(fixture.zone, fixture.slot, identity, planted)
            .unwrap();
    }
    // SAFETY: `switch_in` handed this selected record exclusively to this lane.
    let resumed_words = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &resumed_words,
            &mut service,
        )
        .unwrap();
    let _ = owner.resume_pending_lifecycle();
    assert!(
        owner.take_run_failure().is_some(),
        "missing or foreign editor_wait token must fail with Stale"
    );
    assert!(
        super::take_vfork_venue().retires.is_empty(),
        "refused resume must not retire the MM"
    );
}

#[cfg(test)]
#[test]
fn exit_resume_refuses_mismatched_editor_wait_token_x86() {
    for foreign in [false, true] {
        exit_resume_refuses_mismatched_editor_wait_token::<
            super::ParkedContextWords,
            carrick_mmu_core::x86::owner_mmu::X86Mmu,
        >(words, foreign);
    }
}

#[cfg(test)]
#[test]
fn exit_resume_refuses_mismatched_editor_wait_token_aarch64() {
    for foreign in [false, true] {
        exit_resume_refuses_mismatched_editor_wait_token::<
            carrick_sched_core::Aarch64ParkedContext,
            carrick_mmu_core::owner_mmu::Aarch64Mmu,
        >(arm_syscall_words, foreign);
    }
}

/// #4170 P0-1 vfork guard witness (both ISAs): when a non-root process exits
/// while a live vfork borrower still shares its MM, `quiesce_exit_mm_editor`
/// must NOT close the shared space gate and must NOT retire the MM.
#[cfg(test)]
fn exit_with_active_vfork_loan_does_not_close_shared_space<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let mm_raw = fixture.address.mm.raw().get();
    let root_raw = fixture.address.root.address().raw();
    let mm_key = carrick_el1_abi::ReservationMm::new(mm_raw).unwrap();
    let owner_key = fixture.runtime.graph.lock().root_key;
    let elsewhere = carrick_sched_core::process::TaskKey {
        id: carrick_sched_core::process::TaskId::from_registry_allocation(
            core::num::NonZeroI32::new(998).unwrap(),
        ),
        serial: carrick_sched_core::process::TaskSerial::from_raw_u64(998).unwrap(),
    };
    let borrower_key = carrick_sched_core::process::TaskKey {
        id: carrick_sched_core::process::TaskId::from_registry_allocation(
            core::num::NonZeroI32::new(999).unwrap(),
        ),
        serial: carrick_sched_core::process::TaskSerial::from_raw_u64(999).unwrap(),
    };
    {
        let mut graph = fixture.runtime.graph.lock();
        graph.root_key = elsewhere;
        graph
            .vfork_loans
            .lend_on(owner_key, mm_key, borrower_key)
            .expect("lend MM to vfork borrower");
    }
    let space_index = fixture.zone.spaces.find(mm_raw).unwrap_or_else(|| {
        let idx = fixture
            .zone
            .spaces
            .publish_closed(mm_raw, root_raw, root_raw)
            .expect("publish shared space");
        fixture.zone.spaces.open(idx);
        idx
    });
    let _ = super::take_vfork_venue();
    let saved = make_words(fixture.address);
    let mut service = fixture.service();
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    assert!(matches!(
        owner.exit_group(0),
        LifecycleOutcome::Transferred { .. }
    ));
    assert!(owner.take_run_failure().is_none());
    assert!(
        fixture
            .zone
            .spaces
            .closed_grant(space_index, mm_raw)
            .is_none(),
        "exiting a vfork lender while a borrower holds the MM must not close the shared space gate"
    );
    assert!(
        super::take_vfork_venue().retires.is_empty(),
        "exiting a vfork lender while a borrower holds the MM must orphan, never retire, the MM"
    );
}

#[cfg(test)]
#[test]
fn exit_with_active_vfork_loan_does_not_close_shared_space_x86() {
    exit_with_active_vfork_loan_does_not_close_shared_space::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[cfg(test)]
#[test]
fn exit_with_active_vfork_loan_does_not_close_shared_space_aarch64() {
    exit_with_active_vfork_loan_does_not_close_shared_space::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_syscall_words);
}

/// P0-1 missing-notification witness: when a child MM has a held `SpaceEditor`
/// but `live_notifications()` fails (no notification source admitted),
/// `quiesce_exit_mm_editor` must fail closed with `NativeFailure::Quarantined`
/// rather than yielding an un-enrolled checkpoint or entering `retire_mm`.
#[cfg(test)]
fn exit_quiesce_fails_closed_when_notifications_missing_with_held_editor<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let mm_raw = fixture.address.mm.raw().get();
    let root_raw = fixture.address.root.address().raw();
    let elsewhere = carrick_sched_core::process::TaskKey {
        id: carrick_sched_core::process::TaskId::from_registry_allocation(
            core::num::NonZeroI32::new(999).unwrap(),
        ),
        serial: carrick_sched_core::process::TaskSerial::from_raw_u64(999).unwrap(),
    };
    fixture.runtime.graph.lock().root_key = elsewhere;
    // Publish space WITHOUT calling `admit_notifications`, so `live_notifications()` returns Err.
    let space_index = fixture.zone.spaces.find(mm_raw).unwrap_or_else(|| {
        let idx = fixture
            .zone
            .spaces
            .publish_closed(mm_raw, root_raw, root_raw)
            .expect("publish child space");
        fixture.zone.spaces.open(idx);
        idx
    });
    assert!(
        fixture
            .zone
            .space_entry(core::num::NonZeroU64::new(mm_raw).unwrap())
            .unwrap()
            .live_notifications()
            .is_err(),
        "test fixture must have no live notification source admitted"
    );
    let held_editor = fixture
        .zone
        .spaces
        .try_begin_edit_with_venue::<C>(
            space_index,
            mm_raw,
            carrick_sched_core::EditorHolder::from_slot(carrick_guest_arch::SlotId::new(1)),
            None,
        )
        .expect("acquire un-notified contending SpaceEditor");

    let _ = super::take_vfork_venue();
    let saved = make_words(fixture.address);
    let mut service = fixture.service();
    {
        let mut owner = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                fixture.task,
                fixture.address,
                &saved,
                &mut service,
            )
            .unwrap();
        let _outcome = owner.exit_group(0);
        assert_eq!(
            owner.take_run_failure().map(|cause| cause.reason),
            Some(carrick_core_abi::NativeRunFailureReason::NativeQuarantined),
            "missing notification source with held editor must fail closed as NativeQuarantined (never yield un-enrolled)"
        );
    }
    assert!(
        super::take_vfork_venue().retires.is_empty(),
        "retire_mm must not run when quiesce failed closed"
    );
    drop(held_editor);
}

#[cfg(test)]
#[test]
fn exit_quiesce_fails_closed_when_notifications_missing_with_held_editor_x86() {
    exit_quiesce_fails_closed_when_notifications_missing_with_held_editor::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[cfg(test)]
#[test]
fn exit_quiesce_fails_closed_when_notifications_missing_with_held_editor_aarch64() {
    exit_quiesce_fails_closed_when_notifications_missing_with_held_editor::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_syscall_words);
}

#[cfg(test)]
fn spawn_born_sibling_at<C: super::ProcessContext + 'static>(
    fixture: &super::NativeSignalFixture<C>,
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    slot_num: u8,
    pool_index: usize,
    tid: u32,
    serial: u64,
) -> (
    &'static carrick_el1_abi::CurrentTask,
    &'static carrick_el1_abi::ThreadControlSlot,
    carrick_sched_core::SlotId,
    carrick_sched_core::RecordRef,
) {
    use carrick_el1_abi::{BornRecord, EntryIdentity, Lifecycle, ThreadIdentity};
    use core::sync::atomic::Ordering;

    let slot = carrick_sched_core::SlotId::new(slot_num);
    let affinity = 1_u64 << slot_num;
    let zone = fixture.zone;
    zone.drive(slot, 2, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(
        slot,
        1,
        Some(u32::from(slot_num)),
        affinity,
        &carrick_sched_core::OwedPasses::new(),
    );
    zone.enter_guest(slot);
    zone.install_space(slot, 1).unwrap();

    let control = Box::leak(Box::new(carrick_el1_abi::ThreadControlSlot::new()));
    let birth =
        carrick_core_abi::BirthSerial::of_task(super::TaskSerial::from_raw_u64(serial).unwrap());
    let entry = fixture
        .page
        .stock(
            pool_index,
            EntryIdentity {
                tid,
                visible_tid: tid,
                thread_serial: serial,
                birth,
                uid_credit: 0,
            },
        )
        .unwrap();
    fixture
        .page
        .bind_control_address(entry, control as *const _ as u64)
        .unwrap();
    control
        .reset_for_birth(carrick_el1_abi::BlockedMask(0), 0, entry)
        .unwrap();
    assert!(control.publish_visible_tid(tid));
    control.publish_host_birth_identity(
        carrick_core::terminal::ThreadBirthIdentity::from_parts(
            carrick_core_abi::EntryTaskKey::from_raw(u64::from(tid)),
            birth,
            carrick_core_abi::EntryThreadGeneration::from_raw(serial),
        )
        .unwrap(),
    );
    let claim = fixture.page.claim(entry).unwrap();
    fixture
        .page
        .record_born(
            claim,
            BornRecord {
                caller_task: 41,
                caller_serial: 101,
                clone_flags: 0x0001_0000,
                clear_child_tid: 0,
                blocked: carrick_el1_abi::BlockedMask(0),
            },
        )
        .unwrap();
    fixture.page.thread_born().unwrap();
    fixture.page.publish(entry).unwrap();

    let task = Box::leak(Box::new(carrick_el1_abi::CurrentTask::new()));
    task.set(
        carrick_el1_abi::El1TaskId::from_linux_tid(tid as i32),
        carrick_core_abi::SnapshotGeneration::from_raw(serial),
        5,
    );
    task.mm.key.store(1, Ordering::Release);
    task.mm.thread_generation.store(serial, Ordering::Release);
    task.publish_visible_pid(41);
    task.publish_root_generation(fixture.address.generation);
    task.publish_lifecycle(fixture.page as *const _ as u64, control as *const _ as u64);
    zone.namespace()
        .with_view(&carrick_sched_core::ShortLockSpin, |ns| {
            ns.reserve_exact(tid as i32, super::ClaimKind::Thread)
                .unwrap();
        });

    let record_id = zone
        .alloc_record(ThreadIdentity {
            tid: u64::from(tid),
            serial,
            mm: 1,
            file_table: 5,
            generation: serial,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity,
            lifecycle_page: fixture.page as *const _ as u64,
            control_slot: control as *const _ as u64,
        })
        .unwrap();
    assert!(zone.mark_native_owned(record_id));
    // SAFETY: newly allocated unpublished fixture record.
    unsafe {
        *zone.record(record_id).ctx_mut() = make_words(fixture.address);
    }
    assert!(
        zone.requeue_preempted(slot, record_id, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        record_id
    );
    let record = zone.record_ref(record_id);
    control.bind_zone_record(record);
    fixture
        .registry
        .register_thread(
            BornInZoneSource { zone, slot },
            task,
            fixture.address,
            fixture.page,
            control,
        )
        .unwrap();
    assert!(zone.mark_native_owned(record_id));
    (task, control, slot, record)
}

#[cfg(test)]
fn park_member_in_futex<C: super::ProcessContext + 'static>(
    fixture: &super::NativeSignalFixture<C>,
    task: &'static carrick_el1_abi::CurrentTask,
    slot: carrick_sched_core::SlotId,
    record: carrick_sched_core::RecordRef,
    word: &core::sync::atomic::AtomicU32,
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) -> u32 {
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot,
    };
    let binding = crate::common_entry::execution_binding(task);
    let start = carrick_core::entry::prepare_handoff(binding, source, record.id).unwrap();
    let address = word.as_ptr() as u64;
    let guard = fixture
        .zone
        .lock(
            super::ZoneTables::<C>::bucket_of_with_context(1, address),
            &carrick_sched_core::BoundedSpin(1000),
        )
        .unwrap();
    let seq = fixture.zone.next_seq(record.id);
    // SAFETY: the record is owned on `slot` until the guarded park CAS below.
    unsafe {
        *fixture.zone.record(record.id).ctx_mut() = make_words(fixture.address);
    }
    fixture
        .zone
        .enqueue(&guard, record.id, seq, 1, address, u32::MAX, 0)
        .unwrap();
    let _receipt = carrick_core::entry::publish_handoff_park(
        start,
        &guard,
        carrick_core_abi::EntryRecordGeneration(seq),
        &carrick_sched_core::OwedPasses::new(),
    )
    .unwrap();
    drop(guard);
    fixture.zone.clear_current(slot);
    assert_eq!(fixture.zone.record(record.id).entry_count(), 1);
    assert_eq!(
        fixture.zone.record(record.id).claim(),
        carrick_sched_core::Claim::Parked { seq }
    );
    seq
}

/// #3981 / PR #4273 review P0: when `serve_process_alarms` (`ITIMER_REAL`)
/// enqueues a process-directed `SIGALRM` and interrupts only its chosen target
/// (the exiting member), the leaver's raw exit must re-offer remaining
/// process-directed pending signals to eligible live siblings so a sibling
/// sleeping interruptibly in `futex_wait` wakes with `-EINTR` instead of
/// hanging. A sibling blocking `SIGALRM` must stay parked.
#[cfg(test)]
fn ring_raw_exit_reoffers_chosen_targets_process_sigalrm<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
    block_on_sleeper: bool,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_el1_abi::BlockedMask;
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, Signal};

    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (leaver_task, leaver_control, leaver_slot, leaver_record) =
        spawn_born_sibling_at(fixture, make_words, 1, 0, 42, 102);
    let (sleeper_task, sleeper_control, sleeper_slot, sleeper_record) =
        spawn_born_sibling_at(fixture, make_words, 2, 1, 43, 103);
    // Leader blocks SIGALRM so `serve_process_alarms` chooses `leaver` (first unblocked member).
    fixture
        .control
        .init_blocked(BlockedMask(Signal::ALRM.bit()));
    leaver_control.init_blocked(BlockedMask(0));
    sleeper_control.init_blocked(BlockedMask(if block_on_sleeper {
        Signal::ALRM.bit()
    } else {
        0
    }));
    let _ = leaver_record;

    // Install a SIGALRM handler and arm an already-due one-shot ITIMER_REAL.
    let signals = {
        let mut graph = fixture.runtime.graph.lock();
        let root_key = graph.root_key;
        let row = graph.owner.task_mut(root_key).unwrap();
        let resources = row.native_mut().resources_mut();
        resources
            .signals
            .install_action(
                root_key,
                Signal::ALRM,
                Action {
                    disposition: Disposition::Handler(HandlerAddress(0x74_0000)),
                    ..Default::default()
                },
            )
            .unwrap();
        resources.real_timer = Some(super::RealTimer {
            due: 500,
            interval_ticks: 0,
            interval_ns: 0,
        });
        resources.signals.clone()
    };
    fixture.zone.publish_process_alarm(500);
    let _ = fixture.zone.expire_timer(
        fixture.slot,
        500,
        0,
        &|_| {},
        &carrick_sched_core::OwedPasses::new(),
        &mut carrick_sched_core::WakeEffects::default(),
    );

    let futex_word = core::sync::atomic::AtomicU32::new(0);
    let seq = park_member_in_futex(
        fixture,
        sleeper_task,
        sleeper_slot,
        sleeper_record,
        &futex_word,
        make_words,
    );

    let mut alarm_service = fixture.service();
    assert_eq!(
        fixture
            .registry
            .serve_process_alarms(fixture.zone, fixture.slot, &mut alarm_service)
            .unwrap(),
        1,
        "ITIMER_REAL must fire and choose the unblocked leaver"
    );
    assert!(
        signals.pending_set(sleeper_record).contains(Signal::ALRM),
        "SIGALRM must be queued process-wide"
    );
    assert_eq!(
        fixture.zone.record(sleeper_record.id).claim(),
        carrick_sched_core::Claim::Parked { seq },
        "serve_process_alarms interrupts only its chosen target (the leaver), leaving sleeper parked"
    );

    let mut leaver_service = fixture.service();
    let mut leaver_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: leaver_slot,
            },
            leaver_task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut leaver_service,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            BornInZoneSource {
                zone: fixture.zone,
                slot: leaver_slot,
            },
            leaver_task,
            fixture.page,
            leaver_control,
            leaver_entry.as_mut(),
            isa,
            0,
        ),
        CompletionRoute::Suspended
    );
    assert!(leaver_entry.take_run_failure().is_none());
    drop(leaver_entry);

    assert!(
        signals.pending_set(sleeper_record).contains(Signal::ALRM),
        "process-directed SIGALRM must stay pending for the surviving sibling"
    );
    if block_on_sleeper {
        assert_eq!(
            fixture.zone.record(sleeper_record.id).claim(),
            carrick_sched_core::Claim::Parked { seq },
            "a sibling blocking SIGALRM must not be spuriously woken"
        );
    } else {
        assert_ne!(
            fixture.zone.record(sleeper_record.id).claim(),
            carrick_sched_core::Claim::Parked { seq },
            "leaver's ring raw exit must re-offer remaining process-directed SIGALRM to the unblocked sleeping sibling"
        );
        let rec = fixture.zone.record(sleeper_record.id);
        assert_eq!(
            fixture.zone.counters.host_claims[carrick_sched_core::Handback::Signal as usize]
                .load(core::sync::atomic::Ordering::Relaxed),
            1,
            "re-offer must record a Signal claim on the interrupted futex waiter"
        );
        let selected = fixture
            .zone
            .switch_in_full(sleeper_slot, &carrick_sched_core::OwedPasses::new())
            .unwrap_or_else(|| {
                panic!(
                    "interrupted futex waiter must become runnable: claim={:?} home={:?} needs_host={} current={:?}",
                    rec.claim(),
                    rec.home(),
                    rec.needs_host(),
                    fixture.zone.slot(sleeper_slot).current(),
                )
            });
        assert_eq!(selected.record(), sleeper_record.id);
        assert_eq!(
            fixture.zone.commit_switch_in(sleeper_slot, selected),
            Some(carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64),
            "interrupted futex waiter must receive -EINTR"
        );
    }
}

/// #3981 / PR #4273 review P0 (sibling-fold path): when a host-retired member
/// was the producer's chosen target for a process-directed `SIGALRM`, folding
/// its host receipt in `enter_registered` must re-offer the remaining
/// process-directed signal to an unblocked sibling sleeping in `futex_wait`.
#[cfg(test)]
fn folded_host_exit_reoffers_chosen_targets_process_sigalrm<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_el1_abi::BlockedMask;
    use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, Signal};

    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (leaver_task, leaver_control, leaver_slot, leaver_record) =
        spawn_born_sibling_at(fixture, make_words, 1, 0, 42, 102);
    let (sleeper_task, sleeper_control, sleeper_slot, sleeper_record) =
        spawn_born_sibling_at(fixture, make_words, 2, 1, 43, 103);
    // Folder blocks SIGALRM so serve_process_alarms picks `leaver` (first unblocked member).
    fixture
        .control
        .init_blocked(BlockedMask(Signal::ALRM.bit()));
    leaver_control.init_blocked(BlockedMask(0));
    sleeper_control.init_blocked(BlockedMask(0));

    let signals = {
        let mut graph = fixture.runtime.graph.lock();
        let root_key = graph.root_key;
        let row = graph.owner.task_mut(root_key).unwrap();
        let resources = row.native_mut().resources_mut();
        resources
            .signals
            .install_action(
                root_key,
                Signal::ALRM,
                Action {
                    disposition: Disposition::Handler(HandlerAddress(0x74_0000)),
                    ..Default::default()
                },
            )
            .unwrap();
        resources.real_timer = Some(super::RealTimer {
            due: 500,
            interval_ticks: 0,
            interval_ns: 0,
        });
        resources.signals.clone()
    };
    fixture.zone.publish_process_alarm(500);
    let _ = fixture.zone.expire_timer(
        fixture.slot,
        500,
        0,
        &|_| {},
        &carrick_sched_core::OwedPasses::new(),
        &mut carrick_sched_core::WakeEffects::default(),
    );

    let futex_word = core::sync::atomic::AtomicU32::new(0);
    let seq = park_member_in_futex(
        fixture,
        sleeper_task,
        sleeper_slot,
        sleeper_record,
        &futex_word,
        make_words,
    );

    let mut alarm_service = fixture.service();
    assert_eq!(
        fixture
            .registry
            .serve_process_alarms(fixture.zone, fixture.slot, &mut alarm_service)
            .unwrap(),
        1
    );
    assert!(signals.pending_set(sleeper_record).contains(Signal::ALRM));
    assert_eq!(
        fixture.zone.record(sleeper_record.id).claim(),
        carrick_sched_core::Claim::Parked { seq },
        "serve_process_alarms must leave sleeper parked when leaver is chosen"
    );

    let leaver_entry = leaver_control.entry().unwrap();
    let membership = fixture.page.reserve_nonfinal_exit().unwrap();
    fixture
        .page
        .retire_published_host_member(
            leaver_entry,
            leaver_control,
            membership,
            &carrick_core::lifecycle::RegistryWriteHeld::for_test(),
        )
        .unwrap();
    let receipt = carrick_core::terminal::ThreadBirthIdentity::from_parts(
        carrick_core_abi::EntryTaskKey::from_raw(42),
        carrick_core_abi::entry::BirthSerial::of_task(
            super::TaskSerial::from_raw_u64(102).unwrap(),
        ),
        carrick_core_abi::EntryThreadGeneration::from_raw(102),
    )
    .unwrap();
    fixture
        .page
        .publish_exact_host_retirement(leaver_control, receipt.retirement());
    let _ = (leaver_task, leaver_slot);
    fixture.zone.free_record(leaver_record.id);

    let mut folder_service = fixture.service();
    let _folder_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut folder_service,
        )
        .unwrap();

    assert!(
        signals.pending_set(sleeper_record).contains(Signal::ALRM),
        "process-directed SIGALRM must remain pending across sibling fold"
    );
    assert_ne!(
        fixture.zone.record(sleeper_record.id).claim(),
        carrick_sched_core::Claim::Parked { seq },
        "folding the chosen target's host receipt must re-offer remaining process-directed SIGALRM to the unblocked sleeping sibling"
    );
    let rec = fixture.zone.record(sleeper_record.id);
    assert_eq!(
        fixture.zone.counters.host_claims[carrick_sched_core::Handback::Signal as usize]
            .load(core::sync::atomic::Ordering::Relaxed),
        1,
        "re-offer must record a Signal claim on the interrupted futex waiter"
    );
    let selected = fixture
        .zone
        .switch_in_full(sleeper_slot, &carrick_sched_core::OwedPasses::new())
        .unwrap_or_else(|| {
            panic!(
                "interrupted futex waiter must become runnable: claim={:?} home={:?} needs_host={} current={:?}",
                rec.claim(),
                rec.home(),
                rec.needs_host(),
                fixture.zone.slot(sleeper_slot).current(),
            )
        });
    assert_eq!(selected.record(), sleeper_record.id);
    assert_eq!(
        fixture.zone.commit_switch_in(sleeper_slot, selected),
        Some(carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64),
        "interrupted futex waiter must receive -EINTR"
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_reoffers_chosen_targets_process_sigalrm_to_sleeping_sibling_x86() {
    ring_raw_exit_reoffers_chosen_targets_process_sigalrm::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_reoffers_chosen_targets_process_sigalrm_to_sleeping_sibling_aarch64() {
    ring_raw_exit_reoffers_chosen_targets_process_sigalrm::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_does_not_wake_sibling_blocking_process_sigalrm_x86() {
    ring_raw_exit_reoffers_chosen_targets_process_sigalrm::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        true,
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_does_not_wake_sibling_blocking_process_sigalrm_aarch64() {
    ring_raw_exit_reoffers_chosen_targets_process_sigalrm::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        true,
    );
}

#[cfg(test)]
#[test]
fn folded_host_exit_reoffers_chosen_targets_process_sigalrm_to_sleeping_sibling_x86() {
    folded_host_exit_reoffers_chosen_targets_process_sigalrm::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[cfg(test)]
#[test]
fn folded_host_exit_reoffers_chosen_targets_process_sigalrm_to_sleeping_sibling_aarch64() {
    folded_host_exit_reoffers_chosen_targets_process_sigalrm::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_syscall_words);
}

#[cfg(test)]
fn external_process_event(
    leaver_task: &carrick_el1_abi::CurrentTask,
    leaver_record: carrick_sched_core::RecordRef,
    event_gen: u64,
    signal: carrick_signal_core::policy::Signal,
    source: carrick_el1_abi::ExternalSignalSource,
    timer: carrick_el1_abi::ExternalSignalTimerInfo,
) -> carrick_el1_abi::ExternalSignalRecord {
    let binding = crate::common_entry::execution_binding(leaver_task);
    carrick_el1_abi::ExternalSignalRecord::new(
        carrick_core_abi::EntryEventIdentity::from_binding(binding),
        binding,
        leaver_record,
        carrick_el1_abi::SignalEventGeneration::new(core::num::NonZeroU64::new(event_gen).unwrap()),
        signal,
        source,
    )
    .with_timer_info(timer)
    .for_process(
        carrick_core_abi::EntryTaskKey::from_raw(41),
        carrick_core_abi::BirthSerial::of_task(super::TaskSerial::from_raw_u64(11).unwrap()),
    )
}

#[cfg(test)]
fn external_thread_event(
    leaver_task: &carrick_el1_abi::CurrentTask,
    leaver_record: carrick_sched_core::RecordRef,
    event_gen: u64,
    signal: carrick_signal_core::policy::Signal,
) -> carrick_el1_abi::ExternalSignalRecord {
    let binding = crate::common_entry::execution_binding(leaver_task);
    carrick_el1_abi::ExternalSignalRecord::new(
        carrick_core_abi::EntryEventIdentity::from_binding(binding),
        binding,
        leaver_record,
        carrick_el1_abi::SignalEventGeneration::new(core::num::NonZeroU64::new(event_gen).unwrap()),
        signal,
        carrick_el1_abi::ExternalSignalSource::Terminal,
    )
}

/// #3981 / PR #4273 fix round 3 P0: a process-scope external event (e.g.
/// terminal `SIGINT`) observed by the exiting member is reserved on that
/// member by `enqueue_member_signal` when `claimed_by_member` is set. On ring
/// raw exit it must move back into the process inbox before re-offer while
/// true thread-scope signals are still discarded.
#[cfg(test)]
fn ring_raw_exit_reoffers_reserved_external_process_signal<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
    block_on_sleeper: bool,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_el1_abi::{BlockedMask, ExternalSignalSource, ExternalSignalTimerInfo};
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_signal_core::SignalSet;
    use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, SigBlockMask, Signal};

    let sigint = Signal::from_number(2).unwrap();
    let usr1 = Signal::from_number(10).unwrap();
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (leaver_task, leaver_control, leaver_slot, leaver_record) =
        spawn_born_sibling_at(fixture, make_words, 1, 0, 42, 102);
    let (sleeper_task, sleeper_control, sleeper_slot, sleeper_record) =
        spawn_born_sibling_at(fixture, make_words, 2, 1, 43, 103);
    fixture
        .control
        .init_blocked(BlockedMask(sigint.bit() | usr1.bit()));
    leaver_control.init_blocked(BlockedMask(0));
    sleeper_control.init_blocked(BlockedMask(if block_on_sleeper { sigint.bit() } else { 0 }));

    let signals = {
        let mut graph = fixture.runtime.graph.lock();
        let root_key = graph.root_key;
        let row = graph.owner.task_mut(root_key).unwrap();
        let resources = row.native_mut().resources_mut();
        for sig in [sigint, usr1] {
            resources
                .signals
                .install_action(
                    root_key,
                    sig,
                    Action {
                        disposition: Disposition::Handler(HandlerAddress(0x74_1000)),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        resources.signals.clone()
    };

    let futex_word = core::sync::atomic::AtomicU32::new(0);
    let seq = park_member_in_futex(
        fixture,
        sleeper_task,
        sleeper_slot,
        sleeper_record,
        &futex_word,
        make_words,
    );

    let mut ingress_service = fixture.service();
    let proc_event = external_process_event(
        leaver_task,
        leaver_record,
        1,
        sigint,
        ExternalSignalSource::Terminal,
        ExternalSignalTimerInfo::default(),
    );
    assert!(
        fixture
            .registry
            .admit_external_event(fixture.zone, proc_event, leaver_slot, &mut ingress_service)
            .unwrap()
    );
    let thread_event = external_thread_event(leaver_task, leaver_record, 2, usr1);
    assert!(
        fixture
            .registry
            .admit_external_event(
                fixture.zone,
                thread_event,
                leaver_slot,
                &mut ingress_service
            )
            .unwrap()
    );
    // Confirm the process-scope event took the claimed-member reservation path
    // (on leaver's member queue, not yet in the shared process inbox).
    assert!(
        !signals.process_pending_set().contains(sigint),
        "claimed process-scope SIGINT must be reserved on the observing member"
    );
    assert!(signals.pending_set(leaver_record).contains(sigint));
    assert!(signals.pending_set(leaver_record).contains(usr1));
    assert_eq!(
        fixture.zone.record(sleeper_record.id).claim(),
        carrick_sched_core::Claim::Parked { seq },
        "reservation must leave sleeping sibling parked"
    );

    let mut leaver_service = fixture.service();
    let mut leaver_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: leaver_slot,
            },
            leaver_task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut leaver_service,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            BornInZoneSource {
                zone: fixture.zone,
                slot: leaver_slot,
            },
            leaver_task,
            fixture.page,
            leaver_control,
            leaver_entry.as_mut(),
            isa,
            0,
        ),
        CompletionRoute::Suspended
    );
    assert!(leaver_entry.take_run_failure().is_none());
    drop(leaver_entry);

    assert_eq!(
        signals.process_pending_set(),
        SignalSet::EMPTY.with(sigint),
        "reserved process-scope SIGINT must move back to the process inbox while thread-scope SIGUSR1 is discarded"
    );
    assert_eq!(
        sleeper_control.pending().load().0 & sigint.bit(),
        sigint.bit(),
        "surviving sibling projection must reflect moved-back SIGINT"
    );
    if block_on_sleeper {
        assert_eq!(
            fixture.zone.record(sleeper_record.id).claim(),
            carrick_sched_core::Claim::Parked { seq },
            "sibling blocking SIGINT must stay parked"
        );
    } else {
        assert_ne!(
            fixture.zone.record(sleeper_record.id).claim(),
            carrick_sched_core::Claim::Parked { seq },
            "leaver's ring raw exit must move reserved external SIGINT to inbox and wake the unblocked sleeping sibling"
        );
        assert_eq!(
            fixture.zone.counters.host_claims[carrick_sched_core::Handback::Signal as usize]
                .load(core::sync::atomic::Ordering::Relaxed),
            1,
            "re-offer must record exactly one Signal claim on the sleeper"
        );
        let selected = fixture
            .zone
            .switch_in_full(sleeper_slot, &carrick_sched_core::OwedPasses::new())
            .expect("interrupted futex waiter must become runnable");
        assert_eq!(selected.record(), sleeper_record.id);
        assert_eq!(
            fixture.zone.commit_switch_in(sleeper_slot, selected),
            Some(carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64),
            "interrupted futex waiter must receive -EINTR"
        );
        let (delivered, info, _) = signals
            .take_deliverable(sleeper_record, SigBlockMask::NONE)
            .expect("sleeper must take the moved-back SIGINT");
        assert_eq!((delivered, info), (sigint, None));
        assert_eq!(signals.process_pending_set(), SignalSet::EMPTY);
        assert!(
            signals
                .take_deliverable(sleeper_record, SigBlockMask::NONE)
                .is_none(),
            "no duplicate process signal and no leaked thread-scope SIGUSR1"
        );
    }
}

/// #3981 / PR #4273 fix round 3 P0: same-number thread-scope vs reserved
/// process-scope `SIGALRM` and `PosixTimer` RT signal ordering (older reserved
/// RT entry stays ahead of a newer inbox entry; thread-scope entries of the
/// same numbers are discarded on exit).
#[cfg(test)]
fn ring_raw_exit_preserves_reserved_timers_and_rt_fifo_order<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_el1_abi::{BlockedMask, ExternalSignalSource, ExternalSignalTimerInfo};
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_signal_core::SignalSet;
    use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, SigBlockMask, Signal};

    let rt = Signal::from_number(34).unwrap();
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (leaver_task, leaver_control, leaver_slot, leaver_record) =
        spawn_born_sibling_at(fixture, make_words, 1, 0, 42, 102);
    let (sleeper_task, sleeper_control, sleeper_slot, sleeper_record) =
        spawn_born_sibling_at(fixture, make_words, 2, 1, 43, 103);
    fixture
        .control
        .init_blocked(BlockedMask(Signal::ALRM.bit() | rt.bit()));
    leaver_control.init_blocked(BlockedMask(0));
    sleeper_control.init_blocked(BlockedMask(0));

    let signals = {
        let mut graph = fixture.runtime.graph.lock();
        let root_key = graph.root_key;
        let row = graph.owner.task_mut(root_key).unwrap();
        let resources = row.native_mut().resources_mut();
        for sig in [Signal::ALRM, rt] {
            resources
                .signals
                .install_action(
                    root_key,
                    sig,
                    Action {
                        disposition: Disposition::Handler(HandlerAddress(0x74_2000)),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        resources.signals.clone()
    };

    let futex_word = core::sync::atomic::AtomicU32::new(0);
    let seq = park_member_in_futex(
        fixture,
        sleeper_task,
        sleeper_slot,
        sleeper_record,
        &futex_word,
        make_words,
    );

    let mut ingress_service = fixture.service();
    // 1. Thread-scope SIGALRM (no siginfo) and RT (no siginfo): must be discarded.
    assert!(
        fixture
            .registry
            .admit_external_event(
                fixture.zone,
                external_thread_event(leaver_task, leaver_record, 1, Signal::ALRM),
                leaver_slot,
                &mut ingress_service,
            )
            .unwrap()
    );
    assert!(
        fixture
            .registry
            .admit_external_event(
                fixture.zone,
                external_thread_event(leaver_task, leaver_record, 2, rt),
                leaver_slot,
                &mut ingress_service,
            )
            .unwrap()
    );
    // 2. Process-scope IntervalTimer SIGALRM and PosixTimer RT (id=7): reserved on leaver.
    assert!(
        fixture
            .registry
            .admit_external_event(
                fixture.zone,
                external_process_event(
                    leaver_task,
                    leaver_record,
                    3,
                    Signal::ALRM,
                    ExternalSignalSource::IntervalTimer,
                    ExternalSignalTimerInfo::default(),
                ),
                leaver_slot,
                &mut ingress_service,
            )
            .unwrap()
    );
    assert!(
        fixture
            .registry
            .admit_external_event(
                fixture.zone,
                external_process_event(
                    leaver_task,
                    leaver_record,
                    4,
                    rt,
                    ExternalSignalSource::PosixTimer,
                    ExternalSignalTimerInfo {
                        id: 7,
                        overrun: 2,
                        value: 0x1234,
                    },
                ),
                leaver_slot,
                &mut ingress_service,
            )
            .unwrap()
    );
    // 3. A newer PosixTimer RT (id=9) with an obsolete record incarnation lands
    //    directly in the shared process inbox (not reserved on leaver).
    let stale_record_event = external_process_event(
        leaver_task,
        carrick_sched_core::RecordRef {
            incarnation: leaver_record.incarnation + 1,
            ..leaver_record
        },
        5,
        rt,
        ExternalSignalSource::PosixTimer,
        ExternalSignalTimerInfo {
            id: 9,
            overrun: 0,
            value: 0x5678,
        },
    );
    assert!(
        fixture
            .registry
            .admit_external_event(
                fixture.zone,
                stale_record_event,
                leaver_slot,
                &mut ingress_service,
            )
            .unwrap()
    );
    assert_eq!(
        signals.process_pending_set(),
        SignalSet::EMPTY.with(rt),
        "before exit, reserved SIGALRM must not be in the inbox yet"
    );
    assert_eq!(
        fixture.zone.record(sleeper_record.id).claim(),
        carrick_sched_core::Claim::Parked { seq }
    );

    let mut leaver_service = fixture.service();
    let mut leaver_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: leaver_slot,
            },
            leaver_task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut leaver_service,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            BornInZoneSource {
                zone: fixture.zone,
                slot: leaver_slot,
            },
            leaver_task,
            fixture.page,
            leaver_control,
            leaver_entry.as_mut(),
            isa,
            0,
        ),
        CompletionRoute::Suspended
    );
    assert!(leaver_entry.take_run_failure().is_none());
    drop(leaver_entry);

    assert_eq!(
        signals.process_pending_set(),
        SignalSet::EMPTY.with(Signal::ALRM).with(rt),
        "both reserved IntervalTimer SIGALRM and PosixTimer RT must move back to inbox"
    );
    assert_ne!(
        fixture.zone.record(sleeper_record.id).claim(),
        carrick_sched_core::Claim::Parked { seq }
    );
    let first = signals
        .take_deliverable(sleeper_record, SigBlockMask::NONE)
        .expect("sleeper must receive reserved IntervalTimer SIGALRM");
    assert_eq!(first.0, Signal::ALRM);
    assert_eq!(
        first.1,
        Some(carrick_syscall_abi::LinuxSiginfo::kernel(
            Signal::ALRM.number()
        )),
        "process IntervalTimer SIGALRM must survive even when thread-scope SIGALRM was discarded"
    );
    let second = signals
        .take_deliverable(sleeper_record, SigBlockMask::NONE)
        .expect("sleeper must receive reserved PosixTimer RT first");
    assert_eq!(second.0, rt);
    assert_eq!(
        second.1,
        Some(carrick_syscall_abi::LinuxSiginfo::timer(
            rt.number(),
            7,
            2,
            0x1234
        )),
        "older reserved RT signal must stay ahead of newer inbox RT signal"
    );
    let third = signals
        .take_deliverable(sleeper_record, SigBlockMask::NONE)
        .expect("sleeper must receive newer inbox PosixTimer RT second");
    assert_eq!(third.0, rt);
    assert_eq!(
        third.1,
        Some(carrick_syscall_abi::LinuxSiginfo::timer(
            rt.number(),
            9,
            0,
            0x5678
        ))
    );
    assert!(
        signals
            .take_deliverable(sleeper_record, SigBlockMask::NONE)
            .is_none(),
        "thread-scope SIGALRM and RT entries must have been discarded"
    );
}

/// #3981 / PR #4273 fix round 3 P0 (host-receipt fold path): when a
/// host-retired member held a reserved process-scope external signal
/// (`IntervalTimer` `SIGALRM`), folding its receipt in `enter_registered` must
/// move it back to the process inbox and wake an unblocked sleeping sibling.
#[cfg(test)]
fn folded_host_exit_reoffers_reserved_external_process_signal<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_el1_abi::{BlockedMask, ExternalSignalSource, ExternalSignalTimerInfo};
    use carrick_signal_core::SignalSet;
    use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, SigBlockMask, Signal};

    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (leaver_task, leaver_control, leaver_slot, leaver_record) =
        spawn_born_sibling_at(fixture, make_words, 1, 0, 42, 102);
    let (sleeper_task, sleeper_control, sleeper_slot, sleeper_record) =
        spawn_born_sibling_at(fixture, make_words, 2, 1, 43, 103);
    fixture
        .control
        .init_blocked(BlockedMask(Signal::ALRM.bit()));
    leaver_control.init_blocked(BlockedMask(0));
    sleeper_control.init_blocked(BlockedMask(0));

    let signals = {
        let mut graph = fixture.runtime.graph.lock();
        let root_key = graph.root_key;
        let row = graph.owner.task_mut(root_key).unwrap();
        let resources = row.native_mut().resources_mut();
        resources
            .signals
            .install_action(
                root_key,
                Signal::ALRM,
                Action {
                    disposition: Disposition::Handler(HandlerAddress(0x74_3000)),
                    ..Default::default()
                },
            )
            .unwrap();
        resources.signals.clone()
    };

    let futex_word = core::sync::atomic::AtomicU32::new(0);
    let seq = park_member_in_futex(
        fixture,
        sleeper_task,
        sleeper_slot,
        sleeper_record,
        &futex_word,
        make_words,
    );

    let mut ingress_service = fixture.service();
    let event = external_process_event(
        leaver_task,
        leaver_record,
        1,
        Signal::ALRM,
        ExternalSignalSource::IntervalTimer,
        ExternalSignalTimerInfo::default(),
    );
    assert!(
        fixture
            .registry
            .admit_external_event(fixture.zone, event, leaver_slot, &mut ingress_service)
            .unwrap()
    );
    assert!(!signals.process_pending_set().contains(Signal::ALRM));
    assert_eq!(
        fixture.zone.record(sleeper_record.id).claim(),
        carrick_sched_core::Claim::Parked { seq }
    );

    let leaver_entry = leaver_control.entry().unwrap();
    let membership = fixture.page.reserve_nonfinal_exit().unwrap();
    fixture
        .page
        .retire_published_host_member(
            leaver_entry,
            leaver_control,
            membership,
            &carrick_core::lifecycle::RegistryWriteHeld::for_test(),
        )
        .unwrap();
    let receipt = carrick_core::terminal::ThreadBirthIdentity::from_parts(
        carrick_core_abi::EntryTaskKey::from_raw(42),
        carrick_core_abi::entry::BirthSerial::of_task(
            super::TaskSerial::from_raw_u64(102).unwrap(),
        ),
        carrick_core_abi::EntryThreadGeneration::from_raw(102),
    )
    .unwrap();
    fixture
        .page
        .publish_exact_host_retirement(leaver_control, receipt.retirement());
    fixture.zone.free_record(leaver_record.id);

    let mut folder_service = fixture.service();
    let _folder_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut folder_service,
        )
        .unwrap();

    assert_eq!(
        signals.process_pending_set(),
        SignalSet::EMPTY.with(Signal::ALRM),
        "folding a host-retired member must move its reserved external SIGALRM back to inbox"
    );
    assert_ne!(
        fixture.zone.record(sleeper_record.id).claim(),
        carrick_sched_core::Claim::Parked { seq },
        "folding must wake the unblocked sleeping sibling for the moved-back SIGALRM"
    );
    assert_eq!(
        fixture.zone.counters.host_claims[carrick_sched_core::Handback::Signal as usize]
            .load(core::sync::atomic::Ordering::Relaxed),
        1
    );
    let selected = fixture
        .zone
        .switch_in_full(sleeper_slot, &carrick_sched_core::OwedPasses::new())
        .expect("interrupted futex waiter must become runnable");
    assert_eq!(selected.record(), sleeper_record.id);
    assert_eq!(
        fixture.zone.commit_switch_in(sleeper_slot, selected),
        Some(carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64)
    );
    let (delivered, _, _) = signals
        .take_deliverable(sleeper_record, SigBlockMask::NONE)
        .expect("sleeper must take moved-back SIGALRM");
    assert_eq!(delivered, Signal::ALRM);
    assert_eq!(signals.process_pending_set(), SignalSet::EMPTY);
}

/// #3981 / PR #4273 fix round 3 P0 (pre-unregister race): if
/// `admit_external_event` runs between the first `discard_thread_pending` +
/// `drop(graph)` and `unregister_member`, `retire_thread_identity` must still
/// ensure the signal ends up in the process inbox and wakes an unblocked
/// sleeping sibling (reclaiming any reservation minted before zone release or
/// re-offering an inbox fallback).
#[cfg(test)]
fn ring_raw_exit_reclaims_external_signal_reserved_before_unregister<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use carrick_el1_abi::{BlockedMask, ExternalSignalSource, ExternalSignalTimerInfo};
    use carrick_personality_linux::dispatch::CompletionRoute;
    use carrick_signal_core::SignalSet;
    use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, SigBlockMask, Signal};

    let sigint = Signal::from_number(2).unwrap();
    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (leaver_task, leaver_control, leaver_slot, leaver_record) =
        spawn_born_sibling_at(fixture, make_words, 1, 0, 42, 102);
    let (sleeper_task, sleeper_control, sleeper_slot, sleeper_record) =
        spawn_born_sibling_at(fixture, make_words, 2, 1, 43, 103);
    fixture.control.init_blocked(BlockedMask(sigint.bit()));
    leaver_control.init_blocked(BlockedMask(0));
    sleeper_control.init_blocked(BlockedMask(0));

    let signals = {
        let mut graph = fixture.runtime.graph.lock();
        let root_key = graph.root_key;
        let row = graph.owner.task_mut(root_key).unwrap();
        let resources = row.native_mut().resources_mut();
        resources
            .signals
            .install_action(
                root_key,
                sigint,
                Action {
                    disposition: Disposition::Handler(HandlerAddress(0x74_4000)),
                    ..Default::default()
                },
            )
            .unwrap();
        resources.signals.clone()
    };

    let futex_word = core::sync::atomic::AtomicU32::new(0);
    let seq = park_member_in_futex(
        fixture,
        sleeper_task,
        sleeper_slot,
        sleeper_record,
        &futex_word,
        make_words,
    );

    let event = external_process_event(
        leaver_task,
        leaver_record,
        1,
        sigint,
        ExternalSignalSource::Terminal,
        ExternalSignalTimerInfo::default(),
    );
    *fixture.runtime.retire_before_unregister_hook.lock() = Some(Box::new(move || {
        let mut racing_service = fixture.service();
        assert!(
            fixture
                .registry
                .admit_external_event(fixture.zone, event, leaver_slot, &mut racing_service)
                .unwrap(),
            "racing admit_external_event before unregister must still see leaver"
        );
    }));

    let mut leaver_service = fixture.service();
    let mut leaver_entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: leaver_slot,
            },
            leaver_task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut leaver_service,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            BornInZoneSource {
                zone: fixture.zone,
                slot: leaver_slot,
            },
            leaver_task,
            fixture.page,
            leaver_control,
            leaver_entry.as_mut(),
            isa,
            0,
        ),
        CompletionRoute::Suspended
    );
    assert!(leaver_entry.take_run_failure().is_none());
    drop(leaver_entry);

    assert_eq!(
        signals.process_pending_set(),
        SignalSet::EMPTY.with(sigint),
        "external SIGINT reserved between graph drop and unregister must be reclaimed into inbox"
    );
    assert_ne!(
        fixture.zone.record(sleeper_record.id).claim(),
        carrick_sched_core::Claim::Parked { seq },
        "reclaimed SIGINT must wake the unblocked sleeping sibling"
    );
    let selected = fixture
        .zone
        .switch_in_full(sleeper_slot, &carrick_sched_core::OwedPasses::new())
        .expect("interrupted futex waiter must become runnable");
    assert_eq!(selected.record(), sleeper_record.id);
    assert_eq!(
        fixture.zone.commit_switch_in(sleeper_slot, selected),
        Some(carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64)
    );
    let (delivered, _, _) = signals
        .take_deliverable(sleeper_record, SigBlockMask::NONE)
        .expect("sleeper must take reclaimed SIGINT");
    assert_eq!(delivered, sigint);
    assert_eq!(signals.process_pending_set(), SignalSet::EMPTY);
}

#[cfg(test)]
#[test]
fn ring_raw_exit_reoffers_reserved_external_process_signal_x86() {
    ring_raw_exit_reoffers_reserved_external_process_signal::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        false,
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_reoffers_reserved_external_process_signal_aarch64() {
    ring_raw_exit_reoffers_reserved_external_process_signal::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        false,
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_does_not_wake_sibling_blocking_reserved_external_signal_x86() {
    ring_raw_exit_reoffers_reserved_external_process_signal::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        true,
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_does_not_wake_sibling_blocking_reserved_external_signal_aarch64() {
    ring_raw_exit_reoffers_reserved_external_process_signal::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        true,
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_preserves_reserved_timers_and_rt_fifo_order_x86() {
    ring_raw_exit_preserves_reserved_timers_and_rt_fifo_order::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_preserves_reserved_timers_and_rt_fifo_order_aarch64() {
    ring_raw_exit_preserves_reserved_timers_and_rt_fifo_order::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
    );
}

#[cfg(test)]
#[test]
fn folded_host_exit_reoffers_reserved_external_process_signal_x86() {
    folded_host_exit_reoffers_reserved_external_process_signal::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[cfg(test)]
#[test]
fn folded_host_exit_reoffers_reserved_external_process_signal_aarch64() {
    folded_host_exit_reoffers_reserved_external_process_signal::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_syscall_words);
}

#[cfg(test)]
#[test]
fn ring_raw_exit_reclaims_external_signal_reserved_before_unregister_x86() {
    ring_raw_exit_reclaims_external_signal_reserved_before_unregister::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
    );
}

#[cfg(test)]
#[test]
fn ring_raw_exit_reclaims_external_signal_reserved_before_unregister_aarch64() {
    ring_raw_exit_reclaims_external_signal_reserved_before_unregister::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
    );
}

/// Where a sibling's raw `exit` stands when the exec owner closes the group.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RawExitAt {
    /// It holds its exit admission and has not committed: the owner parks,
    /// and on main nobody wakes it (#4372).
    Admitted,
    /// It has committed and still owes its thread identity's retirement: on
    /// main the owner counts two members and is killed (#4373).
    Committed,
}

/// The thread-group leader calls `execve` and leaves the CPU for the exec
/// service, whose reply is then ready. The successor's MM.
#[cfg(test)]
fn begin_leader_exec<C: super::ProcessContext + 'static>(
    fixture: &'static super::NativeSignalFixture<C>,
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) -> carrick_core_abi::ReservationMm {
    let mut service = fixture.service();
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &make_words(fixture.address),
            &mut service,
        )
        .unwrap();
    assert!(matches!(
        owner.begin_exec_service(
            super::test_exec_payload(b"/bin/static"),
            None,
            super::NativeServiceCall::new(
                carrick_guest_arch::NativeOrdinal::new(221),
                &carrick_el1_abi::Counters::new()
            )
        ),
        Ok(NativeResume::Left(None))
    ));
    drop(owner);
    super::publish_test_exec_reply(fixture, fixture.control, fixture.slot, 71, 0xa0_0000)
}

/// Resume the exec owner's record from its slot's queue: true when the exec
/// finished, false when the owner parked again.
#[cfg(test)]
fn resume_exec_owner<C: super::ProcessContext + 'static>(
    fixture: &'static super::NativeSignalFixture<C>,
) -> bool {
    match try_resume_exec_owner(fixture) {
        Ok(NativeResume::NoPending) => true,
        Ok(NativeResume::Left(None)) => false,
        _ => panic!("the exec owner neither finished nor parked"),
    }
}

/// Resume the exec owner's record from its slot's queue. However the exec
/// ends, no exit may be reported for its caller.
#[cfg(test)]
fn try_resume_exec_owner<C: super::ProcessContext + 'static>(
    fixture: &'static super::NativeSignalFixture<C>,
) -> Result<NativeResume, carrick_core_abi::NativeRunFailureCause> {
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new()),
        Some(fixture.record.id)
    );
    // SAFETY: this lane selected the owner's exact retained record.
    let saved = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    let mut service = fixture.service();
    let mut owner = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            fixture.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    let resumed = owner.resume_checkpoint(|_| Ok(None));
    assert!(owner.take_run_failure().is_none());
    assert_eq!(
        owner.take_root_exit(),
        None,
        "a sibling's exit must not kill the exec's caller"
    );
    resumed
}

/// One sibling's raw `exit(0)` through the production dispatch. Its lane runs
/// `at_admission` inside the exit, after its admission and before its commit.
#[cfg(test)]
fn sibling_raw_exit<C>(
    fixture: &'static super::NativeSignalFixture<C>,
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
    (task, control, slot): (
        &'static carrick_el1_abi::CurrentTask,
        &'static carrick_el1_abi::ThreadControlSlot,
        carrick_sched_core::SlotId,
    ),
    at_admission: Option<Box<dyn FnOnce()>>,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
{
    let mut service = fixture.service();
    service.waker_slot = slot;
    if let Some(at_admission) = at_admission {
        // The clear-tid store runs inside the exit's admitted window.
        control.set_clear_child_tid(0x4000);
        service.tid_words.insert((1, 0x4000), 42);
        super::set_before_signal_copy_hook(Box::new(move |_| at_admission()));
    }
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot,
    };
    let mut sibling = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            source,
            task,
            fixture.address,
            &make_words(fixture.address),
            &mut service,
        )
        .unwrap();
    assert_eq!(
        dispatch_raw_exit(
            source,
            task,
            fixture.page,
            control,
            sibling.as_mut(),
            isa,
            0
        ),
        carrick_personality_linux::dispatch::CompletionRoute::Suspended
    );
    assert!(sibling.take_run_failure().is_none());
}

/// #4352: one thread calls `exit` while the thread-group leader's `execve`
/// closes the group (`execve(2)`: every other thread is destroyed, and the
/// new program runs). The exit started while the gate was open, so it ends in
/// `serve_exit`, never in the closing member's checkpoint. Wherever the exit
/// stands, the exec completes: the owner is woken if it parked, and it is
/// never killed.
#[cfg(test)]
fn exec_completes_beside_a_raw_exit<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
    at: RawExitAt,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use core::sync::atomic::{AtomicBool, Ordering};

    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (task, control, slot, _) = spawn_born_sibling(fixture, make_words);
    assert_eq!(fixture.page.live(), 2);
    let successor_mm = begin_leader_exec(fixture, make_words);

    let finished = std::sync::Arc::new(AtomicBool::new(false));
    let reached = std::sync::Arc::new(AtomicBool::new(false));
    let hook = {
        let (finished, reached) = (finished.clone(), reached.clone());
        move || {
            finished.store(resume_exec_owner(fixture), Ordering::Release);
            reached.store(true, Ordering::Release);
        }
    };
    let at_admission: Option<Box<dyn FnOnce()>> = match at {
        RawExitAt::Admitted => Some(Box::new(hook)),
        RawExitAt::Committed => {
            *fixture.runtime.raw_exit_after_commit_hook.lock() = Some(Box::new(hook));
            None
        }
    };
    sibling_raw_exit(
        fixture,
        make_words,
        isa,
        (task, control, slot),
        at_admission,
    );
    assert!(reached.load(Ordering::Acquire));
    assert_eq!(fixture.page.live(), 1);

    if at == RawExitAt::Admitted {
        assert!(
            !finished.load(Ordering::Acquire),
            "the exec must wait for an exit that has not committed"
        );
    }
    if !finished.load(Ordering::Acquire) {
        assert_eq!(
            fixture.zone.slot(fixture.slot).queued(),
            1,
            "the last exiting sibling must wake the exec owner parked on it"
        );
        assert!(
            resume_exec_owner(fixture),
            "nothing is left for the exec to wait for"
        );
    }
    assert_eq!(
        fixture.task.mm.key.load(Ordering::Acquire),
        successor_mm.raw()
    );
}

/// Two threads are inside their own `exit` when the leader's `execve` parks
/// on them. The first to leave wakes nobody: the exec still has a sibling, and
/// its one wake must be left for the thread that leaves last (#4372).
#[cfg(test)]
fn exec_is_woken_only_by_the_last_sibling_to_leave<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use core::sync::atomic::Ordering;

    let fixture: &'static super::NativeSignalFixture<C> =
        Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
    let (last_task, last_control, last_slot, _) = spawn_born_sibling(fixture, make_words);
    let (first_task, first_control, first_slot, _) =
        spawn_born_sibling_at(fixture, make_words, 2, 1, 43, 103);
    assert_eq!(fixture.page.live(), 3);
    let successor_mm = begin_leader_exec(fixture, make_words);

    // The last sibling is admitted; inside its exit the first is admitted;
    // inside that one the owner parks. They then commit in that order.
    let first_leaves = move || {
        sibling_raw_exit(
            fixture,
            make_words,
            isa,
            (first_task, first_control, first_slot),
            Some(Box::new(move || {
                assert!(!resume_exec_owner(fixture), "two siblings are left");
            })),
        );
        // The last sibling's admission already gave up its live unit.
        assert_eq!(fixture.page.live(), 1);
        assert_eq!(
            fixture.zone.slot(fixture.slot).queued(),
            0,
            "a sibling is left, so the exec stays parked"
        );
    };
    sibling_raw_exit(
        fixture,
        make_words,
        isa,
        (last_task, last_control, last_slot),
        Some(Box::new(first_leaves)),
    );
    assert_eq!(fixture.page.live(), 1);
    assert_eq!(
        fixture.zone.slot(fixture.slot).queued(),
        1,
        "the last sibling to leave must wake the exec"
    );
    assert!(resume_exec_owner(fixture));
    assert_eq!(
        fixture.task.mm.key.load(Ordering::Acquire),
        successor_mm.raw()
    );
}

/// The registry and the process graph each hold a process's members. Once the
/// last row is gone, a member the graph still holds is a broken invariant:
/// nobody is left to retire it or to wake the exec. The run stops naming the
/// exec, and the new program never starts beside that member.
#[cfg(test)]
fn exec_refuses_a_member_only_the_graph_holds<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    isa: carrick_personality_linux::crossing::HostCrossingSet,
) where
    C: super::ProcessContext + crate::dispatch::DispatchContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    use core::sync::atomic::Ordering;

    for caller_kept in [true, false] {
        let fixture: &'static super::NativeSignalFixture<C> =
            Box::leak(Box::new(super::native_exec_fixture_for::<C, B>(make_words)));
        let (task, control, slot, record) = spawn_born_sibling(fixture, make_words);
        begin_leader_exec(fixture, make_words);
        let predecessor_mm = fixture.task.mm.key.load(Ordering::Acquire);
        sibling_raw_exit(
            fixture,
            make_words,
            isa,
            (task, control, slot),
            Some(Box::new(move || assert!(!resume_exec_owner(fixture)))),
        );
        {
            let mut graph = fixture.runtime.graph.lock();
            let root = graph.root_key;
            let members = &mut graph
                .owner
                .task_mut(root)
                .unwrap()
                .native_mut()
                .resources_mut()
                .members;
            assert_eq!(members.len(), 1);
            let mut stray = members[0].clone();
            stray.record = record;
            if !caller_kept {
                members.clear();
            }
            members.push(stray);
        }
        let Err(failure) = try_resume_exec_owner(fixture) else {
            panic!("the exec settled beside a member the graph still holds");
        };
        assert_eq!(
            failure.reason,
            carrick_core_abi::NativeRunFailureReason::ServiceQuarantinedExecAdoption
        );
        assert_eq!(
            fixture.task.mm.key.load(Ordering::Acquire),
            predecessor_mm,
            "a refused exec must not install its new image"
        );
    }
}

#[cfg(test)]
#[test]
fn an_exec_refuses_a_member_only_the_graph_holds_x86() {
    exec_refuses_a_member_only_the_graph_holds::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
    );
}

#[cfg(test)]
#[test]
fn an_exec_refuses_a_member_only_the_graph_holds_aarch64() {
    exec_refuses_a_member_only_the_graph_holds::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
    );
}

#[cfg(test)]
#[test]
fn an_exec_is_woken_only_by_the_last_sibling_to_leave_x86() {
    exec_is_woken_only_by_the_last_sibling_to_leave::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
    );
}

#[cfg(test)]
#[test]
fn an_exec_is_woken_only_by_the_last_sibling_to_leave_aarch64() {
    exec_is_woken_only_by_the_last_sibling_to_leave::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
    );
}

#[cfg(test)]
#[test]
fn an_exec_parked_on_a_raw_exit_is_woken_by_its_commit_x86() {
    exec_completes_beside_a_raw_exit::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        RawExitAt::Admitted,
    );
}

#[cfg(test)]
#[test]
fn an_exec_parked_on_a_raw_exit_is_woken_by_its_commit_aarch64() {
    exec_completes_beside_a_raw_exit::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        RawExitAt::Admitted,
    );
}

#[cfg(test)]
#[test]
fn an_exec_beside_a_committed_raw_exit_survives_x86() {
    exec_completes_beside_a_raw_exit::<
        super::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_personality_linux::crossing::HostCrossingSet::X86,
        RawExitAt::Committed,
    );
}

#[cfg(test)]
#[test]
fn an_exec_beside_a_committed_raw_exit_survives_aarch64() {
    exec_completes_beside_a_raw_exit::<
        carrick_sched_core::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_syscall_words,
        carrick_personality_linux::crossing::HostCrossingSet::Aarch64,
        RawExitAt::Committed,
    );
}
