//! Entry-turn ownership joins the existing exact-record wait authority.
#![allow(clippy::unwrap_used, clippy::panic)]
use carrick_core::entry::{CompletionError, admit, complete, handoff};
use carrick_core::wait::{EditWaitOutcome, coordinate_anonymous_edit_wait};
use carrick_core::wait::{
    notify_object, park_object_record, park_object_record_rechecked, take_object_operation,
};
use carrick_core_abi::{
    EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding, ObjectParkRequest,
    SnapshotGeneration,
};
use carrick_sched_core::object_wait::{ObjectWaitKey, OperationToken};
use carrick_sched_core::spaces::notification::SpaceWaitCause;
use carrick_sched_core::{ExecutionSlot, SlotId, ThreadIdentity, ZoneTables};

fn zone() -> Box<ZoneTables> {
    let layout = std::alloc::Layout::new::<ZoneTables>();
    // SAFETY: ZoneTables supports its shared-region zero initialization, the
    // allocation has its exact size/alignment, and Box owns that allocation.
    unsafe {
        let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables>();
        assert!(!ptr.is_null());
        Box::from_raw(ptr)
    }
}

#[derive(Clone, Copy)]
enum AnonymousWaitEvent {
    Signal,
    Exit,
    Exec,
}

fn exercise_anonymous_wait_event(event: AnonymousWaitEvent) {
    let zone = zone();
    let slot = SlotId::new(0);
    let mm = 77;
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, mm, None, 0, &carrick_sched_core::OwedPasses::new());
    let here = ExecutionSlot::zone(slot);
    zone.occupancy.vacate_any(here);
    assert!(zone.occupancy.replace(here, 0, mm));
    zone.enter_guest(slot);
    zone.spaces.publish_closed(mm, 0x7000, 0x7000).unwrap();
    let entry = zone
        .space_entry(std::num::NonZeroU64::new(mm).unwrap())
        .unwrap();
    entry
        .admit_notifications(
            std::num::NonZeroU64::MIN,
            &carrick_sched_core::BoundedSpin(0),
            &|_| {},
        )
        .unwrap();
    let source = entry.live_notifications().unwrap();
    let reservation_revision = source.observe(SpaceWaitCause::Reservations);
    let identity = ThreadIdentity {
        tid: 41,
        serial: 101,
        mm,
        file_table: 5,
        generation: 1,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 0,
        lifecycle_page: 0,
        control_slot: 0,
    };
    let record = zone.current_or_new(slot, identity).unwrap();
    let binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(41),
        generation: SnapshotGeneration::from_raw(1),
        mm: EntryMmKey::from_raw(mm),
        thread_generation: EntryThreadGeneration::from_raw(101),
    };
    let turn = admit(
        binding,
        Some(carrick_core_abi::BornInZoneSource { zone: &zone, slot }),
    )
    .unwrap();
    let mut probes = 0;
    let outcome = coordinate_anonymous_edit_wait(
        &source,
        None,
        || {
            probes += 1;
            Some(Some(SpaceWaitCause::Reservations))
        },
        |key, snapshot, token| {
            let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None);
            park_object_record(&zone, slot, request, &|_| {}, || Ok((record, false)))
        },
    );
    let EditWaitOutcome::Parked(mut parked) = outcome else {
        panic!("retryable anonymous edit must park");
    };
    handoff(turn, parked.take_receipt().unwrap()).unwrap();
    let key = source.key(SpaceWaitCause::Reservations);
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);
    let cancellation = match event {
        AnonymousWaitEvent::Signal => None,
        AnonymousWaitEvent::Exit => {
            let cancellation = carrick_core::terminal::ProcessExitCustody::new();
            cancellation
                .publish_cancellation(carrick_core::terminal::ProcessCancellation::GroupExit);
            assert_eq!(
                cancellation.cancellation(),
                Some(carrick_core::terminal::ProcessCancellation::GroupExit)
            );
            Some(cancellation)
        }
        AnonymousWaitEvent::Exec => {
            let cancellation = carrick_core::terminal::ProcessExitCustody::new();
            cancellation.publish_cancellation(carrick_core::terminal::ProcessCancellation::Exec);
            assert_eq!(
                cancellation.cancellation(),
                Some(carrick_core::terminal::ProcessCancellation::Exec)
            );
            Some(cancellation)
        }
    };
    let handback = if cancellation.is_some() {
        carrick_sched_core::Handback::Cancelled
    } else {
        carrick_sched_core::Handback::Signal
    };
    let reference = zone.record_ref(record);
    let claim = zone.claim_for_host(
        reference,
        None,
        handback,
        &carrick_sched_core::ShortLockSpin,
        &|owned| {
            let _ = owned.into_parts();
        },
        &carrick_sched_core::OwedPasses::new(),
    );
    assert_eq!(
        claim,
        if matches!(event, AnonymousWaitEvent::Signal) {
            carrick_sched_core::HostClaim::Claimed
        } else {
            carrick_sched_core::HostClaim::Stale
        }
    );
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
    assert!(!zone.object_queue_census(key.index()).unwrap().locked);
    assert!(zone.spaces.active_editor(entry.index()).is_none());
    assert_eq!(
        source.observe(SpaceWaitCause::Reservations),
        reservation_revision,
        "cancellation cannot publish an anonymous-edit effect"
    );
    if matches!(event, AnonymousWaitEvent::Signal) {
        // SAFETY: the signal transferred this exact record to the host claimant
        // and unlinked every queue entry before returning Claimed.
        let Some(operation) = (unsafe { zone.record(record).take_object_operation() }) else {
            panic!("the signal must own the exact parked operation");
        };
        // SAFETY: the same host claim remains exclusive until this test frees it.
        assert!(unsafe { zone.record(record).take_object_operation() }.is_none());
        let replay: EditWaitOutcome<()> = coordinate_anonymous_edit_wait(
            &source,
            Some(operation),
            || {
                probes += 1;
                Some(None)
            },
            |_, _, _| panic!("signal resume must re-execute without parking"),
        );
        assert_eq!(replay, EditWaitOutcome::NoConflict);
        assert_eq!(probes, 2);
        assert!(!zone.record(record).has_object_operation());
        zone.free_record(record);
    } else {
        assert_eq!(probes, 1, "terminal events must not re-execute the call");
        assert!(
            zone.live(reference).is_none(),
            "terminal cancellation must retire scheduler-only custody"
        );
    }
    if let Some(cancellation) = cancellation {
        assert!(cancellation.cancellation().is_some());
    }
}

#[test]
fn anonymous_release_after_enrollment_reprobes_before_park() {
    let zone = zone();
    let slot = SlotId::new(0);
    let mm = 77;
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, mm, None, 0, &carrick_sched_core::OwedPasses::new());
    let here = ExecutionSlot::zone(slot);
    zone.occupancy.vacate_any(here);
    assert!(zone.occupancy.replace(here, 0, mm));
    zone.enter_guest(slot);
    let space = zone.spaces.publish_closed(mm, 0x7000, 0x7000).unwrap();
    zone.spaces.open(space);
    let entry = zone
        .space_entry(std::num::NonZeroU64::new(mm).unwrap())
        .unwrap();
    entry
        .admit_notifications(
            std::num::NonZeroU64::MIN,
            &carrick_sched_core::BoundedSpin(0),
            &|effects| {
                let _ = effects.deliver_handbacks(&mut |_| {});
            },
        )
        .unwrap();
    let source = entry.live_notifications().unwrap();
    let identity = ThreadIdentity {
        tid: 41,
        serial: 101,
        mm,
        file_table: 5,
        generation: 1,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 0,
        lifecycle_page: 0,
        control_slot: 0,
    };
    let record = zone.current_or_new(slot, identity).unwrap();
    let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
        let _ = effects.deliver_handbacks(&mut |_| {});
    };
    let mut early_probes = 0;
    let mut early_enrollments = 0;
    let early: EditWaitOutcome<()> = coordinate_anonymous_edit_wait(
        &source,
        None,
        || {
            early_probes += 1;
            if early_probes == 1 {
                Some(Some(SpaceWaitCause::Reservations))
            } else {
                Some(None)
            }
        },
        |key, snapshot, operation| {
            early_enrollments += 1;
            source
                .reserve(SpaceWaitCause::Reservations)
                .publish(carrick_sched_core::Waker::Host, &complete);
            let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, operation, None);
            match park_object_record_rechecked(
                &zone,
                slot,
                request,
                &complete,
                || Ok((record, false)),
                || panic!("an advanced revision must refuse before enrollment"),
            ) {
                Ok(_) => panic!("a release before enrollment cannot leave the caller parked"),
                Err(error) => {
                    assert_eq!(
                        error.0,
                        carrick_sched_core::object_wait::ObjectWaitError::Changed
                    );
                    Err(error)
                }
            }
        },
    );
    assert_eq!(early, EditWaitOutcome::NoConflict);
    assert_eq!((early_probes, early_enrollments), (2, 1));
    assert!(!zone.record(record).has_object_operation());

    let mut probes = 0;
    let mut enrollments = 0;
    let outcome: EditWaitOutcome<()> = coordinate_anonymous_edit_wait(
        &source,
        None,
        || {
            probes += 1;
            if probes == 1 {
                Some(Some(SpaceWaitCause::Reservations))
            } else {
                Some(None)
            }
        },
        |key, snapshot, operation| {
            enrollments += 1;
            let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, operation, None);
            match park_object_record_rechecked(
                &zone,
                slot,
                request,
                &complete,
                || Ok((record, false)),
                || {
                    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);
                    source
                        .reserve(SpaceWaitCause::Reservations)
                        .publish(carrick_sched_core::Waker::Host, &complete);
                    source.observe(SpaceWaitCause::Reservations) == snapshot.observed()
                },
            ) {
                Ok(_) => panic!("a release after enrollment cannot leave the caller parked"),
                Err(error) => {
                    assert_eq!(
                        error.0,
                        carrick_sched_core::object_wait::ObjectWaitError::Changed
                    );
                    Err(error)
                }
            }
        },
    );
    assert_eq!(outcome, EditWaitOutcome::NoConflict);
    assert_eq!((probes, enrollments), (2, 1));
    assert_eq!(
        zone.object_queue_census(source.key(SpaceWaitCause::Reservations).index())
            .unwrap()
            .waiters,
        0
    );
    assert!(!matches!(
        zone.record(record).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));
    assert!(!zone.record(record).has_object_operation());
}

#[test]
fn signal_reexecutes_anonymous_wait_without_effects_or_custody() {
    exercise_anonymous_wait_event(AnonymousWaitEvent::Signal);
}

#[test]
fn exit_drops_anonymous_wait_without_effects_or_custody() {
    exercise_anonymous_wait_event(AnonymousWaitEvent::Exit);
}

#[test]
fn exec_drops_anonymous_wait_without_effects_or_custody() {
    exercise_anonymous_wait_event(AnonymousWaitEvent::Exec);
}

#[test]
fn suspended_turn_completes_only_through_exact_wait_owner() {
    for scale in [1, 2, 8] {
        let mut completions = 0;
        let mut result_writes = 0;
        for generation in 1..=scale {
            let zone = zone();
            let slot = SlotId::new(0);
            let mm = 7 + generation;
            zone.drive(slot, 3, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(slot, mm, None, 0, &carrick_sched_core::OwedPasses::new());
            let here = ExecutionSlot::zone(slot);
            zone.occupancy.vacate_any(here);
            assert!(zone.occupancy.replace(here, 0, mm));
            zone.enter_guest(slot);
            let space = zone.spaces.publish_closed(mm, 0x7000, 0x7000).unwrap();
            zone.spaces.open(space);
            assert!(zone.install_space(slot, mm).is_some());
            let key = ObjectWaitKey::new(1, generation).unwrap();
            let wait = carrick_sched_core::BoundedSpin(1024);
            zone.bind_object_wait(key, &wait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            let guard = zone
                .object_wait(key, &wait, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            let snapshot = guard.snapshot();
            drop(guard);
            let identity = ThreadIdentity {
                tid: 41,
                serial: 100 + generation,
                mm,
                file_table: 5,
                generation,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            };
            let binding = ExecutionBinding {
                task: EntryTaskKey::from_raw(41),
                generation: SnapshotGeneration::from_raw(generation),
                mm: EntryMmKey::from_raw(mm),
                thread_generation: EntryThreadGeneration::from_raw(identity.serial),
            };
            let entry = admit(
                binding,
                Some(carrick_core_abi::BornInZoneSource { zone: &zone, slot }),
            )
            .unwrap();
            let record = zone.current_or_new(slot, identity).unwrap();
            let operation = OperationToken::new(17, generation).unwrap();
            let request = ObjectParkRequest::from_locked_snapshot(
                key,
                unsafe {
                    carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(
                        snapshot,
                    )
                },
                operation,
                None,
            );
            let mut parked =
                park_object_record(&zone, slot, request, &|_| {}, || Ok((record, false))).unwrap();
            assert!(parked.matches(&zone, slot));
            // The entry turn ends here. Its token cannot later take the
            // ordinary path; the record owns the sole remaining operation.
            handoff(entry, parked.take_receipt().unwrap()).unwrap();
            assert!(zone.slot(slot).current().is_none());
            let (wake, _) = notify_object(&zone, slot, key, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            assert_eq!(wake.queued, 1);
            assert_eq!(
                notify_object(&zone, slot, key, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap()
                .0
                .queued,
                0
            );
            assert_eq!(
                zone.switch_in(slot, &carrick_sched_core::OwedPasses::new())
                    .unwrap(),
                record
            );
            for _ in 0..2 {
                if let Some(taken) = take_object_operation(&zone, slot, identity).unwrap() {
                    assert_eq!(taken, OperationToken::new(17, generation).unwrap());
                    completions += 1;
                    result_writes += 1;
                }
            }
        }
        assert_eq!(completions, scale);
        assert_eq!(result_writes, scale);
    }
}

#[test]
fn switched_record_cannot_use_captured_binding_for_ordinary_completion() {
    let original = ExecutionBinding {
        task: EntryTaskKey::from_raw(41),
        generation: SnapshotGeneration::from_raw(11),
        mm: EntryMmKey::from_raw(7),
        thread_generation: EntryThreadGeneration::from_raw(101),
    };
    // Same visible TID, but a different exact execution/MM/thread owner.
    for current in [
        ExecutionBinding {
            generation: SnapshotGeneration::from_raw(12),
            ..original
        },
        ExecutionBinding {
            mm: EntryMmKey::from_raw(8),
            ..original
        },
        ExecutionBinding {
            thread_generation: EntryThreadGeneration::from_raw(102),
            ..original
        },
    ] {
        assert_eq!(
            complete(
                admit::<carrick_sched_core::ThreadCtx>(original, None).unwrap(),
                current,
                None
            ),
            Err(CompletionError::WrongGeneration)
        );
    }
}

#[test]
fn record_owned_entry_does_not_require_host_adoption_generation() {
    use carrick_core::entry::{admit_born_in_zone, complete_born_in_zone};
    use carrick_core_abi::BornInZoneSource;
    let zone = zone();
    let slot = SlotId::new(0);
    let id = ThreadIdentity {
        tid: 41,
        serial: 101,
        mm: 7,
        file_table: 5,
        generation: 0,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 0,
        lifecycle_page: 0x1000,
        control_slot: 0x2000,
    };
    zone.drive(slot, 3, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, id.mm, None, 0, &carrick_sched_core::OwedPasses::new());
    let here = ExecutionSlot::zone(slot);
    zone.occupancy.vacate_any(here);
    assert!(zone.occupancy.replace(here, 0, id.mm));
    zone.enter_guest(slot);
    let space = zone.spaces.publish_closed(id.mm, 0x7000, 0x7000).unwrap();
    zone.spaces.open(space);
    assert!(zone.install_space(slot, id.mm).is_some());
    let record = zone.alloc_record(id).unwrap();
    assert!(
        zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(record)
    );
    let binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(id.tid),
        generation: SnapshotGeneration::from_raw(0),
        mm: EntryMmKey::from_raw(id.mm),
        thread_generation: EntryThreadGeneration::from_raw(id.serial),
    };
    assert!(admit::<carrick_sched_core::ThreadCtx>(binding, None).is_none());
    let source = BornInZoneSource { zone: &zone, slot };
    let token = admit_born_in_zone(binding, source).unwrap();
    assert_eq!(complete_born_in_zone(token, binding, source), Ok(()));
    for stale in [
        ExecutionBinding {
            mm: EntryMmKey::from_raw(8),
            ..binding
        },
        ExecutionBinding {
            thread_generation: EntryThreadGeneration::from_raw(102),
            ..binding
        },
    ] {
        assert!(admit_born_in_zone(stale, source).is_none());
    }
    let token = admit_born_in_zone(binding, source).unwrap();
    assert_eq!(
        zone.claim_for_host(
            zone.record_ref(record),
            None,
            carrick_sched_core::Handback::Signal,
            &carrick_sched_core::BoundedSpin(1024),
            &|owned| {
                let _ = owned.into_parts();
            },
            &carrick_sched_core::OwedPasses::new()
        ),
        carrick_sched_core::HostClaim::El1Held { slot }
    );
    assert!(zone.record(record).host_wanted());
    assert!(admit_born_in_zone(binding, source).is_none());
    assert_eq!(complete_born_in_zone(token, binding, source), Ok(()));
    assert!(
        zone.record(record).host_wanted(),
        "completion must preserve host request"
    );
    assert!(
        matches!(zone.record(record).claim(), carrick_sched_core::Claim::OnCpuRequested { slot: owner, .. } if owner == slot)
    );
    assert_eq!(zone.slot(slot).current(), Some(record));
    let handed_back = zone.record_ref(record);
    assert_eq!(
        zone.handback_current(slot, record),
        carrick_sched_core::CurrentHandback::HandedBack
    );
    // Entry completion does not adopt this birth into the host graph. Its
    // frozen host custody must still authenticate the incarnation at mint.
    assert_eq!(
        zone.record(record).claim(),
        carrick_sched_core::Claim::FirstEntryHost {
            incarnation: handed_back.incarnation
        }
    );
    let record = zone.alloc_record(id).unwrap();
    assert!(
        zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(record)
    );
    let stale = admit_born_in_zone(binding, source).unwrap();
    let key = ObjectWaitKey::new(1, 13).unwrap();
    let wait = carrick_sched_core::BoundedSpin(1024);
    zone.bind_object_wait(key, &wait, &|owned| {
        let _ = owned.into_parts();
    })
    .unwrap();
    let guard = zone
        .object_wait(key, &wait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
    let snapshot = guard.snapshot();
    drop(guard);
    let parked = park_object_record(
        &zone,
        slot,
        ObjectParkRequest::from_locked_snapshot(
            key,
            unsafe {
                carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(
                    snapshot,
                )
            },
            OperationToken::new(17, 13).unwrap(),
            None,
        ),
        &|_| {},
        || Ok((record, false)),
    )
    .unwrap();
    assert!(parked.matches(&zone, slot));
    assert_eq!(
        notify_object(&zone, slot, key, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap()
        .0
        .queued,
        1
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(record)
    );
    assert_eq!(
        complete_born_in_zone(stale, binding, source),
        Err(CompletionError::WrongGeneration),
        "claim seq changed"
    );
    assert!(take_object_operation(&zone, slot, id).unwrap().is_some());
    let token = admit_born_in_zone(binding, source).unwrap();
    let other = zone.alloc_record(id).unwrap();
    zone.clear_current(slot);
    assert!(
        zone.requeue_preempted(slot, other, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(other)
    );
    assert_eq!(
        complete_born_in_zone(token, binding, source),
        Err(CompletionError::WrongGeneration)
    );
    // Adoption publishes a nonzero host generation. The same thread now uses
    // ordinary admission and the Born constructor refuses both representations.
    let adopted = ExecutionBinding {
        generation: SnapshotGeneration::from_raw(11),
        ..binding
    };
    assert!(admit_born_in_zone(adopted, source).is_none());
    assert_eq!(
        complete(
            admit::<carrick_sched_core::ThreadCtx>(adopted, None).unwrap(),
            adopted,
            None
        ),
        Ok(())
    );
    let record = zone
        .alloc_record(ThreadIdentity {
            generation: 11,
            ..id
        })
        .unwrap();
    zone.clear_current(slot);
    assert!(
        zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(record)
    );
    assert!(admit_born_in_zone(binding, source).is_none());
    assert!(admit_born_in_zone(adopted, source).is_none());
}

#[test]
fn ordinary_handoff_rejects_foreign_scheduler_owner() {
    use carrick_core::entry::{prepare_handoff, publish_handoff_park};
    use carrick_core_abi::{BornInZoneSource, EntryRecordGeneration};
    let first = zone();
    let second = zone();
    let slot = SlotId::new(0);
    let identity = ThreadIdentity {
        tid: 41,
        serial: 101,
        mm: 7,
        generation: 11,
        file_table: 5,
        ..ThreadIdentity::default()
    };
    for zone in [&first, &second] {
        zone.drive(slot, 3, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 7, None, 0, &carrick_sched_core::OwedPasses::new());
        let here = ExecutionSlot::zone(slot);
        zone.occupancy.vacate_any(here);
        assert!(zone.occupancy.replace(here, 0, 7));
    }
    let binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(41),
        generation: SnapshotGeneration::from_raw(11),
        mm: EntryMmKey::from_raw(7),
        thread_generation: EntryThreadGeneration::from_raw(101),
    };
    let token = admit(binding, Some(BornInZoneSource { zone: &first, slot })).unwrap();
    let record = second.current_or_new(slot, identity).unwrap();
    let start = prepare_handoff(
        binding,
        BornInZoneSource {
            zone: &second,
            slot,
        },
        record,
    )
    .unwrap();
    let guard = second
        .lock(
            ZoneTables::bucket_of(7, 0x1000),
            &carrick_sched_core::BoundedSpin(1024),
        )
        .unwrap();
    let sequence = second.next_seq(record);
    second
        .enqueue(&guard, record, sequence, 7, 0x1000, u32::MAX, 0)
        .unwrap();
    let receipt = publish_handoff_park(
        start,
        &guard,
        EntryRecordGeneration(sequence),
        &carrick_sched_core::OwedPasses::new(),
    )
    .unwrap();
    assert_eq!(
        handoff(token, receipt),
        Err(CompletionError::WrongGeneration)
    );
}

fn compact_zone() -> Box<ZoneTables<carrick_sched_core::ParkedContextWords>> {
    type CompactZone = ZoneTables<carrick_sched_core::ParkedContextWords>;
    let layout = std::alloc::Layout::new::<CompactZone>();
    // SAFETY: the exact compact-context shared region supports zero init;
    // the allocation has its actual alignment and Box retains its lifetime.
    unsafe {
        let ptr = std::alloc::alloc_zeroed(layout).cast::<CompactZone>();
        assert!(!ptr.is_null());
        Box::from_raw(ptr)
    }
}

fn running_compact(
    zone: &ZoneTables<carrick_sched_core::ParkedContextWords>,
    generation: u64,
) -> (SlotId, carrick_sched_core::RecordId, ExecutionBinding) {
    running_compact_with_identity(zone, generation, |_| {})
}

fn running_compact_with_identity(
    zone: &ZoneTables<carrick_sched_core::ParkedContextWords>,
    generation: u64,
    edit: impl FnOnce(&mut ThreadIdentity),
) -> (SlotId, carrick_sched_core::RecordId, ExecutionBinding) {
    let slot = SlotId::new(1);
    let mut identity = ThreadIdentity {
        tid: 71,
        serial: 113,
        mm: 29,
        file_table: 9,
        generation,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 1 << 1,
        lifecycle_page: 0x1000,
        control_slot: 0x2000,
    };
    edit(&mut identity);
    zone.drive(slot, 3, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(
        slot,
        identity.mm,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    let here = ExecutionSlot::zone(slot);
    zone.occupancy.vacate_any(here);
    assert!(zone.occupancy.replace(here, 0, identity.mm));
    zone.enter_guest(slot);
    let space = zone
        .spaces
        .publish_closed(identity.mm, 0x9000, 0x9000)
        .unwrap();
    zone.spaces.open(space);
    assert!(zone.install_space(slot, identity.mm).is_some());
    let record = zone.alloc_record(identity).unwrap();
    assert!(
        zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(record)
    );
    (
        slot,
        record,
        ExecutionBinding {
            task: EntryTaskKey::from_raw(identity.tid),
            generation: SnapshotGeneration::from_raw(generation),
            mm: EntryMmKey::from_raw(identity.mm),
            thread_generation: EntryThreadGeneration::from_raw(identity.serial),
        },
    )
}

#[test]
fn terminal_park_hands_back_only_an_exact_requested_owner() {
    use carrick_core::entry::{prepare_handoff, publish_handoff_park};
    use carrick_core_abi::{BornInZoneSource, EntryRecordGeneration};
    use carrick_sched_core::object_wait::OwnerEntry;
    use carrick_sched_core::{Claim, Handback, HostClaim, ShortLockSpin};

    for (terminal, owner_continuation, wrong_guard) in [
        (true, true, false),
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let zone = compact_zone();
        let foreign = compact_zone();
        let (slot, record, binding) = running_compact(&zone, 19);
        let source = BornInZoneSource { zone: &zone, slot };
        let start = prepare_handoff(binding, source, record).unwrap();
        let reference = zone.record_ref(record);
        assert!(
            matches!(zone.claim_for_host(reference, None, Handback::Control, &ShortLockSpin, &|owned| { let _ = owned.into_parts(); }, &carrick_sched_core::OwedPasses::new()),
            HostClaim::El1Held { slot: owner } if owner == slot)
        );
        if owner_continuation {
            // SAFETY: this exact fixture still owns the running record.
            unsafe {
                zone.record(record)
                    .publish_owner_continuation(OwnerEntry::Syscall)
            };
        }
        let guard = zone
            .lock(ZoneTables::bucket_of(29, 0x1000), &ShortLockSpin)
            .unwrap();
        let sequence = zone.next_seq(record);
        zone.enqueue(&guard, record, sequence, 29, 0x1000, u32::MAX, 0)
            .unwrap();
        let foreign_guard = foreign
            .lock(ZoneTables::bucket_of(29, 0x1000), &ShortLockSpin)
            .unwrap();
        let selected_guard = if wrong_guard { &foreign_guard } else { &guard };
        let receipt = if terminal {
            carrick_core::terminal::park_process_exit(
                start,
                selected_guard,
                EntryRecordGeneration(sequence),
                &carrick_sched_core::OwedPasses::new(),
            )
        } else {
            publish_handoff_park(
                start,
                selected_guard,
                EntryRecordGeneration(sequence),
                &carrick_sched_core::OwedPasses::new(),
            )
        };
        let accepted = terminal && owner_continuation && !wrong_guard;
        assert_eq!(receipt.is_some(), accepted);
        if accepted {
            assert_eq!(zone.slot(slot).current(), None);
            assert_eq!(zone.record(record).entry_count(), 0);
            assert_eq!(
                zone.take_service_head(slot, &carrick_sched_core::OwedPasses::new()),
                Some(reference)
            );
            assert!(zone.live(reference).is_some());
        } else {
            assert_eq!(zone.slot(slot).current(), Some(record));
            assert!(matches!(
                zone.record(record).claim(),
                Claim::OnCpuRequested { .. }
            ));
        }
    }
}

#[test]
fn compact_born_entry_parks_with_actual_handoff_receipt() {
    use carrick_core::entry::{
        admit_born_in_zone, handoff_born_in_zone, prepare_handoff, publish_handoff_park,
    };
    use carrick_core_abi::{BornInZoneSource, EntryRecordGeneration};
    let zone = compact_zone();
    let (slot, record, binding) = running_compact(&zone, 0);
    let source = BornInZoneSource { zone: &zone, slot };
    let token = admit_born_in_zone(binding, source).unwrap();
    assert!(
        admit_born_in_zone(
            ExecutionBinding {
                mm: EntryMmKey::from_raw(30),
                ..binding
            },
            source
        )
        .is_none()
    );
    let start = prepare_handoff(binding, source, record).unwrap();
    let guard = zone
        .lock(
            ZoneTables::bucket_of(binding.mm.raw(), 0x1000),
            &carrick_sched_core::BoundedSpin(1024),
        )
        .unwrap();
    let sequence = zone.next_seq(record);
    zone.enqueue(
        &guard,
        record,
        sequence,
        binding.mm.raw(),
        0x1000,
        u32::MAX,
        0,
    )
    .unwrap();
    let receipt = publish_handoff_park(
        start,
        &guard,
        EntryRecordGeneration(sequence),
        &carrick_sched_core::OwedPasses::new(),
    )
    .unwrap();
    assert!(
        matches!(zone.record(record).claim(), carrick_sched_core::Claim::Parked { seq } if seq == sequence)
    );
    handoff_born_in_zone(token, receipt).unwrap();
}

#[test]
fn compact_ordinary_entry_retires_with_actual_handoff_receipt() {
    use carrick_core::entry::{prepare_handoff, retire_current};
    use carrick_core_abi::BornInZoneSource;
    let zone = compact_zone();
    let (slot, record, binding) = running_compact(&zone, 19);
    let source = BornInZoneSource { zone: &zone, slot };
    let token = admit(binding, Some(source)).unwrap();
    assert!(
        prepare_handoff(
            ExecutionBinding {
                thread_generation: EntryThreadGeneration::from_raw(114),
                ..binding
            },
            source,
            record
        )
        .is_none()
    );
    let receipt = retire_current(
        binding,
        source,
        record,
        &carrick_sched_core::OwedPasses::new(),
    )
    .unwrap();
    assert!(zone.slot(slot).current().is_none());
    handoff(token, receipt).unwrap();
    assert!(
        retire_current(
            binding,
            source,
            record,
            &carrick_sched_core::OwedPasses::new()
        )
        .is_none()
    );
}

#[test]
fn compact_handoff_rejects_stale_record_incarnation_receipt() {
    use carrick_core::entry::{admit_born_in_zone, handoff_born_in_zone, retire_current};
    use carrick_core_abi::{BornInZoneSource, EntryHandoffReceipt};
    let zone = compact_zone();
    let (slot, record, binding) = running_compact(&zone, 0);
    let source = BornInZoneSource { zone: &zone, slot };
    let first = admit_born_in_zone(binding, source).unwrap();
    let captured_record = first.record();
    let receipt = retire_current(
        binding,
        source,
        record,
        &carrick_sched_core::OwedPasses::new(),
    )
    .unwrap();
    handoff_born_in_zone(first, receipt).unwrap();
    let identity = ThreadIdentity {
        tid: binding.task.raw(),
        serial: binding.thread_generation.raw(),
        mm: binding.mm.raw(),
        file_table: 9,
        generation: 0,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 1 << 1,
        lifecycle_page: 0x1000,
        control_slot: 0x2000,
    };
    let replacement = zone.alloc_record(identity).unwrap();
    assert!(
        zone.requeue_preempted(slot, replacement, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(replacement)
    );
    let second = admit_born_in_zone(binding, source).unwrap();
    assert_ne!(captured_record, second.record());
    // SAFETY: test-only adversarial reconstruction of old authenticated bytes;
    // safe production issuance consumes one exact successful transition.
    let replay =
        unsafe { EntryHandoffReceipt::from_published_transition(binding, captured_record) };
    assert_eq!(
        handoff_born_in_zone(second, replay),
        Err(CompletionError::WrongGeneration)
    );
}

#[test]
fn compact_fork_child_gate_releases_owned_wait_with_sourceful_access() {
    use carrick_sched_core::object_wait::OwnedObjectWakeEffects;
    use carrick_sched_core::spaces::notification::SpaceAccess;
    use carrick_sched_core::spaces::notification::{
        SpaceReleaseVenue, SpaceWaitCause, SpaceWakeDelivery,
    };
    use carrick_sched_core::{BoundedSpin, Claim, Waker};
    use core::num::NonZeroU64;
    let zone = compact_zone();
    let (slot, _, _) = running_compact(&zone, 11);
    let index = zone.spaces.publish_closed(41, 0x30000, 0x30000).unwrap();
    let entry = zone.space_entry(NonZeroU64::new(41).unwrap()).unwrap();
    let complete = |effects: OwnedObjectWakeEffects<'_, carrick_sched_core::ParkedContextWords>| {
        let _ = effects.deliver_handbacks(&mut |_| panic!("no host handback admitted"));
    };
    entry
        .admit_notifications(NonZeroU64::MIN, &BoundedSpin(1024), &complete)
        .unwrap();
    let lease = entry.notifications(NonZeroU64::MIN).unwrap();
    let before = lease.observe(SpaceWaitCause::Gate);
    let record = zone
        .alloc_record(ThreadIdentity {
            tid: 72,
            serial: 115,
            mm: 29,
            file_table: 9,
            generation: 11,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 2,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    lease
        .reserve(SpaceWaitCause::Gate)
        .park_host_rechecked(
            before,
            record,
            OperationToken::new(41, 1).unwrap(),
            &complete,
            || true,
        )
        .unwrap();
    let delivered = core::cell::Cell::new(0);
    let handed = core::cell::Cell::new(0);
    let delivery =
        |actual: &ZoneTables<carrick_sched_core::ParkedContextWords>,
         waker,
         effects: OwnedObjectWakeEffects<'_, carrick_sched_core::ParkedContextWords>| {
            assert!(core::ptr::eq(actual, &*zone));
            assert_eq!(waker, Waker::El1 { slot });
            let (_, work) = effects.deliver_handbacks(&mut |actual| {
                assert_eq!(actual.id, record);
                handed.set(handed.get() + 1);
            });
            assert!(!work.queued_own);
            delivered.set(delivered.get() + 1);
        };
    let access = SpaceAccess::notified(SpaceReleaseVenue {
        zone: &zone,
        waker: Waker::El1 { slot },
        deliver: SpaceWakeDelivery::Captured(&delivery),
    });
    access.open(index);
    assert_eq!(zone.spaces.gate(index), 0);
    assert_ne!(lease.observe(SpaceWaitCause::Gate), before);
    assert!(zone.spaces.grant(index, 41).is_some());
    assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
    assert_eq!(handed.get(), 1);
    assert_eq!(delivered.get(), 1);
}

#[test]
fn terminal_member_proof_precedes_lifecycle_receipt_after_record_release() {
    use carrick_core::terminal::{
        Live, MissingContinuationVerdict, TerminalCustody, Thread, ThreadBirthIdentity,
        ThreadTerminalIdentity, missing_zone_continuation,
    };
    use carrick_el1_abi::{Lifecycle, ThreadControlSlot, ThreadLifecyclePage};
    let zone = compact_zone();
    let (slot, record, binding) = running_compact(&zone, 0);
    let reference = zone.record_ref(record);
    let source = carrick_core_abi::BornInZoneSource { zone: &zone, slot };
    let member = ThreadControlSlot::new();
    let birth = ThreadBirthIdentity::from_parts(
        binding.task,
        carrick_core_abi::BirthSerial::of_task(
            carrick_sched_core::process::TaskSerial::from_raw_u64(11).unwrap(),
        ),
        binding.thread_generation,
    )
    .unwrap();
    member.publish_host_birth_identity(birth);
    member.bind_zone_record(reference);
    let page = ThreadLifecyclePage::new();
    assert_eq!(page.thread_born(), Some(2));
    let identity = ThreadTerminalIdentity::from_exit(
        binding,
        None,
        carrick_sched_core::process::TerminationStatus::SUCCESS,
    )
    .unwrap();
    let (custody, mut _membership) = TerminalCustody::<Thread, Live>::admitted(identity)
        .begin()
        .reserve_member(&page, &member)
        .unwrap_or_else(|_| panic!("nonfinal member"));
    let classify = || {
        missing_zone_continuation(
            &member,
            birth,
            member.host_birth_identity(),
            reference,
            member.zone_record(),
        )
    };
    assert_eq!(classify(), MissingContinuationVerdict::InvariantViolation);
    let foreign = ExecutionBinding {
        thread_generation: EntryThreadGeneration::from_raw(999),
        ..binding
    };
    assert!(
        custody
            .retire_zone_current(
                &member,
                &mut _membership,
                foreign,
                source,
                record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_err()
    );
    assert_eq!(classify(), MissingContinuationVerdict::InvariantViolation);
    custody
        .retire_zone_current(
            &member,
            &mut _membership,
            binding,
            source,
            record,
            &carrick_sched_core::OwedPasses::new(),
        )
        .unwrap();
    assert!(zone.live(reference).is_none());
    assert_eq!(
        carrick_core::lifecycle::recorded_member_exit_kind(&member, None),
        carrick_core::lifecycle::MemberExitKind::Active
    );
    assert_eq!(
        classify(),
        MissingContinuationVerdict::Terminal,
        "record release must never precede retained terminal proof"
    );
    drop(_membership);
    assert_eq!(
        page.live(),
        1,
        "released terminal membership must not refund on drop"
    );
    let host = carrick_core::terminal::reserve_host_thread_exit_membership(&page, &member)
        .unwrap_or_else(|_| panic!("native reservation also owns host graph cleanup"));
    assert_eq!(
        page.live(),
        1,
        "host must not reserve native membership twice"
    );
    host.commit_zone_retirement(&carrick_core::lifecycle::RegistryWriteHeld::for_test())
        .publish();
    assert_eq!(page.live(), 1, "native page retirement is still pending");
    let again = carrick_core::terminal::reserve_host_thread_exit_membership(&page, &member)
        .unwrap_or_else(|_| panic!("graph cleanup must preserve native provenance"));
    assert_eq!(page.live(), 1);
    again.publish();
}

#[test]
fn committed_host_zone_retirement_never_refunds_or_borrows_native_membership() {
    use carrick_core::terminal::reserve_host_thread_exit_membership;
    use carrick_el1_abi::{Lifecycle, ThreadControlSlot, ThreadLifecyclePage};
    let page = ThreadLifecyclePage::new();
    let member = ThreadControlSlot::new();
    assert_eq!(page.thread_born(), Some(2));
    drop(reserve_host_thread_exit_membership(&page, &member).unwrap_or_else(|_| panic!("reserve")));
    assert_eq!(page.live(), 2, "uncommitted preparation refunds membership");
    let committed = reserve_host_thread_exit_membership(&page, &member)
        .unwrap_or_else(|_| panic!("reserve"))
        .commit_zone_retirement(&carrick_core::lifecycle::RegistryWriteHeld::for_test());
    assert_eq!(page.live(), 1);
    assert!(
        reserve_host_thread_exit_membership(&page, &member).is_err(),
        "host intent cannot borrow a native-owned reservation"
    );
    drop(committed);
    assert_eq!(
        page.live(),
        1,
        "committed terminal ownership cannot refund live"
    );
}

/// Two live scheduler members share a lifecycle page. Keep both exit tokens
/// alive across the attempted release: destructor timing must not hide the
/// queue-publication window.
#[test]
fn requeued_terminal_attempt_restores_membership_and_admission_before_return() {
    terminal_attempt(TerminalAttempt::Requeue);
}
#[test]
fn refused_requeue_lock_keeps_membership_and_admission_for_commit() {
    terminal_attempt(TerminalAttempt::LockRefused);
}
#[test]
fn host_home_terminal_release_commits_the_same_exit_ownership() {
    terminal_attempt(TerminalAttempt::HostHome);
}

#[test]
fn losing_requeue_cas_keeps_membership_and_admission_for_commit() {
    terminal_attempt(TerminalAttempt::CasLost);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TerminalAttempt {
    Requeue,
    LockRefused,
    HostHome,
    CasLost,
}

fn terminal_attempt(mode: TerminalAttempt) {
    let refuse_lock = mode == TerminalAttempt::LockRefused;
    let host_home = mode == TerminalAttempt::HostHome;
    let lose_cas = mode == TerminalAttempt::CasLost;
    use carrick_core::lifecycle::{EntryRef, MemberControl, MemberExitCustody};
    use carrick_core::terminal::{Live, TerminalCustody, Thread, ThreadTerminalIdentity};
    use carrick_el1_abi::{Lifecycle, ThreadLifecyclePage};
    use carrick_sched_core::{BoundedSpin, Claim, WakeEffects};
    struct Member(MemberExitCustody, EntryRef);
    impl MemberControl for Member {
        fn member_entry(&self) -> Option<EntryRef> {
            Some(self.1)
        }
        fn exit_custody(&self) -> &MemberExitCustody {
            &self.0
        }
        fn host_retirement(&self) -> Option<carrick_core::terminal::HostThreadRetirementReceipt> {
            None
        }
    }
    let zone = compact_zone();
    let (slot, record, binding) = running_compact(&zone, 19);
    let mut peer_identity = zone.record(record).identity();
    peer_identity.tid += 1;
    peer_identity.serial += 1;
    let peer = zone.alloc_record(peer_identity).unwrap();
    assert!(
        zone.requeue_preempted(SlotId::new(2), peer, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    let page = ThreadLifecyclePage::new();
    assert_eq!(page.thread_born(), Some(2));
    let entry = page.reserve_stock(0).unwrap();
    page.transition(
        entry,
        &[carrick_core::lifecycle::EntryState::Stocking],
        carrick_core::lifecycle::EntryState::Reserved,
        std::sync::atomic::Ordering::Release,
    )
    .unwrap();
    let claim = page.claim(entry).unwrap();
    page.complete_birth(claim).unwrap();
    page.publish(entry).unwrap();
    let member = Member(MemberExitCustody::new(), entry);
    let record = if host_home {
        let id = zone.record(record).identity();
        assert_eq!(
            zone.release_current(
                slot,
                record,
                &BoundedSpin(1024),
                &carrick_sched_core::OwedPasses::new()
            ),
            carrick_sched_core::CurrentRelease::Released
        );
        zone.current_or_new(slot, id).unwrap()
    } else {
        let key = ObjectWaitKey::new(41, 1).unwrap();
        zone.bind_object_wait(key, &BoundedSpin(1024), &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        {
            let guard = zone
                .object_wait(key, &BoundedSpin(1024), &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            guard
                .park(
                    guard.snapshot(),
                    record,
                    OperationToken::new(41, 1).unwrap(),
                )
                .unwrap();
        }
        zone.clear_current(slot);
        {
            let guard = zone
                .object_wait(key, &BoundedSpin(1024), &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            assert_eq!(
                guard
                    .notify_object(slot, &mut WakeEffects::default())
                    .unwrap()
                    .queued,
                1
            );
        }
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
            Some(record)
        );
        record
    };
    let identity = ThreadTerminalIdentity::from_exit(
        binding,
        Some(entry),
        carrick_sched_core::process::TerminationStatus::SUCCESS,
    )
    .unwrap();
    let (custody, mut membership) = TerminalCustody::<Thread, Live>::admitted(identity)
        .begin()
        .reserve_member(&page, &member)
        .unwrap_or_else(|_| panic!("member reservation"));
    let mut admission = page.begin_exit(entry).unwrap();
    let retirement = custody
        .zone_retirement(&member, &mut membership, Some(&mut admission))
        .unwrap();
    if lose_cas {
        // Keep the real member/admission tokens on this lane. The peer pauses
        // the actual slot-lock acquisition, then parks/wakes the record through
        // a fresh claim generation using production scheduler operations.
        struct Pause {
            reached: std::sync::mpsc::SyncSender<()>,
            resume: std::sync::mpsc::Receiver<()>,
            once: std::sync::atomic::AtomicBool,
        }
        impl carrick_sched_core::LockWait<carrick_sched_core::ParkedContextWords> for Pause {
            fn wait(&self, _: u32) -> bool {
                if !self.once.swap(true, std::sync::atomic::Ordering::AcqRel) {
                    self.reached.send(()).unwrap();
                    self.resume
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                }
                true
            }
        }
        let (held, held_rx) = std::sync::mpsc::sync_channel(1);
        let (reached, blocked) = std::sync::mpsc::sync_channel(1);
        let (resume, resumed) = std::sync::mpsc::sync_channel(1);
        let wait = Pause {
            reached,
            resume: resumed,
            once: std::sync::atomic::AtomicBool::new(false),
        };
        let zone = &*zone;
        std::thread::scope(|scope| {
            let actor = scope.spawn(move || {
                let passes = carrick_sched_core::OwedPasses::new();
                let guard = zone.slot_lock(slot, &BoundedSpin(1024), &passes).unwrap();
                let before = zone.record(record).claim();
                held.send(()).unwrap();
                blocked
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
                drop(guard);
                passes
                    .deliver(|slot| panic!("no idle scan runs here, yet {slot:?} was owed a pass"));
                // SAFETY: the release lane is paused before its claim CAS;
                // this actor exclusively advances the fixture's native record.
                assert!(unsafe { zone.record(record).take_object_operation() }.is_some());
                let key = ObjectWaitKey::new(42, 1).unwrap();
                zone.bind_object_wait(key, &BoundedSpin(1024), &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
                {
                    let guard = zone
                        .object_wait(key, &BoundedSpin(1024), &|owned| {
                            let _ = owned.into_parts();
                        })
                        .unwrap();
                    guard
                        .park(
                            guard.snapshot(),
                            record,
                            OperationToken::new(42, 1).unwrap(),
                        )
                        .unwrap();
                }
                zone.clear_current(slot);
                {
                    let guard = zone
                        .object_wait(key, &BoundedSpin(1024), &|owned| {
                            let _ = owned.into_parts();
                        })
                        .unwrap();
                    assert_eq!(
                        guard
                            .notify_object(slot, &mut WakeEffects::default())
                            .unwrap()
                            .queued,
                        1
                    );
                }
                assert_eq!(
                    zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
                    Some(record)
                );
                assert_ne!(zone.record(record).claim().seq(), before.seq());
                resume.send(()).unwrap();
            });
            held_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            assert_eq!(
                zone.release_current_with(
                    slot,
                    record,
                    &wait,
                    retirement,
                    &carrick_sched_core::OwedPasses::new()
                ),
                Some(carrick_sched_core::CurrentRelease::Released)
            );
            actor.join().unwrap();
        });
    } else if refuse_lock {
        let passes = carrick_sched_core::OwedPasses::new();
        let guard = zone.slot_lock(slot, &BoundedSpin(1024), &passes).unwrap();
        assert_eq!(
            zone.release_current_with(
                slot,
                record,
                &BoundedSpin(0),
                retirement,
                &carrick_sched_core::OwedPasses::new()
            ),
            Some(carrick_sched_core::CurrentRelease::Released)
        );
        drop(guard);
        passes.deliver(|slot| panic!("no idle scan runs here, yet {slot:?} was owed a pass"));
    } else {
        let released = retirement.retire_current(
            binding,
            carrick_core_abi::BornInZoneSource { zone: &zone, slot },
            record,
            &carrick_sched_core::OwedPasses::new(),
        );
        assert_eq!(released.is_ok(), host_home);
    }
    if refuse_lock || host_home || lose_cas {
        assert_eq!(
            page.live(),
            1,
            "committing release lost its live reservation"
        );
        assert_eq!(
            page.state(0),
            Some((
                entry.generation(),
                carrick_core::lifecycle::EntryState::ExitingPublished
            )),
            "committing release rolled admission back"
        );
        admission.commit_with_member(&member).unwrap();
        membership.publish();
        assert_eq!(page.live(), 1);
        assert_eq!(
            page.state(0),
            Some((
                entry.generation(),
                carrick_core::lifecycle::EntryState::ExitedInZone
            ))
        );
        assert!(zone.live(zone.record_ref(peer)).is_some());
        return;
    }
    assert!(matches!(zone.record(record).claim(), Claim::Queued { .. }));
    assert_eq!(
        page.live(),
        2,
        "requeued record exposed a reserved live unit"
    );
    assert_eq!(
        page.state(0),
        Some((
            entry.generation(),
            carrick_core::lifecycle::EntryState::Published
        )),
        "requeued record exposed exit admission"
    );
    // A fresh owner can reserve immediately, while the old tokens still live.
    drop(
        carrick_core::terminal::reserve_host_thread_exit_membership(&page, &member)
            .unwrap_or_else(|_| panic!("requeued record exposed a native claim")),
    );
    let next_admission = page.begin_exit(entry).unwrap();
    assert!(
        admission.commit_with_member(&member).is_err(),
        "old rollback token published a later owner's exit"
    );
    assert_eq!(
        page.state(0),
        Some((
            entry.generation(),
            carrick_core::lifecycle::EntryState::ExitingPublished
        ))
    );
    drop(next_admission);
    drop(membership);
    assert_eq!(page.live(), 2);
    assert!(zone.live(zone.record_ref(peer)).is_some());
}

#[test]
fn pool_cancellation_refuses_record_release_before_terminal_gate() {
    use carrick_core::terminal::{Live, TerminalCustody, Thread, ThreadTerminalIdentity};
    use carrick_el1_abi::{
        BlockedMask, BornRecord, EntryIdentity, EntryState, Lifecycle, ThreadControlSlot,
        ThreadLifecyclePage,
    };
    let page = ThreadLifecyclePage::new();
    let member = ThreadControlSlot::new();
    let zone = compact_zone();
    let (slot, record, binding) = running_compact_with_identity(&zone, 11, |identity| {
        identity.lifecycle_page = &page as *const _ as u64;
        identity.control_slot = &member as *const _ as u64;
    });
    let reference = zone.record_ref(record);
    let source = carrick_core_abi::BornInZoneSource { zone: &zone, slot };
    let entry = page
        .stock(
            0,
            EntryIdentity {
                tid: 71,
                visible_tid: 71,
                thread_serial: 113,
                birth: carrick_core_abi::BirthSerial::of_task(
                    carrick_sched_core::process::TaskSerial::from_raw_u64(11).unwrap(),
                ),
                uid_credit: 0,
            },
        )
        .unwrap();
    page.bind_control_address(entry, &member as *const _ as u64)
        .unwrap();
    member.reset_for_birth(BlockedMask(0), 0, entry).unwrap();
    member.bind_zone_record(reference);
    let claim = page.claim_any().unwrap();
    assert_eq!(page.thread_born(), Some(2));
    page.record_born(
        claim,
        BornRecord {
            caller_task: 41,
            caller_serial: 101,
            clone_flags: 0x0001_0000,
            clear_child_tid: 0,
            blocked: BlockedMask(0),
        },
    )
    .unwrap();
    let identity = ThreadTerminalIdentity::from_exit(
        binding,
        Some(entry),
        carrick_sched_core::process::TerminationStatus::SUCCESS,
    )
    .unwrap();
    let (custody, mut membership) = TerminalCustody::<Thread, Live>::admitted(identity)
        .begin()
        .reserve_member(&page, &member)
        .unwrap_or_else(|_| panic!("nonfinal member"));
    assert!(matches!(
        custody.retire_zone_current(
            &member,
            &mut membership,
            binding,
            source,
            record,
            &carrick_sched_core::OwedPasses::new()
        ),
        Err(carrick_core::terminal::ZoneRetirementRefusal::HostCustody)
    ));
    assert!(
        zone.live(reference).is_some(),
        "neutral owner must refuse an open pool gate before Free"
    );
    assert_eq!(
        page.state(entry.index()),
        Some((entry.generation(), EntryState::Born))
    );
    drop(membership);
    assert_eq!(
        page.live(),
        2,
        "a refused release must refund its temporary reservation"
    );

    page.close();
    let (custody, mut membership) = TerminalCustody::<Thread, Live>::admitted(identity)
        .begin()
        .reserve_member(&page, &member)
        .unwrap_or_else(|_| panic!("nonfinal closing member"));
    custody
        .retire_zone_current(
            &member,
            &mut membership,
            binding,
            source,
            record,
            &carrick_sched_core::OwedPasses::new(),
        )
        .unwrap();
    carrick_core::lifecycle::retire_cancelled_pool_member(&page, entry, &member, membership)
        .unwrap();
    assert!(zone.live(reference).is_none());
    assert_eq!(
        page.state(entry.index()),
        Some((entry.generation(), EntryState::Reaped))
    );
    assert_eq!(page.live(), 1);
}

mod member_release {
    use carrick_core::lifecycle::{
        MemberControl, MemberControlAuthority, MemberControlCustody, MemberControlRelease,
        MemberExitCustody, MemberReleaseWaiter, arm_member_release,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct Member {
        authority: MemberControlAuthority,
        waiter: MemberReleaseWaiter,
    }
    impl MemberControl for Member {
        fn member_entry(&self) -> Option<carrick_core::lifecycle::EntryRef> {
            None
        }
        fn exit_custody(&self) -> &MemberExitCustody {
            self.authority.custody()
        }
        fn host_retirement(&self) -> Option<carrick_core::terminal::HostThreadRetirementReceipt> {
            None
        }
        fn release_waiter(&self) -> Option<&MemberReleaseWaiter> {
            Some(&self.waiter)
        }
    }
    struct Release<'a> {
        count: AtomicUsize,
        member: &'a Member,
    }
    impl MemberControlRelease for Release<'_> {
        fn released(&self) {
            assert!(
                !self.member.exit_custody().referenced(),
                "publish after returning custody"
            );
            self.count.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn retained_snapshot_publishes_only_after_the_last_pin_is_returned() {
        let member = Member {
            authority: MemberControlAuthority::new(),
            waiter: MemberReleaseWaiter::new(),
        };
        let release = Arc::new(Release {
            count: AtomicUsize::new(0),
            member: &member,
        });
        // SAFETY: the member and release target outlive every pin in this test.
        assert!(!unsafe { arm_member_release(&member, release.clone()) });
        let entry = MemberControlCustody::retain(&member).unwrap();
        let transient = MemberControlCustody::retain(&member).unwrap();
        // SAFETY: all retained pins are returned below, before either borrow ends.
        assert!(unsafe { arm_member_release(&member, release.clone()) });
        // SAFETY: all retained pins are returned below, before either borrow ends.
        assert!(unsafe { arm_member_release(&member, release.clone()) });
        drop(entry);
        assert!(member.exit_custody().referenced());
        assert_eq!(release.count.load(Ordering::SeqCst), 0);
        drop(transient);
        assert!(!member.exit_custody().referenced());
        assert_eq!(release.count.load(Ordering::SeqCst), 1);
        assert!(member.authority.reserve_reset().is_ok());
    }
}

fn deliver_holder_release(
    _: &ZoneTables,
    _: carrick_sched_core::Waker,
    effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>,
) {
    let _ = effects.deliver_handbacks(&mut |_| {});
}

/// A real carrier-stock loan survives root FINISH. Exercise the production
/// settlement refusal, scheduler ticket/revision protocol and original fixed
/// mapping replay, including a loan release in the enrollment gap. Backing
/// and descriptor effects are recorded by this VM-free venue.
#[test]
fn fork_loan_outliving_finish_wakes_and_serves_the_original_mapping() {
    use carrick_core::mm::reservation::{NoRootWait, RootReleaseVenue};
    use carrick_core_abi::{
        Decision, OwedReturnRetirement, Placement, Refusal, ReservationBackingReceipt,
        ReservationCompletion, ReservationMm, ReservationProtection, ReservationRange,
        ReturnJournal, ReturnSettlementRequest, SettlementDoorbellReply,
    };
    use carrick_el1::memory::reservations::{
        Layout, NativeReservationGeometry, SharedReservations,
    };
    use carrick_guest_arch::{
        AddressContext, ContextGeneration, CpuId, FrameGpa, KernelVa, MmGeneration, RootGpa,
    };
    use carrick_hal::fork_stock::{
        ForkControlCapacity, ForkStock, GrantExecution, NoTableLedger, UntaggedRoots,
    };
    use carrick_hal::return_settlement::{
        CowSettled, ExclusionSettlement, ReturnJournalAccess, SettlementLock, doorbell_reply,
        settle_cow_then_returns, settle_ring_owned_returns,
    };
    use carrick_sched_core::spaces::notification::{SpaceAccess, SpaceReleaseVenue};
    use std::cell::{Cell, RefCell};
    use std::num::NonZeroU64;
    type Venue<'a> = RootReleaseVenue<
        'a,
        carrick_personality_linux::mm::LinuxReservationPolicy,
        NativeReservationGeometry,
    >;
    struct Journal<'a>(Venue<'a>, usize, ReservationMm);
    impl ReturnJournalAccess for Journal<'_> {
        type Error = Refusal;
        fn with_journal<R>(
            &self,
            step: impl FnOnce(&mut dyn ReturnJournal) -> Result<R, Refusal>,
        ) -> Result<R, Refusal> {
            step(&mut self.0.lock_returns(self.1, self.2)?)
        }
    }
    struct Backing<'a>(&'a Cell<(usize, usize)>);
    impl OwedReturnRetirement for Backing<'_> {
        type Prepared = usize;
        type Error = ();
        fn prepare(&mut self, request: &ReturnSettlementRequest) -> Result<usize, ()> {
            let pages = request
                .iter()
                .map(|owed| owed.range.len() as usize / 4096)
                .sum();
            let (retired, applied) = self.0.get();
            self.0.set((retired + pages, applied));
            Ok(pages)
        }
        fn apply(&mut self, pages: usize) {
            let (retired, applied) = self.0.get();
            self.0.set((retired, applied + pages));
        }
    }
    struct Settlement<'a> {
        journal: Journal<'a>,
        stock: &'a RefCell<ForkStock<UntaggedRoots>>,
        lock: &'a SettlementLock,
        backing: Backing<'a>,
    }
    impl ExclusionSettlement for Settlement<'_> {
        type Error = ();
        type Returns = SettlementDoorbellReply;
        fn settle_cow_completions(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), ()> {
            Ok(()) // This schedule has no outstanding COW completion.
        }
        fn reclaim_retired_holders(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), ()> {
            Ok(()) // No retired fork holders in this schedule.
        }
        fn settle_owed_returns(
            &mut self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
            cow: &CowSettled<'_>,
        ) -> Result<SettlementDoorbellReply, ()> {
            let guard = self.lock.lock(excluded);
            let loan = self.stock.borrow().loan_names(self.journal.2);
            Ok(doorbell_reply(&settle_ring_owned_returns(
                excluded,
                cow,
                &guard,
                loan,
                &self.journal,
                &mut self.backing,
            ))
            .unwrap())
        }
    }

    for during_enrollment in [false, true] {
        let region = carrick_test_support::TestEl1Region::zeroed();
        assert!(core::mem::size_of::<ZoneTables>() <= carrick_el1_abi::EL1_ZONE_SIZE as usize);
        // SAFETY: the aligned zero-valid ABI records share this owned region,
        // at their production offsets, for the entire schedule.
        let (table, zone) = unsafe {
            (
                &*region
                    .as_ptr()
                    .add(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
                    .cast::<SharedReservations>(),
                &*region
                    .as_ptr()
                    .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                    .cast::<ZoneTables>(),
            )
        };
        let mm = ReservationMm::new(301).unwrap();
        let slot = SlotId::new(0);
        let index = zone
            .spaces
            .publish_closed(mm.raw(), 0x1000, 0x1000)
            .unwrap();
        let release = SpaceReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
                deliver_holder_release,
            ),
        };
        let venue = Venue::new(table, release).unwrap();
        let target = ReservationRange::new(0x100000, 0x101000).unwrap();
        table
            .publish(
                index.index(),
                mm,
                Layout {
                    heap: ReservationRange::new(0x1000, 0x100000).unwrap(),
                    arena: ReservationRange::new(0x100000, 0x1000000).unwrap(),
                    brk: 0x1000,
                    address_limit: u64::MAX,
                    data_limit: u64::MAX,
                    external_address_bytes: 0,
                    external_data_bytes: 0,
                },
            )
            .unwrap();
        {
            let mut root = venue.lock(index.index(), mm, &NoRootWait).unwrap();
            root.import(target, ReservationProtection::READ_WRITE, true)
                .unwrap();
            root.finish_import().unwrap();
        }
        let access = SpaceAccess::notified(release);
        access.open(index);
        let source = zone
            .space_entry(NonZeroU64::new(mm.raw()).unwrap())
            .unwrap()
            .live_notifications()
            .unwrap();
        let page = |pa| RootGpa::page_aligned(FrameGpa::new(pa)).unwrap();
        let binding = ExecutionBinding {
            task: EntryTaskKey::from_raw(41),
            generation: SnapshotGeneration::from_raw(11),
            mm: EntryMmKey::from_raw(mm.raw()),
            thread_generation: EntryThreadGeneration::from_raw(101),
        };
        let execution = GrantExecution::new(
            CpuId::new(0),
            binding,
            AddressContext {
                root: page(0x1000),
                mm: MmGeneration::new(NonZeroU64::new(mm.raw()).unwrap()),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            },
        );
        let mut stock = ForkStock::new(
            NonZeroU64::new(7).unwrap(),
            ForkControlCapacity::unused(0x1_0000_0000),
            UntaggedRoots,
        );
        let base = carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE;
        stock
            .install(
                (0..4).map(|n| page(0x200000 + n * 4096)).collect(),
                carrick_hal::fork_stock::TableReserve::EMPTY,
                vec![
                    carrick_el1_abi::ForkLifecycleLoan::new_for_base(
                        base,
                        KernelVa::new(base + 0x4000),
                        KernelVa::new(base + 0x5000),
                    )
                    .unwrap(),
                ],
            )
            .unwrap();
        let request = carrick_el1_abi::ForkStockRequest {
            binding,
            context: execution.context,
            operation: carrick_el1_abi::PortalOperation {
                carrier: NonZeroU64::new(7).unwrap(),
                mm,
                incarnation: NonZeroU64::MIN,
                sequence: NonZeroU64::new(2).unwrap(),
            },
            parent_generation: venue
                .lock(index.index(), mm, &NoRootWait)
                .unwrap()
                .generation(),
            child_mm: ReservationMm::new(302).unwrap(),
            child_bytes: 8192,
            parent_bytes: 4096,
        };
        let mut exchange = carrick_el1_abi::ForkStockExchange::new(request).unwrap();
        let loan = stock
            .loan(&mut NoTableLedger, execution, &mut exchange, |_| true)
            .unwrap();
        venue
            .lock(index.index(), mm, &NoRootWait)
            .unwrap()
            .begin_fork_publication(loan.request)
            .unwrap();
        let finish_before = source.observe(SpaceWaitCause::PendingEdit);
        venue
            .lock(index.index(), mm, &NoRootWait)
            .unwrap()
            .finish_fork_publication(loan.request.operation)
            .unwrap();
        assert_ne!(source.observe(SpaceWaitCause::PendingEdit), finish_before);
        assert!(
            !venue
                .lock(index.index(), mm, &NoRootWait)
                .unwrap()
                .fork_pending()
        );
        assert!(
            stock.loan_names(mm),
            "FINISH must not settle the carrier loan"
        );
        {
            let mut root = venue.lock(index.index(), mm, &NoRootWait).unwrap();
            let Decision::Work(request) = root.munmap(target).unwrap() else {
                panic!("resident return")
            };
            let owed = root.reserve_return(target).unwrap();
            // SAFETY: the VM-free backing venue models this exact retired leaf.
            let receipt = unsafe {
                ReservationCompletion::after_descriptor_and_backing_commit(
                    request,
                    ReservationBackingReceipt {
                        receipt: request.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            root.complete_deferring_return(receipt, owed).unwrap();
        }
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(
            slot,
            mm.raw(),
            None,
            0,
            &carrick_sched_core::OwedPasses::new(),
        );
        let here = ExecutionSlot::zone(slot);
        zone.occupancy.vacate_any(here);
        assert!(zone.occupancy.replace(here, 0, mm.raw()));
        zone.enter_guest(slot);
        let record = zone
            .current_or_new(
                slot,
                ThreadIdentity {
                    tid: 41,
                    serial: 101,
                    mm: mm.raw(),
                    file_table: 5,
                    generation: 11,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                },
            )
            .unwrap();
        let stock = RefCell::new(stock);
        let lock = SettlementLock::new();
        let counts = Cell::new((0, 0));
        let drivers = Cell::new(0);
        let mut probe = || {
            let mut root = venue.lock(index.index(), mm, &NoRootWait).unwrap();
            assert_eq!(
                root.mmap(
                    Placement::Fixed(target.start()),
                    target.len(),
                    ReservationProtection::READ_WRITE
                ),
                Err(Refusal::Busy)
            );
            let claim = root.claim_return_settlement(u32::from(slot.raw())).unwrap();
            drop(root);
            let exclusion = access.try_exclude_editor(index, mm.raw()).unwrap();
            let reply = settle_cow_then_returns(
                &mut Settlement {
                    journal: Journal(venue, index.index(), mm),
                    stock: &stock,
                    lock: &lock,
                    backing: Backing(&counts),
                },
                exclusion.proof(),
            )
            .unwrap();
            drop(exclusion);
            assert!(table.release_return_settlement(claim));
            release.publish(source.reserve(SpaceWaitCause::Reservations));
            drivers.set(drivers.get() + 1);
            Some(match reply {
                SettlementDoorbellReply::ForkLoanPending => Some(SpaceWaitCause::PendingEdit),
                SettlementDoorbellReply::Settled => None,
                _ => panic!("unexpected settlement reply: {reply:?}"),
            })
        };
        let mut lifecycle_region = carrick_test_support::TestEl1Region::zeroed();
        let lifecycle_ptr = lifecycle_region.as_mut_ptr();
        // SAFETY: this aligned region is retained for the whole abort and
        // backs the fixture's lifecycle page and control guest addresses.
        let lifecycle_window = unsafe {
            carrick_hal::fork_stock::LifecycleWindow::new(
                core::ptr::NonNull::new(lifecycle_ptr).unwrap(),
                base + 0x4000,
                0x4000,
            )
        };
        // The outstanding guest loan has initialized its retained page.
        unsafe { *lifecycle_ptr = 0x5a };
        let finish_loan = || {
            let mut abort = carrick_el1_abi::ForkStockSettlement::abort(loan);
            let mut sink = carrick_hal::fork_stock::DropReleases::new(stock.borrow().carrier());
            stock
                .borrow_mut()
                .settle(
                    &mut NoTableLedger,
                    execution,
                    &mut abort,
                    |_| true,
                    |_| true,
                    lifecycle_window,
                    &mut sink,
                )
                .unwrap();
            assert_eq!(unsafe { *lifecycle_ptr }, 0, "abort scrubbed the loan");
            assert!(!stock.borrow().loan_names(mm));
            release.publish(source.reserve(SpaceWaitCause::PendingEdit));
        };
        let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        let pending = source.key(SpaceWaitCause::PendingEdit);
        let outcome =
            coordinate_anonymous_edit_wait(&source, None, &mut probe, |key, snapshot, token| {
                assert_eq!(key, pending);
                assert_eq!(counts.get(), (0, 0), "a pending loan settles no frame");
                if during_enrollment {
                    finish_loan();
                }
                park_object_record(
                    zone,
                    slot,
                    ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None),
                    &complete,
                    || Ok((record, false)),
                )
            });
        if during_enrollment {
            assert!(matches!(outcome, EditWaitOutcome::NoConflict));
        } else {
            assert!(matches!(outcome, EditWaitOutcome::Parked(_)));
            assert!(matches!(
                zone.record(record).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ));
            assert!(stock.borrow().loan_names(mm));
            finish_loan();
            assert!(!matches!(
                zone.record(record).claim(),
                carrick_sched_core::Claim::Parked { .. }
            ));
            assert_eq!(
                zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
                Some(record)
            );
            let resumed = OperationToken::anonymous_edit(pending).unwrap();
            let replay: EditWaitOutcome<()> =
                coordinate_anonymous_edit_wait(&source, Some(resumed), &mut probe, |_, _, _| {
                    panic!("settled loan must not repark")
                });
            assert_eq!(replay, EditWaitOutcome::NoConflict);
        }
        let mut root = venue.lock(index.index(), mm, &NoRootWait).unwrap();
        let Decision::Work(request) = root
            .mmap(
                Placement::Fixed(target.start()),
                target.len(),
                ReservationProtection::READ_WRITE,
            )
            .unwrap()
        else {
            panic!("original mapping replay")
        };
        assert_eq!(request.range, target);
        // SAFETY: the recording venue has committed this exact replacement.
        let receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        assert_eq!(root.complete(receipt).unwrap(), target.start());
        drop(root);
        assert_eq!(drivers.get(), 2, "refuse once, then settle once");
        assert_eq!(counts.get(), (1, 1));
        assert_eq!(
            carrick_core::wait::complete_anonymous_edit_replay(zone, slot, mm.raw()).unwrap(),
            !during_enrollment
        );
        assert!(!carrick_core::wait::complete_anonymous_edit_replay(zone, slot, mm.raw()).unwrap());
    }
}

/// Retirement in the gap between a carrier's refusal and enrollment must
/// invalidate the old wait authority. Exercise the production coordinator
/// and notification retirement, then force reuse of the same physical entry.
/// This reduces the notification boundary; it does not execute exit_group.
#[test]
fn retiring_holder_during_enrollment_cannot_touch_a_recycled_entry() {
    use carrick_core::wait::coordinate_holder_release_wait;
    use carrick_core_abi::{HolderRefusal, HolderWait, ReservationMm};
    use carrick_sched_core::spaces::notification::{SpaceAccess, SpaceReleaseVenue};
    use std::num::NonZeroU64;

    for refusal in [
        HolderRefusal::Editor,
        HolderRefusal::Reservations,
        HolderRefusal::ForkLoanPending,
    ] {
        let zone = zone();
        let mm = 78;
        let successor = mm + carrick_sched_core::spaces::ADDRESS_SPACES as u64;
        let index = zone.spaces.publish_closed(mm, 0x7000, 0x7000).unwrap();
        let entry = zone.space_entry(NonZeroU64::new(mm).unwrap()).unwrap();
        let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        entry
            .admit_notifications(
                NonZeroU64::MIN,
                &carrick_sched_core::BoundedSpin(0),
                &complete,
            )
            .unwrap();
        let venue = SpaceReleaseVenue {
            zone: &zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
                deliver_holder_release,
            ),
        };
        let access = SpaceAccess::notified(venue);
        access.open(index);
        let mut editor = (refusal == HolderRefusal::Editor).then(|| {
            access
                .try_begin_edit(
                    index,
                    mm,
                    carrick_sched_core::EditorHolder::from_worker(0).unwrap(),
                )
                .unwrap()
        });
        let wait = {
            let source = entry.live_notifications().unwrap();
            HolderWait::new(
                ReservationMm::new(mm).unwrap(),
                refusal,
                source.observe(refusal.cause()).revision(),
            )
        };
        let mut attempts = 0;
        let outcome: EditWaitOutcome<()> =
            coordinate_holder_release_wait(&zone, wait, |_, _, token, still| {
                attempts += 1;
                drop(editor.take());
                zone.spaces.close(index);
                access.retire_entry(index).unwrap();
                assert!(!still(), "retirement invalidates the enrollment probe");
                assert!(
                    zone.spaces.find(mm).is_none(),
                    "retirement unpublishes the entry past the coordinator's borrow"
                );
                Err((
                    carrick_sched_core::object_wait::ObjectWaitError::Changed,
                    token,
                ))
            });
        assert_eq!(attempts, 1);
        assert_eq!(outcome, EditWaitOutcome::NoConflict);
        assert!(zone.spaces.find(mm).is_none());

        let recycled = zone
            .spaces
            .publish_closed(successor, 0x9000, 0x9000)
            .unwrap();
        assert_eq!(recycled, index, "exercise reuse, not another table entry");
        let next = zone
            .space_entry(NonZeroU64::new(successor).unwrap())
            .unwrap();
        next.admit_notifications(
            NonZeroU64::new(2).unwrap(),
            &carrick_sched_core::BoundedSpin(0),
            &complete,
        )
        .unwrap();
        let next_source = next.live_notifications().unwrap();
        let before = next_source.observe(refusal.cause());
        let gate = zone.spaces.gate(recycled);
        assert_ne!(gate, 0, "the successor remains closed");
        assert!(matches!(
            access.try_exclude_editor(index, mm),
            Err(carrick_sched_core::spaces::notification::ExclusionRefusal::Stale)
        ));
        assert_eq!(zone.spaces.gate(recycled), gate);
        let stale: EditWaitOutcome<()> =
            coordinate_holder_release_wait(&zone, wait, |_, _, _, _| {
                panic!("a retired holder cannot enroll on its successor")
            });
        assert_eq!(stale, EditWaitOutcome::NoConflict);
        assert_eq!(zone.spaces.key(recycled), successor);
        assert_eq!(zone.spaces.gate(recycled), gate);
        assert_eq!(next_source.observe(refusal.cause()), before);
        assert_eq!(
            zone.object_queue_census(next_source.key(refusal.cause()).index())
                .unwrap()
                .waiters,
            0
        );
        // The drain's successful exclusion retains the same source custody:
        // retirement cannot recycle its index before its final gate release.
        let exclusion = access.try_exclude_editor(recycled, successor).unwrap();
        drop(next_source);
        access.retire_entry(recycled).unwrap();
        assert!(
            zone.spaces.find(successor).is_none(),
            "retirement unpublishes past the exclusion's retained source"
        );
        drop(exclusion);
        assert!(zone.spaces.find(successor).is_none());
        let third = successor + carrick_sched_core::spaces::ADDRESS_SPACES as u64;
        assert_eq!(
            zone.spaces.publish_closed(third, 0xb000, 0xb000).unwrap(),
            recycled
        );
        assert_eq!(zone.spaces.gate(recycled), gate);
    }
}

/// #1482 P0-1, Busy once, then success, on the ring's production entry: a
/// full owed-return table's waiter enrols on the busy holder's exact
/// `Editor` release (never its own MM's queue), probes the holder's editor
/// word once and parks; only that holder's release wakes it. Once the
/// release has happened, the same wait authority reruns at once (its
/// revision is stale), and a holder whose fence dropped never parks anyone.
#[test]
fn full_table_waiter_parks_on_the_busy_holders_release_until_it_comes() {
    use carrick_core::wait::coordinate_holder_release_wait;
    use carrick_core_abi::{HolderRefusal, HolderWait, ReservationMm};
    let zone = zone();
    let slot = SlotId::new(0);
    let (waiter, holder) = (77u64, 78u64);
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(
        slot,
        waiter,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    let here = ExecutionSlot::zone(slot);
    zone.occupancy.vacate_any(here);
    assert!(zone.occupancy.replace(here, 0, waiter));
    zone.enter_guest(slot);
    let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
        let _ = effects.deliver_handbacks(&mut |_| {});
    };
    for mm in [waiter, holder] {
        let space = zone.spaces.publish_closed(mm, 0x7000, 0x7000).unwrap();
        zone.spaces.open(space);
        zone.space_entry(std::num::NonZeroU64::new(mm).unwrap())
            .unwrap()
            .admit_notifications(
                std::num::NonZeroU64::MIN,
                &carrick_sched_core::BoundedSpin(0),
                &complete,
            )
            .unwrap();
    }
    let own = zone
        .space_entry(std::num::NonZeroU64::new(waiter).unwrap())
        .unwrap()
        .live_notifications()
        .unwrap();
    let entry = zone
        .space_entry(std::num::NonZeroU64::new(holder).unwrap())
        .unwrap();
    let source = entry.live_notifications().unwrap();
    let venue = carrick_sched_core::spaces::notification::SpaceReleaseVenue {
        zone: &zone,
        waker: carrick_sched_core::Waker::Host,
        deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
            deliver_holder_release,
        ),
    };
    let identity = ThreadIdentity {
        tid: 41,
        serial: 101,
        mm: waiter,
        file_table: 5,
        generation: 1,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 0,
        lifecycle_page: 0,
        control_slot: 0,
    };
    let record = zone.current_or_new(slot, identity).unwrap();
    let holder_mm = ReservationMm::new(holder).unwrap();
    let editor_key = source.key(SpaceWaitCause::Editor);

    // A holder whose editor already left never parks anyone.
    let idle = HolderWait::new(
        holder_mm,
        HolderRefusal::Editor,
        source.observe(SpaceWaitCause::Editor).revision(),
    );
    let unparked: EditWaitOutcome<()> =
        coordinate_holder_release_wait(&zone, idle, |_, _, _, _| panic!("no fence, no park"));
    assert_eq!(unparked, EditWaitOutcome::NoConflict);

    // Busy: the holder's ring editor is active when the carrier refuses.
    let editor = zone
        .spaces
        .try_begin_edit_cause(
            entry.index(),
            holder,
            carrick_sched_core::EditorHolder::from_worker(8).unwrap(),
            Some(venue),
        )
        .unwrap();
    let busy = HolderWait::new(
        holder_mm,
        HolderRefusal::Editor,
        source.observe(SpaceWaitCause::Editor).revision(),
    );
    let mut enrolled = Vec::new();
    let outcome = coordinate_holder_release_wait(&zone, busy, |key, snapshot, token, still| {
        enrolled.push(key);
        let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None);
        park_object_record_rechecked(
            &zone,
            slot,
            request,
            &complete,
            || Ok((record, false)),
            still,
        )
    });
    let EditWaitOutcome::Parked(_parked) = outcome else {
        panic!("a busy holder parks the waiter");
    };
    assert_eq!(enrolled, [editor_key], "the holder's queue, exactly once");
    assert_ne!(editor_key, own.key(SpaceWaitCause::Editor));
    assert_eq!(
        zone.object_queue_census(editor_key.index())
            .unwrap()
            .waiters,
        1
    );
    assert!(matches!(
        zone.record(record).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));

    // The holder's release, and only it, wakes the waiter.
    drop(editor);
    assert_eq!(
        zone.object_queue_census(editor_key.index())
            .unwrap()
            .waiters,
        0
    );
    assert!(!matches!(
        zone.record(record).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));

    // The same authority after the release: rerun, no second park.
    let rerun: EditWaitOutcome<()> =
        coordinate_holder_release_wait(&zone, busy, |_, _, _, _| panic!("released: rerun"));
    assert_eq!(rerun, EditWaitOutcome::NoConflict);
}

/// #1482 P0-1: two live processes at a full owed-return table. Each waiter
/// (its own MM, on its own slot) parks on the same busy holder's `Editor`
/// release; the holder's one release wakes both, and neither had a second
/// enrollment while it held.
#[test]
fn two_processes_at_a_full_table_both_park_on_the_holder_and_both_wake() {
    use carrick_core::wait::coordinate_holder_release_wait;
    use carrick_core_abi::{HolderRefusal, HolderWait, ReservationMm};
    let zone = zone();
    let holder = 78u64;
    let waiters = [
        (SlotId::new(0), 77u64, 41u64),
        (SlotId::new(1), 79u64, 42u64),
    ];
    let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
        let _ = effects.deliver_handbacks(&mut |_| {});
    };
    for (slot, mm, _) in waiters {
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, mm, None, 0, &carrick_sched_core::OwedPasses::new());
        let here = ExecutionSlot::zone(slot);
        zone.occupancy.vacate_any(here);
        assert!(zone.occupancy.replace(here, 0, mm));
        zone.enter_guest(slot);
    }
    for mm in [77, 79, holder] {
        let space = zone.spaces.publish_closed(mm, 0x7000, 0x7000).unwrap();
        zone.spaces.open(space);
        zone.space_entry(std::num::NonZeroU64::new(mm).unwrap())
            .unwrap()
            .admit_notifications(
                std::num::NonZeroU64::MIN,
                &carrick_sched_core::BoundedSpin(0),
                &complete,
            )
            .unwrap();
    }
    let entry = zone
        .space_entry(std::num::NonZeroU64::new(holder).unwrap())
        .unwrap();
    let source = entry.live_notifications().unwrap();
    let editor = zone
        .spaces
        .try_begin_edit_cause(
            entry.index(),
            holder,
            carrick_sched_core::EditorHolder::from_worker(8).unwrap(),
            Some(
                carrick_sched_core::spaces::notification::SpaceReleaseVenue {
                    zone: &zone,
                    waker: carrick_sched_core::Waker::Host,
                    deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
                        deliver_holder_release,
                    ),
                },
            ),
        )
        .unwrap();
    let key = source.key(SpaceWaitCause::Editor);
    let mut records = Vec::new();
    let mut parks = Vec::new();
    for (slot, mm, tid) in waiters {
        let record = zone
            .current_or_new(
                slot,
                ThreadIdentity {
                    tid,
                    serial: 100 + tid,
                    mm,
                    file_table: 5,
                    generation: 1,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 0,
                    lifecycle_page: 0,
                    control_slot: 0,
                },
            )
            .unwrap();
        // Each waiter's carrier answer read the holder's revision first.
        let wait = HolderWait::new(
            ReservationMm::new(holder).unwrap(),
            HolderRefusal::Editor,
            source.observe(SpaceWaitCause::Editor).revision(),
        );
        let mut enrollments = 0;
        let outcome = coordinate_holder_release_wait(&zone, wait, |key, snapshot, token, still| {
            enrollments += 1;
            let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None);
            park_object_record_rechecked(
                &zone,
                slot,
                request,
                &complete,
                || Ok((record, false)),
                still,
            )
        });
        let EditWaitOutcome::Parked(parked) = outcome else {
            panic!("waiter {tid} parks on the busy holder");
        };
        assert_eq!(enrollments, 1);
        records.push(record);
        parks.push(parked);
    }
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 2);
    drop(editor);
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
    for record in records {
        assert!(!matches!(
            zone.record(record).claim(),
            carrick_sched_core::Claim::Parked { .. }
        ));
    }
}

/// #3368 P1-5, the model's P15b and P15c (`ParkTakesOwnerSlot` and
/// `ResumeConsumesOwner` at the shared wrappers): under a native service's
/// link-only park the record's operation slot is its owner's. The shared
/// owner-slot wrappers every entry calls (`carrick-el1`'s
/// `sched::object_wait` and `carrick-x86-cpl0`'s anonymous replay) refuse a
/// service-parked record as `Occupied`: `take_object_operation` must not move
/// the owner's token out, and `restore_object_operation` must not install
/// one into an empty owner slot. Once the service's resume consumed the park
/// and its row was discharged, the owner takes back its exact token. Without
/// the refusals the take answers the owner's token to the service, and the
/// restore installs a token the owner never had.
#[test]
fn service_park_refuses_owner_slot_take_and_restore() {
    use carrick_core::wait::restore_object_operation;
    use carrick_sched_core::object_wait::ObjectWaitError;
    for owner_holds_token in [true, false] {
        let zone = zone();
        let slot = SlotId::new(0);
        let generation = 1;
        let mm = 9;
        zone.drive(slot, 3, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, mm, None, 0, &carrick_sched_core::OwedPasses::new());
        let here = ExecutionSlot::zone(slot);
        zone.occupancy.vacate_any(here);
        assert!(zone.occupancy.replace(here, 0, mm));
        zone.enter_guest(slot);
        let space = zone.spaces.publish_closed(mm, 0x7000, 0x7000).unwrap();
        zone.spaces.open(space);
        assert!(zone.install_space(slot, mm).is_some());
        let identity = ThreadIdentity {
            tid: 41,
            serial: 101,
            mm,
            file_table: 5,
            generation,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        };
        let binding = ExecutionBinding {
            task: EntryTaskKey::from_raw(41),
            generation: SnapshotGeneration::from_raw(generation),
            mm: EntryMmKey::from_raw(mm),
            thread_generation: EntryThreadGeneration::from_raw(identity.serial),
        };
        let _entry = admit(
            binding,
            Some(carrick_core_abi::BornInZoneSource { zone: &zone, slot }),
        )
        .unwrap();
        let record = zone.current_or_new(slot, identity).unwrap();
        let owner = || OperationToken::new(17, generation).unwrap();
        if owner_holds_token {
            restore_object_operation(&zone, slot, identity, owner()).unwrap();
        }
        let record_ref = zone.record_ref(record);
        // The production service park's unlinked hold (`hold_service`).
        // SAFETY: this lane runs the exact record it parks.
        let link = unsafe {
            zone.record(record).hold_service_unlinked(
                record_ref,
                std::num::NonZeroU64::new(1).unwrap(),
                ObjectWaitKey::native_service(record_ref).unwrap(),
            )
        }
        .unwrap();
        assert!(zone.record(record).service_parked());
        assert_eq!(
            take_object_operation(&zone, slot, identity),
            Err(ObjectWaitError::Occupied),
            "a take under a service park moved the owner's slot (owner token: {owner_holds_token})"
        );
        let foreign = || OperationToken::new(19, generation).unwrap();
        assert_eq!(
            restore_object_operation(&zone, slot, identity, foreign()),
            Err((ObjectWaitError::Occupied, foreign())),
            "a restore under a service park wrote the owner's slot (owner token: {owner_holds_token})"
        );
        assert_eq!(
            zone.record(record)
                .object_wait_census()
                .map(|c| c.operation),
            owner_holds_token.then(|| owner().index()),
            "the owner's slot is as the owner left it"
        );
        // The service's resume ends the park; its row is discharged once.
        zone.record(record)
            .consume_service_park(link)
            .unwrap()
            .discharge(|_, _| true)
            .unwrap();
        assert_eq!(
            take_object_operation(&zone, slot, identity).unwrap(),
            owner_holds_token.then(owner),
            "the owner takes back its exact token after the service"
        );
    }
}

#[test]
fn gated_switch_in_retries_a_real_install_and_delivers_the_wake_once() {
    use carrick_core::wait::{GatedSwitchIn, admit_gated_switch_in, space_access};
    use carrick_sched_core::{OwedPasses, ShortLockSpin};

    let zone = compact_zone();
    let (slot, record, binding) = running_compact(&zone, 11);
    let mm = core::num::NonZeroU64::new(binding.mm.raw()).unwrap();
    let complete = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, _>| {
        let _ = owned.into_parts();
    };
    let entry = zone.space_entry(mm).unwrap();
    entry
        .admit_notifications(core::num::NonZeroU64::MIN, &ShortLockSpin, &complete)
        .unwrap();
    let access = space_access(&zone, slot, |_, _, effects| {
        let _ = effects.deliver_handbacks(&mut |_| {});
    });

    let passes = OwedPasses::new();
    let address = 0x1000;
    let guard = zone
        .lock(ZoneTables::bucket_of(mm.get(), address), &ShortLockSpin)
        .unwrap();
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, mm.get(), address, u32::MAX, 0)
        .unwrap();
    zone.set_deadline(record, 500);
    zone.arm_timer(slot, record, seq).unwrap();
    assert!(zone.publish_guest_park(&guard, slot, record, seq));
    drop(guard);
    zone.clear_current(slot);

    let result = 0xa92e_175b_c643_f08d;
    assert_eq!(
        zone.expire_timer(
            slot,
            500,
            result,
            &complete,
            &passes,
            &mut Default::default()
        ),
        Ok(true)
    );
    let switched = zone.switch_in_full(slot, &passes).unwrap();
    access.raise(entry.index());
    let mut installs = 0;
    let admitted = admit_gated_switch_in(&zone, slot, mm, switched, &complete, || {
        installs += 1;
        let installed = zone.install_space(slot, mm.get()).is_some();
        if installs == 1 {
            assert!(!installed);
            access.lower(entry.index());
        }
        installed
    });
    assert!(matches!(admitted, GatedSwitchIn::Ready(Some(word)) if word == result));
    assert_eq!(installs, 2);
    assert!(zone.running_record(slot, record).unwrap().unswitch(&passes));
    let resumed = zone.switch_in_full(slot, &passes).unwrap();
    assert_eq!(zone.commit_switch_in(slot, resumed), None);
}

/// What a rechecked park of a running record under a held editor did.
struct HeldEditorPark {
    result: Result<(), carrick_sched_core::object_wait::ObjectWaitError>,
    /// Claim, queue waiters and the record's operation index after the park.
    parked: (carrick_sched_core::Claim, u32, u64),
    /// The same after the editor's release.
    released: (carrick_sched_core::Claim, u32, u64),
    /// The record's link after the park and after the release (0: none).
    links: (u32, u32),
    service_parked: bool,
    /// The operation the record's owner takes back at its rerun.
    taken: Option<(u64, u64)>,
}

#[derive(Clone, Copy, PartialEq)]
enum HeldEditorRecord {
    /// No operation: an ordinary fault or edit wait.
    Plain,
    /// The operation of a wait a caught signal interrupted (#3694).
    OwnsOperation,
    /// As `OwnsOperation`, and a host request claims the running record
    /// inside the park's window.
    OwnsOperationHostRequested,
    /// A native service's link-only park owns the record's link.
    ServiceParked,
}

/// The owner's operation: an adapter-shaped index and a generation with
/// distinct high bits, so a truncated or swapped word cannot pass.
const OWNED_OPERATION: (u64, u64) = (0x4000_0051, 0x8000_0000_0000_0007);

/// One running record on `slot`, its MM's editor held by a foreign worker:
/// park it on the editor's release through the neutral rechecked park, the
/// entry an edit wait and the x86 `#PF` fault waits use, then release.
fn rechecked_park_under_a_held_editor(shape: HeldEditorRecord) -> HeldEditorPark {
    use carrick_sched_core::{Handback, HostClaim, ShortLockSpin};
    let zone = zone();
    let slot = SlotId::new(0);
    let mm = 0x4d01u64;
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, mm, None, 0, &carrick_sched_core::OwedPasses::new());
    zone.enter_guest(slot);
    let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
        let _ = effects.deliver_handbacks(&mut |_| {});
    };
    let space = zone.spaces.publish_closed(mm, 0x7000, 0x7000).unwrap();
    zone.spaces.open(space);
    let entry = zone
        .space_entry(std::num::NonZeroU64::new(mm).unwrap())
        .unwrap();
    entry
        .admit_notifications(
            std::num::NonZeroU64::MIN,
            &carrick_sched_core::BoundedSpin(0),
            &complete,
        )
        .unwrap();
    let source = entry.live_notifications().unwrap();
    let identity = ThreadIdentity {
        tid: 0x4000_0029,
        serial: 0x8000_0065,
        mm,
        file_table: 5,
        generation: 1,
        affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
        affinity: 0,
        lifecycle_page: 0,
        control_slot: 0,
    };
    let record = zone.alloc_record(identity).unwrap();
    assert!(zone.mark_native_owned(record));
    assert!(
        zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
        Some(record)
    );
    assert!(zone.install_space(slot, mm).is_some());
    let reference = zone.record_ref(record);
    let venue = carrick_sched_core::spaces::notification::SpaceReleaseVenue {
        zone: &zone,
        waker: carrick_sched_core::Waker::Host,
        deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
            deliver_holder_release,
        ),
    };
    let editor = zone
        .spaces
        .try_begin_edit_cause(
            entry.index(),
            mm,
            carrick_sched_core::EditorHolder::from_worker(8).unwrap(),
            Some(venue),
        )
        .unwrap();
    let key = source.key(SpaceWaitCause::Editor);
    let observed = source.observe(SpaceWaitCause::Editor);
    match shape {
        HeldEditorRecord::Plain => {}
        HeldEditorRecord::OwnsOperation | HeldEditorRecord::OwnsOperationHostRequested => {
            carrick_core::wait::restore_object_operation(
                &zone,
                slot,
                identity,
                OperationToken::new(OWNED_OPERATION.0, OWNED_OPERATION.1).unwrap(),
            )
            .unwrap();
        }
        HeldEditorRecord::ServiceParked => {
            // The production service park's unlinked hold (`hold_service`).
            // SAFETY: this lane runs the exact record it parks.
            unsafe {
                zone.record(record).hold_service_unlinked(
                    reference,
                    std::num::NonZeroU64::new(1).unwrap(),
                    ObjectWaitKey::native_service(reference).unwrap(),
                )
            }
            .unwrap();
            // The owner's operation beside the service's link.
            // SAFETY: as above.
            unsafe {
                zone.record(record).restore_object_operation(
                    OperationToken::new(OWNED_OPERATION.0, OWNED_OPERATION.1).unwrap(),
                )
            }
            .unwrap();
        }
    }
    let token = OperationToken::metadata_request(observed.revision().max(1)).unwrap();
    // SAFETY: the revision was sampled from this exact queue before the
    // editor's held state was probed, as a fault wait's observation is.
    let snapshot = unsafe {
        carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_owner_state_lock(
            key,
            observed.revision(),
        )
    };
    let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None);
    let state = |zone: &ZoneTables| {
        let rec = zone.record(record);
        let census = rec.object_wait_census();
        (
            (
                rec.claim(),
                zone.object_queue_census(key.index()).unwrap().waiters,
                census.map_or(0, |census| census.operation),
            ),
            census.map_or(0, |census| census.queue),
        )
    };
    let result = park_object_record_rechecked(
        &zone,
        slot,
        request,
        &complete,
        || Ok((record, false)),
        // Under the queue guard, after the enrollment.
        || {
            if shape == HeldEditorRecord::OwnsOperationHostRequested {
                assert!(matches!(
                    zone.claim_for_host(
                        reference,
                        None,
                        Handback::Control,
                        &ShortLockSpin,
                        &|owned| {
                            let _ = owned.into_parts();
                        },
                        &carrick_sched_core::OwedPasses::new()
                    ),
                    HostClaim::El1Held { slot: held } if held == slot
                ));
            }
            true
        },
    )
    .map(|_| ())
    .map_err(|(error, _)| error);
    let (parked, parked_link) = state(&zone);
    drop(editor);
    let (released, released_link) = state(&zone);
    let service_parked = zone.record(record).service_parked();
    let taken = if result.is_ok() {
        assert_eq!(
            zone.switch_in(slot, &carrick_sched_core::OwedPasses::new()),
            Some(record),
            "the released waiter is runnable on its slot"
        );
        // A refused take (a service park owns the slot) reads as no token.
        take_object_operation(&zone, slot, identity)
            .ok()
            .flatten()
            .map(|token| (token.index(), token.generation()))
    } else {
        None
    };
    HeldEditorPark {
        result,
        parked,
        released,
        links: (parked_link, released_link),
        service_parked,
        taken,
    }
}

/// #3694: a running record that still owns the operation of a wait a caught
/// signal interrupted (the handler borrows its execution) can wait again. A
/// fault inside the handler that needs the MM's owner parks by the record's
/// link alone: the owned operation is never replaced or taken, the editor's
/// release makes the record runnable, and the interrupted call's rerun finds
/// its exact token. Before the fix the park's admission refused the record
/// as `Occupied`, which the x86 `#PF` entry reported as
/// `kernel fault policy refused: reason 0x9`.
#[test]
fn rechecked_park_of_a_record_that_owns_an_operation_borrows_only_its_link() {
    use carrick_sched_core::Claim;
    let park = rechecked_park_under_a_held_editor(HeldEditorRecord::OwnsOperation);
    assert_eq!(park.result, Ok(()));
    let (claim, waiters, operation) = park.parked;
    assert!(matches!(claim, Claim::Parked { .. }), "{claim:?}");
    assert_eq!(waiters, 1, "the record waits on the editor's release");
    assert_ne!(park.links.0, 0);
    assert_eq!(
        operation, OWNED_OPERATION.0,
        "the wait must not install its own token over the owner's operation"
    );
    let (claim, waiters, operation) = park.released;
    assert!(
        matches!(claim, Claim::Queued { slot, .. } if slot == SlotId::new(0)),
        "the release must make the waiter runnable: {claim:?}"
    );
    assert_eq!(waiters, 0);
    assert_eq!(park.links.1, 0, "the release ends the borrowed link");
    assert_eq!(operation, OWNED_OPERATION.0);
    assert_eq!(
        park.taken,
        Some(OWNED_OPERATION),
        "the interrupted call's rerun takes back its exact operation"
    );

    // The control: a record that owns nothing installs the wait's own token
    // (a metadata request), which its resume consumes.
    let plain = rechecked_park_under_a_held_editor(HeldEditorRecord::Plain);
    assert_eq!(plain.result, Ok(()));
    assert_eq!(plain.parked.1, 1);
    assert_eq!(plain.parked.2, u64::MAX);
}

/// The refusals beside #3694's borrowed link, each with its state unchanged.
/// A service-parked record's link is its service's, so a second link park
/// is `Occupied`. A host request that claims the running record inside the
/// park's window closes it: nothing stays enrolled and the owner still has
/// its operation.
#[test]
fn rechecked_park_refuses_a_service_parked_or_host_requested_record_unchanged() {
    use carrick_sched_core::Claim;
    use carrick_sched_core::object_wait::ObjectWaitError;
    let slot = SlotId::new(0);

    let service = rechecked_park_under_a_held_editor(HeldEditorRecord::ServiceParked);
    assert_eq!(service.result, Err(ObjectWaitError::Occupied));
    let (claim, waiters, operation) = service.parked;
    assert!(
        matches!(claim, Claim::OnCpu { slot: on, .. } if on == slot),
        "{claim:?}"
    );
    assert_eq!(waiters, 0);
    assert_eq!(operation, OWNED_OPERATION.0);
    assert!(service.service_parked, "the service's park is untouched");
    assert_eq!(service.released.1, 0);

    let requested =
        rechecked_park_under_a_held_editor(HeldEditorRecord::OwnsOperationHostRequested);
    assert_eq!(requested.result, Err(ObjectWaitError::Occupied));
    let (claim, waiters, operation) = requested.parked;
    assert!(
        matches!(claim, Claim::OnCpuRequested { slot: on, .. } if on == slot),
        "the requester keeps its claim: {claim:?}"
    );
    assert_eq!(waiters, 0, "the closed park left its enrollment");
    assert_eq!(requested.links.0, 0, "the closed park left its link");
    assert_eq!(operation, OWNED_OPERATION.0);
}

/// One MM with its notification queues admitted and its editor held by a
/// foreign worker: the bed every #3694 fault-park row runs on.
struct FaultBed<'z> {
    zone: &'z ZoneTables,
    mm: u64,
    editor: ObjectWaitKey,
    gate: ObjectWaitKey,
    /// A rechecked request on `cause`'s queue at its current revision.
    request: &'z dyn Fn(SpaceWaitCause, OperationToken, Option<u64>) -> ObjectParkRequest,
    /// Release the held editor (its venue notifies the `Editor` queue).
    release: &'z dyn Fn(),
    /// Hold the editor again.
    hold: &'z dyn Fn(),
}

fn with_fault_bed(body: impl FnOnce(&FaultBed<'_>)) {
    let zone = zone();
    let mm = 0x4d01u64;
    let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
        let _ = effects.deliver_handbacks(&mut |_| {});
    };
    let space = zone.spaces.publish_closed(mm, 0x7000, 0x7000).unwrap();
    zone.spaces.open(space);
    let entry = zone
        .space_entry(std::num::NonZeroU64::new(mm).unwrap())
        .unwrap();
    entry
        .admit_notifications(
            std::num::NonZeroU64::MIN,
            &carrick_sched_core::BoundedSpin(0),
            &complete,
        )
        .unwrap();
    let source = entry.live_notifications().unwrap();
    let begin =
        || {
            zone.spaces
            .try_begin_edit_cause(
                entry.index(),
                mm,
                carrick_sched_core::EditorHolder::from_worker(8).unwrap(),
                Some(carrick_sched_core::spaces::notification::SpaceReleaseVenue {
                    zone: &zone,
                    waker: carrick_sched_core::Waker::Host,
                    deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(
                        deliver_holder_release,
                    ),
                }),
            )
            .unwrap()
        };
    let editor = std::cell::RefCell::new(Some(begin()));
    let request = |cause: SpaceWaitCause, token: OperationToken, deadline: Option<u64>| {
        let key = source.key(cause);
        let observed = source.observe(cause);
        // SAFETY: the revision was sampled from this exact queue before the
        // held state was probed, as a fault wait's observation is.
        let snapshot = unsafe {
            carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_owner_state_lock(
                key,
                observed.revision(),
            )
        };
        ObjectParkRequest::from_locked_snapshot(key, snapshot, token, deadline)
    };
    let bed = FaultBed {
        zone: &zone,
        mm,
        editor: source.key(SpaceWaitCause::Editor),
        gate: source.key(SpaceWaitCause::Gate),
        request: &request,
        release: &|| drop(editor.borrow_mut().take()),
        hold: &|| {
            let held = begin();
            *editor.borrow_mut() = Some(held);
        },
    };
    body(&bed);
    drop(editor.borrow_mut().take());
}

impl FaultBed<'_> {
    /// A native-owned record of this MM, switched in and committed on `slot`.
    fn run(&self, slot: SlotId, tid: u64) -> (carrick_sched_core::RecordId, ThreadIdentity) {
        let passes = carrick_sched_core::OwedPasses::new();
        let zone = self.zone;
        zone.drive(slot, slot.index() as u64 + 1, &passes);
        zone.publish_slot(slot, self.mm, None, 0, &passes);
        zone.enter_guest(slot);
        let identity = ThreadIdentity {
            tid,
            serial: 0x8000_0065 + tid,
            mm: self.mm,
            file_table: 5,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        };
        let record = zone.alloc_record(identity).unwrap();
        assert!(zone.mark_native_owned(record));
        assert!(zone.requeue_preempted(slot, record, &passes).is_queued());
        assert_eq!(zone.switch_in(slot, &passes), Some(record));
        assert!(zone.install_space(slot, self.mm).is_some());
        (record, identity)
    }

    /// The fault wait's own token: a metadata request, which owns nothing.
    fn fault_token(&self) -> OperationToken {
        OperationToken::metadata_request(0x8000_0000_0000_0031).unwrap()
    }

    /// The production rechecked park (`park_object_record_rechecked`) of
    /// `record` on `slot`; `window` runs under the queue guard, after the
    /// enrollment. A refusal returns the request's token words.
    fn park(
        &self,
        slot: SlotId,
        record: carrick_sched_core::RecordId,
        request: ObjectParkRequest,
        window: impl FnOnce(),
    ) -> Result<(), (carrick_sched_core::object_wait::ObjectWaitError, (u64, u64))> {
        let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
            let _ = effects.deliver_handbacks(&mut |_| {});
        };
        park_object_record_rechecked(
            self.zone,
            slot,
            request,
            &complete,
            || Ok((record, false)),
            || {
                window();
                true
            },
        )
        .map(|_| ())
        .map_err(|(error, token)| (error, (token.index(), token.generation())))
    }

    /// Claim, the record's queue link, its operation words, its handback.
    fn state(
        &self,
        record: carrick_sched_core::RecordId,
    ) -> (
        carrick_sched_core::Claim,
        u32,
        (u64, u64),
        Option<carrick_sched_core::Handback>,
    ) {
        let rec = self.zone.record(record);
        let census = rec.object_wait_census();
        (
            rec.claim(),
            census.map_or(0, |census| census.queue),
            census.map_or((0, 0), |census| {
                (census.operation, census.operation_generation)
            }),
            rec.handback(),
        )
    }

    fn waiters(&self, key: ObjectWaitKey) -> u32 {
        self.zone.object_queue_census(key.index()).unwrap().waiters
    }

    /// Install `operation` as the running record's owned operation.
    fn own(&self, slot: SlotId, identity: ThreadIdentity, operation: (u64, u64)) {
        // SAFETY: the test lane runs this exact record.
        carrick_core::wait::restore_object_operation(
            self.zone,
            slot,
            identity,
            OperationToken::new(operation.0, operation.1).unwrap(),
        )
        .unwrap();
    }
}

/// A second adapter-shaped token, distinct from [`OWNED_OPERATION`] in both
/// words' low and high bits.
const OTHER_OPERATION: (u64, u64) = (0x4000_0052, 0x8000_0000_0000_0009);

/// #3720 review P0-1 (the reviewer's double-resume reproduction). A record
/// whose switch-in consumed a wake and has not committed is not a running
/// record: its slot word still carries the wake flag, so `clear_current`
/// keeps it. The borrowed-link park must refuse it unchanged. Before the
/// fix it parked the record, the release queued it, and a second slot
/// switched it in while the first still named it current.
#[test]
fn fault_park_refuses_a_switch_in_that_has_not_committed_its_wake() {
    use carrick_sched_core::Claim;
    use carrick_sched_core::object_wait::ObjectWaitError;
    with_fault_bed(|bed| {
        let zone = bed.zone;
        let passes = carrick_sched_core::OwedPasses::new();
        let (slot0, slot1) = (SlotId::new(0), SlotId::new(1));
        // The wait a signal interrupts: its metadata token stays on the
        // record, and the switch-in below consumes the `Signal`.
        let (record, _) = interrupted_owner(
            bed,
            slot0,
            carrick_sched_core::Handback::Signal,
            bed.fault_token(),
        );
        zone.drive(slot1, 2, &passes);
        zone.publish_slot(slot1, bed.mm, None, 0, &passes);
        zone.enter_guest(slot1);
        assert!(zone.install_space(slot1, bed.mm).is_some());
        let switched = zone.switch_in_full(slot0, &passes).unwrap();
        assert_eq!(switched.record(), record);
        assert!(
            zone.running_record(slot0, record).is_none(),
            "the row needs a switch-in that still owes its consumed wake"
        );
        assert!(zone.record(record).has_object_operation());
        let before = bed.state(record);
        assert!(matches!(before.0, Claim::OnCpu { slot, .. } if slot == slot0));

        let refused = bed.park(
            slot0,
            record,
            (bed.request)(SpaceWaitCause::Editor, bed.fault_token(), None),
            || {},
        );
        assert_eq!(
            refused.map_err(|(error, _)| error),
            Err(ObjectWaitError::Occupied),
            "an uncommitted switch-in entered the running record's park"
        );
        assert_eq!(bed.state(record), before, "the refusal changed the record");
        assert_eq!(bed.waiters(bed.editor), 0);
        assert_eq!(zone.slot(slot0).current(), Some(record));

        // No second owner: the release finds nobody, and slot 1 runs nothing.
        (bed.release)();
        assert_eq!(
            zone.switch_in(slot1, &passes),
            None,
            "two slots own one record"
        );
        assert_eq!(zone.slot(slot0).current(), Some(record));
        // The switch-in still commits, and delivers the wake it consumed.
        let _ = zone.commit_switch_in(slot0, switched);
        assert!(zone.running_record(slot0, record).is_some());
    });
}

/// #3720 review P0-2. The borrowed link is only for a wait whose own token
/// owns nothing and has no deadline (a fault's metadata request). A token
/// that owns an adapter's operation, and a timed request, are refused on a
/// record that already owns an operation, exactly as before #3694: the
/// caller gets its token back, nothing is enrolled and no timer node is
/// reserved.
#[test]
fn fault_park_never_drops_an_owning_token_or_a_deadline() {
    use carrick_sched_core::object_wait::ObjectWaitError;
    with_fault_bed(|bed| {
        let zone = bed.zone;
        let slot = SlotId::new(0);
        let (record, identity) = bed.run(slot, 0x4000_0029);
        bed.own(slot, identity, OWNED_OPERATION);
        let before = bed.state(record);
        let nodes = zone.timer_node_count();

        let adapter = OperationToken::new(OTHER_OPERATION.0, OTHER_OPERATION.1).unwrap();
        assert_eq!(
            bed.park(
                slot,
                record,
                (bed.request)(SpaceWaitCause::Editor, adapter, None),
                || {}
            ),
            Err((ObjectWaitError::Occupied, OTHER_OPERATION)),
            "a token that owns an adapter operation was dropped"
        );
        assert_eq!(bed.state(record), before);
        assert_eq!(bed.waiters(bed.editor), 0);
        assert_eq!(zone.timer_node_count(), nodes);

        let timed = bed.fault_token();
        let words = (timed.index(), timed.generation());
        assert!(carrick_core::wait::may_time_park(zone, slot));
        assert_eq!(
            bed.park(
                slot,
                record,
                (bed.request)(SpaceWaitCause::Editor, timed, Some(0x1_0000_2710)),
                || {}
            ),
            Err((ObjectWaitError::Occupied, words)),
            "a timed request's deadline was dropped"
        );
        assert_eq!(bed.state(record), before);
        assert_eq!(bed.waiters(bed.editor), 0);
        assert_eq!(
            zone.timer_node_count(),
            nodes,
            "the refused timed park left its timer node reserved"
        );
        assert_eq!(zone.timer_deadline(slot), None);

        // The control: the untimed metadata request borrows the link.
        assert_eq!(
            bed.park(
                slot,
                record,
                (bed.request)(SpaceWaitCause::Editor, bed.fault_token(), None),
                || {}
            ),
            Ok(())
        );
        assert_eq!(bed.state(record).2, OWNED_OPERATION);
        assert_eq!(zone.timer_node_count(), nodes);
    });
}

/// #3720 review P0-3. A borrowed link is not the owned operation's wait: an
/// owner-operation wake that names the record's operation on the queue the
/// link borrows finds no wait to end. Before the fix it took the record by
/// that identity and left the retained flag set on an unlinked record, so
/// its next service hold was refused.
#[test]
fn owner_operation_wake_never_ends_a_borrowed_link() {
    use carrick_sched_core::object_wait::ObjectWaitError;
    use carrick_sched_core::{Claim, Handback, ShortLockSpin};
    for kind in [Handback::Signal, Handback::Timeout, Handback::Resumed] {
        with_fault_bed(|bed| {
            let zone = bed.zone;
            let passes = carrick_sched_core::OwedPasses::new();
            let slot = SlotId::new(0);
            let (record, identity) = bed.run(slot, 0x4000_0029);
            let reference = zone.record_ref(record);
            bed.own(slot, identity, OWNED_OPERATION);
            assert_eq!(
                bed.park(
                    slot,
                    record,
                    (bed.request)(SpaceWaitCause::Editor, bed.fault_token(), None),
                    || {}
                ),
                Ok(())
            );
            let parked = bed.state(record);
            assert!(matches!(parked.0, Claim::Parked { .. }));
            let complete =
                |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
                    let _ = effects.deliver_handbacks(&mut |_| {});
                };
            let operation = OperationToken::new(OWNED_OPERATION.0, OWNED_OPERATION.1)
                .unwrap()
                .identity();
            {
                let guard = if zone.completion_enabled(bed.editor) {
                    zone.object_wait_with_completion(bed.editor, &ShortLockSpin, &complete)
                } else {
                    zone.object_wait(bed.editor, &ShortLockSpin, &complete)
                }
                .unwrap();
                let woken = guard
                    .wake_owner_operation(reference, operation, slot, kind, &passes)
                    .map(|owned| {
                        let _ = owned.deliver_handbacks(&mut |_| {});
                    });
                assert_eq!(
                    woken, None,
                    "{kind:?}: an owner-operation wake ended a borrowed link"
                );
            }
            assert_eq!(bed.state(record), parked, "{kind:?}");
            assert_eq!(bed.waiters(bed.editor), 1);

            // The link's own release still ends it, completely: the record
            // runs, its retained flag is gone (a service hold is admitted)
            // and the interrupted call takes its exact operation once.
            (bed.release)();
            assert_eq!(zone.switch_in(slot, &passes), Some(record));
            assert_eq!(
                take_object_operation(zone, slot, identity)
                    .unwrap()
                    .map(|token| (token.index(), token.generation())),
                Some(OWNED_OPERATION)
            );
            // SAFETY: this lane runs the exact record it holds.
            let held = unsafe {
                zone.record(record).hold_service_unlinked(
                    reference,
                    std::num::NonZeroU64::new(1).unwrap(),
                    ObjectWaitKey::native_service(reference).unwrap(),
                )
            };
            assert!(
                !matches!(held, Err(ObjectWaitError::Occupied)),
                "{kind:?}: the retained flag outlived its link"
            );
        });
    }
}

/// A record whose wait with `token` on its own service queue the host
/// claimed for `kind` and placed back, as an interrupted wait is: queued on
/// `slot`, `token` still its owned operation, `kind` its handback.
fn interrupted_owner(
    bed: &FaultBed<'_>,
    slot: SlotId,
    kind: carrick_sched_core::Handback,
    token: OperationToken,
) -> (carrick_sched_core::RecordId, ThreadIdentity) {
    use carrick_sched_core::{HostClaim, ShortLockSpin};
    let zone = bed.zone;
    let passes = carrick_sched_core::OwedPasses::new();
    let (record, identity) = bed.run(slot, 0x4000_0029);
    let reference = zone.record_ref(record);
    let complete = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_>| {
        let _ = effects.into_parts();
    };
    let own = ObjectWaitKey::native_service(reference).unwrap();
    zone.bind_object_wait(own, &ShortLockSpin, &complete)
        .unwrap();
    {
        let queue = zone.object_wait(own, &ShortLockSpin, &complete).unwrap();
        assert!(
            queue
                .park_rechecked(queue.snapshot(), record, token, || true)
                .is_ok()
        );
    }
    zone.clear_current(slot);
    assert_eq!(
        zone.claim_for_host(reference, None, kind, &ShortLockSpin, &complete, &passes),
        HostClaim::Claimed
    );
    assert!(zone.place_native_handback(reference, &passes).is_some());
    assert_eq!(zone.record(record).handback(), Some(kind));
    assert!(zone.record(record).has_object_operation());
    (record, identity)
}

/// #3720 review P0-4 (2). A live `Signal` or `Timeout` belongs to the
/// operation the record still owns: the borrowed park and its wake keep it,
/// so the interrupted call's rerun still sees why its wait ended.
#[test]
fn fault_park_keeps_a_live_signal_or_timeout_for_the_interrupted_call() {
    use carrick_sched_core::{Claim, Handback};
    for kind in [Handback::Signal, Handback::Timeout] {
        with_fault_bed(|bed| {
            let zone = bed.zone;
            let passes = carrick_sched_core::OwedPasses::new();
            let slot = SlotId::new(0);
            let (record, identity) = interrupted_owner(
                bed,
                slot,
                kind,
                OperationToken::new(OWNED_OPERATION.0, OWNED_OPERATION.1).unwrap(),
            );
            assert_eq!(zone.switch_in(slot, &passes), Some(record));
            assert_eq!(zone.record(record).handback(), Some(kind));
            assert_eq!(
                bed.park(
                    slot,
                    record,
                    (bed.request)(SpaceWaitCause::Editor, bed.fault_token(), None),
                    || {}
                ),
                Ok(())
            );
            let parked = bed.state(record);
            assert!(matches!(parked.0, Claim::Parked { .. }));
            assert_eq!(parked.3, Some(kind), "the park overwrote a live {kind:?}");
            (bed.release)();
            assert_eq!(bed.state(record).3, Some(kind), "the wake overwrote it");
            let resumed = zone.switch_in_full(slot, &passes).unwrap();
            assert_eq!(resumed.record(), record);
            assert_eq!(zone.commit_switch_in(slot, resumed), None);
            assert_eq!(zone.record(record).handback(), Some(kind));
            assert_eq!(
                take_object_operation(zone, slot, identity)
                    .unwrap()
                    .map(|token| (token.index(), token.generation())),
                Some(OWNED_OPERATION)
            );
        });
    }
}

/// #3720 review P0-4 (3). A wait releases execution capacity: with every
/// slot's running record owning an operation and fault-parked behind one
/// held editor, each slot is free (a new thread runs there), the release
/// makes every waiter runnable, and each takes its exact operation once.
#[test]
fn fault_parks_on_every_slot_release_capacity_and_resume_each_operation_once() {
    use carrick_sched_core::Claim;
    const SLOTS: usize = 4;
    with_fault_bed(|bed| {
        let zone = bed.zone;
        let passes = carrick_sched_core::OwedPasses::new();
        let mut waiters = Vec::new();
        for index in 0..SLOTS {
            let slot = SlotId::new(index as u8);
            let (record, identity) = bed.run(slot, 0x4000_0029 + index as u64);
            let owned = (
                OWNED_OPERATION.0 + (index as u64) * 0x10,
                OWNED_OPERATION.1 + index as u64,
            );
            bed.own(slot, identity, owned);
            waiters.push((slot, record, identity, owned));
        }
        for &(slot, record, _, owned) in &waiters {
            assert_eq!(
                bed.park(
                    slot,
                    record,
                    (bed.request)(SpaceWaitCause::Editor, bed.fault_token(), None),
                    || {}
                ),
                Ok(())
            );
            let state = bed.state(record);
            assert!(matches!(state.0, Claim::Parked { .. }));
            assert_eq!(state.2, owned);
            assert_eq!(zone.slot(slot).current(), None, "the slot is not free");
        }
        assert_eq!(bed.waiters(bed.editor), SLOTS as u32);
        // Every slot has capacity: the editor's holder runs on one of them.
        let holder = SlotId::new(SLOTS as u8 - 1);
        let identity = ThreadIdentity {
            tid: 0x4000_0099,
            serial: 0x8000_0199,
            mm: bed.mm,
            file_table: 5,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        };
        let running = zone.alloc_record(identity).unwrap();
        assert!(zone.requeue_preempted(holder, running, &passes).is_queued());
        assert_eq!(zone.switch_in(holder, &passes), Some(running));
        (bed.release)();
        assert_eq!(bed.waiters(bed.editor), 0);
        assert!(zone.requeue_preempted(holder, running, &passes).is_queued());
        for &(slot, record, identity, owned) in &waiters {
            assert!(
                matches!(bed.state(record).0, Claim::Queued { slot: on, .. } if on == slot),
                "{:?}",
                bed.state(record).0
            );
            let mut next = zone.switch_in(slot, &passes);
            if next == Some(running) {
                assert!(zone.requeue_preempted(slot, running, &passes).is_queued());
                next = zone.switch_in(slot, &passes);
            }
            assert_eq!(next, Some(record));
            assert_eq!(bed.state(record).1, 0, "the release ends the borrowed link");
            assert_eq!(
                take_object_operation(zone, slot, identity)
                    .unwrap()
                    .map(|token| (token.index(), token.generation())),
                Some(owned)
            );
            assert_eq!(take_object_operation(zone, slot, identity), Ok(None));
        }
        // A second release finds nobody to wake.
        (bed.hold)();
        (bed.release)();
        for &(_, record, ..) in &waiters {
            assert!(matches!(bed.state(record).0, Claim::OnCpu { .. }));
        }
    });
}

/// #3720 review P0-4 (4). A cancellation while the record's link is
/// borrowed on another queue (`Gate`) than its operation's own ends the
/// borrowed link: the record is the host's, unlinked, its operation still
/// on it for the cancellation's settlement, and the retained flag is gone.
#[test]
fn cancellation_ends_a_borrowed_link_on_another_queue() {
    use carrick_sched_core::object_wait::ObjectWaitError;
    use carrick_sched_core::{Claim, Handback, HostClaim, ShortLockSpin};
    with_fault_bed(|bed| {
        let zone = bed.zone;
        let passes = carrick_sched_core::OwedPasses::new();
        let edit = OperationToken::anonymous_edit(bed.editor).unwrap();
        for (index, owned) in [(edit.index(), edit.generation()), OWNED_OPERATION]
            .into_iter()
            .enumerate()
        {
            let slot = SlotId::new(index as u8);
            let (record, identity) = bed.run(slot, 0x4000_0029 + index as u64);
            let reference = zone.record_ref(record);
            // SAFETY: this lane runs the exact record.
            unsafe {
                zone.record(record).restore_object_operation(if index == 0 {
                    OperationToken::anonymous_edit(bed.editor).unwrap()
                } else {
                    OperationToken::new(owned.0, owned.1).unwrap()
                })
            }
            .unwrap();
            let _ = identity;
            assert_eq!(
                bed.park(
                    slot,
                    record,
                    (bed.request)(SpaceWaitCause::Gate, bed.fault_token(), None),
                    || {}
                ),
                Ok(())
            );
            assert_eq!(bed.waiters(bed.gate), 1);
            assert_eq!(bed.state(record).1, bed.gate.index());
            let claimed = zone.claim_for_host(
                reference,
                None,
                Handback::Cancelled,
                &ShortLockSpin,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &passes,
            );
            let state = bed.state(record);
            assert_eq!(bed.waiters(bed.gate), 0, "the cancel left the link");
            assert_eq!(state.1, 0, "{owned:x?}");
            if index == 0 {
                // An anonymous edit has no effects to settle: the cancelled
                // record retires inside the claim.
                assert_eq!(claimed, HostClaim::Stale);
                assert_eq!(state.0, Claim::Free, "{:?}", state.0);
                assert_eq!(state.2, (0, 0));
                continue;
            }
            // An adapter's operation stays for the cancellation's settlement.
            assert_eq!(claimed, HostClaim::Claimed);
            assert!(matches!(state.0, Claim::Host { .. }), "{:?}", state.0);
            assert_eq!(state.2, owned);
            assert_eq!(state.3, Some(Handback::Cancelled));
            assert!(zone.record(record).is_cancelled());
            // SAFETY: the host owns the claimed record.
            let held = unsafe {
                zone.record(record).hold_service_unlinked(
                    reference,
                    std::num::NonZeroU64::new(1).unwrap(),
                    ObjectWaitKey::native_service(reference).unwrap(),
                )
            };
            assert!(
                !matches!(held, Err(ObjectWaitError::Occupied)),
                "the retained flag outlived the cancelled link"
            );
        }
    });
}

/// How a ring exit's slot changes between the owner's mint and the release.
#[derive(Clone, Copy, Debug, PartialEq)]
enum AfterMint {
    /// Nothing changes: the proof's route releases the record.
    Unchanged,
    /// The retirement names another record with the same identity.
    OtherRecord,
    /// A second live zone has the same numeric slot and record incarnation.
    ForeignZone,
    /// The record was released and its index reused: a stale incarnation.
    Reincarnated,
    /// The slot's current record changed under the proof (a record
    /// switched in over a home proof; the switched record parked).
    CurrentChanged,
    /// The switched record lost its on-CPU claim (requeued).
    ClaimLost,
}

#[test]
fn ring_exit_proof_refuses_the_same_record_in_another_zone() {
    ring_exit_release(true, AfterMint::ForeignZone);
    ring_exit_release(false, AfterMint::ForeignZone);
}

/// #3948 L4d: a ring raw exit releases by the proof its slot owner minted.
/// The home proof vacates the loaded home (nothing switched in) and empties
/// the slot's host record.
#[test]
fn ring_exit_home_proof_vacates_the_loaded_home() {
    ring_exit_release(true, AfterMint::Unchanged);
}

/// The switched proof releases the record switched in on its slot.
#[test]
fn ring_exit_switched_proof_releases_the_switched_in_record() {
    ring_exit_release(false, AfterMint::Unchanged);
}

/// A proof for one record never releases another, on either route.
#[test]
fn ring_exit_proof_refuses_another_record() {
    ring_exit_release(true, AfterMint::OtherRecord);
    ring_exit_release(false, AfterMint::OtherRecord);
}

/// A proof from one slot never authorises a retirement on another, even
/// when each slot runs a record of the same thread identity: the foreign
/// slot's record stays switched in and no terminal is published.
#[test]
fn ring_exit_proof_refuses_another_slot() {
    use carrick_core::lifecycle::{EntryRef, MemberControl, MemberExitCustody};
    use carrick_core::terminal::{
        Live, TerminalCustody, Thread, ThreadTerminalIdentity, ZoneRetirementRefusal,
    };
    use carrick_el1_abi::{Lifecycle, ThreadLifecyclePage};
    struct Leader(MemberExitCustody);
    impl MemberControl for Leader {
        fn member_entry(&self) -> Option<EntryRef> {
            None
        }
        fn exit_custody(&self) -> &MemberExitCustody {
            &self.0
        }
        fn host_retirement(&self) -> Option<carrick_core::terminal::HostThreadRetirementReceipt> {
            None
        }
    }
    let zone = compact_zone();
    let (slot, record, binding) = running_compact(&zone, 19);
    let passes = carrick_sched_core::OwedPasses::new();
    // A second slot runs another record with the same identity.
    let foreign = SlotId::new(2);
    let id = zone.record(record).identity();
    zone.drive(foreign, 4, &passes);
    zone.publish_slot(foreign, id.mm, None, 0, &passes);
    let there = ExecutionSlot::zone(foreign);
    zone.occupancy.vacate_any(there);
    assert!(zone.occupancy.replace(there, 0, id.mm));
    zone.enter_guest(foreign);
    assert!(zone.install_space(foreign, id.mm).is_some());
    let other = zone
        .alloc_record(ThreadIdentity {
            affinity: 1 << 2,
            ..id
        })
        .unwrap();
    assert!(zone.requeue_preempted(foreign, other, &passes).is_queued());
    assert_eq!(zone.switch_in(foreign, &passes), Some(other));
    let proof = zone.exit_release(foreign).unwrap();
    assert_eq!(proof.slot(), foreign);
    let state = || {
        (
            zone.slot(slot).current(),
            zone.record(record).incarnation(),
            zone.slot(foreign).current(),
            zone.record(other).claim(),
            zone.record(other).incarnation(),
        )
    };
    let before = state();
    let page = ThreadLifecyclePage::new();
    assert_eq!(page.thread_born(), Some(2));
    let leader = Leader(MemberExitCustody::new());
    let identity = ThreadTerminalIdentity::from_exit(
        binding,
        None,
        carrick_sched_core::process::TerminationStatus::exited(3),
    )
    .unwrap();
    let (custody, mut membership) = TerminalCustody::<Thread, Live>::admitted(identity)
        .begin()
        .reserve_member(&page, &leader)
        .unwrap_or_else(|_| panic!("leader reservation"));
    let source = carrick_core_abi::BornInZoneSource { zone: &*zone, slot };
    let released = custody
        .zone_retirement(&leader, &mut membership, None)
        .unwrap()
        .released_by(proof)
        .retire_current(binding, source, record, &passes);
    assert_eq!(released.err(), Some(ZoneRetirementRefusal::NotReleased));
    assert_eq!(state(), before, "a foreign slot's proof changes nothing");
    assert!(!carrick_core::entry::terminal_matches(
        binding,
        source,
        carrick_sched_core::TerminalPhase::PendingRetirement,
    ));
}

/// A proof minted for an earlier incarnation of the slot's record is stale
/// once that record is released and its index reused, on either route.
#[test]
fn ring_exit_proof_refuses_a_stale_incarnation() {
    ring_exit_release(true, AfterMint::Reincarnated);
    ring_exit_release(false, AfterMint::Reincarnated);
}

/// A home proof is refused once a record is switched in; a switched proof
/// is refused once its record is no longer current. Neither takes the
/// other's release.
#[test]
fn ring_exit_proof_never_falls_back_to_the_other_route() {
    ring_exit_release(true, AfterMint::CurrentChanged);
    ring_exit_release(false, AfterMint::CurrentChanged);
}

/// A switched proof is refused once its record holds no on-CPU claim, and
/// a home proof is refused once its record is claimed (requeued).
#[test]
fn ring_exit_switched_proof_refuses_a_lost_claim() {
    ring_exit_release(false, AfterMint::ClaimLost);
    ring_exit_release(true, AfterMint::ClaimLost);
}

/// Only a slot that runs a record mints a proof: an empty slot has no
/// record, and a current record without its on-CPU claim has no release.
#[test]
fn ring_exit_proof_is_minted_only_from_the_running_slot() {
    use carrick_sched_core::seat::ExitReleaseRefusal;
    let zone = compact_zone();
    assert_eq!(
        zone.exit_release(SlotId::new(2)).err(),
        Some(ExitReleaseRefusal::NoRecord)
    );
    let (slot, record, _) = running_compact(&zone, 23);
    let passes = carrick_sched_core::OwedPasses::new();
    // A published home record that is queued, not loaded, has no release.
    let id = zone.record(record).identity();
    assert_eq!(
        zone.release_current(
            slot,
            record,
            &carrick_sched_core::BoundedSpin(1024),
            &passes
        ),
        carrick_sched_core::CurrentRelease::Released
    );
    let home = zone.current_or_new(slot, id).unwrap();
    assert!(zone.exit_release(slot).unwrap().vacates_home());
    assert!(zone.requeue_preempted(slot, home, &passes).is_queued());
    assert_eq!(zone.slot(slot).host_record(), Some(home));
    assert_eq!(
        zone.exit_release(slot).err(),
        Some(ExitReleaseRefusal::Claim)
    );
    assert_eq!(zone.switch_in(slot, &passes), Some(home));
    let record = home;
    let proof = zone.exit_release(slot).unwrap();
    assert_eq!(proof.slot(), slot);
    assert_eq!(proof.record(), zone.record_ref(record));
    assert!(!proof.vacates_home());
}

fn ring_exit_release(loaded_home: bool, after: AfterMint) {
    use carrick_core::lifecycle::{EntryRef, MemberControl, MemberExitCustody};
    use carrick_core::terminal::{
        Live, TerminalCustody, Thread, ThreadTerminalIdentity, ZoneRetirementRefusal,
    };
    use carrick_el1_abi::{Lifecycle, ThreadLifecyclePage};
    use carrick_sched_core::BoundedSpin;
    // The leader: its own control slot, no pool entry.
    struct Leader(MemberExitCustody);
    impl MemberControl for Leader {
        fn member_entry(&self) -> Option<EntryRef> {
            None
        }
        fn exit_custody(&self) -> &MemberExitCustody {
            &self.0
        }
        fn host_retirement(&self) -> Option<carrick_core::terminal::HostThreadRetirementReceipt> {
            None
        }
    }
    let case = format!("loaded_home={loaded_home} {after:?}");
    let zone = compact_zone();
    let (slot, record, binding) = running_compact(&zone, 19);
    let passes = carrick_sched_core::OwedPasses::new();
    let source = carrick_core_abi::BornInZoneSource { zone: &*zone, slot };
    let page = ThreadLifecyclePage::new();
    // A live sibling keeps the leader's exit nonfinal.
    assert_eq!(page.thread_born(), Some(2));
    let leader = Leader(MemberExitCustody::new());
    let id = zone.record(record).identity();
    let record = if loaded_home {
        assert_eq!(
            zone.release_current(slot, record, &BoundedSpin(1024), &passes),
            carrick_sched_core::CurrentRelease::Released
        );
        let home = zone.current_or_new(slot, id).unwrap();
        assert_eq!(zone.slot(slot).host_record(), Some(home));
        assert_eq!(zone.slot(slot).current(), None);
        home
    } else {
        // The leader runs switched in on its slot (no operation custody).
        assert_eq!(zone.slot(slot).current(), Some(record));
        record
    };
    // The slot's owner mints the proof: its route is the slot's, not the
    // caller's choice.
    let foreign;
    let proof = if after == AfterMint::ForeignZone {
        foreign = compact_zone();
        let (other_slot, other_record, other_binding) = running_compact(&foreign, 19);
        let other_record = if loaded_home {
            let other_id = foreign.record(other_record).identity();
            assert_eq!(
                foreign.release_current(other_slot, other_record, &BoundedSpin(1024), &passes),
                carrick_sched_core::CurrentRelease::Released
            );
            foreign.current_or_new(other_slot, other_id).unwrap()
        } else {
            other_record
        };
        assert_eq!(
            (other_slot, other_record, other_binding),
            (slot, record, binding)
        );
        foreign.exit_release(slot).unwrap()
    } else {
        zone.exit_release(slot).unwrap()
    };
    assert_eq!(proof.vacates_home(), loaded_home, "{case}");
    assert_eq!(proof.record(), zone.record_ref(record), "{case}");
    let retired = match after {
        AfterMint::Unchanged | AfterMint::ForeignZone => record,
        AfterMint::OtherRecord => zone.alloc_record(id).unwrap(),
        AfterMint::Reincarnated if loaded_home => {
            assert!(zone.release_host_home(slot, record));
            let again = zone.current_or_new(slot, id).unwrap();
            assert_eq!(again, record, "the index is reused");
            assert_ne!(zone.record_ref(again), proof.record());
            again
        }
        AfterMint::Reincarnated => {
            assert_eq!(
                zone.release_current(slot, record, &BoundedSpin(1024), &passes),
                carrick_sched_core::CurrentRelease::Released
            );
            let again = zone.alloc_record(id).unwrap();
            assert_eq!(again, record, "the index is reused");
            assert!(zone.requeue_preempted(slot, again, &passes).is_queued());
            assert_eq!(zone.switch_in(slot, &passes), Some(again));
            assert_ne!(zone.record_ref(again), proof.record());
            again
        }
        AfterMint::CurrentChanged if loaded_home => {
            let other = zone.alloc_record(id).unwrap();
            assert!(zone.requeue_preempted(slot, other, &passes).is_queued());
            assert_eq!(zone.switch_in(slot, &passes), Some(other));
            record
        }
        AfterMint::CurrentChanged => {
            zone.clear_current(slot);
            assert_eq!(zone.slot(slot).current(), None);
            record
        }
        AfterMint::ClaimLost => {
            // Requeued: home is no longer Free; switched is no longer current
            // and its claim is the queue's.
            assert!(zone.requeue_preempted(slot, record, &passes).is_queued());
            record
        }
    };
    let state = || {
        (
            zone.slot(slot).current(),
            zone.slot(slot).host_record(),
            zone.record(record).claim(),
            zone.record(record).incarnation(),
            zone.record(retired).claim(),
            zone.record(retired).incarnation(),
        )
    };
    let before = state();
    let identity = ThreadTerminalIdentity::from_exit(
        binding,
        None,
        carrick_sched_core::process::TerminationStatus::exited(3),
    )
    .unwrap();
    let (custody, mut membership) = TerminalCustody::<Thread, Live>::admitted(identity)
        .begin()
        .reserve_member(&page, &leader)
        .unwrap_or_else(|_| panic!("leader reservation"));
    let released = custody
        .zone_retirement(&leader, &mut membership, None)
        .unwrap()
        .released_by(proof)
        .retire_current(binding, source, retired, &passes);
    let terminal = carrick_core::entry::terminal_matches(
        binding,
        source,
        carrick_sched_core::TerminalPhase::PendingRetirement,
    );
    if after == AfterMint::Unchanged {
        assert!(released.is_ok(), "{case}");
        assert_eq!(zone.slot(slot).current(), None, "{case}");
        assert_eq!(zone.slot(slot).host_record(), None, "the home is vacated");
        assert_ne!(zone.record(record).incarnation(), before.3, "{case}");
        // ZoneTerminal: the member's terminal commit and the slot's
        // terminal publication both happened with the release.
        // An uncommitted reservation would still look claimed here.
        // Dropping it must not restore the retired member's live unit.
        drop(membership);
        assert_eq!(page.live(), 1, "{case}");
        assert!(leader.0.exit_claimed_or_terminal(), "{case}");
        assert!(terminal, "{case}");
    } else {
        assert_eq!(
            released.err(),
            Some(ZoneRetirementRefusal::NotReleased),
            "{case}"
        );
        assert_eq!(state(), before, "a refused proof changes nothing: {case}");
        assert!(!terminal, "no terminal publication: {case}");
        // The reserved unit is still the caller's to restore.
        assert!(membership.rollback_with_wake().is_none(), "{case}");
        assert_eq!(page.thread_born(), Some(3), "membership restored: {case}");
    }
}
