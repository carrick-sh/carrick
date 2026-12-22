use super::*;

fn terminal_close_with_retained_service_entry_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    operation: carrick_core_abi::service::ServiceOperation,
) {
    use carrick_core_abi::service::ServiceOperation;

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let mut sibling = add_service_sibling(
        &fixture,
        Some(ServiceOperation::Crossing {
            ordinal: carrick_guest_arch::NativeOrdinal::new(64),
        }),
    );
    assert_eq!(fixture.page.live(), 2);
    assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 1);

    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let mut service = fixture.service();
    {
        let mut root = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            root.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(root.take_run_failure().is_none());
    }
    assert_eq!(
        carrick_el1_abi::Lifecycle::gate(fixture.page),
        carrick_el1_abi::GateState::Closed
    );
    assert!(
        fixture
            .runtime
            .graph
            .lock()
            .has_member_wait(&sibling.record),
        "the cancelled service remains the sibling's exact retained owner"
    );
    assert!(
        sibling
            .service_ticket
            .take()
            .unwrap()
            .complete(true)
            .is_ok(),
        "the carrier settles the cancelled service ticket"
    );

    let slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|slot| fixture.zone.slot(*slot).queued() != 0)
        .expect("the cancelled service wakes its exact member");
    assert_eq!(
        fixture
            .zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = slot;
    let mut member = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    let result = member.begin_service(operation, None);
    let phase = member.native_service_phase();
    let settled = member.drain_and_settle_service_exit(result);
    let resumed = crate::dispatch::native_service_completion(settled, phase)
        .unwrap_or_else(|fatal| panic!("terminal service entry became {fatal:?}"));
    assert!(matches!(resumed, NativeResume::Left(None)));
    assert!(
        member.take_handoff_receipt().is_none(),
        "production service settlement consumes the retirement receipt"
    );
    drop(member);

    assert!(fixture.zone.live(sibling.record).is_none());
    assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 0);
    assert!(
        !fixture
            .runtime
            .graph
            .lock()
            .has_member_wait(&sibling.record)
    );
    assert!(sibling.task.service_notice.take().unwrap().is_none());
}

fn terminal_close_with_signal_wait_irq_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) {
    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_service_sibling(&fixture, None);
    fixture.runtime.graph.lock().insert_member_wait(
        sibling.record,
        MemberWait::Signal(PendingSignalWait {
            kind: PendingSignalKind::Suspend,
            channel: Arc::new(WaitChannel {
                generation: ProcessWake::new(),
                mm: fixture.address.mm.raw().get(),
            }),
            deadline: None,
        }),
    );

    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let mut service = fixture.service();
    {
        let mut root = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            root.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(root.take_run_failure().is_none());
    }
    assert_eq!(
        carrick_el1_abi::Lifecycle::gate(fixture.page),
        carrick_el1_abi::GateState::Closed
    );
    assert!(
        fixture
            .runtime
            .graph
            .lock()
            .has_member_wait(&sibling.record),
        "the terminal request has not yet consumed the sibling's signal wait"
    );

    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = sibling.slot;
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
            &(fixture.make_words)(fixture.address),
            &mut sibling_service,
        )
        .unwrap();
    let result = member.begin_service(
        carrick_core_abi::service::ServiceOperation::CarrierWork {
            entry: OwnerEntry::Exception,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
        None,
    );
    let phase = member.native_service_phase();
    let settled = member.drain_and_settle_service_exit(result);
    let resumed = crate::dispatch::native_service_completion(settled, phase)
        .unwrap_or_else(|fatal| panic!("terminal signal-wait IRQ entry became {fatal:?}"));
    assert!(matches!(resumed, NativeResume::Left(None)));
    assert!(member.take_handoff_receipt().is_none());
    drop(member);

    assert!(fixture.zone.live(sibling.record).is_none());
    assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 0);
    assert!(
        !fixture
            .runtime
            .graph
            .lock()
            .has_member_wait(&sibling.record)
    );
    assert!(sibling.task.service_notice.take().unwrap().is_none());
}

/// A CarrierWork selector is only a demand to settle work already owed by
/// this execution lane. Another executor may consume that work after the
/// selector is captured but before its ticket is served. The carrier then
/// refuses the empty demand; the exact saved continuation must resume rather
/// than turning ordinary completion contention into an invariant.
fn refused_carrier_work_resumes_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    owner_entry: OwnerEntry,
) {
    use carrick_core_abi::service::{ServiceCell, ServiceOperation};

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let task = fixture.task;
    let zone = fixture.zone;
    let record = fixture.record;
    let control = fixture.control;
    on_service_doorbell(Some(Box::new(move || {
        let notice = task.service_notice.take().unwrap().unwrap();
        let key = carrick_sched_core::object_wait::ObjectWaitKey::native_service(record).unwrap();
        let queue = zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        // SAFETY: the fixture retains this exact member and its service queue.
        let ticket = unsafe {
            ServiceCell::claim_notice(
                &control.service,
                notice,
                NonZeroU64::MIN,
                zone.record(record.id).identity(),
            )
        }
        .unwrap();
        assert!(matches!(
            ticket.request().operation,
            ServiceOperation::CarrierWork { entry, .. } if entry == owner_entry
        ));
        // The selected work was consumed by another executor before this
        // physical intake. Refusal is the production transport answer.
        assert!(ticket.complete(false).is_ok());
        drop(queue);
        false
    })));

    let mut service = fixture.service();
    let mut entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            source,
            fixture.task,
            fixture.address,
            &(fixture.make_words)(fixture.address),
            &mut service,
        )
        .unwrap();
    let result = entry.begin_service(
        ServiceOperation::CarrierWork {
            entry: owner_entry,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
        None,
    );
    let phase = entry.native_service_phase();
    let settled = entry.drain_and_settle_service_exit(result);
    let resumed = crate::dispatch::native_service_completion(settled, phase)
        .unwrap_or_else(|fatal| panic!("refused completed CarrierWork became {fatal:?}"));
    on_service_doorbell(None);
    assert!(matches!(
        resumed,
        NativeResume::Returned(result) if result.raw() == 0
    ));
}

/// #2532 run B: a real SVC entry for mmap may race a sibling's terminal close
/// after this member's earlier service was cancelled but before its owner
/// checkpoint consumed that wait. Closing is authoritative: the new entry
/// settles the retained service and retires instead of becoming an invariant.
#[test]
fn arm_terminal_close_with_retained_service_accepts_mmap_entry() {
    terminal_close_with_retained_service_entry_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_words,
        carrick_core_abi::service::ServiceOperation::Crossing {
            ordinal: carrick_guest_arch::NativeOrdinal::new(222),
        },
    );
}

#[test]
fn x86_terminal_close_with_retained_service_accepts_mmap_entry() {
    terminal_close_with_retained_service_entry_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_core_abi::service::ServiceOperation::Crossing {
            ordinal: carrick_guest_arch::NativeOrdinal::new(9),
        },
    );
}

/// #2532 run A: the same terminal interleaving can arrive from an IRQ as
/// CarrierWork. Its exception continuation owns the exact retained record;
/// terminal settlement must not publish a second service or return to EL0.
#[test]
fn arm_terminal_close_with_retained_service_accepts_irq_carrier_work() {
    terminal_close_with_retained_service_entry_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_words,
        carrick_core_abi::service::ServiceOperation::CarrierWork {
            entry: OwnerEntry::Exception,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
    );
}

#[test]
fn x86_terminal_close_with_retained_service_accepts_irq_carrier_work() {
    terminal_close_with_retained_service_entry_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_core_abi::service::ServiceOperation::CarrierWork {
            entry: OwnerEntry::Exception,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
    );
}

/// #2532 round 2: terminal close can select a record whose retained owner is
/// a signal wait before its next IRQ CarrierWork entry. The close remains the
/// authoritative owner; no new service may replace the wait or return to EL0.
#[test]
fn arm_terminal_close_with_signal_wait_accepts_irq_carrier_work() {
    terminal_close_with_signal_wait_irq_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}

#[test]
fn x86_terminal_close_with_signal_wait_accepts_irq_carrier_work() {
    terminal_close_with_signal_wait_irq_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

/// #2532 run B: the captured mmap SVC may be the saved syscall frame for
/// ServedWithWork rather than an mmap crossing. A refusal after another
/// executor drains that work resumes the completed mmap result.
#[test]
fn arm_refused_carrier_work_resumes_completed_syscall() {
    refused_carrier_work_resumes_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, OwnerEntry::Syscall);
}

#[test]
fn x86_refused_carrier_work_resumes_completed_syscall() {
    refused_carrier_work_resumes_for::<ParkedContextWords, carrick_mmu_core::x86::owner_mmu::X86Mmu>(
        words,
        OwnerEntry::Syscall,
    );
}

/// #2532 runs A and round 2: an IRQ frame captures the same empty
/// CarrierWork demand with an exception continuation.
#[test]
fn arm_refused_carrier_work_resumes_irq_continuation() {
    refused_carrier_work_resumes_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, OwnerEntry::Exception);
}

#[test]
fn x86_refused_carrier_work_resumes_irq_continuation() {
    refused_carrier_work_resumes_for::<ParkedContextWords, carrick_mmu_core::x86::owner_mmu::X86Mmu>(
        words,
        OwnerEntry::Exception,
    );
}

/// #2532 round 4: two live processes share one execution lane (`CurrentTask`).
/// Process 1 parks on a native service whose lane notice has not yet been taken
/// by the carrier when the in-ring scheduler selects Process 2 on that same
/// slot. Process 2 entering a native service must keep its owned operation,
/// enrol on Process 1's release, release execution capacity without polling on
/// the run queue, and publish its retained notice once after Process 1's
/// service completes.
fn busy_service_notice_parks_and_reruns_once_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    contender_operation: carrick_core_abi::service::ServiceOperation,
    expected_return: i64,
) {
    use carrick_core_abi::service::{ServiceCell, ServiceOperation};

    let capacity = NativeServiceCapacityFixture::<C>::new_for::<B>(2, make_words);
    let fixture = &capacity.fixture;
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };

    // Process 1 publishes a real CarrierWork notice on the shared slot and
    // parks before the host takes `fixture.task.service_notice`.
    let (holder_record, holder_addr, holder_words) = capacity.select().unwrap();
    {
        let mut service = fixture.service();
        let mut holder = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                holder_addr,
                &holder_words,
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            holder.resume_checkpoint(|_| Ok(None)).unwrap(),
            NativeResume::NoPending
        ));
        let result = holder.begin_service(
            ServiceOperation::CarrierWork {
                entry: OwnerEntry::Syscall,
                demand: carrick_core_abi::service::CarrierDemand::Work,
            },
            None,
        );
        let phase = holder.native_service_phase();
        let settled = holder.drain_and_settle_service_exit(result);
        let resumed = crate::dispatch::native_service_completion(settled, phase)
            .unwrap_or_else(|fatal| panic!("holder service entry became {fatal:?}"));
        assert!(matches!(resumed, NativeResume::Left(None)));
    }
    assert!(fixture.zone.slot(fixture.slot).current().is_none());

    // Process 2 is selected on the same slot before host intake and enters its
    // own native service while Process 1's notice still occupies the lane cell.
    let (contender_record, contender_addr, contender_words) = capacity.select().unwrap();
    assert_ne!(contender_record, holder_record);
    {
        let mut service = fixture.service();
        let mut contender = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                contender_addr,
                &contender_words,
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            contender.resume_checkpoint(|_| Ok(None)).unwrap(),
            NativeResume::NoPending
        ));
        let result = contender.begin_service(contender_operation, None);
        let phase = contender.native_service_phase();
        let settled = contender.drain_and_settle_service_exit(result);
        let resumed = crate::dispatch::native_service_completion(settled, phase)
            .unwrap_or_else(|fatal| panic!("contended service notice became {fatal:?}"));
        assert!(matches!(resumed, NativeResume::Left(None)));
    }
    assert!(
        fixture.zone.slot(fixture.slot).current().is_none(),
        "contended notice wait must release execution capacity"
    );
    assert_eq!(
        fixture.zone.slot(fixture.slot).queued(),
        0,
        "contended notice wait must enrol on holder release rather than requeue to poll"
    );
    assert!(
        fixture.task.linux.has_pending_host_work(),
        "with both members parked and nothing runnable, the occupied notice must force the vCPU to the carrier"
    );

    // Host intake consumes Process 1's preserved notice, completes its ticket,
    // and notifies Process 1's service queue, waking both Process 1 and Process 2.
    let holder_notice = fixture
        .task
        .service_notice
        .take()
        .unwrap()
        .expect("holder notice must remain intact across contended entry");
    assert_eq!(holder_notice.record, holder_record);
    if let Some(doorbell) = fixture.task.linux.take_host_work_doorbell() {
        doorbell.settled();
    }
    assert!(
        !fixture.task.linux.has_pending_host_work(),
        "carrier intake must consume the ring raised for the holder's notice"
    );
    {
        let identity = fixture.zone.record(holder_record.id).identity();
        let key =
            carrick_sched_core::object_wait::ObjectWaitKey::native_service(holder_record).unwrap();
        let queue = fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        // SAFETY: the fixture retains this exact member and its service queue.
        let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
        let ticket = unsafe {
            ServiceCell::claim_notice(&control.service, holder_notice, NonZeroU64::MIN, identity)
        }
        .unwrap();
        assert!(ticket.complete(true).is_ok());
        let mut effects = carrick_sched_core::WakeEffects::default();
        queue.notify_object(fixture.slot, &mut effects).unwrap();
    }

    // Drain the two woken records: Process 1 returns from CarrierWork, and
    // Process 2 publishes its retained sequence-1 request once and parks on its
    // own service queue.
    let mut holder_resumed = false;
    let mut contender_published = false;
    for _ in 0..2 {
        let (record, addr, saved) = capacity.select().unwrap();
        let mut service = fixture.service();
        let mut entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                addr,
                &saved,
                &mut service,
            )
            .unwrap();
        let resumed = entry.resume_checkpoint(|_| Ok(None)).unwrap();
        if record == holder_record {
            assert!(matches!(resumed, NativeResume::Returned(result) if result.raw() == 0));
            let _ = fixture.zone.release_current(
                fixture.slot,
                record.id,
                &carrick_sched_core::ShortLockSpin,
                &carrick_sched_core::OwedPasses::new(),
            );
            holder_resumed = true;
        } else {
            assert_eq!(record, contender_record);
            assert!(matches!(resumed, NativeResume::Left(None)));
            contender_published = true;
        }
    }
    assert!(holder_resumed && contender_published);
    assert!(fixture.zone.slot(fixture.slot).current().is_none());
    assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);
    assert!(
        fixture.task.linux.has_pending_host_work(),
        "the contender's rerun publication and park must ring the carrier"
    );

    // Host intake now consumes Process 2's retained sequence-1 notice and
    // completes it.
    let contender_notice = fixture
        .task
        .service_notice
        .take()
        .unwrap()
        .expect("woken contender must publish its retained service notice once");
    assert_eq!(contender_notice.record, contender_record);
    assert_eq!(
        contender_notice.sequence.get(),
        1,
        "retained request must publish once without minting a second sequence"
    );
    {
        let identity = fixture.zone.record(contender_record.id).identity();
        let key = carrick_sched_core::object_wait::ObjectWaitKey::native_service(contender_record)
            .unwrap();
        let queue = fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        // SAFETY: the fixture retains this exact member and its service queue.
        let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
        let ticket = unsafe {
            ServiceCell::claim_notice(
                &control.service,
                contender_notice,
                NonZeroU64::MIN,
                identity,
            )
        }
        .unwrap();
        assert_eq!(ticket.request().operation, contender_operation);
        let supplied = matches!(contender_operation, ServiceOperation::CarrierWork { .. });
        assert!(ticket.complete(supplied).is_ok());
        let mut effects = carrick_sched_core::WakeEffects::default();
        queue.notify_object(fixture.slot, &mut effects).unwrap();
    }

    let (record, addr, saved) = capacity.select().unwrap();
    assert_eq!(record, contender_record);
    let mut service = fixture.service();
    let mut contender = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            source,
            fixture.task,
            addr,
            &saved,
            &mut service,
        )
        .unwrap();
    assert!(matches!(
        contender.resume_checkpoint(|_| Ok(None)).unwrap(),
        NativeResume::Returned(result) if result.raw() == expected_return
    ));
}

/// Many live processes sharing one single execution lane contend on an occupied
/// `service_notice` cell; each wait must release execution capacity so every
/// contender parks without exhausting the lane, then drain cleanly one notice
/// per carrier intake.
fn busy_service_notice_releases_execution_capacity_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) {
    use carrick_core_abi::service::{ServiceCell, ServiceOperation};

    const PROCESSES: usize = 5;
    let capacity = NativeServiceCapacityFixture::<C>::new_for::<B>(PROCESSES, make_words);
    let fixture = &capacity.fixture;
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };

    for index in 0..PROCESSES {
        let (_, addr, saved) = capacity.select().unwrap();
        let mut service = fixture.service();
        let mut entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                addr,
                &saved,
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            entry.resume_checkpoint(|_| Ok(None)).unwrap(),
            NativeResume::NoPending
        ));
        let result = entry.begin_service(
            ServiceOperation::CarrierWork {
                entry: OwnerEntry::Syscall,
                demand: carrick_core_abi::service::CarrierDemand::Work,
            },
            None,
        );
        let phase = entry.native_service_phase();
        let settled = entry.drain_and_settle_service_exit(result);
        let resumed = crate::dispatch::native_service_completion(settled, phase)
            .unwrap_or_else(|fatal| panic!("process {index} contended notice became {fatal:?}"));
        assert!(matches!(resumed, NativeResume::Left(None)));
        assert!(
            fixture.zone.slot(fixture.slot).current().is_none(),
            "process {index} must release the single slot's execution capacity"
        );
    }
    assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);

    let mut completed = 0usize;
    while completed < PROCESSES {
        let notice = fixture
            .task
            .service_notice
            .take()
            .unwrap()
            .expect("each round must expose one published service notice");
        assert_eq!(notice.sequence.get(), 1);
        let holder = notice.record;
        let identity = fixture.zone.record(holder.id).identity();
        let key = carrick_sched_core::object_wait::ObjectWaitKey::native_service(holder).unwrap();
        let queue = fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        // SAFETY: the fixture retains this exact member and its service queue.
        let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
        let ticket = unsafe {
            ServiceCell::claim_notice(&control.service, notice, NonZeroU64::MIN, identity)
        }
        .unwrap();
        assert!(ticket.complete(true).is_ok());
        let mut effects = carrick_sched_core::WakeEffects::default();
        queue.notify_object(fixture.slot, &mut effects).unwrap();
        drop(queue);

        while let Some((record, addr, saved)) = capacity.select() {
            let mut service = fixture.service();
            let mut entry = fixture
                .runtime
                .enter_registered(
                    fixture.registry,
                    source,
                    fixture.task,
                    addr,
                    &saved,
                    &mut service,
                )
                .unwrap();
            match entry.resume_checkpoint(|_| Ok(None)).unwrap() {
                NativeResume::Returned(result) => {
                    assert_eq!(result.raw(), 0);
                    let _ = fixture.zone.release_current(
                        fixture.slot,
                        record.id,
                        &carrick_sched_core::ShortLockSpin,
                        &carrick_sched_core::OwedPasses::new(),
                    );
                    completed += 1;
                }
                NativeResume::Left(None) => {}
                _ => panic!("unexpected resume"),
            }
        }
    }
    assert!(fixture.task.service_notice.take().unwrap().is_none());
}

#[test]
fn arm_busy_service_notice_parks_and_reruns_mmap_crossing_once() {
    busy_service_notice_parks_and_reruns_once_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_words,
        carrick_core_abi::service::ServiceOperation::Crossing {
            ordinal: carrick_guest_arch::NativeOrdinal::new(222),
        },
        carrick_syscall_abi::LINUX_ENOSYS.guest_retval(),
    );
}

#[test]
fn x86_busy_service_notice_parks_and_reruns_mmap_crossing_once() {
    busy_service_notice_parks_and_reruns_once_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_core_abi::service::ServiceOperation::Crossing {
            ordinal: carrick_guest_arch::NativeOrdinal::new(9),
        },
        carrick_syscall_abi::LINUX_ENOSYS.guest_retval(),
    );
}

#[test]
fn arm_busy_service_notice_parks_and_reruns_irq_carrier_work_once() {
    busy_service_notice_parks_and_reruns_once_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_words,
        carrick_core_abi::service::ServiceOperation::CarrierWork {
            entry: OwnerEntry::Exception,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
        0,
    );
}

#[test]
fn x86_busy_service_notice_parks_and_reruns_irq_carrier_work_once() {
    busy_service_notice_parks_and_reruns_once_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        carrick_core_abi::service::ServiceOperation::CarrierWork {
            entry: OwnerEntry::Exception,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
        0,
    );
}

#[test]
fn arm_busy_service_notice_releases_execution_capacity() {
    busy_service_notice_releases_execution_capacity_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}

#[test]
fn x86_busy_service_notice_releases_execution_capacity() {
    busy_service_notice_releases_execution_capacity_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

fn busy_service_notice_cancellation_wakes_and_retires_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    crossing_ordinal: u64,
    close_during_adapter_admission: bool,
) {
    use carrick_core_abi::service::{ServiceCell, ServiceOperation};

    let fixture: &'static _ = Box::leak(Box::new(native_exec_fixture_for::<C, B>(make_words)));
    let sibling = add_service_sibling(fixture, None);
    assert_eq!(fixture.page.live(), 2);

    let (contender_slot, contender_task, contender_record) = if close_during_adapter_admission {
        assert!(fixture.zone.mark_native_owned(sibling.record.id));
        (sibling.slot, sibling.task, sibling.record)
    } else {
        (fixture.slot, fixture.task, fixture.record)
    };
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: contender_slot,
    };

    // Fork a second live process on the contender's lane and let it publish a
    // CarrierWork notice before the contender is selected on that same lane.
    {
        let mut fork_service = fixture.service();
        fork_service.waker_slot = contender_slot;
        fork_service.page = Box::leak(Box::new(ThreadLifecyclePage::new()));
        fork_service.controls = Box::leak(Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        })));
        let mut contender = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                contender_task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut fork_service,
            )
            .unwrap();
        assert!(matches!(
            contender.fork(ProcessForkChildTid::NONE),
            LifecycleOutcome::Returned { result, .. } if result.raw() > 0
        ));
    }
    assert!(
        fixture
            .zone
            .requeue_preempted(
                contender_slot,
                contender_record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    fixture.zone.clear_current(contender_slot);

    let selected_child = fixture
        .zone
        .switch_in(contender_slot, &carrick_sched_core::OwedPasses::new())
        .unwrap();
    assert_ne!(selected_child, contender_record.id);
    let child_record = fixture.zone.record_ref(selected_child);
    let child_identity = fixture.zone.record(selected_child).identity();
    let child_key = fixture
        .registry
        .state
        .lock()
        .members
        .values()
        .find(|member| member.record == child_record)
        .unwrap()
        .process;
    let child_addr = fixture.runtime.task_binding(child_key).unwrap().address;
    fixture
        .zone
        .install_space(contender_slot, child_identity.mm)
        .unwrap();
    contender_task.set(
        carrick_el1_abi::El1TaskId::from_linux_tid(child_identity.tid as i32),
        carrick_core_abi::SnapshotGeneration::from_raw(child_identity.generation),
        child_identity.file_table,
    );
    contender_task
        .mm
        .key
        .store(child_identity.mm, Ordering::Release);
    contender_task
        .mm
        .thread_generation
        .store(child_identity.serial, Ordering::Release);
    let child_ns_pid = fixture
        .runtime
        .graph
        .lock()
        .owner
        .task_mut(child_key)
        .unwrap()
        .metadata()
        .namespace_pid;
    contender_task.publish_visible_pid(child_ns_pid);
    contender_task.publish_root_generation(child_addr.generation);
    contender_task.publish_lifecycle(child_identity.lifecycle_page, child_identity.control_slot);
    let child_words = unsafe { *fixture.zone.record(selected_child).ctx_mut() };
    {
        let mut service = fixture.service();
        service.waker_slot = contender_slot;
        let mut child = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                contender_task,
                child_addr,
                &child_words,
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            child.resume_checkpoint(|_| Ok(None)).unwrap(),
            NativeResume::NoPending
        ));
        let result = child.begin_service(
            ServiceOperation::CarrierWork {
                entry: OwnerEntry::Syscall,
                demand: carrick_core_abi::service::CarrierDemand::Work,
            },
            None,
        );
        let phase = child.native_service_phase();
        let settled = child.drain_and_settle_service_exit(result);
        let resumed = crate::dispatch::native_service_completion(settled, phase).unwrap();
        assert!(matches!(resumed, NativeResume::Left(None)));
    }

    // Select the contender before the carrier takes the child's notice.
    let selected_contender = fixture
        .zone
        .switch_in(contender_slot, &carrick_sched_core::OwedPasses::new())
        .unwrap();
    assert_eq!(selected_contender, contender_record.id);
    let contender_identity = fixture.zone.record(contender_record.id).identity();
    fixture
        .zone
        .install_space(contender_slot, contender_identity.mm)
        .unwrap();
    contender_task.set(
        carrick_el1_abi::El1TaskId::from_linux_tid(contender_identity.tid as i32),
        carrick_core_abi::SnapshotGeneration::from_raw(contender_identity.generation),
        contender_identity.file_table,
    );
    contender_task
        .mm
        .key
        .store(contender_identity.mm, Ordering::Release);
    contender_task
        .mm
        .thread_generation
        .store(contender_identity.serial, Ordering::Release);
    let root_key = fixture.runtime.graph.lock().root_key;
    let contender_ns_pid = fixture
        .runtime
        .graph
        .lock()
        .owner
        .task_mut(root_key)
        .unwrap()
        .metadata()
        .namespace_pid;
    contender_task.publish_visible_pid(contender_ns_pid);
    contender_task.publish_root_generation(fixture.address.generation);
    contender_task.publish_lifecycle(
        contender_identity.lifecycle_page,
        contender_identity.control_slot,
    );
    let (worker_slot, worker_task) = if close_during_adapter_admission {
        (fixture.slot, fixture.task)
    } else {
        (sibling.slot, sibling.task)
    };
    let close_group = move || {
        let mut service = fixture.service();
        service.waker_slot = worker_slot;
        let mut worker = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: worker_slot,
                },
                worker_task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            worker.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(worker.take_run_failure().is_none());
        assert!(worker.take_handoff_receipt().is_some());
    };
    if close_during_adapter_admission {
        let (region, object, _, token) =
            retained_pipe_read(fixture.zone, sibling.slot, sibling.task);
        let mut service = fixture.service();
        service.waker_slot = sibling.slot;
        service.native_ipc = Some(region);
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
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        member.suspend_adapter_operation(
            token,
            ServiceOperation::Fault(carrick_guest_arch::FaultInfo {
                address: UserVa::new(0x10000),
                access: carrick_guest_arch::Access::Write,
                cause: carrick_guest_arch::FaultCause::Permission,
            }),
            None,
            None,
        );
        let record = sibling.record;
        super::SERVICE_NOTICE_WAIT_HOOK.with(|hook| {
            assert!(
                hook.borrow_mut()
                    .replace(Box::new(move || {
                        assert_eq!(
                            carrick_el1_abi::Lifecycle::gate(fixture.page),
                            carrick_el1_abi::GateState::Open
                        );
                        assert!(fixture.zone.record(record.id).has_adapter_operation());
                        close_group();
                    }))
                    .is_none()
            );
        });
        member.drain_owned_preparation();
        assert!(
            !fixture
                .zone
                .record(sibling.record.id)
                .has_adapter_operation(),
            "the closing adapter preparation must release its OperationToken"
        );
        assert!(member.take_run_failure().is_none());
        assert!(member.take_handoff_receipt().is_some());
        assert!(fixture.zone.live(sibling.record).is_none());
        assert!(
            region.observe(object).is_err(),
            "terminal settlement must release the final pipe endpoint OfdPin"
        );
        assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 0);
    } else {
        {
            let mut service = fixture.service();
            let mut leader = fixture
                .runtime
                .enter_registered(
                    fixture.registry,
                    source,
                    fixture.task,
                    fixture.address,
                    &(fixture.make_words)(fixture.address),
                    &mut service,
                )
                .unwrap();
            let result = leader.begin_service(
                ServiceOperation::Crossing {
                    ordinal: carrick_guest_arch::NativeOrdinal::new(crossing_ordinal),
                },
                None,
            );
            let phase = leader.native_service_phase();
            let settled = leader.drain_and_settle_service_exit(result);
            let resumed = crate::dispatch::native_service_completion(settled, phase).unwrap();
            assert!(matches!(resumed, NativeResume::Left(None)));
        }
        assert!(fixture.zone.slot(fixture.slot).current().is_none());
        assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);
        assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 1);

        close_group();

        // `cancel_service` must wake the leader off `child_record`'s queue without
        // disturbing the child's live selector in `fixture.task.service_notice`.
        let woken_slot = [fixture.slot, sibling.slot]
            .into_iter()
            .find(|slot| fixture.zone.slot(*slot).queued() != 0)
            .expect("cancelling a contended notice wait must wake the parked member");
        assert_eq!(
            fixture
                .zone
                .switch_in(woken_slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            fixture.record.id
        );
        let leader_saved = unsafe { fixture.runtime.record_binding(fixture.record) }
            .unwrap()
            .words;
        {
            let mut leader_service = fixture.service();
            leader_service.waker_slot = woken_slot;
            let mut leader = fixture
                .runtime
                .enter_registered(
                    fixture.registry,
                    BornInZoneSource {
                        zone: fixture.zone,
                        slot: woken_slot,
                    },
                    fixture.task,
                    fixture.address,
                    &leader_saved,
                    &mut leader_service,
                )
                .unwrap();
            assert!(matches!(
                leader.resume_checkpoint(|_| Ok(None)).unwrap(),
                NativeResume::Left(_)
            ));
        }
        assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 0);
        assert!(
            !fixture
                .runtime
                .graph
                .lock()
                .has_member_wait(&fixture.record)
        );
    }

    // The holder's selector survives both cancellation paths.
    let child_notice = contender_task
        .service_notice
        .take()
        .unwrap()
        .expect("peer notice must survive cancellation of a contended waiter");
    assert_eq!(child_notice.record, child_record);
    let child_key =
        carrick_sched_core::object_wait::ObjectWaitKey::native_service(child_record).unwrap();
    let queue = fixture
        .zone
        .object_wait(child_key, &carrick_sched_core::ShortLockSpin, &|owned| {
            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
        })
        .unwrap();
    let child_control = unsafe { &*(child_identity.control_slot as *const ThreadControlSlot) };
    let ticket = unsafe {
        ServiceCell::claim_notice(
            &child_control.service,
            child_notice,
            NonZeroU64::MIN,
            child_identity,
        )
    }
    .unwrap();
    assert!(ticket.complete(true).is_ok());
    queue
        .notify_object(
            fixture.slot,
            &mut carrick_sched_core::WakeEffects::default(),
        )
        .unwrap();
}

#[test]
fn arm_busy_service_notice_cancellation_wakes_and_retires() {
    busy_service_notice_cancellation_wakes_and_retires_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, 222, false);
}

#[test]
fn x86_busy_service_notice_cancellation_wakes_and_retires() {
    busy_service_notice_cancellation_wakes_and_retires_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words, 9, false);
}

#[test]
fn arm_terminal_close_during_contended_adapter_preparation() {
    busy_service_notice_cancellation_wakes_and_retires_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, 222, true);
}

#[test]
fn x86_terminal_close_during_contended_adapter_preparation() {
    busy_service_notice_cancellation_wakes_and_retires_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words, 9, true);
}

#[derive(Clone, Copy)]
enum RetainedAdapterClosingEntrant {
    MmapCrossing { ordinal: u64 },
    IrqCarrierWork,
    DrainOwnedPreparation,
    ResumeCheckpoint,
}

// The numeric fd is closed before service admission, leaving the read's
// exact operation as the sole owner of the pipe endpoint.
fn retained_pipe_read<C: ProcessContext>(
    zone: &ZoneTables<C>,
    slot: SlotId,
    task: &CurrentTask,
) -> (
    carrick_el1_abi::ipc::IpcRegion<'static>,
    carrick_el1_abi::ipc::IpcObjectHandle,
    carrick_el1_abi::ipc::OfdPin,
    carrick_sched_core::object_wait::OperationToken,
) {
    use carrick_el1_abi::ipc::{
        IpcBacking, IpcMmKey, IpcOpKind, IpcOperation, IpcTaskKey, IpcUserVa, OfdPin,
        WriteProgress, fd,
    };

    let binding = crate::common_entry::execution_binding(task);
    let shared = Box::leak(Box::new(std::sync::Arc::new(
        carrick_kernel::el1_ipc::HostIpc::with_limits(
            1 << 20,
            carrick_el1_abi::ipc::IpcLimits::ZONE,
        )
        .unwrap(),
    )));
    let object = shared.create_pipe(65536).unwrap();
    for lane in [
        carrick_el1_abi::ipc::pipe::WaitFor::Readable,
        carrick_el1_abi::ipc::pipe::WaitFor::Writable,
    ] {
        let key = carrick_el1_abi::ipc::object_wait_key(object, lane).unwrap();
        zone.bind_object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
        })
        .unwrap();
    }
    let table = shared.create_table(64, 64).unwrap();
    let reader = shared
        .admit_description(fd::Description::new(
            IpcBacking::Pipe {
                object,
                end: carrick_el1_abi::ipc::pipe::End::Reader,
            }
            .encode(),
            fd::AccessMode::ReadOnly,
            fd::StatusFlags::default(),
        ))
        .unwrap();
    reader.install(table, fd::Fd(0), false).unwrap();
    drop(reader);
    let writer = shared
        .admit_description(fd::Description::new(
            IpcBacking::Pipe {
                object,
                end: carrick_el1_abi::ipc::pipe::End::Writer,
            }
            .encode(),
            fd::AccessMode::WriteOnly,
            fd::StatusFlags::default(),
        ))
        .unwrap();
    writer.install(table, fd::Fd(1), false).unwrap();
    drop(writer);

    let region = shared.region();
    let writer_release = region
        .fd(carrick_sched_core::ShortLockSpin)
        .close(table, fd::Fd(1))
        .unwrap()
        .unwrap();
    crate::ipc::settle_native_release(
        &region,
        fd::DeferredRelease::Now(writer_release),
        Some((zone, slot)),
        task,
    )
    .unwrap();

    let (pin, _) = region
        .fd(carrick_sched_core::ShortLockSpin)
        .pin(table, fd::Fd(0))
        .unwrap();
    let raw_pin = pin.into_raw();
    let raw_ipc_token = region
        .begin_operation(IpcOperation {
            kind: IpcOpKind::PipeRead,
            pin: raw_pin,
            object: object.to_raw(),
            task: IpcTaskKey(binding.task.raw()),
            mm: IpcMmKey(binding.mm.raw()),
            buf: IpcUserVa(0x10000),
            progress: WriteProgress::new(8),
            ..IpcOperation::EMPTY
        })
        .unwrap();
    let token = carrick_el1::substrate::ipc::to_sched_token(raw_ipc_token).unwrap();
    assert!(
        region
            .fd(carrick_sched_core::ShortLockSpin)
            .close(table, fd::Fd(0))
            .unwrap()
            .is_none(),
        "closing the numeric fd leaves only the retained operation's OfdPin"
    );
    assert!(region.observe(object).is_ok());
    (region, object, OfdPin::from_raw(raw_pin), token)
}

fn terminal_close_with_retained_adapter_service_entry_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    entrant: RetainedAdapterClosingEntrant,
) {
    use carrick_core_abi::service::{ServiceCell, ServiceOperation};

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_signal_sibling(&fixture, None, false);
    assert!(fixture.zone.mark_native_owned(sibling.record.id));
    assert_eq!(fixture.page.live(), 2);

    let (region, object, pin, token) = retained_pipe_read(fixture.zone, sibling.slot, sibling.task);
    let sibling_binding = crate::common_entry::execution_binding(sibling.task);
    let token_identity = token.identity();
    let (token_index, token_generation) = (token.index(), token.generation());

    {
        let mut sibling_service = fixture.service();
        sibling_service.waker_slot = sibling.slot;
        sibling_service.native_ipc = Some(region);
        let mut entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: sibling.slot,
                },
                sibling.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut sibling_service,
            )
            .unwrap();
        entry.suspend_adapter_operation(
            token,
            ServiceOperation::Fault(carrick_guest_arch::FaultInfo {
                address: UserVa::new(0x10000),
                access: carrick_guest_arch::Access::Write,
                cause: carrick_guest_arch::FaultCause::Permission,
            }),
            None,
            None,
        );
        entry.drain_owned_preparation();
        assert!(entry.take_handoff_receipt().is_some());
        assert!(entry.take_run_failure().is_none());
    }
    assert!(
        fixture
            .runtime
            .graph
            .lock()
            .has_member_wait(&sibling.record),
        "the sibling must hold a retained adapter backing-supply service"
    );
    assert!(
        fixture
            .zone
            .record(sibling.record.id)
            .has_adapter_operation(),
        "the parked adapter service must retain the pipe OperationToken"
    );
    assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 1);

    let notice = sibling.task.service_notice.take().unwrap().unwrap();
    let service_key =
        carrick_sched_core::object_wait::ObjectWaitKey::native_service(sibling.record).unwrap();
    let ticket = {
        let _queue = fixture
            .zone
            .object_wait(service_key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        // SAFETY: the fixture retains this exact member and its service queue.
        unsafe {
            ServiceCell::claim_notice(
                &sibling.control.service,
                notice,
                NonZeroU64::MIN,
                fixture.zone.record(sibling.record.id).identity(),
            )
        }
        .unwrap()
    };

    let leader_source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    {
        let mut service = fixture.service();
        service.native_ipc = Some(region);
        let mut root = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                leader_source,
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            root.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(root.take_run_failure().is_none());
        assert!(root.take_handoff_receipt().is_some());
    }
    assert_eq!(
        carrick_el1_abi::Lifecycle::gate(fixture.page),
        carrick_el1_abi::GateState::Closed
    );

    {
        let queue = fixture
            .zone
            .object_wait(service_key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        assert!(ticket.complete(false).is_ok());
        queue
            .notify_object(sibling.slot, &mut WakeEffects::default())
            .unwrap();
    }

    let slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|slot| fixture.zone.slot(*slot).queued() != 0)
        .expect("the cancelled adapter service wakes its exact member");
    assert_eq!(
        fixture
            .zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = slot;
    sibling_service.native_ipc = Some(region);
    let mut member = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    match entrant {
        RetainedAdapterClosingEntrant::MmapCrossing { ordinal } => {
            let result = member.begin_service(
                ServiceOperation::Crossing {
                    ordinal: carrick_guest_arch::NativeOrdinal::new(ordinal),
                },
                None,
            );
            let phase = member.native_service_phase();
            let settled = member.drain_and_settle_service_exit(result);
            let resumed = crate::dispatch::native_service_completion(settled, phase)
                .unwrap_or_else(|fatal| {
                    panic!("terminal retained-adapter mmap entry became {fatal:?}")
                });
            assert!(matches!(resumed, NativeResume::Left(None)));
            assert!(member.take_handoff_receipt().is_none());
        }
        RetainedAdapterClosingEntrant::IrqCarrierWork => {
            let result = member.begin_service(
                ServiceOperation::CarrierWork {
                    entry: OwnerEntry::Exception,
                    demand: carrick_core_abi::service::CarrierDemand::Work,
                },
                None,
            );
            let phase = member.native_service_phase();
            let settled = member.drain_and_settle_service_exit(result);
            let resumed = crate::dispatch::native_service_completion(settled, phase)
                .unwrap_or_else(|fatal| {
                    panic!("terminal retained-adapter IRQ entry became {fatal:?}")
                });
            assert!(matches!(resumed, NativeResume::Left(None)));
            assert!(member.take_handoff_receipt().is_none());
        }
        RetainedAdapterClosingEntrant::ResumeCheckpoint => {
            let result = member.resume_checkpoint(|_| Ok(None));
            assert!(
                !fixture
                    .zone
                    .record(sibling.record.id)
                    .has_adapter_operation(),
                "the closing checkpoint must release its OperationToken, failure: {:?}",
                result.as_ref().err()
            );
            assert!(matches!(result, Ok(NativeResume::Left(None))));
        }
        RetainedAdapterClosingEntrant::DrainOwnedPreparation => {
            member.adapter_ready = Some(Box::new(super::super::service::AdapterPreparation {
                service: ServiceOperation::CarrierWork {
                    entry: OwnerEntry::Syscall,
                    demand: carrick_core_abi::service::CarrierDemand::Work,
                },
                sequence: None,
                identity: token_identity,
                reply: None,
            }));
            member.drain_owned_preparation();
            assert!(member.take_handoff_receipt().is_some());
            assert!(member.adapter_ready.is_none());
        }
    }
    assert!(member.take_run_failure().is_none());
    drop(member);

    assert!(fixture.zone.live(sibling.record).is_none());
    assert!(
        !fixture
            .zone
            .record(sibling.record.id)
            .has_object_operation()
    );
    assert!(
        !fixture
            .zone
            .record(sibling.record.id)
            .has_adapter_operation()
    );
    assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 0);
    assert!(
        !fixture
            .runtime
            .graph
            .lock()
            .has_member_wait(&sibling.record)
    );
    assert!(sibling.task.service_notice.take().unwrap().is_none());

    let replay_token =
        carrick_sched_core::object_wait::OperationToken::new(token_index, token_generation)
            .unwrap();
    let replay_ipc = carrick_el1::substrate::ipc::from_sched_token(replay_token).unwrap();
    assert!(
        region.operation(&replay_ipc).is_err(),
        "the IPC operation record must be retired"
    );
    assert!(
        region.observe(object).is_err()
            && region
                .lock(object, &carrick_sched_core::ShortLockSpin)
                .is_err(),
        "terminal settlement must release the final pipe endpoint OfdPin"
    );
    assert!(
        region
            .fd(carrick_sched_core::ShortLockSpin)
            .unpin_filtered(pin, crate::ipc::is_zone_releasable_backing,)
            .is_err(),
        "a second unpin of the retired OfdPin must fail"
    );
    assert!(matches!(
        crate::ipc::retire_native_operation(
            &region,
            fixture.zone,
            slot,
            sibling.task,
            sibling_binding,
            carrick_sched_core::object_wait::OperationToken::new(token_index, token_generation)
                .unwrap(),
        ),
        Err(NativeProcessError::Stale)
    ));

    let leader_slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|candidate| fixture.zone.slot(*candidate).queued() != 0)
        .expect("retiring the sibling must wake the closing leader");
    assert_eq!(
        fixture
            .zone
            .switch_in(leader_slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        fixture.record.id
    );
    let leader_saved = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    let mut leader_service = fixture.service();
    leader_service.waker_slot = leader_slot;
    leader_service.native_ipc = Some(region);
    let mut leader = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: leader_slot,
            },
            fixture.task,
            fixture.address,
            &leader_saved,
            &mut leader_service,
        )
        .unwrap();
    assert!(matches!(
        leader.resume_checkpoint(|_| Ok(None)).unwrap(),
        NativeResume::Left(Some(status)) if status == LinuxWaitStatus::exited(7)
    ));
}

#[test]
fn arm_terminal_close_with_retained_adapter_service_accepts_mmap_entry() {
    terminal_close_with_retained_adapter_service_entry_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_words,
        RetainedAdapterClosingEntrant::MmapCrossing { ordinal: 222 },
    );
}

#[test]
fn x86_terminal_close_with_retained_adapter_service_accepts_mmap_entry() {
    terminal_close_with_retained_adapter_service_entry_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(
        words,
        RetainedAdapterClosingEntrant::MmapCrossing { ordinal: 9 },
    );
}

#[test]
fn arm_terminal_close_with_retained_adapter_service_accepts_irq_carrier_work() {
    terminal_close_with_retained_adapter_service_entry_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, RetainedAdapterClosingEntrant::IrqCarrierWork);
}

#[test]
fn x86_terminal_close_with_retained_adapter_service_accepts_irq_carrier_work() {
    terminal_close_with_retained_adapter_service_entry_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words, RetainedAdapterClosingEntrant::IrqCarrierWork);
}

#[test]
fn arm_terminal_close_with_retained_adapter_service_accepts_drain_owned_preparation() {
    terminal_close_with_retained_adapter_service_entry_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(
        arm_words,
        RetainedAdapterClosingEntrant::DrainOwnedPreparation,
    );
}

#[test]
fn x86_terminal_close_with_retained_adapter_service_accepts_drain_owned_preparation() {
    terminal_close_with_retained_adapter_service_entry_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words, RetainedAdapterClosingEntrant::DrainOwnedPreparation);
}

#[test]
fn arm_terminal_close_with_retained_adapter_service_resume_checkpoint() {
    terminal_close_with_retained_adapter_service_entry_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, RetainedAdapterClosingEntrant::ResumeCheckpoint);
}

#[test]
fn x86_terminal_close_with_retained_adapter_service_resume_checkpoint() {
    terminal_close_with_retained_adapter_service_entry_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words, RetainedAdapterClosingEntrant::ResumeCheckpoint);
}

fn terminal_close_with_retained_service_propagates_lifecycle_run_failure_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    host_requested: bool,
) {
    use carrick_core_abi::service::ServiceOperation;

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let mut sibling = add_service_sibling(
        &fixture,
        Some(ServiceOperation::Crossing {
            ordinal: carrick_guest_arch::NativeOrdinal::new(64),
        }),
    );

    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let mut service = fixture.service();
    {
        let mut root = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            root.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(root.take_run_failure().is_none());
    }
    assert!(
        sibling
            .service_ticket
            .take()
            .unwrap()
            .complete(true)
            .is_ok()
    );

    let slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|slot| fixture.zone.slot(*slot).queued() != 0)
        .unwrap();
    assert_eq!(
        fixture
            .zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = slot;
    let mut member = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();

    if host_requested {
        assert_eq!(
            fixture.zone.claim_for_host(
                sibling.record,
                None,
                carrick_sched_core::Handback::Control,
                &carrick_sched_core::ShortLockSpin,
                &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
                &carrick_sched_core::OwedPasses::new(),
            ),
            carrick_sched_core::HostClaim::El1Held { slot }
        );
    }
    let root_key = fixture.runtime.graph.lock().root_key;
    let removed_task = fixture
        .runtime
        .graph
        .lock()
        .owner
        .tasks_mut()
        .remove(&root_key.id)
        .unwrap();

    let result = member.begin_service(
        ServiceOperation::CarrierWork {
            entry: OwnerEntry::Exception,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
        None,
    );
    let phase = member.native_service_phase();
    let settled = member.drain_and_settle_service_exit(result);
    let fatal = crate::dispatch::native_service_completion(settled, phase).err();
    let run_failure = member.take_run_failure();
    let receipt = member.take_handoff_receipt();
    drop(member);
    fixture
        .runtime
        .graph
        .lock()
        .owner
        .tasks_mut()
        .insert(root_key.id, removed_task);

    assert!(run_failure.is_none());
    assert!(receipt.is_none());
    assert!(
        matches!(
            fatal,
            Some(crate::dispatch::NativeInvariant::NativeService(
                carrick_el1_abi::EntryBindingFatalReason::NativeServiceCompleteStale
            ))
        ),
        "expected NativeServiceCompleteStale propagation (host_requested={host_requested}), got {fatal:?}"
    );
}

#[test]
fn arm_terminal_close_with_retained_service_propagates_lifecycle_run_failure() {
    for host_requested in [true, false] {
        terminal_close_with_retained_service_propagates_lifecycle_run_failure_for::<
            carrick_el1_abi::Aarch64ParkedContext,
            carrick_mmu_core::owner_mmu::Aarch64Mmu,
        >(arm_words, host_requested);
    }
}

#[test]
fn x86_terminal_close_with_retained_service_propagates_lifecycle_run_failure() {
    for host_requested in [true, false] {
        terminal_close_with_retained_service_propagates_lifecycle_run_failure_for::<
            ParkedContextWords,
            carrick_mmu_core::x86::owner_mmu::X86Mmu,
        >(words, host_requested);
    }
}

fn terminal_close_with_signal_wait_rejects_installed_adapter_operation_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) {
    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_service_sibling(&fixture, None);
    fixture.runtime.graph.lock().insert_member_wait(
        sibling.record,
        MemberWait::Signal(PendingSignalWait {
            kind: PendingSignalKind::Suspend,
            channel: Arc::new(WaitChannel {
                generation: ProcessWake::new(),
                mm: fixture.address.mm.raw().get(),
            }),
            deadline: None,
        }),
    );
    // SAFETY: test-only corruption installing an adapter OperationToken beside
    // a retained signal wait on the sibling's owned executing record.
    unsafe {
        fixture
            .zone
            .record(sibling.record.id)
            .restore_object_operation(
                carrick_sched_core::object_wait::OperationToken::new(1, 1).unwrap(),
            )
    }
    .unwrap();
    assert!(
        fixture
            .zone
            .record(sibling.record.id)
            .has_adapter_operation()
    );

    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let mut service = fixture.service();
    {
        let mut root = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            root.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(root.take_run_failure().is_none());
    }

    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = sibling.slot;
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
            &(fixture.make_words)(fixture.address),
            &mut sibling_service,
        )
        .unwrap();
    let result = member.begin_service(
        carrick_core_abi::service::ServiceOperation::CarrierWork {
            entry: OwnerEntry::Exception,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
        None,
    );
    let phase = member.native_service_phase();
    let settled = member.drain_and_settle_service_exit(result);
    let fatal = crate::dispatch::native_service_completion(settled, phase).err();
    assert!(member.take_run_failure().is_none());
    assert!(member.take_handoff_receipt().is_none());
    assert!(
        matches!(
            fatal,
            Some(crate::dispatch::NativeInvariant::NativeService(
                carrick_el1_abi::EntryBindingFatalReason::SignalWaitAdapterQuarantine
            ))
        ),
        "expected SignalWaitAdapterQuarantine, got {fatal:?}"
    );
}

#[test]
fn arm_terminal_close_with_signal_wait_rejects_installed_adapter_operation() {
    terminal_close_with_signal_wait_rejects_installed_adapter_operation_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}

#[test]
fn x86_terminal_close_with_signal_wait_rejects_installed_adapter_operation() {
    terminal_close_with_signal_wait_rejects_installed_adapter_operation_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

fn terminal_close_with_foreign_service_control_quarantines_at_member_guard_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) {
    use carrick_core_abi::service::ServiceOperation;

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let mut sibling = add_service_sibling(
        &fixture,
        Some(ServiceOperation::Crossing {
            ordinal: carrick_guest_arch::NativeOrdinal::new(64),
        }),
    );

    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let mut service = fixture.service();
    {
        let mut root = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                fixture.address,
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        assert!(matches!(
            root.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(root.take_run_failure().is_none());
    }
    assert!(
        sibling
            .service_ticket
            .take()
            .unwrap()
            .complete(true)
            .is_ok()
    );

    let slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|slot| fixture.zone.slot(*slot).queued() != 0)
        .unwrap();
    assert_eq!(
        fixture
            .zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = slot;
    let mut member = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();

    {
        let mut graph = fixture.runtime.graph.lock();
        let root_key = graph.root_key;
        let root_control = graph
            .owner
            .task(root_key)
            .unwrap()
            .native()
            .resources()
            .members
            .iter()
            .find(|candidate| candidate.record == fixture.record)
            .unwrap()
            .control
            .clone();
        graph.service_wait_mut(&sibling.record).unwrap().control = root_control;
    }

    let result = member.begin_service(
        ServiceOperation::CarrierWork {
            entry: OwnerEntry::Exception,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
        None,
    );
    let phase = member.native_service_phase();
    let settled = member.drain_and_settle_service_exit(result);
    let fatal = crate::dispatch::native_service_completion(settled, phase).err();
    assert!(member.take_run_failure().is_none());
    assert!(member.take_handoff_receipt().is_none());
    assert!(
        matches!(
            fatal,
            Some(crate::dispatch::NativeInvariant::NativeService(
                carrick_el1_abi::EntryBindingFatalReason::RetainedControlQuarantine
            ))
        ),
        "expected RetainedControlQuarantine, got {fatal:?}"
    );
}

#[test]
fn arm_terminal_close_with_foreign_service_control_quarantines_at_member_guard() {
    terminal_close_with_foreign_service_control_quarantines_at_member_guard_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}

#[test]
fn x86_terminal_close_with_foreign_service_control_quarantines_at_member_guard() {
    terminal_close_with_foreign_service_control_quarantines_at_member_guard_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

/// Park `sibling` in ring, in a read of an empty ring pipe, as production does.
/// Returns the pipe's region and the pin and token of the read.
pub(super) fn park_sibling_in_a_pipe_read<C: ProcessContext + 'static>(
    fixture: &NativeSignalFixture<C>,
    sibling: &ExecSibling,
) -> (
    carrick_el1_abi::ipc::IpcRegion<'static>,
    carrick_el1_abi::ipc::OfdPin,
    (u64, u64),
) {
    use carrick_core::wait::{ObjectParkRequest, observe_object, park_object_record};
    use carrick_el1_abi::ipc::{object_wait_key, pipe::WaitFor};
    use carrick_sched_core::object_wait::ObjectWaitError;

    let (region, object, pin, token) = retained_pipe_read(fixture.zone, sibling.slot, sibling.task);
    let (token_index, token_generation) = (token.index(), token.generation());
    let key = object_wait_key(object, WaitFor::Readable).unwrap();
    let completion = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>| {
        crate::sched::object_wait::deliver_completion(fixture.zone, sibling.slot, effects)
    };
    assert_eq!(
        fixture
            .zone
            .slot(sibling.slot)
            .current()
            .or_else(|| fixture.zone.slot(sibling.slot).host_record()),
        Some(sibling.record.id)
    );
    let snapshot = observe_object(fixture.zone, sibling.slot, key, &completion).unwrap();
    // SAFETY: nothing publishes on this fixture's pipe between the
    // observation and the park; the park revalidates the revision.
    let snapshot = unsafe {
        carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(snapshot)
    };
    let request = ObjectParkRequest::from_locked_snapshot(key, snapshot, token, None);
    let mut parked = park_object_record(fixture.zone, sibling.slot, request, &completion, || {
        let record = fixture
            .zone
            .slot(sibling.slot)
            .current()
            .or_else(|| fixture.zone.slot(sibling.slot).host_record())
            .ok_or(ObjectWaitError::Stale)?;
        // SAFETY: this fixture owns the selected sibling record until park publishes.
        *unsafe { fixture.zone.record(record).ctx_mut() } = (fixture.make_words)(fixture.address);
        Ok((record, false))
    })
    .unwrap_or_else(|(error, _)| panic!("the sibling's object park failed: {error:?}"));
    assert!(parked.matches(fixture.zone, sibling.slot));
    let _ = parked.take_receipt();
    assert!(matches!(
        fixture.zone.record(sibling.record.id).claim(),
        carrick_sched_core::Claim::Parked { .. }
    ));
    assert!(
        fixture
            .zone
            .record(sibling.record.id)
            .has_adapter_operation()
    );
    (region, pin, (token_index, token_generation))
}

#[derive(Clone, Copy)]
enum ClosingObjectParkCause {
    ExitGroup,
    Abort,
}

/// #2620 (npm after a V8 fatal): a sibling parked in an in-ring object wait
/// (the readable lane of a ring pipe, as a ring `epoll_pwait(-1)` parks) while
/// its leader closes the process. The close interrupts the park; the member
/// must be placed back in the ring without a carrier round trip, and its next
/// owner entry must retire it with the close status, settling its operation,
/// rather than replay the wait.
fn closing_process_retires_object_parked_member_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    cause: ClosingObjectParkCause,
) {
    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_signal_sibling(&fixture, None, false);
    assert!(fixture.zone.mark_native_owned(sibling.record.id));
    // An unbound thread may run on either CPU, as in production; the shared
    // sibling fixture pins it to the leader's.
    fixture.zone.record(sibling.record.id).set_affinity(0b11);
    assert_eq!(fixture.page.live(), 2);

    let (region, pin, (token_index, token_generation)) =
        park_sibling_in_a_pipe_read(&fixture, &sibling);

    let (status, signaled) = match cause {
        ClosingObjectParkCause::ExitGroup => (LinuxWaitStatus::exited(7), false),
        ClosingObjectParkCause::Abort => (LinuxWaitStatus::signaled(6, false), true),
    };
    {
        let mut service = fixture.service();
        service.native_ipc = Some(region);
        let mut root = fixture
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
        let outcome = if signaled {
            let abort = carrick_signal_core::policy::Signal::from_number(6).unwrap();
            root.exit_with_signal(abort).unwrap()
        } else {
            root.exit_group(7)
        };
        assert!(matches!(outcome, LifecycleOutcome::Transferred { .. }));
        assert!(root.take_run_failure().is_none());
        assert!(root.take_handoff_receipt().is_some());
    }
    assert_eq!(
        carrick_el1_abi::Lifecycle::gate(fixture.page),
        carrick_el1_abi::GateState::Closed
    );

    // The interrupted member is an in-zone object's waiter: the ring places
    // it, never the carrier's completion chain (KVM drains no such chain).
    let claim = fixture.zone.record(sibling.record.id).claim();
    let carrick_sched_core::Claim::Queued { slot, .. } = claim else {
        panic!("the close must place the interrupted object waiter in the ring, got {claim:?}");
    };
    assert_eq!(
        fixture
            .zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = slot;
    sibling_service.native_ipc = Some(region);
    let mut member = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    // The production syscall entry offers retained custody first: a closing
    // member retires here; `None` would replay its object wait.
    let retired = member.resume_owned_continuation();
    assert!(
        matches!(retired, Some(LifecycleOutcome::Transferred { .. })),
        "the closing member's entry must retire it, not replay its wait (replayed: {})",
        retired.is_none()
    );
    assert!(member.take_run_failure().is_none());
    drop(member);

    assert!(fixture.zone.live(sibling.record).is_none());
    assert!(
        !fixture
            .zone
            .record(sibling.record.id)
            .has_object_operation()
    );
    assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 0);
    let retired_token =
        carrick_sched_core::object_wait::OperationToken::new(token_index, token_generation)
            .unwrap();
    assert!(
        region
            .operation(&carrick_el1::substrate::ipc::from_sched_token(retired_token).unwrap())
            .is_err(),
        "the retired member's IPC operation must be released"
    );
    assert!(
        region
            .fd(carrick_sched_core::ShortLockSpin)
            .unpin_filtered(pin, crate::ipc::is_zone_releasable_backing)
            .is_err(),
        "terminal settlement must release the operation's endpoint pin"
    );

    let leader_slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|candidate| fixture.zone.slot(*candidate).queued() != 0)
        .expect("retiring the sibling must wake the closing leader");
    assert_eq!(
        fixture
            .zone
            .switch_in(leader_slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        fixture.record.id
    );
    let leader_saved = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    let mut leader_service = fixture.service();
    leader_service.waker_slot = leader_slot;
    leader_service.native_ipc = Some(region);
    let mut leader = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: leader_slot,
            },
            fixture.task,
            fixture.address,
            &leader_saved,
            &mut leader_service,
        )
        .unwrap();
    let resumed = leader.resume_checkpoint(|_| Ok(None));
    assert!(
        matches!(resumed, Ok(NativeResume::Left(Some(got))) if got == status),
        "the closing leader must finish with {status:?}"
    );
}

#[test]
fn arm_exit_group_retires_object_parked_member() {
    closing_process_retires_object_parked_member_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, ClosingObjectParkCause::ExitGroup);
}

#[test]
fn x86_exit_group_retires_object_parked_member() {
    closing_process_retires_object_parked_member_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words, ClosingObjectParkCause::ExitGroup);
}

#[test]
fn arm_abort_retires_object_parked_member() {
    closing_process_retires_object_parked_member_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, ClosingObjectParkCause::Abort);
}

#[test]
fn x86_abort_retires_object_parked_member() {
    closing_process_retires_object_parked_member_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words, ClosingObjectParkCause::Abort);
}

/// #2990: the leader closes the group (`exit_group` or fatal `SIGABRT`) while
/// a sibling is still running in its in-ring object wait, before the sibling
/// enrolls on the object queue. The close sweep finds no parked object wait to
/// cancel; the sibling's post-enrollment probe (`IpcExecution::park` ->
/// `ProcessNative::interrupt_pending_wait`) must observe the group's terminal
/// exit request, cancel the just-enrolled park, place the sibling in the ring,
/// and let its next owner entry retire it so the closing leader finishes.
fn closing_before_object_park_retires_member_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    cause: ClosingObjectParkCause,
) {
    use crate::ipc::{IpcExecution, IpcServed, NativeIpcExecution};
    use carrick_el1_abi::ipc::{object_wait_key, pipe::WaitFor};
    use carrick_personality_linux::lifecycle::ProcessNative;

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_signal_sibling(&fixture, None, false);
    assert!(fixture.zone.mark_native_owned(sibling.record.id));
    fixture.zone.record(sibling.record.id).set_affinity(0b11);
    assert_eq!(fixture.page.live(), 2);

    let (region, object, pin, token) = retained_pipe_read(fixture.zone, sibling.slot, sibling.task);
    let (token_index, token_generation) = (token.index(), token.generation());
    let key = object_wait_key(object, WaitFor::Readable).unwrap();
    let completion = |effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>| {
        crate::sched::object_wait::deliver_completion(fixture.zone, sibling.slot, effects)
    };
    let snapshot =
        carrick_core::wait::observe_object(fixture.zone, sibling.slot, key, &completion).unwrap();
    // SAFETY: nothing publishes on this fixture's pipe between the
    // observation and the park; the park revalidates the revision.
    let snapshot = unsafe {
        carrick_sched_core::object_wait::ObjectStateSnapshot::taken_under_object_lock(snapshot)
    };

    // The leader closes the group BEFORE the sibling enrolls on the object
    // queue, so the close sweep cannot cancel the sibling's park.
    let (status, signaled) = match cause {
        ClosingObjectParkCause::ExitGroup => (LinuxWaitStatus::exited(7), false),
        ClosingObjectParkCause::Abort => (LinuxWaitStatus::signaled(6, false), true),
    };
    {
        let mut service = fixture.service();
        service.native_ipc = Some(region);
        let mut root = fixture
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
        let outcome = if signaled {
            let abort = carrick_signal_core::policy::Signal::from_number(6).unwrap();
            root.exit_with_signal(abort).unwrap()
        } else {
            root.exit_group(7)
        };
        assert!(matches!(outcome, LifecycleOutcome::Transferred { .. }));
        assert!(root.take_run_failure().is_none());
        assert!(root.take_handoff_receipt().is_some());
    }
    assert_eq!(
        carrick_el1_abi::Lifecycle::gate(fixture.page),
        carrick_el1_abi::GateState::Closed
    );

    // Now the sibling enrolls on the object queue through the production
    // NativeIpcExecution::park + ProcessNative::interrupt_pending_wait probe.
    {
        let mut sibling_service = fixture.service();
        sibling_service.waker_slot = sibling.slot;
        sibling_service.native_ipc = Some(region);
        let sibling_words = (fixture.make_words)(fixture.address);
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
                &sibling_words,
                &mut sibling_service,
            )
            .unwrap();
        let mut handoff = None;
        let counters = Box::leak(Box::new(carrick_el1_abi::Counters::new()));
        let mut exec = NativeIpcExecution {
            source: BornInZoneSource {
                zone: fixture.zone,
                slot: sibling.slot,
            },
            task: sibling.task,
            counters,
            handoff: &mut handoff,
            frame: core::marker::PhantomData::<fn(&mut carrick_el1_abi::TrapFrame)>,
        };
        let mut frame = carrick_el1_abi::TrapFrame {
            elr: 0x401004,
            ..Default::default()
        };
        // SAFETY: this fixture owns the selected sibling record until park publishes.
        *unsafe { fixture.zone.record(sibling.record.id).ctx_mut() } = sibling_words;
        let served = IpcExecution::park(
            &mut exec,
            &mut frame,
            key,
            snapshot,
            token,
            None,
            Some(&mut || ProcessNative::interrupt_pending_wait(&mut *member)),
        )
        .unwrap_or_else(|(error, _)| panic!("sibling object park failed: {error:?}"));
        assert_eq!(served, IpcServed::Idle);
        assert!(handoff.is_some());
        assert!(member.take_run_failure().is_none());
    }
    assert!(
        sibling.task.linux.has_pending_host_work(),
        "post-enrollment probe must mark pending host work when the group is closing"
    );

    let claim = fixture.zone.record(sibling.record.id).claim();
    let carrick_sched_core::Claim::Queued { slot, .. } = claim else {
        panic!("post-enrollment probe must cancel and queue the closing waiter, got {claim:?}");
    };
    assert_eq!(
        fixture
            .zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = slot;
    sibling_service.native_ipc = Some(region);
    let mut member = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    let retired = member.resume_owned_continuation();
    assert!(
        matches!(retired, Some(LifecycleOutcome::Transferred { .. })),
        "the closing member's entry must retire it, not replay its wait (replayed: {})",
        retired.is_none()
    );
    assert!(member.take_run_failure().is_none());
    drop(member);

    assert!(fixture.zone.live(sibling.record).is_none());
    assert!(
        !fixture
            .zone
            .record(sibling.record.id)
            .has_object_operation()
    );
    assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 0);
    let retired_token =
        carrick_sched_core::object_wait::OperationToken::new(token_index, token_generation)
            .unwrap();
    assert!(
        region
            .operation(&carrick_el1::substrate::ipc::from_sched_token(retired_token).unwrap())
            .is_err(),
        "the retired member's IPC operation must be released"
    );
    assert!(
        region
            .fd(carrick_sched_core::ShortLockSpin)
            .unpin_filtered(pin, crate::ipc::is_zone_releasable_backing)
            .is_err(),
        "terminal settlement must release the operation's endpoint pin"
    );

    let leader_slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|candidate| fixture.zone.slot(*candidate).queued() != 0)
        .expect("retiring the sibling must wake the closing leader");
    assert_eq!(
        fixture
            .zone
            .switch_in(leader_slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        fixture.record.id
    );
    let leader_saved = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    let mut leader_service = fixture.service();
    leader_service.waker_slot = leader_slot;
    leader_service.native_ipc = Some(region);
    let mut leader = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot: leader_slot,
            },
            fixture.task,
            fixture.address,
            &leader_saved,
            &mut leader_service,
        )
        .unwrap();
    let resumed = leader.resume_checkpoint(|_| Ok(None));
    assert!(
        matches!(resumed, Ok(NativeResume::Left(Some(got))) if got == status),
        "the closing leader must finish with {status:?}"
    );
}

#[test]
fn arm_exit_group_before_object_park_retires_member() {
    closing_before_object_park_retires_member_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, ClosingObjectParkCause::ExitGroup);
}

#[test]
fn x86_exit_group_before_object_park_retires_member() {
    closing_before_object_park_retires_member_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words, ClosingObjectParkCause::ExitGroup);
}

#[test]
fn arm_abort_before_object_park_retires_member() {
    closing_before_object_park_retires_member_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words, ClosingObjectParkCause::Abort);
}

#[test]
fn x86_abort_before_object_park_retires_member() {
    closing_before_object_park_retires_member_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words, ClosingObjectParkCause::Abort);
}

/// #3081: a sibling parked in `nanosleep` while its leader calls
/// `exit_group`. Linux ends every thread of the group, whatever it is
/// blocked in. The close must wake the sleeper (on main it stayed parked
/// until its deadline: a long sleep held the run open), and its owner entry
/// must end the sleep rather than park it again on the same deadline.
fn exit_group_ends_member_sleeping_on_its_signal_channel_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) {
    use carrick_personality_linux::signal::{ProcessSignals, SignalOutcome};
    use carrick_personality_linux::sleep::{SleepDeadline, SleepRequest};
    use carrick_sched_core::Claim;

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_signal_sibling(&fixture, None, false);
    assert!(fixture.zone.mark_native_owned(sibling.record.id));
    assert_eq!(fixture.page.live(), 2);

    // The sibling sleeps for an hour: no deadline can end it in this test.
    {
        let mut service = fixture.service();
        service.waker_slot = sibling.slot;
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
                &(fixture.make_words)(fixture.address),
                &mut service,
            )
            .unwrap();
        let outcome = member.clock_sleep(SleepRequest {
            deadline: SleepDeadline::Relative(3_600_000_000_000),
            remaining: None,
        });
        assert!(
            matches!(outcome, Ok(SignalOutcome::Transferred { .. })),
            "the sibling's sleep must park"
        );
        assert!(member.take_run_failure().is_none());
        assert!(member.take_handoff_receipt().is_some());
    }
    assert!(matches!(
        fixture.zone.record(sibling.record.id).claim(),
        Claim::Parked { .. }
    ));

    {
        let mut service = fixture.service();
        let mut root = fixture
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
        assert!(matches!(
            root.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(root.take_run_failure().is_none());
        assert!(root.take_handoff_receipt().is_some());
    }

    let claim = fixture.zone.record(sibling.record.id).claim();
    let Claim::Queued { slot, .. } = claim else {
        panic!("exit_group must wake the member sleeping on its signal channel, got {claim:?}");
    };
    assert_eq!(
        fixture
            .zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut service = fixture.service();
    service.waker_slot = slot;
    let mut member = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut service,
        )
        .unwrap();
    // The woken sleep's decision ends it: it answers (the checkpoint then
    // retires the member before user mode) instead of parking again.
    let resumed = member.resume_pending_wait();
    assert!(
        matches!(resumed, Some(LifecycleOutcome::Returned { .. })),
        "the closing group's sleeper must end its sleep, not park again"
    );
    assert!(member.take_run_failure().is_none());
    drop(member);
    assert!(!matches!(
        fixture.zone.record(sibling.record.id).claim(),
        Claim::Parked { .. }
    ));
}

#[test]
fn arm_exit_group_ends_member_sleeping_on_its_signal_channel() {
    exit_group_ends_member_sleeping_on_its_signal_channel_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}

#[test]
fn x86_exit_group_ends_member_sleeping_on_its_signal_channel() {
    exit_group_ends_member_sleeping_on_its_signal_channel_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

fn closing_before_fault_service_publication_withdraws_selection_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) {
    struct ResetTestFaultSlot;
    impl Drop for ResetTestFaultSlot {
        fn drop(&mut self) {
            set_test_fault_slot(None);
        }
    }

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_signal_sibling(&fixture, None, false);
    assert_eq!(fixture.page.live(), 2);
    // The lane's selection names the faulting member's own MM: the request
    // binds it from the lane before publication (#3393).
    let mm = crate::common_entry::execution_binding(sibling.task)
        .mm
        .raw();

    let slot = Box::leak(Box::new(carrick_el1_abi::PortalGrantSlot::new()));
    let window = carrick_el1_abi::PortalGrantWindow::decode([
        1, mm, 2, 3, 4, 0x4000, 0x5000, 3, 0x4000, 0, 0, 0, 0,
    ])
    .unwrap();
    let next_window = carrick_el1_abi::PortalGrantWindow::decode([
        1, mm, 2, 4, 4, 0x6000, 0x7000, 3, 0x6000, 0, 0, 0, 0,
    ])
    .unwrap();
    assert!(publish_test_fault_selection(
        fixture.zone,
        sibling.slot,
        slot,
        window
    ));
    assert!(
        !slot.publish_fault_selection(4, next_window),
        "occupied grant slot must reject a new selection until withdrawn or taken"
    );
    set_test_fault_slot(Some((slot, mm)));
    let _reset_slot = ResetTestFaultSlot;

    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = sibling.slot;
    sibling_service.child_copy_error = Some(NativeProcessError::NeedsSupply);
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
            &(fixture.make_words)(fixture.address),
            &mut sibling_service,
        )
        .unwrap();
    let (fault, sequence) = member.service.copyout_fault(UserVa::new(0x4000)).unwrap();

    // A sibling closes the process between prepare_signal_frame selection and fault service publication.
    {
        let mut root_service = fixture.service();
        let mut root = fixture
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
                &mut root_service,
            )
            .unwrap();
        let outcome = root.exit_group(7);
        assert!(matches!(outcome, LifecycleOutcome::Transferred { .. }));
        assert!(root.take_run_failure().is_none());
    }
    assert_eq!(
        carrick_el1_abi::Lifecycle::gate(fixture.page),
        carrick_el1_abi::GateState::Closed
    );
    let action = carrick_signal_core::policy::Action {
        disposition: carrick_signal_core::policy::Disposition::Handler(
            carrick_signal_core::policy::HandlerAddress(0x2000),
        ),
        flags: carrick_signal_core::policy::ActionFlags {
            on_stack: true,
            siginfo: true,
            ..Default::default()
        },
        ..carrick_signal_core::policy::Action::default()
    };
    let outcome = member.retain_and_defer_signal_delivery(
        carrick_signal_core::policy::Signal::from_number(23).unwrap(),
        &mut None,
        action,
        carrick_signal_core::policy::SigBlockMask::NONE,
        carrick_signal_core::policy::SigBlockMask::NONE,
        super::super::SignalCopyDeferral::Supply { fault, sequence },
    );
    assert!(
        outcome.is_ok(),
        "closing sibling must retire cleanly without stranding selection: {outcome:?}"
    );
    assert!(member.take_run_failure().is_none());
    assert!(
        slot.publish_fault_selection(4, next_window),
        "closing before fault publication must withdraw the unpublished selection so the next CPU selection succeeds"
    );
}

fn fatal_cancellation_during_signal_frame_supply_clears_retained_delivery_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) where
    HostArmSignalMachine: crate::signal_delivery::SignalMachine<C, Backend = HostArmBackend>,
{
    struct ResetTestFaultSlot;
    impl Drop for ResetTestFaultSlot {
        fn drop(&mut self) {
            set_test_fault_slot(None);
        }
    }

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_signal_sibling(&fixture, None, false);
    assert_eq!(fixture.page.live(), 2);

    // This CPU's lane, named for the sibling's own MM. The frame page's
    // selection is published on it by the production preparation below.
    let mm = crate::common_entry::execution_binding(sibling.task)
        .mm
        .raw();
    let slot = Box::leak(Box::new(carrick_el1_abi::PortalGrantSlot::new()));
    let next_window = carrick_el1_abi::PortalGrantWindow::decode([
        1, mm, 2, 4, 4, 0x6000, 0x7000, 3, 0x6000, 0, 0, 0, 0,
    ])
    .unwrap();
    set_test_fault_slot(Some((slot, mm)));
    let _reset_slot = ResetTestFaultSlot;
    // The MM's notification source, as root admission publishes it in
    // production: a fork's `Selection` wait enrols on it (#3422).
    {
        let handle = fixture
            .service()
            .service_mm_handle(&fixture.address)
            .unwrap();
        fixture
            .zone
            .space_entry(NonZeroU64::new(handle.mm().raw()).unwrap())
            .unwrap()
            .admit_notifications(
                handle.incarnation(),
                &carrick_sched_core::BoundedSpin(0),
                &|effects| {
                    let _ = effects.defer_handbacks();
                },
            )
            .unwrap();
    }

    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = sibling.slot;
    sibling_service.child_copy_error = Some(NativeProcessError::NeedsSupply);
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
            &(fixture.make_words)(fixture.address),
            &mut sibling_service,
        )
        .unwrap();
    // The frame page is untouched: the production preparation selects it on
    // the lane and answers with that selection.
    let Ok(super::super::SignalCopyDeferral::Supply { fault, sequence }) = member
        .prepare_signal_frame(carrick_core::user_copy::GuestCopyRequest {
            address: UserVa::new(0x4000),
            len: carrick_guest_arch::GuestLen::new(64),
            access: carrick_guest_arch::Access::Write,
        })
    else {
        panic!("an untouched frame page must be selected for supply");
    };
    assert!(
        !slot.publish_fault_selection(4, next_window),
        "occupied grant slot must reject a new selection until withdrawn or taken"
    );

    let space = fixture.zone.spaces.find(mm).unwrap();
    assert_eq!(
        fixture.zone.spaces.bound_selections(space),
        1,
        "the live lane selection is counted before admission"
    );

    let member_key = member.key;
    let action = carrick_signal_core::policy::Action {
        disposition: carrick_signal_core::policy::Disposition::Handler(
            carrick_signal_core::policy::HandlerAddress(0x2000),
        ),
        flags: carrick_signal_core::policy::ActionFlags {
            on_stack: true,
            siginfo: true,
            ..Default::default()
        },
        ..carrick_signal_core::policy::Action::default()
    };
    // The sibling's SIGURG frame lands on an untouched page: the delivery is
    // retained and the sibling parks on the frame's fault supply.
    let outcome = member.retain_and_defer_signal_delivery(
        carrick_signal_core::policy::Signal::from_number(23).unwrap(),
        &mut None,
        action,
        carrick_signal_core::policy::SigBlockMask::NONE,
        carrick_signal_core::policy::SigBlockMask::NONE,
        super::super::SignalCopyDeferral::Supply { fault, sequence },
    );
    assert!(
        outcome.is_ok(),
        "the frame supply must park the sibling: {outcome:?}"
    );
    assert!(member.take_run_failure().is_none());
    drop(member);
    assert!(
        fixture
            .runtime
            .graph
            .lock()
            .has_member_wait(&sibling.record),
        "the sibling waits on its frame supply"
    );
    // #3422: the selection in the parked request's reply is counted on the
    // MM's space entry, which holds a fork of the MM back.
    assert_eq!(
        fixture.zone.spaces.bound_selections(space),
        1,
        "a bound selection is counted while its request is parked"
    );
    let selection_revision = || {
        fixture
            .zone
            .space_entry(NonZeroU64::new(mm).unwrap())
            .unwrap()
            .live_notifications()
            .unwrap()
            .observe(carrick_sched_core::spaces::notification::SpaceWaitCause::Selection)
            .revision()
    };
    let parked_revision = selection_revision();

    // While the supply is outstanding, the root's production
    // `kill(41, SIGKILL)` publishes FatalSignal cancellation and queues
    // SIGKILL. Nobody has dequeued SIGKILL yet, so no exit is pending: the
    // supply completion sees cancellation with `has_exit == false`.
    {
        use carrick_personality_linux::signal::{
            ProcessSignals, SignalInfo, SignalProcessSelector, SignalRequest,
        };
        let mut root_service = fixture.service();
        let mut root = fixture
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
                &mut root_service,
            )
            .unwrap();
        root.kill(
            SignalProcessSelector::from_abi(41),
            SignalRequest::Deliver(carrick_signal_core::policy::Signal::KILL),
            SignalInfo::Generated(None),
        )
        .unwrap();
        assert!(root.take_run_failure().is_none());
    }
    {
        use carrick_el1_abi::Lifecycle;
        assert_eq!(
            fixture.page.process_exit_custody().cancellation(),
            Some(carrick_core::terminal::ProcessCancellation::FatalSignal)
        );
    }
    assert!(!fixture.runtime.graph.lock().pending.has_exit(&member_key));

    // The host supplies the frame page and completes the sibling's service.
    {
        let notice = sibling.task.service_notice.take().unwrap().unwrap();
        let queue = fixture
            .zone
            .object_wait(
                carrick_sched_core::object_wait::ObjectWaitKey::native_service(sibling.record)
                    .unwrap(),
                &carrick_sched_core::ShortLockSpin,
                &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
            )
            .unwrap();
        // SAFETY: claims this exact sibling's published fault notice under
        // the production intake queue.
        let ticket = unsafe {
            carrick_core_abi::service::ServiceCell::claim_notice(
                &sibling.control.service,
                notice,
                NonZeroU64::MIN,
                fixture.zone.record(sibling.record.id).identity(),
            )
        }
        .unwrap();
        assert!(matches!(
            ticket.request().operation,
            carrick_core_abi::service::ServiceOperation::Fault(_)
        ));
        drop(queue);
        assert!(
            ticket.complete(true).is_ok(),
            "the carrier settles the frame supply"
        );
    }

    // The sibling's production resume consumes the completed supply. The
    // cancellation discards the reply and withdraws the selection.
    let resume_slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|slot| fixture.zone.slot(*slot).queued() != 0)
        .expect("the completed supply wakes its exact member");
    assert_eq!(
        fixture
            .zone
            .switch_in(resume_slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    // SAFETY: switch_in_full selected this exact record just above.
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut resume_service = fixture.service();
    resume_service.waker_slot = resume_slot;
    resume_service.child_copy_error = Some(NativeProcessError::NeedsSupply);
    let mut resumed = fixture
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
            &mut resume_service,
        )
        .unwrap();
    // The carrier drains the host work SIGKILL's publication owed, then the
    // lane resumes the member through its production checkpoint, with the
    // ISA's signal checkpoint (the same closure shape as x86's
    // `native_execution`). The cancelled supply is consumed (the selection is
    // withdrawn), then the signal checkpoint runs. SIGKILL must win: the
    // retained SIGURG delivery is void, the fresh selection dequeues SIGKILL
    // and the group's exit is pending. Replaying the retained delivery
    // instead skips SIGKILL and re-enters the same frame supply, which the
    // cancellation discards again on every round.
    if let Some(doorbell) = sibling.task.linux.take_host_work_doorbell() {
        doorbell.settled();
    }
    let mut route = None;
    let mut checkpoint_ran = false;
    let mut frame = carrick_el1_abi::TrapFrame::default();
    let resume = resumed.resume_checkpoint(|entry| {
        checkpoint_ran = true;
        assert!(entry.signal_checkpoint_needed());
        let fp = carrick_syscall_abi::LinuxFpsimdContext::empty();
        let mut machine = HostArmSignalMachine {
            backend: HostArmBackend,
        };
        route = crate::signal_delivery::deliver_signal_on_syscall_return(
            sibling.task,
            sibling.control,
            entry,
            &mut frame,
            zerocopy::IntoBytes::as_bytes(&fp),
            &mut machine,
        );
        Ok(match route {
            None => None,
            Some(crate::signal_delivery::SignalReturnRoute::Suspended) => {
                Some(NativeResume::Left(entry.take_root_exit()))
            }
            Some(_) => Some(NativeResume::Invalid),
        })
    });
    assert!(
        checkpoint_ran,
        "the resumed member must reach its signal checkpoint"
    );
    assert!(
        slot.publish_fault_selection(4, next_window),
        "cancelled supply must withdraw the unpublished selection"
    );
    // The cancellation dropped the reply with the selection the host never
    // took: its drop withdrew it, gave the count back and released a fork
    // waiting on the MM (#3422).
    assert_eq!(
        fixture.zone.spaces.bound_selections(space),
        0,
        "the reply's drop gives its bound selection back"
    );
    assert!(
        selection_revision() > parked_revision,
        "the reply's drop publishes the MM's Selection release"
    );
    assert_ne!(
        frame.elr, 0x2000,
        "the retained SIGURG handler must never run once SIGKILL is published: {route:?}"
    );
    assert!(
        fixture.runtime.graph.lock().pending.has_exit(&member_key),
        "the checkpoint after a fatal cancellation must select SIGKILL and \
         publish the group's exit, not replay the retained delivery and \
         re-request its frame supply: {route:?}"
    );
    assert_eq!(
        route,
        Some(crate::signal_delivery::SignalReturnRoute::Suspended),
        "SIGKILL's exit leaves through the terminal checkpoint"
    );
    assert!(
        matches!(resume, Ok(NativeResume::Left(None))),
        "the dying member leaves its lane: {:?}",
        resume.as_ref().err()
    );
    assert!(resumed.take_run_failure().is_none());
}

#[test]
fn arm_fatal_cancellation_during_signal_frame_supply_clears_retained_delivery() {
    fatal_cancellation_during_signal_frame_supply_clears_retained_delivery_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}

#[test]
fn x86_fatal_cancellation_during_signal_frame_supply_clears_retained_delivery() {
    fatal_cancellation_during_signal_frame_supply_clears_retained_delivery_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[test]
fn arm_closing_before_fault_service_publication_withdraws_selection() {
    closing_before_fault_service_publication_withdraws_selection_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}

#[test]
fn x86_closing_before_fault_service_publication_withdraws_selection() {
    closing_before_fault_service_publication_withdraws_selection_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

/// #3247: the arm64 shell row's fatal. A running member still holds the
/// IPC operation of a pipe read it yielded (an adapter token, not a native
/// service token: `op:0x5/0x1c` on record 8), with no pending service row.
/// The exception's own CarrierWork bridge then begins a native service on
/// that member, as `arm_native_service_exit` does. The service must park
/// under the installed operation it adopts (one operation slot, one owner),
/// never mint a second token the scheduler refuses as `Occupied`. Two live
/// tasks; the completed work wakes the parked member (from the leader's
/// slot), and its resume leaves the pipe read's exact operation on its
/// record for the IPC owner.
fn carrier_work_bridge_adopts_the_installed_ipc_operation_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) {
    use carrick_core_abi::service::ServiceOperation;

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_signal_sibling(&fixture, None, false);
    assert!(fixture.zone.mark_native_owned(sibling.record.id));
    assert_eq!(fixture.page.live(), 2);
    let (region, _object, _pin, token) =
        retained_pipe_read(fixture.zone, sibling.slot, sibling.task);
    let installed = (token.index(), token.generation());

    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = sibling.slot;
    sibling_service.native_ipc = Some(region);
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
            &(fixture.make_words)(fixture.address),
            &mut sibling_service,
        )
        .unwrap();
    // The yielded pipe read leaves its operation on the running record.
    carrick_core::wait::restore_object_operation(
        fixture.zone,
        sibling.slot,
        fixture.zone.record(sibling.record.id).identity(),
        token,
    )
    .unwrap();
    assert!(
        !fixture
            .runtime
            .graph
            .lock()
            .has_member_wait(&sibling.record)
    );
    // Why the owner's wait ended, as its rerun will read it.
    let owner_wait_end = {
        let record = fixture.zone.record(sibling.record.id);
        (record.handback(), record.object_wait_expired())
    };

    let result = member.begin_service(
        ServiceOperation::CarrierWork {
            entry: OwnerEntry::Exception,
            demand: carrick_core_abi::service::CarrierDemand::Work,
        },
        None,
    );
    let phase = member.native_service_phase();
    let settled = member.drain_and_settle_service_exit(result);
    let parked = crate::dispatch::native_service_completion(settled, phase)
        .unwrap_or_else(|fatal| panic!("the CarrierWork bridge became {fatal:?}"));
    assert!(matches!(parked, NativeResume::Left(None)));
    assert!(member.take_run_failure().is_none());
    drop(member);

    // Parked under its service queue with the adopted operation, not a
    // second token.
    let census = fixture
        .zone
        .record(sibling.record.id)
        .object_wait_census()
        .expect("the bridge parks its member");
    let service_key =
        carrick_sched_core::object_wait::ObjectWaitKey::native_service(sibling.record).unwrap();
    assert_eq!(census.queue, service_key.index());
    assert_eq!((census.operation, census.operation_generation), installed);

    // The carrier completes the work, and the leader's slot wakes the member.
    let notice = sibling.task.service_notice.take().unwrap().unwrap();
    {
        let queue = fixture
            .zone
            .object_wait(service_key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        // SAFETY: the fixture retains this exact member and its service queue.
        let ticket = unsafe {
            carrick_core_abi::service::ServiceCell::claim_notice(
                &sibling.control.service,
                notice,
                NonZeroU64::MIN,
                fixture.zone.record(sibling.record.id).identity(),
            )
        }
        .unwrap();
        assert!(ticket.complete(true).is_ok());
        queue
            .notify_object(fixture.slot, &mut WakeEffects::default())
            .unwrap();
    }
    let slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|slot| fixture.zone.slot(*slot).queued() != 0)
        .expect("the completed service wakes its exact member");
    assert_eq!(
        fixture
            .zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut resumed_service = fixture.service();
    resumed_service.waker_slot = slot;
    resumed_service.native_ipc = Some(region);
    let mut resumed = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut resumed_service,
        )
        .unwrap();
    let outcome = resumed.resume_checkpoint(|_| Ok(None));
    assert!(
        outcome.is_ok(),
        "the adopted service's resume on slot {slot:?} failed: {:?}",
        outcome.err()
    );
    assert!(resumed.take_run_failure().is_none());
    drop(resumed);
    // The service row is gone and the pipe read's exact operation is back on
    // the record, unparked, for its IPC owner's rerun.
    assert!(
        !fixture
            .runtime
            .graph
            .lock()
            .has_member_wait(&sibling.record)
    );
    let record = fixture.zone.record(sibling.record.id);
    assert!(record.has_adapter_operation());
    let census = record.object_wait_census().expect("the retained operation");
    assert_eq!(census.queue, 0);
    assert_eq!((census.operation, census.operation_generation), installed);
    assert_eq!(
        (record.handback(), record.object_wait_expired()),
        owner_wait_end,
        "the owner gets back why its wait ended"
    );
}

#[test]
fn arm_carrier_work_bridge_adopts_the_installed_ipc_operation() {
    carrier_work_bridge_adopts_the_installed_ipc_operation_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}

#[test]
fn x86_carrier_work_bridge_adopts_the_installed_ipc_operation() {
    carrier_work_bridge_adopts_the_installed_ipc_operation_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

/// #4164: When a sibling's retained `Entropy` service was already supplied by
/// the carrier before a peer's `exit_group` closes the gate, entering a new
/// service on the closing sibling settles the retained service via
/// `settle_retained_service_for_closing_entry`. That closing path MUST discard
/// `copyout_ready` so `drain_and_settle_service_exit` does not run user-memory
/// copyout on the dying member or turn terminal retirement `Left(None)` into
/// `Returned(32)`.
fn terminal_close_with_supplied_entropy_discards_copyout_for<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) {
    use carrick_core_abi::service::{ServiceCell, ServiceOperation, entropy};

    let fixture = native_exec_fixture_for::<C, B>(make_words);
    let sibling = add_service_sibling(&fixture, None);
    assert_eq!(fixture.page.live(), 2);
    take_signal_copies();

    // Sibling parks a real Entropy service (`getrandom(out_va, 32, 0)`).
    let out_va = UserVa::new(0x0000_0140_0000_d000);
    {
        let mut sibling_service = fixture.service();
        sibling_service.waker_slot = sibling.slot;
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
                &(fixture.make_words)(fixture.address),
                &mut sibling_service,
            )
            .unwrap();
        let parked = member
            .begin_entropy_call(NativeEntropyArgs {
                address: out_va,
                length: carrick_guest_arch::GuestLen::new(32),
                flags: NativeEntropyFlags::from_bits_retain(0),
            })
            .unwrap();
        assert!(matches!(parked, NativeResume::Left(None)));
    }
    assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 1);

    // Carrier claims and supplies the 32-byte Entropy reply BEFORE exit_group.
    let notice = sibling.task.service_notice.take().unwrap().unwrap();
    let identity = fixture.zone.record(sibling.record.id).identity();
    // SAFETY: fixture retains this exact live sibling control slot.
    let ticket = unsafe {
        ServiceCell::claim_notice(&sibling.control.service, notice, NonZeroU64::MIN, identity)
    }
    .unwrap();
    let ServiceOperation::Entropy { payload } = ticket.request().operation else {
        panic!("expected Entropy service request");
    };
    // SAFETY: pending service owns this record buffer until ACK.
    let record = unsafe {
        core::slice::from_raw_parts_mut(
            payload.address().raw() as *mut u8,
            payload.length().raw() as usize,
        )
    };
    record[entropy::ENTROPY_HEADER_BYTES..entropy::ENTROPY_HEADER_BYTES + 32].fill(0x5a);
    entropy::publish_reply(record, 32).unwrap();
    assert!(ticket.complete(true).is_ok());

    // Root calls exit_group(7), closing the gate while sibling has a supplied
    // retained Entropy service waiting to be consumed.
    {
        let mut service = fixture.service();
        let mut root = fixture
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
        assert!(matches!(
            root.exit_group(7),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(root.take_run_failure().is_none());
    }
    assert_eq!(
        carrick_el1_abi::Lifecycle::gate(fixture.page),
        carrick_el1_abi::GateState::Closed
    );

    // Wake sibling (notify its service object wait) and enter a new service on
    // the closing sibling so `settle_retained_service_for_closing_entry` runs.
    {
        let queue = fixture
            .zone
            .object_wait(
                carrick_sched_core::object_wait::ObjectWaitKey::native_service(sibling.record)
                    .unwrap(),
                &carrick_sched_core::ShortLockSpin,
                &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
            )
            .unwrap();
        let _ = queue.notify_object(fixture.slot, &mut WakeEffects::default());
    }
    let slot = [fixture.slot, sibling.slot]
        .into_iter()
        .find(|slot| fixture.zone.slot(*slot).queued() != 0)
        .expect("closing sibling must be runnable");
    assert_eq!(
        fixture
            .zone
            .switch_in(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        sibling.record.id
    );
    let saved = unsafe { fixture.runtime.record_binding(sibling.record) }
        .unwrap()
        .words;
    let mut sibling_service = fixture.service();
    sibling_service.waker_slot = slot;
    let mut member = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource {
                zone: fixture.zone,
                slot,
            },
            sibling.task,
            fixture.address,
            &saved,
            &mut sibling_service,
        )
        .unwrap();
    let result = member.begin_service(
        ServiceOperation::Crossing {
            ordinal: carrick_guest_arch::NativeOrdinal::new(222),
        },
        None,
    );
    let phase = member.native_service_phase();
    let settled = member.drain_and_settle_service_exit(result);
    let resumed = crate::dispatch::native_service_completion(settled, phase)
        .unwrap_or_else(|fatal| panic!("closing service entry became {fatal:?}"));
    assert!(
        matches!(resumed, NativeResume::Left(None)),
        "closing sibling must retire as Left(None) and discard supplied entropy copyout"
    );
    assert!(
        take_signal_copies().is_empty(),
        "closing sibling must not copy out user bytes after terminal close"
    );
    drop(member);

    assert!(fixture.zone.live(sibling.record).is_none());
    assert_eq!(carrick_el1_abi::Lifecycle::claimed_count(fixture.page), 0);
}

#[test]
fn arm_terminal_close_with_supplied_entropy_discards_copyout() {
    terminal_close_with_supplied_entropy_discards_copyout_for::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}

#[test]
fn x86_terminal_close_with_supplied_entropy_discards_copyout() {
    terminal_close_with_supplied_entropy_discards_copyout_for::<
        ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}
