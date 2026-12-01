//! Production forks, IPC parks and host final-close publication with no guest CPU.
use super::*;
use carrick_el1::substrate::file::UserCopy;
use carrick_el1_abi::ipc::{IpcBacking, fd, pipe::End};
use carrick_kernel::el1_ipc::{HostIpc, HostTable, IpcLimits};
use carrick_sched_core::{Claim, ShortLockSpin};
use std::sync::Arc;
use zerocopy::IntoBytes;

struct NoCopy;
impl UserCopy for NoCopy {
    fn copy_in(&mut self, _: &mut [u8], _: u64) -> bool {
        panic!("an empty-pipe read must not copy input")
    }
    fn copy_out(&mut self, _: u64, _: &[u8]) -> bool {
        panic!("EOF must not publish bytes")
    }
}

#[derive(Clone, Copy, Default)]
struct SignalCase {
    restart: bool,
    before_enrollment: bool,
    epoll: bool,
    partial: bool,
    eof_race: bool,
    /// An IRQ lands on the interrupted reader's rewound `svc` before its
    /// rerun, so the exception's `CarrierWork` service runs first (#3256 G1).
    irq_service: bool,
    /// A host requester claims the member before its IRQ service parks, so
    /// the park is refused and the service yields through its owner
    /// checkpoint (#1467), then reparks (#3368 P1 G1a, the yield's arm).
    contended: bool,
    /// An ordinary EL1 IRQ preemption (`Sched::enforce_affinity` -> `park_preempted`
    /// -> `requeue_preempted`, with `service_parked() == false`) lands before
    /// the interrupted reader replays its `svc` (#3390).
    irq_preempt: bool,
}

struct ByteCopy;
impl UserCopy for ByteCopy {
    fn copy_in(&mut self, dst: &mut [u8], _: u64) -> bool {
        dst.fill(b'q');
        true
    }
    fn copy_out(&mut self, _: u64, bytes: &[u8]) -> bool {
        assert_eq!(bytes, b"q");
        true
    }
}

struct SignalCopy<'a>(&'a mut dyn FnMut());
impl UserCopy for SignalCopy<'_> {
    fn copy_in(&mut self, _: &mut [u8], _: u64) -> bool {
        panic!("read copies only output")
    }
    fn copy_out(&mut self, _: u64, bytes: &[u8]) -> bool {
        assert_eq!(bytes, b"q");
        (self.0)();
        true
    }
}

#[test]
fn serial_host_two_native_children_pipe_eof_wake_without_a_guest_executor() {
    two_native_children_pipe_eof_wake(false, None);
}

#[test]
fn serial_host_two_native_children_pipe_eof_wake_with_the_executor_away() {
    two_native_children_pipe_eof_wake(true, None);
}

#[test]
fn serial_host_two_native_children_pipe_signal_with_the_executor_away() {
    two_native_children_pipe_eof_wake(true, Some(SignalCase::default()));
}

#[test]
fn serial_host_two_native_children_pipe_signal_sa_restart_with_the_executor_away() {
    two_native_children_pipe_eof_wake(
        true,
        Some(SignalCase {
            restart: true,
            ..Default::default()
        }),
    );
}

#[test]
fn serial_host_two_native_children_pipe_signal_without_executor_release() {
    two_native_children_pipe_eof_wake(false, Some(SignalCase::default()));
}

#[test]
fn serial_host_two_native_children_pipe_signal_before_enrollment() {
    two_native_children_pipe_eof_wake(
        true,
        Some(SignalCase {
            before_enrollment: true,
            ..Default::default()
        }),
    );
}

#[test]
fn serial_host_two_native_children_timed_epoll_signal_never_restarts() {
    two_native_children_pipe_eof_wake(
        true,
        Some(SignalCase {
            restart: true,
            epoll: true,
            ..Default::default()
        }),
    );
}

#[test]
fn serial_host_two_native_children_pipe_partial_read_preserves_committed_byte() {
    two_native_children_pipe_eof_wake(
        false,
        Some(SignalCase {
            restart: true,
            partial: true,
            ..Default::default()
        }),
    );
}

#[test]
fn serial_host_two_native_children_pipe_signal_races_peer_eof_exactly_once() {
    two_native_children_pipe_eof_wake(
        true,
        Some(SignalCase {
            eof_race: true,
            ..Default::default()
        }),
    );
}

/// #3256 G1: a caught signal interrupts each of two native children's
/// blocking pipe reads (handback `Signal`, the pipe's IPC operation still on
/// the record). Each child is reselected at its rewound `svc`, and an IRQ
/// lands first: the production classifier begins the exception's
/// `CarrierWork` service on the member that holds the pipe operation. That
/// service parks, the carrier completes it, and it resumes. The service must
/// not write the owner's wake state: the owner's rerun still reads `Signal`
/// and the read returns `-EINTR` (4).
#[test]
fn serial_host_irq_service_before_an_interrupted_pipe_read_keeps_its_eintr() {
    two_native_children_pipe_eof_wake(
        false,
        Some(SignalCase {
            irq_service: true,
            ..Default::default()
        }),
    );
}

/// #3368 P1 G1a, the yield's arm: as above, but a host requester claims the
/// member before its IRQ service parks. The park is refused, so the service
/// yields through its owner checkpoint (#1467), the host takes and hands the
/// record back, and the owner entry reparks the same service. Neither the
/// yield's requeue nor the repark may write the owner's wake state: the
/// read's `Signal` must survive both, and the rerun returns `-EINTR` (4).
#[test]
fn serial_host_contended_irq_service_before_an_interrupted_pipe_read_keeps_its_eintr() {
    two_native_children_pipe_eof_wake(
        false,
        Some(SignalCase {
            irq_service: true,
            contended: true,
            ..Default::default()
        }),
    );
}

/// #3390: an ordinary EL1 IRQ preemption (`Sched::enforce_affinity` ->
/// `park_preempted` -> `requeue_preempted`, with `service_parked() == false`)
/// lands on the interrupted reader's rewound `svc` before its rerun. The saved
/// context and live `Signal` handback must survive the preemption, and after
/// restoring context the replayed `read` must return `-EINTR` (-4).
#[test]
fn serial_host_irq_preemption_before_an_interrupted_pipe_read_keeps_its_eintr() {
    two_native_children_pipe_eof_wake(
        false,
        Some(SignalCase {
            irq_preempt: true,
            ..Default::default()
        }),
    );
}

fn two_native_children_pipe_eof_wake(away: bool, signal: Option<SignalCase>) {
    use carrick_personality_linux::signal::{
        ProcessSignals, SignalInfo, SignalProcessSelector, SignalRequest,
    };
    use carrick_signal_core::policy::{Action, ActionFlags, Disposition, HandlerAddress, Signal};
    let fixture = Fixture::new(0x10000, asid(1));
    let metadata_scope = MetadataScope::new(&fixture);
    let sender_task = CurrentTask::new();
    struct RestoreRegion(usize);
    impl Drop for RestoreRegion {
        fn drop(&mut self) {
            carrick_el1_abi::record_el1_region_host_ptr(self.0);
        }
    }
    let _restore = RestoreRegion(carrick_el1_abi::get_el1_region_host_ptr());
    carrick_el1_abi::record_el1_region_host_ptr(fixture.region.ptr.as_ptr() as usize);
    if signal.is_some() {
        fixture
            .control
            .initialize_affinity(carrick_core::affinity::CpuAffinity::from_words(&[3]));
        fixture
            .zone
            .record(fixture.zone.slot(fixture.slot).host_record().unwrap())
            .set_affinity(3);
        fixture.zone.publish_carrier_cpu_count(2);
    }
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let parked = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let words = fixture.tables.live(&fixture.maintenance);
    let runtime = NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
        source,
        &fixture.task,
        fixture.page,
        fixture.control,
        fixture.address,
        fixture.address,
        parked,
    )
    .unwrap();
    let owner = Arc::new(
        HostIpc::with_limits(
            1 << 20,
            IpcLimits {
                descriptions: carrick_el1_abi::ipc::IPC_OFD_SEGMENT,
                ..IpcLimits::ZONE
            },
        )
        .unwrap(),
    );
    let table = Arc::new(HostTable::create(Arc::clone(&owner), 64, 64).unwrap());
    let object = owner.create_pipe(65536).unwrap();
    let read_backing = if signal.is_some_and(|case| case.epoll) {
        IpcBacking::Epoll {
            object: owner.create_epoll().unwrap(),
        }
    } else {
        IpcBacking::Pipe {
            object,
            end: End::Reader,
        }
    };
    let reader = owner
        .admit_description(fd::Description::new(
            read_backing.encode(),
            fd::AccessMode::ReadOnly,
            fd::StatusFlags::default(),
        ))
        .unwrap();
    let writer = owner
        .admit_description(fd::Description::new(
            IpcBacking::Pipe {
                object,
                end: End::Writer,
            }
            .encode(),
            fd::AccessMode::WriteOnly,
            fd::StatusFlags::default(),
        ))
        .unwrap();
    reader.install(table.id(), fd::Fd(3), false).unwrap();
    writer.install(table.id(), fd::Fd(4), false).unwrap();
    let region =
        carrick_zeroed_pages::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    // SAFETY: aligned ABI storage retained for all inherited table bindings.
    let map = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_IPC_TABLE_MAP_OFFSET as usize)
            .cast::<carrick_el1_abi::ipc_tables::IpcTableMap>()
    };
    map.publish(5, table.id().to_raw()).unwrap();
    let pages: Vec<_> = (0..32).map(|n| 0x20000 + n * 0x1000).collect();
    let mut crossing = TestStockCrossing::new(&pages);
    crossing.metadata_in_el1_window = true;
    crossing.metadata_allocations = Arc::clone(&metadata_scope.allocations);
    crossing.ipc = Some((Arc::clone(&owner), map));
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &crossing,
    )
    .with_words(&words);
    let parent = TaskKey {
        id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
        serial: TaskSerial::from_raw_u64(11).unwrap(),
    };
    let children: [_; 2] = core::array::from_fn(|_| {
        let mut entry = runtime
            .enter(source, &fixture.task, parked, &mut service)
            .unwrap();
        let LifecycleOutcome::Returned { result, .. } = entry.fork(ProcessForkChildTid::NONE)
        else {
            panic!("native fork must return");
        };
        assert!(result.raw() > 0, "fork errno: {}", -result.raw());
        let child = runtime
            .namespace_child_key(parent, result.raw() as u32)
            .unwrap();
        runtime.task_binding(child).unwrap()
    });
    assert_ne!(children[0].address.mm, children[1].address.mm);
    let parent_binding = runtime.task_binding(parent).unwrap();
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                parent_binding.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let sender_slot = SlotId::new(1);
    let sender_source = BornInZoneSource {
        zone: fixture.zone,
        slot: sender_slot,
    };
    let mut sender_service = Aarch64NativeProcessService::with_crossing(
        &sender_task,
        sender_slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &crossing,
    )
    .with_words(&words);
    let mut sender = if signal.is_some() {
        fixture
            .zone
            .unhome(fixture.slot, parent_binding.record.id, 3);
        assert_eq!(
            fixture.zone.claim_for_host(
                parent_binding.record,
                None,
                carrick_sched_core::Handback::Resumed,
                &ShortLockSpin,
                &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
                &carrick_sched_core::OwedPasses::new()
            ),
            carrick_sched_core::HostClaim::Claimed
        );
        fixture
            .zone
            .drive(sender_slot, 2, &carrick_sched_core::OwedPasses::new());
        fixture.zone.publish_slot(
            sender_slot,
            parent_binding.address.mm.raw().get(),
            Some(1),
            3,
            &carrick_sched_core::OwedPasses::new(),
        );
        fixture.zone.enter_guest(sender_slot);
        fixture
            .zone
            .install_space(sender_slot, parent_binding.address.mm.raw().get())
            .unwrap();
        fixture
            .zone
            .requeue_on(
                sender_slot,
                parent_binding.record.id,
                &carrick_sched_core::OwedPasses::new(),
            )
            .unwrap();
        activate_target(sender_source, &sender_task, &parent_binding);
        Some(
            runtime
                .enter(
                    sender_source,
                    &sender_task,
                    parent_binding.words,
                    &mut sender_service,
                )
                .unwrap(),
        )
    } else {
        None
    };
    let tables = crate::ipc::MapTables(map);
    let venue = crate::ipc::IpcVenue {
        region: owner.region(),
        tables: &tables,
    };
    let counters = carrick_el1_abi::Counters::new();
    let mut cpu = crate::sched::FakeCpu::default();
    let call = |cpu: &mut crate::sched::FakeCpu,
                frame: &mut carrick_el1_abi::TrapFrame,
                interrupt: &mut dyn FnMut() -> bool| {
        let mut sched = crate::sched::Sched {
            handoff: None,
            zone: fixture.zone,
            slot: fixture.slot,
            task: &fixture.task,
            cpu,
            user: &crate::sched::HardwareUserWord,
            counters: &counters,
        };
        crate::ipc::serve_ipc_with_signals(
            &mut sched,
            frame,
            &venue,
            &mut NoCopy,
            signal.is_some(),
            interrupt,
        )
        .0
    };
    let frame_for_call = || {
        let mut frame = carrick_el1_abi::TrapFrame {
            elr: 0x4004,
            slot: fixture.slot.raw() as u64,
            ..Default::default()
        };
        frame.x[8] = if signal.is_some_and(|case| case.epoll) {
            22
        } else {
            63
        };
        frame.x[0] = 3;
        frame.x[1] = 0x4000;
        frame.x[2] = 8;
        frame.x[3] = 500;
        frame
    };
    let write_byte = || {
        let mut cpu = crate::sched::FakeCpu::default();
        let mut sched = crate::sched::Sched {
            handoff: None,
            zone: fixture.zone,
            slot: sender_slot,
            task: &sender_task,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
            counters: &counters,
        };
        let mut frame = carrick_el1_abi::TrapFrame {
            elr: 0x5004,
            slot: u64::from(sender_slot.raw()),
            ..Default::default()
        };
        frame.x[8] = 64;
        frame.x[0] = 4;
        frame.x[1] = 0x8000;
        frame.x[2] = 1;
        assert_eq!(
            crate::ipc::serve_ipc(&mut sched, &mut frame, &venue, &mut ByteCopy),
            crate::ipc::IpcServed::Returned { switched: false }
        );
        assert_eq!(frame.x[0], 1, "the live peer writes one byte");
        if sender_task.linux.has_pending_host_work() {
            // The real write may wake a foreign MM on its driver's queue.
            // Model its ordinary host boundary: the shipping relocation and
            // handback owners place the readers, retaining the live sender.
            fixture.zone.leave_guest(
                sender_slot,
                &ShortLockSpin,
                &carrick_sched_core::OwedPasses::new(),
            );
            carrick_kernel::el1_zone::with_test_zone(fixture.zone, || {
                fixture.zone.relocate(
                    sender_slot,
                    Some(parent_binding.address.mm.raw().get()),
                    &mut |record, discard| {
                        assert!(!discard);
                        carrick_kernel::el1_zone::hand_back(&[record]);
                    },
                    &mut |placement| {
                        if placement.resched {
                            carrick_kernel::el1_zone::resched_slot(placement.slot);
                        }
                    },
                    &carrick_sched_core::OwedPasses::new(),
                );
            });
            if let Some(work) = sender_task.linux.take_host_work_doorbell() {
                work.settled();
            }
            fixture.zone.enter_guest(sender_slot);
        }
    };
    let mut saved = Vec::new();
    for child in &children {
        if signal.is_some() {
            let identity = fixture.zone.record(child.record.id).identity();
            // SAFETY: production fork retained this exact child's control for
            // the fixture lifetime. Its policy deliberately owns CPU zero.
            let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
            control.initialize_affinity(carrick_core::affinity::CpuAffinity::from_words(&[1]));
            fixture.zone.record(child.record.id).set_affinity(1);
        }
        activate_target(source, &fixture.task, child);
        assert!(fixture.zone.record(child.record.id).is_native_owned());
        if let Some(case) = signal {
            runtime
                .enter(source, &fixture.task, child.words, &mut service)
                .unwrap()
                .rt_sigaction(
                    Signal::from_number(10).unwrap(),
                    Some(Action {
                        disposition: Disposition::Handler(HandlerAddress(0x700000)),
                        flags: ActionFlags {
                            restart: case.restart,
                            ..Default::default()
                        },
                        ..Action::default()
                    }),
                )
                .unwrap();
        }
        // Pending boundary work makes the real adapter leave after publishing
        // its park, rather than selecting the still-live parent or sibling.
        fixture.task.linux.mark_pending_host_work();
        if signal.is_some_and(|case| case.before_enrollment) {
            sender
                .as_mut()
                .unwrap()
                .kill(
                    SignalProcessSelector::from_abi(u64::from(child.visible_pid)),
                    SignalRequest::from_abi(10).unwrap(),
                    SignalInfo::Generated(None),
                )
                .unwrap();
        }
        let mut frame = frame_for_call();
        let served = if signal.is_some() {
            let mut entry = runtime
                .enter(source, &fixture.task, child.words, &mut service)
                .unwrap();
            call(&mut cpu, &mut frame, &mut || entry.interrupt_pending_wait())
        } else {
            call(&mut cpu, &mut frame, &mut || false)
        };
        assert_eq!(served, crate::ipc::IpcServed::Idle);
        // A signal already pending at enrolment interrupts the park at
        // once, and the ring places the interrupted waiter itself (#2620).
        assert!(matches!(
            fixture.zone.record(child.record.id).claim(),
            Claim::Parked { .. } | Claim::Transferring { .. } | Claim::Queued { .. }
        ));
        assert!(
            fixture.zone.slot(fixture.slot).current().is_none(),
            "park releases execution"
        );
        saved.push(
            fixture
                .zone
                .record(child.record.id)
                .object_wait_census()
                .unwrap(),
        );
    }
    fixture.zone.leave_guest(
        fixture.slot,
        &ShortLockSpin,
        &carrick_sched_core::OwedPasses::new(),
    );
    let mut vacated = Vec::new();
    if away {
        assert!(fixture.zone.step_away(
            fixture.slot,
            1,
            &mut |record| {
                if signal.is_some_and(|case| case.before_enrollment)
                    && children.iter().any(|child| child.record == record)
                {
                    // The ring already placed the child its pending signal
                    // interrupted (#2620). The carrier's vacate settlement
                    // (`settle_vacated`) routes it back as a native handback
                    // once the slot lock is released, below.
                    vacated.push(record);
                    return;
                }
                assert!(
                    signal.is_none(),
                    "the signal sender stays on its own live driver"
                );
                assert_eq!(record, parent_binding.record);
            },
            &mut |_| panic!("the fixture has no second driver"),
            &carrick_sched_core::OwedPasses::new(),
        ));
        assert!(!fixture.zone.slot(fixture.slot).is_live());
        for record in vacated {
            assert!(
                fixture
                    .zone
                    .place_native_handback(record, &carrick_sched_core::OwedPasses::new())
                    .is_some()
            );
        }
    }
    if signal.is_some() {
        let race = if signal.is_some_and(|case| case.eof_race) {
            drop(writer);
            for child in &children {
                let raw = map
                    .lookup(fixture.zone.record(child.record.id).identity().file_table)
                    .unwrap();
                if let Some(description) = owner
                    .region()
                    .fd(ShortLockSpin)
                    .close(fd::TableId::from_raw(raw), fd::Fd(4))
                    .unwrap()
                {
                    owner.release(description.backing).unwrap();
                }
            }
            let table = table.clone();
            let zone = fixture.zone;
            let (done, finished) = std::sync::mpsc::channel();
            // Test-owned peer publication. The bounded completion wait below
            // precedes join; production never creates this host thread.
            #[allow(clippy::disallowed_methods)]
            let thread = std::thread::spawn(move || {
                carrick_kernel::el1_zone::with_test_zone(zone, || table.close(fd::Fd(4)).unwrap());
                done.send(()).unwrap();
            });
            Some((thread, finished))
        } else {
            None
        };
        for child in &children {
            if signal.is_some_and(|case| case.before_enrollment || case.partial) {
                continue;
            }
            sender
                .as_mut()
                .unwrap()
                .kill(
                    SignalProcessSelector::from_abi(u64::from(child.visible_pid)),
                    SignalRequest::from_abi(10).unwrap(),
                    SignalInfo::Generated(None),
                )
                .unwrap();
        }
        if let Some((thread, finished)) = race {
            finished
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("peer EOF publication must finish");
            thread.join().unwrap();
        }
        if signal.is_some_and(|case| case.partial) {
            fixture.zone.enter_guest(fixture.slot);
            write_byte();
        }
        carrick_kernel::el1_zone::with_test_zone(fixture.zone, || {
            carrick_kernel::el1_zone::hand_back_completions();
        });
        for (child, operation) in children.iter().zip(&saved) {
            let resumed = fixture
                .zone
                .record(child.record.id)
                .object_wait_census()
                .unwrap();
            assert_eq!(
                (resumed.operation, resumed.operation_generation),
                (operation.operation, operation.operation_generation)
            );
            assert_eq!(resumed.queue, 0, "detach exactly this waiter");
            assert!(
                matches!(
                    fixture.zone.record(child.record.id).claim(),
                    Claim::Queued { .. }
                ),
                "caught signal must release the native pipe park while the driver is away: {:?}; handback={:?}; Signal claims={}",
                fixture.zone.record(child.record.id).claim(),
                fixture.zone.record(child.record.id).handback(),
                fixture.zone.counters.host_claims[carrick_sched_core::Handback::Signal as usize]
                    .load(Ordering::Relaxed)
            );
        }
        assert_eq!(fixture.zone.slot(fixture.slot).queued(), 2);
        carrick_kernel::el1_zone::with_test_zone(fixture.zone, || {
            carrick_kernel::el1_zone::hand_back_completions()
        });
        assert_eq!(
            fixture.zone.slot(fixture.slot).queued(),
            2,
            "no duplicate publication"
        );
        if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
            work.settled();
        }
        if away {
            fixture
                .zone
                .step_back(fixture.slot, 1, &carrick_sched_core::OwedPasses::new());
        }
        fixture.zone.enter_guest(fixture.slot);
        for (index, child) in children.iter().enumerate() {
            if index > 0 && signal.is_some_and(|case| case.partial) {
                write_byte();
            }
            let switched = activate_target(source, &fixture.task, child);
            assert_eq!(
                switched.result, None,
                "retained syscall arguments survive handback"
            );
            let mut frame = carrick_el1_abi::TrapFrame {
                slot: u64::from(fixture.slot.raw()),
                ..Default::default()
            };
            // SAFETY: activate_target owns this child's OnCpu record. Restore
            // its saved SVC context, then model executing that SVC again.
            let context = unsafe { fixture.zone.record(child.record.id).ctx_mut() };
            crate::sched::ThreadCpu::load(&mut cpu, &mut frame, context);
            assert_eq!(
                (frame.elr, frame.syscall_position.get()),
                (0x4000, Some(carrick_sched_core::SavedSyscallPc::AtSyscall)),
                "the interrupted wait resumes on its SVC"
            );
            // #3390: the service's wake requeues its member behind every
            // queued sibling, and `activate_target` requeues a sibling it
            // passes with `requeue_preempted` (`Handback::Resumed`). So the
            // IRQ lands on the last queued child, which is then the only one
            // queued, and the selection order is the run queue's.
            if signal.is_some_and(|case| case.irq_preempt) && index + 1 == children.len() {
                assert!(!fixture.zone.record(child.record.id).service_parked());
                assert_eq!(
                    fixture.zone.record(child.record.id).handback(),
                    Some(carrick_sched_core::Handback::Signal),
                    "the caught signal interrupted the read"
                );
                let pipe_op = fixture
                    .zone
                    .record(child.record.id)
                    .object_wait_census()
                    .unwrap();
                // The first child (`children[0]`) is already queued on
                // `fixture.slot` as a runnable peer. Advance the slice clock
                // past `PREEMPT_SLICE_NS` so production `Sched::interrupt`
                // preempts `child` through `preempt_record` -> `requeue_owned`
                // -> `requeue_preempted` (with `service_parked() == false`).
                let peer_id = children[0].record.id;
                assert_eq!(
                    fixture.zone.runnable_head(fixture.slot),
                    Some(peer_id),
                    "first child must already be waiting as the runnable peer"
                );
                // Stamp a live callee-saved register not present in the earlier
                // pipe-park snapshot so the restore check proves `Sched::interrupt`
                // saved this exact live frame before requeueing `child`.
                const LIVE_REG_SENTINEL: u64 = 0xdead_beef_3390;
                frame.x[19] = LIVE_REG_SENTINEL;
                fixture.zone.note_queued_since(fixture.slot, 1);
                cpu.ttbr = (child.address.root.address().raw(), 0);
                cpu.now = 1_000_000_000;
                let counters = carrick_el1_abi::Counters::new();
                let mut sched = crate::sched::Sched {
                    zone: fixture.zone,
                    slot: fixture.slot,
                    task: &fixture.task,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                    counters: &counters,
                    handoff: None,
                };
                let action = sched.interrupt(&mut frame, 0);
                assert!(
                    matches!(
                        action,
                        carrick_el1_abi::Action::Served | carrick_el1_abi::Action::Idle
                    ),
                    "production Sched::interrupt must preempt child: {action:?}"
                );
                if action == carrick_el1_abi::Action::Idle {
                    assert_eq!(
                        fixture.zone.runnable_head(fixture.slot),
                        Some(peer_id),
                        "production Sched::interrupt must place the peer ahead of the preempted child"
                    );
                    let peer_turn = fixture
                        .zone
                        .switch_in_full(fixture.slot, &carrick_sched_core::OwedPasses::new())
                        .expect("peer must take its turn before the preempted child");
                    assert_eq!(peer_turn.record, peer_id);
                } else {
                    assert_eq!(
                        fixture.zone.slot(fixture.slot).current(),
                        Some(peer_id),
                        "production Sched::interrupt must give the queued peer its turn"
                    );
                }
                assert!(
                    matches!(
                        fixture.zone.record(child.record.id).claim(),
                        Claim::Queued { .. }
                    ),
                    "production Sched::interrupt must preempt child onto the run queue"
                );
                assert_eq!(
                    fixture.zone.record(child.record.id).handback(),
                    Some(carrick_sched_core::Handback::Signal),
                    "ordinary IRQ preemption overwrote the interrupted read's Signal handback"
                );
                let resumed = activate_target(source, &fixture.task, child);
                assert_eq!(resumed.result, None);
                let census = fixture
                    .zone
                    .record(child.record.id)
                    .object_wait_census()
                    .expect("the pipe operation stays across IRQ preemption");
                assert_eq!(
                    (census.queue, census.operation, census.operation_generation),
                    (0, pipe_op.operation, pipe_op.operation_generation),
                );
                // Restore the context saved by `enforce_affinity` and verify
                // the rewound SVC instruction survived intact.
                frame = carrick_el1_abi::TrapFrame {
                    slot: u64::from(fixture.slot.raw()),
                    ..Default::default()
                };
                // SAFETY: activate_target owns this child's OnCpu record.
                let context = unsafe { fixture.zone.record(child.record.id).ctx_mut() };
                crate::sched::ThreadCpu::load(&mut cpu, &mut frame, context);
                assert_eq!(
                    (frame.elr, frame.syscall_position.get(), frame.x[19]),
                    (
                        0x4000,
                        Some(carrick_sched_core::SavedSyscallPc::AtSyscall),
                        LIVE_REG_SENTINEL,
                    ),
                    "IRQ preemption must save and restore the live frame and rewound SVC for replay"
                );
            }
            if signal.is_some_and(|case| case.irq_service) && index + 1 == children.len() {
                // #3256 G1. The signal left the owner's handback `Signal`
                // with its pipe operation installed.
                assert_eq!(
                    fixture.zone.record(child.record.id).handback(),
                    Some(carrick_sched_core::Handback::Signal),
                    "the caught signal interrupted the read"
                );
                let pipe_op = fixture
                    .zone
                    .record(child.record.id)
                    .object_wait_census()
                    .unwrap();
                // An IRQ lands on the rewound `svc` before it executes: the
                // production classifier begins the exception's CarrierWork.
                let mut irq = frame;
                irq.esr = 0;
                fixture.task.linux.mark_pending_host_work();
                let operation = crate::dispatch::native_service_operation(
                    &mut irq,
                    &fixture.task.linux,
                    carrick_el1_abi::Action::Forward,
                    crate::cow_resolver::FaultExit::default(),
                )
                .expect("an IRQ with host work pending is the exception's CarrierWork");
                assert!(matches!(
                    operation,
                    carrick_core_abi::service::ServiceOperation::CarrierWork {
                        entry: carrick_sched_core::object_wait::OwnerEntry::Exception,
                        ..
                    }
                ));
                let mut irq_context = child.words;
                crate::sched::ThreadCpu::save(&mut cpu, &irq, &mut irq_context);
                let contended = signal.is_some_and(|case| case.contended);
                if contended {
                    // A host requester claims the running member first.
                    assert_eq!(
                        fixture.zone.claim_for_host(
                            child.record,
                            None,
                            carrick_sched_core::Handback::Control,
                            &ShortLockSpin,
                            &|owned| {
                                crate::sched::object_wait::deliver_host_completion(
                                    owned.zone(),
                                    owned,
                                )
                            },
                            &carrick_sched_core::OwedPasses::new()
                        ),
                        carrick_sched_core::HostClaim::El1Held { slot: fixture.slot }
                    );
                }
                let mut entry = runtime
                    .enter(source, &fixture.task, irq_context, &mut service)
                    .unwrap();
                let result = entry.begin_service(operation, None);
                let phase = entry.native_service_phase();
                let settled = entry.settle_service_exit(result);
                let parked = crate::dispatch::native_service_completion(settled, phase)
                    .unwrap_or_else(|fatal| {
                        panic!("the IRQ's CarrierWork service became {fatal:?}")
                    });
                assert!(matches!(
                    parked,
                    crate::native_process_runtime::NativeResume::Left(None)
                ));
                assert!(entry.take_run_failure().is_none());
                drop(entry);
                // The request was published before the park.
                let notice = fixture.task.service_notice.take().unwrap().unwrap();
                if contended {
                    // The refused park yielded: the record is queued with its
                    // service pending, and the yield's requeue kept the
                    // owner's wake state.
                    assert!(fixture.zone.record(child.record.id).service_parked());
                    assert!(matches!(
                        fixture.zone.record(child.record.id).claim(),
                        Claim::Queued { .. }
                    ));
                    assert_eq!(
                        fixture.zone.record(child.record.id).handback(),
                        Some(carrick_sched_core::Handback::Signal),
                        "the contended service's yield overwrote the interrupted read's handback"
                    );
                    // The stopped executor honours the request, and the
                    // native handback places the exact record back.
                    let mut wanted = Vec::new();
                    assert_eq!(
                        fixture.zone.take_host_wanted(
                            fixture.slot,
                            &mut |record| wanted.push(record),
                            &carrick_sched_core::OwedPasses::new()
                        ),
                        1
                    );
                    assert_eq!(wanted.as_slice(), &[child.record]);
                    assert!(
                        fixture
                            .zone
                            .place_native_handback(
                                child.record,
                                &carrick_sched_core::OwedPasses::new()
                            )
                            .is_some()
                    );
                    assert_eq!(
                        fixture.zone.record(child.record.id).handback(),
                        Some(carrick_sched_core::Handback::Signal),
                        "the host's handback overwrote the interrupted read's handback"
                    );
                    // Its owner entry reparks the same service.
                    let switched = activate_target(source, &fixture.task, child);
                    assert_eq!(switched.result, None, "a pending service owns its result");
                    // SAFETY: activate_target owns this child's OnCpu record.
                    let saved = unsafe { *fixture.zone.record(child.record.id).ctx_mut() };
                    let mut entry = runtime
                        .enter(source, &fixture.task, saved, &mut service)
                        .unwrap();
                    assert!(matches!(
                        entry.resume_checkpoint(|_| Ok(None)),
                        Ok(crate::native_process_runtime::NativeResume::Left(None))
                    ));
                    assert!(entry.take_run_failure().is_none());
                    drop(entry);
                    assert!(matches!(
                        fixture.zone.record(child.record.id).claim(),
                        Claim::Parked { .. }
                    ));
                    assert!(fixture.task.service_notice.take().unwrap().is_none());
                }
                // The carrier completes the work and wakes the member.
                let service_key =
                    carrick_sched_core::object_wait::ObjectWaitKey::native_service(child.record)
                        .unwrap();
                let identity = fixture.zone.record(child.record.id).identity();
                // SAFETY: production fork retained this exact child's control.
                let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
                {
                    let queue = fixture
                        .zone
                        .object_wait(service_key, &ShortLockSpin, &|owned| {
                            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                        })
                        .unwrap();
                    // SAFETY: the exact member's service queue authenticates
                    // its notice.
                    let ticket = unsafe {
                        carrick_core_abi::service::ServiceCell::claim_notice(
                            &control.service,
                            notice,
                            NonZeroU64::MIN,
                            identity,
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
                if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
                    work.settled();
                }
                activate_target(source, &fixture.task, child);
                // SAFETY: activate_target owns this child's OnCpu record.
                let saved = unsafe { *fixture.zone.record(child.record.id).ctx_mut() };
                let mut entry = runtime
                    .enter(source, &fixture.task, saved, &mut service)
                    .unwrap();
                let resumed = entry.resume_checkpoint(|_| Ok(None));
                assert!(
                    resumed.is_ok(),
                    "the IRQ service's resume failed: {:?}",
                    resumed.err()
                );
                assert!(entry.take_run_failure().is_none());
                drop(entry);
                let census = fixture
                    .zone
                    .record(child.record.id)
                    .object_wait_census()
                    .expect("the pipe operation stays for its owner");
                assert_eq!(
                    (census.queue, census.operation, census.operation_generation),
                    (0, pipe_op.operation, pipe_op.operation_generation),
                    "the service leaves the owner's pipe operation unlinked and exact"
                );
                // The service never writes the owner's wake state.
                assert_eq!(
                    fixture.zone.record(child.record.id).handback(),
                    Some(carrick_sched_core::Handback::Signal),
                    "the IRQ service overwrote the interrupted read's handback"
                );
                // SAFETY: activate_target owns this child's OnCpu record.
                let context = unsafe { fixture.zone.record(child.record.id).ctx_mut() };
                crate::sched::ThreadCpu::load(&mut cpu, &mut frame, context);
                assert_eq!(
                    (frame.elr, frame.syscall_position.get()),
                    (0x4000, Some(carrick_sched_core::SavedSyscallPc::AtSyscall)),
                    "the service resumes the read on its SVC"
                );
            }
            // Executing the SVC traps through the EL1 SVC hook, which stores
            // "after its SVC" with the next PC (#2900).
            frame.elr += 4;
            frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
                carrick_sched_core::SavedSyscallPc::AfterSyscall,
            );
            assert_eq!(frame.x[0], 3);
            assert_eq!(
                frame.x[8],
                if signal.is_some_and(|case| case.epoll) {
                    22
                } else {
                    63
                }
            );
            let mut entry = runtime
                .enter(source, &fixture.task, child.words, &mut service)
                .unwrap();
            let served = if signal.is_some_and(|case| case.partial) {
                let mut notify = || {
                    sender
                        .as_mut()
                        .unwrap()
                        .kill(
                            SignalProcessSelector::from_abi(u64::from(child.visible_pid)),
                            SignalRequest::from_abi(10).unwrap(),
                            SignalInfo::Generated(None),
                        )
                        .unwrap()
                };
                let mut sched = crate::sched::Sched {
                    handoff: None,
                    zone: fixture.zone,
                    slot: fixture.slot,
                    task: &fixture.task,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                    counters: &counters,
                };
                crate::ipc::serve_ipc_with_signals(
                    &mut sched,
                    &mut frame,
                    &venue,
                    &mut SignalCopy(&mut notify),
                    true,
                    &mut || entry.interrupt_pending_wait(),
                )
                .0
            } else {
                call(&mut cpu, &mut frame, &mut || entry.interrupt_pending_wait())
            };
            assert_eq!(served, crate::ipc::IpcServed::Returned { switched: false });
            let returned = frame.x[0] as i64;
            if signal.is_some_and(|case| case.partial) {
                assert_eq!(returned, 1);
            } else if signal.is_some_and(|case| case.eof_race) {
                assert!(
                    matches!(returned, -4 | 0),
                    "signal/EOF has one winning owner: {returned}"
                );
            } else {
                assert_eq!(
                    returned, -4,
                    "the blocked read is interrupted before handler publication"
                );
            }
            assert!(!fixture.zone.record(child.record.id).has_object_operation());
            let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
            let stack_base = stack.va().raw();
            assert!(entry.signal_checkpoint_needed());
            let control = fixture.task.lifecycle_refs().unwrap().1;
            let fp = carrick_syscall_abi::LinuxFpsimdContext::empty();
            assert_eq!(
                crate::signal_delivery::deliver_signal_on_syscall_return(
                    &fixture.task,
                    control,
                    &mut entry,
                    &mut frame,
                    fp.as_bytes(),
                    &mut ArmWaitSignalMachine {
                        user_sp: stack.va_at(stack.len()),
                        backend: ArmWaitSignalBackend,
                    }
                ),
                None
            );
            assert_eq!(frame.elr, 0x700000, "publish the real handler");
            assert_eq!(frame.x[0], 10);
            let offset = usize::try_from(frame.x[1].checked_sub(stack_base).unwrap()).unwrap();
            let decoded = carrick_personality_linux::signal::arm::decode(
                &stack.as_bytes()[offset..],
                UserVa::new(frame.x[1]),
                true,
            )
            .unwrap();
            assert_eq!(
                (decoded.pc.raw(), decoded.regs[0]),
                if signal.is_some_and(|case| case.restart && !case.epoll && !case.partial) {
                    (0x4000, 3)
                } else {
                    (0x4004, returned as u64)
                },
                "the handler's saved context obeys SA_RESTART"
            );
            assert!(
                !entry.signal_checkpoint_needed(),
                "delivery consumes the signal once"
            );
            drop(entry);
            if signal.is_some_and(|case| case.restart && !case.epoll && !case.partial) {
                write_byte();
                // The decoded handler context is the VM-free sigreturn
                // authority. Execute its restarted read after the peer write.
                let mut restarted = frame_for_call();
                restarted.x = decoded.regs;
                restarted.elr = decoded.pc.raw() + 4;
                let mut sched = crate::sched::Sched {
                    handoff: None,
                    zone: fixture.zone,
                    slot: fixture.slot,
                    task: &fixture.task,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                    counters: &counters,
                };
                assert_eq!(
                    crate::ipc::serve_ipc(&mut sched, &mut restarted, &venue, &mut ByteCopy),
                    crate::ipc::IpcServed::Returned { switched: false }
                );
                assert_eq!(
                    restarted.x[0], 1,
                    "restarted read completes after the peer writes"
                );
            }
            assert!(
                fixture
                    .zone
                    .requeue_preempted(
                        fixture.slot,
                        child.record.id,
                        &carrick_sched_core::OwedPasses::new()
                    )
                    .is_queued()
            );
        }
        // The two reads' parks, plus the IRQ service's one published park
        // (a refused, contended park publishes none; its repark does).
        assert_eq!(
            fixture.zone.counters.el1_parks.load(Ordering::Relaxed),
            2 + u64::from(signal.is_some_and(|case| case.irq_service))
        );
        return;
    }
    // Every inherited writer is closed in the host venue while both children
    // remain alive. The final close runs the shipping ObjectWakeDelivery path.
    carrick_kernel::el1_zone::with_test_zone(fixture.zone, || {
        drop(writer);
        table.close(fd::Fd(4)).unwrap();
        for child in &children {
            let raw = map
                .lookup(fixture.zone.record(child.record.id).identity().file_table)
                .unwrap();
            let child_table = fd::TableId::from_raw(raw);
            if let Some(description) = owner
                .region()
                .fd(ShortLockSpin)
                .close(child_table, fd::Fd(4))
                .unwrap()
            {
                owner.release(description.backing).unwrap();
            }
        }
    });
    for (child, operation) in children.iter().zip(saved) {
        assert!(
            runtime.task_binding(child.key).is_some(),
            "peer stays alive"
        );
        let record = fixture.zone.record(child.record.id);
        assert!(
            matches!(record.claim(), Claim::Queued { .. }),
            "native IPC wake has no host continuation: {:?}",
            record.claim()
        );
        let resumed = record.object_wait_census().unwrap();
        assert_eq!(
            (resumed.operation, resumed.operation_generation),
            (operation.operation, operation.operation_generation),
            "retain exact operation"
        );
        assert_eq!(resumed.queue, 0);
    }
    if away {
        fixture
            .zone
            .step_back(fixture.slot, 1, &carrick_sched_core::OwedPasses::new());
    }
    fixture.zone.enter_guest(fixture.slot);
    for child in &children {
        activate_target(source, &fixture.task, child);
        let mut frame = carrick_el1_abi::TrapFrame {
            elr: 0x4004,
            slot: fixture.slot.raw() as u64,
            ..Default::default()
        };
        frame.x[8] = 63;
        frame.x[0] = 3;
        frame.x[1] = 0x4000;
        frame.x[2] = 8;
        assert_eq!(
            call(&mut cpu, &mut frame, &mut || false),
            crate::ipc::IpcServed::Returned { switched: false }
        );
        assert_eq!(frame.x[0], 0, "the same read completes EOF, never replays");
        assert!(!fixture.zone.record(child.record.id).has_object_operation());
        assert!(
            fixture
                .zone
                .requeue_preempted(
                    fixture.slot,
                    child.record.id,
                    &carrick_sched_core::OwedPasses::new()
                )
                .is_queued()
        );
    }
    assert_eq!(fixture.zone.counters.el1_parks.load(Ordering::Relaxed), 2);
}

/// Counts what a read publishes: the re-issued read must return the peer's
/// byte exactly once.
struct CountedCopy(usize);
impl UserCopy for CountedCopy {
    fn copy_in(&mut self, _: &mut [u8], _: u64) -> bool {
        panic!("read copies only output")
    }
    fn copy_out(&mut self, _: u64, bytes: &[u8]) -> bool {
        assert_eq!(bytes, b"q");
        self.0 += 1;
        true
    }
}

/// #3247, the arm64 shell row's real sequence through production code. A
/// native child's pipe read parks on an empty pipe (the shipping adapter, its
/// IPC operation on the record). The parent writes a byte, which wakes the
/// child with that operation still installed and no service row. The child
/// is reselected at its rewound `svc`, and an IRQ lands first: the
/// production classifier (`native_service_operation`, `esr == 0` with host
/// work pending) begins the exception's `CarrierWork` bridge on the member
/// that holds the pipe operation. The bridge must park under that exact
/// operation (pre-fix: `ServiceParkOccupied`), its completion must resume
/// it, and the re-executed `svc` must run the IPC owner's rerun: the read
/// returns the peer's byte exactly once and consumes its operation.
#[test]
fn serial_host_irq_carrier_work_before_a_retried_pipe_read_returns_its_byte_once() {
    use carrick_core_abi::service::ServiceOperation;
    let fixture = Fixture::new(0x10000, asid(1));
    let metadata_scope = MetadataScope::new(&fixture);
    struct RestoreRegion(usize);
    impl Drop for RestoreRegion {
        fn drop(&mut self) {
            carrick_el1_abi::record_el1_region_host_ptr(self.0);
        }
    }
    let _restore = RestoreRegion(carrick_el1_abi::get_el1_region_host_ptr());
    carrick_el1_abi::record_el1_region_host_ptr(fixture.region.ptr.as_ptr() as usize);
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let parked = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let words = fixture.tables.live(&fixture.maintenance);
    let runtime = NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
        source,
        &fixture.task,
        fixture.page,
        fixture.control,
        fixture.address,
        fixture.address,
        parked,
    )
    .unwrap();
    let owner = Arc::new(
        HostIpc::with_limits(
            1 << 20,
            IpcLimits {
                descriptions: carrick_el1_abi::ipc::IPC_OFD_SEGMENT,
                ..IpcLimits::ZONE
            },
        )
        .unwrap(),
    );
    let table = Arc::new(HostTable::create(Arc::clone(&owner), 64, 64).unwrap());
    let object = owner.create_pipe(65536).unwrap();
    for (end, mode, fd_number) in [
        (End::Reader, fd::AccessMode::ReadOnly, 3),
        (End::Writer, fd::AccessMode::WriteOnly, 4),
    ] {
        owner
            .admit_description(fd::Description::new(
                IpcBacking::Pipe { object, end }.encode(),
                mode,
                fd::StatusFlags::default(),
            ))
            .unwrap()
            .install(table.id(), fd::Fd(fd_number), false)
            .unwrap();
    }
    let region =
        carrick_zeroed_pages::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    // SAFETY: aligned ABI storage retained for all inherited table bindings.
    let map = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_IPC_TABLE_MAP_OFFSET as usize)
            .cast::<carrick_el1_abi::ipc_tables::IpcTableMap>()
    };
    map.publish(5, table.id().to_raw()).unwrap();
    let pages: Vec<_> = (0..32).map(|n| 0x20000 + n * 0x1000).collect();
    let mut crossing = TestStockCrossing::new(&pages);
    crossing.metadata_in_el1_window = true;
    crossing.metadata_allocations = Arc::clone(&metadata_scope.allocations);
    crossing.ipc = Some((Arc::clone(&owner), map));
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &crossing,
    )
    .with_words(&words);
    let parent = TaskKey {
        id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
        serial: TaskSerial::from_raw_u64(11).unwrap(),
    };
    let child = {
        let mut entry = runtime
            .enter(source, &fixture.task, parked, &mut service)
            .unwrap();
        let LifecycleOutcome::Returned { result, .. } = entry.fork(ProcessForkChildTid::NONE)
        else {
            panic!("native fork must return");
        };
        assert!(result.raw() > 0, "fork errno: {}", -result.raw());
        let child = runtime
            .namespace_child_key(parent, result.raw() as u32)
            .unwrap();
        runtime.task_binding(child).unwrap()
    };
    let parent_binding = runtime.task_binding(parent).unwrap();
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                parent_binding.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let tables = crate::ipc::MapTables(map);
    let venue = crate::ipc::IpcVenue {
        region: owner.region(),
        tables: &tables,
    };
    let counters = carrick_el1_abi::Counters::new();
    let mut cpu = crate::sched::FakeCpu::default();
    let read_frame = |elr: u64| {
        let mut frame = carrick_el1_abi::TrapFrame {
            elr,
            slot: u64::from(fixture.slot.raw()),
            ..Default::default()
        };
        frame.x[8] = 63;
        frame.x[0] = 3;
        frame.x[1] = 0x4000;
        frame.x[2] = 8;
        frame
    };

    // 1. The child's read parks on the empty pipe under its IPC operation.
    activate_target(source, &fixture.task, &child);
    fixture.task.linux.mark_pending_host_work();
    let mut frame = read_frame(0x4004);
    {
        let mut sched = crate::sched::Sched {
            handoff: None,
            zone: fixture.zone,
            slot: fixture.slot,
            task: &fixture.task,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
            counters: &counters,
        };
        assert_eq!(
            crate::ipc::serve_ipc(&mut sched, &mut frame, &venue, &mut CountedCopy(0)),
            crate::ipc::IpcServed::Idle
        );
    }
    let pipe_op = fixture
        .zone
        .record(child.record.id)
        .object_wait_census()
        .unwrap();
    assert_eq!(
        fixture.zone.record(child.record.id).object_operation_kind(),
        Some(carrick_sched_core::object_wait::OperationKind::Adapter),
        "the pipe read's IPC operation"
    );
    if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
        work.settled();
    }

    // 2. The parent writes one byte: the child wakes with the operation
    // still installed and no service row.
    activate_target(source, &fixture.task, &parent_binding);
    {
        let mut sched = crate::sched::Sched {
            handoff: None,
            zone: fixture.zone,
            slot: fixture.slot,
            task: &fixture.task,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
            counters: &counters,
        };
        let mut write = carrick_el1_abi::TrapFrame {
            elr: 0x5004,
            slot: u64::from(fixture.slot.raw()),
            ..Default::default()
        };
        write.x[8] = 64;
        write.x[0] = 4;
        write.x[1] = 0x8000;
        write.x[2] = 1;
        assert_eq!(
            crate::ipc::serve_ipc(&mut sched, &mut write, &venue, &mut ByteCopy),
            crate::ipc::IpcServed::Returned { switched: false }
        );
        assert_eq!(write.x[0], 1, "the parent writes one byte");
    }
    if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
        work.settled();
    }
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                parent_binding.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    let woken = fixture
        .zone
        .record(child.record.id)
        .object_wait_census()
        .unwrap();
    assert_eq!(woken.queue, 0, "the write unlinks the reader");
    assert_eq!(
        (woken.operation, woken.operation_generation),
        (pipe_op.operation, pipe_op.operation_generation)
    );

    // 3. The child is reselected at its rewound `svc`, and an IRQ lands
    // before it executes: the production classifier begins CarrierWork.
    activate_target(source, &fixture.task, &child);
    let mut irq = carrick_el1_abi::TrapFrame {
        slot: u64::from(fixture.slot.raw()),
        ..Default::default()
    };
    // SAFETY: activate_target owns this child's OnCpu record.
    let context = unsafe { fixture.zone.record(child.record.id).ctx_mut() };
    crate::sched::ThreadCpu::load(&mut cpu, &mut irq, context);
    assert_eq!(irq.elr, 0x4000, "the parked read resumes on its svc");
    irq.esr = 0;
    fixture.task.linux.mark_pending_host_work();
    let operation = crate::dispatch::native_service_operation(
        &mut irq,
        &fixture.task.linux,
        carrick_el1_abi::Action::Forward,
        crate::cow_resolver::FaultExit::default(),
    )
    .expect("an IRQ with host work pending is the exception's CarrierWork");
    assert!(matches!(
        operation,
        ServiceOperation::CarrierWork {
            entry: carrick_sched_core::object_wait::OwnerEntry::Exception,
            ..
        }
    ));
    let mut irq_context = child.words;
    crate::sched::ThreadCpu::save(&mut cpu, &irq, &mut irq_context);
    let mut entry = runtime
        .enter(source, &fixture.task, irq_context, &mut service)
        .unwrap();
    let result = entry.begin_service(operation, None);
    let phase = entry.native_service_phase();
    let settled = entry.settle_service_exit(result);
    let parked = crate::dispatch::native_service_completion(settled, phase)
        .unwrap_or_else(|fatal| panic!("the IRQ's CarrierWork bridge became {fatal:?}"));
    assert!(matches!(
        parked,
        crate::native_process_runtime::NativeResume::Left(None)
    ));
    assert!(entry.take_run_failure().is_none());
    drop(entry);
    let service_key =
        carrick_sched_core::object_wait::ObjectWaitKey::native_service(child.record).unwrap();
    let census = fixture
        .zone
        .record(child.record.id)
        .object_wait_census()
        .unwrap();
    assert_eq!(census.queue, service_key.index(), "parked on its service");
    assert_eq!(
        (census.operation, census.operation_generation),
        (pipe_op.operation, pipe_op.operation_generation),
        "under the adopted pipe operation, never a second token"
    );

    // 4. The carrier completes the work and wakes the member.
    let notice = fixture.task.service_notice.take().unwrap().unwrap();
    let identity = fixture.zone.record(child.record.id).identity();
    // SAFETY: production fork retained this exact child's control.
    let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    {
        let queue = fixture
            .zone
            .object_wait(service_key, &ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        // SAFETY: the exact member's service queue authenticates its notice.
        let ticket = unsafe {
            carrick_core_abi::service::ServiceCell::claim_notice(
                &control.service,
                notice,
                NonZeroU64::MIN,
                identity,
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
    if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
        work.settled();
    }
    activate_target(source, &fixture.task, &child);
    // SAFETY: activate_target owns this child's OnCpu record.
    let saved = unsafe { *fixture.zone.record(child.record.id).ctx_mut() };
    let mut entry = runtime
        .enter(source, &fixture.task, saved, &mut service)
        .unwrap();
    let resumed = entry.resume_checkpoint(|_| Ok(None));
    assert!(
        resumed.is_ok(),
        "the adopted bridge's resume failed: {:?}",
        resumed.err()
    );
    assert!(entry.take_run_failure().is_none());
    drop(entry);
    let census = fixture
        .zone
        .record(child.record.id)
        .object_wait_census()
        .expect("the pipe operation stays for its owner");
    assert_eq!(census.queue, 0);
    assert_eq!(
        (census.operation, census.operation_generation),
        (pipe_op.operation, pipe_op.operation_generation)
    );

    // 5. The re-executed svc runs the IPC owner's rerun: the byte, once.
    let mut svc = read_frame(0x4004);
    svc.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
    );
    let mut copy = CountedCopy(0);
    {
        let mut sched = crate::sched::Sched {
            handoff: None,
            zone: fixture.zone,
            slot: fixture.slot,
            task: &fixture.task,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
            counters: &counters,
        };
        assert_eq!(
            crate::ipc::serve_ipc(&mut sched, &mut svc, &venue, &mut copy),
            crate::ipc::IpcServed::Returned { switched: false }
        );
    }
    assert_eq!(svc.x[0], 1, "the re-issued read returns the peer's byte");
    assert_eq!(copy.0, 1, "exactly once");
    assert!(
        !fixture.zone.record(child.record.id).has_object_operation(),
        "the rerun consumes the pipe operation"
    );
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                child.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
}

#[test]
fn serial_host_deliverable_signal_does_not_cancel_mm_edit_conflict() {
    use crate::mm_portal::{TransferIntent, prepare_transfer, test_support};
    use carrick_personality_linux::signal::{
        ProcessSignals, SignalInfo, SignalProcessSelector, SignalRequest,
    };
    use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, Signal};

    struct RootRegistration<'a> {
        registry: &'a NativeProcessRegistry<'a, Mm, Aarch64ParkedContext>,
        runtime: Arc<NativeProcessRuntime<'a, Mm, Aarch64ParkedContext>>,
    }
    impl Drop for RootRegistration<'_> {
        fn drop(&mut self) {
            self.registry.unregister_root_for_test(&self.runtime);
        }
    }

    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let parked = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let runtime = Arc::new(
        NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
            source,
            &fixture.task,
            fixture.page,
            fixture.control,
            fixture.address,
            fixture.address,
            parked,
        )
        .unwrap(),
    );
    let owner_registry = registry();
    owner_registry
        .register_root(runtime.clone(), source, &fixture.task, fixture.address)
        .unwrap();
    let _registration = RootRegistration {
        registry: owner_registry,
        runtime: runtime.clone(),
    };
    let binding = runtime
        .task_binding(TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        })
        .unwrap();
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                binding.record.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    activate_target(source, &fixture.task, &binding);
    // SAFETY: this fixture exclusively selected the exact registered root.
    unsafe {
        *fixture.zone.record(binding.record.id).ctx_mut() = parked;
    }
    assert!(fixture.zone.record(binding.record.id).is_native_owned());
    let mut service = fixture.process_service();
    let mut entry = runtime
        .enter(source, &fixture.task, parked, &mut service)
        .unwrap();
    entry
        .rt_sigaction(
            Signal::from_number(10).unwrap(),
            Some(Action {
                disposition: Disposition::Handler(HandlerAddress(0x700000)),
                ..Action::default()
            }),
        )
        .unwrap();
    let view = test_support::nodes(fixture.region);
    let portal = crate::mm_portal::MmPortal::new(
        NonZeroU64::MIN,
        fixture.region.table(),
        &fixture.zone.spaces,
        &view,
    )
    .with_zone(fixture.zone)
    .unwrap();
    let mm = ReservationMm::new(1).unwrap();
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            crate::mm_portal::GuestVa::new(test_support::VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let request = test_support::selected(test_support::select(&portal, &transfer, &fixture.tables))
        .request(
            TransferIntent::UserWrite,
            carrick_el1_abi::PortalRetainedData {
                record: NonZeroU64::MIN,
                vm_generation: NonZeroU64::MIN,
                owner: None,
            },
        )
        .unwrap();
    let permit = prepare_transfer(
        &portal,
        request,
        &fixture.tables.live(&fixture.maintenance),
        0,
    )
    .unwrap()
    .unwrap();
    let key = portal.prepared_wait_key(transfer.handle).unwrap();
    let record = fixture.zone.slot(fixture.slot).current().unwrap();
    let mut cpu = crate::sched::FakeCpu::default();
    let counters = carrick_el1_abi::Counters::new();
    let mut frame = carrick_el1_abi::TrapFrame {
        elr: 0x4004,
        ..Default::default()
    };
    frame.x[8] = 215;
    frame.x[0] = test_support::VA;
    frame.x[1] = 4096;
    fixture.task.linux.mark_pending_host_work();
    let mut sched = crate::sched::Sched {
        handoff: None,
        zone: fixture.zone,
        slot: fixture.slot,
        task: &fixture.task,
        cpu: &mut cpu,
        user: &crate::sched::HardwareUserWord,
        counters: &counters,
    };
    assert!(matches!(
        crate::mm_portal::park_prepared_edit(&mut sched, &mut frame, fixture.region.table()),
        Some(crate::sched::Served::Idle)
    ));
    assert!(matches!(
        fixture.zone.record(record).claim(),
        Claim::Parked { .. }
    ));
    let retained = fixture.zone.record(record).object_wait_census().unwrap();
    entry
        .kill(
            SignalProcessSelector::from_abi(41),
            SignalRequest::from_abi(10).unwrap(),
            SignalInfo::Generated(None),
        )
        .unwrap();
    assert!(
        entry.interrupt_pending_wait(),
        "the caught signal is deliverable"
    );
    assert!(
        matches!(fixture.zone.record(record).claim(), Claim::Parked { .. }),
        "a signal must not cancel the MM edit-conflict park"
    );
    assert_eq!(
        fixture
            .zone
            .object_queue_census(key.index())
            .unwrap()
            .waiters,
        1
    );
    assert!(entry.take_run_failure().is_none());
    let after_signal = fixture.zone.record(record).object_wait_census().unwrap();
    assert_eq!(
        (after_signal.operation, after_signal.operation_generation),
        (retained.operation, retained.operation_generation),
        "the MM owner retains the same edit operation"
    );
    portal.cancel_prepared(permit, request, 0).unwrap();
    assert_eq!(
        fixture
            .zone
            .object_queue_census(key.index())
            .unwrap()
            .waiters,
        0,
        "the prepared-transfer owner releases its edit waiter"
    );
    let weak_runtime = Arc::downgrade(&runtime);
    drop(entry);
    drop(_registration);
    drop(runtime);
    assert!(
        owner_registry
            .for_record(fixture.zone, binding.record)
            .is_none()
    );
    assert_eq!(
        weak_runtime.strong_count(),
        0,
        "registry teardown must release the root runtime and its signal summary"
    );
}
