use super::*;
use crate::native_process_runtime::host_test_support::{Physical, take_signal_copies};
use carrick_el1::substrate::sched::{Sched, Served};
use carrick_el1_abi::Lifecycle;
use carrick_personality_linux::signal::{
    ProcessSignals, SignalInfo, SignalRequest, SignalThreadSelector,
};
use carrick_sched_core::WakeEffects;
use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, Signal};
use zerocopy::IntoBytes;

#[test]
fn arm_retained_sigprocmask_copyout_delivers_before_svc_user_return() {
    retained_signal_copy(false, false);
}

#[test]
fn arm_parked_signal_copyout_rejects_stale_owner_after_peer_selection() {
    retained_signal_copy(false, true);
}

#[test]
fn arm_parked_signal_input_rejects_stale_owner_after_peer_selection() {
    retained_signal_copy(true, true);
}

fn retained_signal_copy(input_wait: bool, check_stale: bool) {
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let initial = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let runtime = std::sync::Arc::new(
        NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
            source,
            &fixture.task,
            fixture.page,
            fixture.control,
            fixture.address,
            fixture.address,
            initial,
        )
        .unwrap(),
    );
    registry()
        .register_root(runtime.clone(), source, &fixture.task, fixture.address)
        .unwrap();
    let owner_record = runtime
        .task_binding(TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        })
        .unwrap()
        .record
        .id;
    let member = fixture.zone.record_ref(owner_record);
    let (peer_control, peer) = imported_thread(fixture);
    let peer_stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    assert_eq!(fixture.page.live(), 2);
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                owner_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        peer.id
    );
    run_as(fixture, 42, 12, 102, peer_control);
    // SAFETY: switch_in_full gave this lane exclusive sibling custody.
    unsafe {
        let context = fixture.zone.record(peer.id).ctx_mut();
        context.native.pc = 0x500004;
        context.native.sp_el0 = peer_stack.va_at(peer_stack.len()).raw();
    }

    registry()
        .register_thread(
            source,
            &fixture.task,
            fixture.address,
            fixture.page,
            peer_control,
        )
        .unwrap();
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                peer.id,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        owner_record
    );
    run_as_leader(fixture);
    let control = fixture.control;
    let peer_record = peer.id;
    let signal = Signal::PIPE;
    let mask_bits = carrick_signal_core::SignalSet::EMPTY.with(signal).bits();
    control.init_blocked(carrick_el1_abi::BlockedMask(mask_bits));
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut words = initial;
    words.native.pc = 0x400004;
    words.native.sp_el0 = stack.va_at(stack.len()).raw();
    let mut physical = Physical {
        zone: fixture.zone,
        page: fixture.page,
        controls: &[],
        copies: Vec::new(),
        tid_words: Default::default(),
        tid_wakes: 0,
        tid_writes: Vec::new(),
        child_copy_error: None,
        prepare_copy_error: None,
        child_copy_error_at: None,
        on_copy_complete: None,
        native_ipc: None,
        refuse_copy: false,
        waker_slot: carrick_sched_core::SlotId::new(0),
        on_signal_clock: None,
    };
    {
        let mut entry = runtime
            .enter_registered(
                registry(),
                source,
                &fixture.task,
                fixture.address,
                &words,
                &mut physical,
            )
            .unwrap();
        entry
            .rt_sigaction(
                signal,
                Some(Action {
                    disposition: Disposition::Handler(HandlerAddress(0x700000)),
                    ..Default::default()
                }),
            )
            .unwrap();
        entry
            .tgkill(
                SignalThreadSelector::from_abi(41),
                SignalThreadSelector::from_abi(41),
                SignalRequest::from_abi(13).unwrap(),
                SignalInfo::Generated(None),
            )
            .unwrap();
    }
    let handle = crate::cow_resolver::admitted_fault_mm_handle(
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        fixture.slot,
        &fixture.task,
    )
    .unwrap();
    let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
    let index = access.find(handle.mm().raw()).unwrap();
    let notifications = fixture
        .zone
        .space_entry(NonZeroU64::new(handle.mm().raw()).unwrap())
        .unwrap()
        .notifications(handle.incarnation())
        .unwrap();
    let observed =
        notifications.observe(carrick_sched_core::spaces::notification::SpaceWaitCause::Editor);
    let editor = access
        .try_begin_edit_bounded(
            index,
            handle.mm().raw(),
            carrick_sched_core::EditorHolder::from_worker(90).unwrap(),
            0,
        )
        .unwrap();
    let wait = unsafe {
        carrick_core_abi::PortalOwnerWait::from_owner(
            handle,
            carrick_core_abi::PortalWaitCause::Editor,
            observed.revision(),
        )
    };
    let mask = carrick_test_support::GuestUserBuffer::from_value(mask_bits);
    let oldset = carrick_test_support::GuestUserBuffer::from_value(0xdead_beef_u64);
    if input_wait {
        physical.prepare_copy_error = Some(NativeProcessError::OwnerWait(wait));
        // A blocked pending signal must remain blocked when input has not arrived.
    } else {
        physical.child_copy_error = Some(NativeProcessError::OwnerWait(wait));
    }
    physical.child_copy_error_at = Some(oldset.arg());
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x54000000,
        elr: words.native.pc,
        ..Default::default()
    };
    frame.x[..4].copy_from_slice(&[1, mask.arg(), oldset.arg(), 8]);
    frame.x[8] = 135;
    words.native.x = frame.x;
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (fixture_ttbr0(fixture), fixture_ttbr0(fixture)),
        ..Default::default()
    };
    {
        let mut entry = runtime
            .enter_registered(
                registry(),
                source,
                &fixture.task,
                fixture.address,
                &words,
                &mut physical,
            )
            .unwrap();
        if input_wait {
            crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(true, Ordering::Relaxed));
        } else {
            crate::file::SIMULATE_COPYOUT_FAULT.with(|fault| fault.store(true, Ordering::Relaxed));
        }
        let route = {
            let completed = crate::dispatch::dispatch_syscall_with_native(
                &mut frame,
                &counters,
                core::slice::from_ref(&fixture.task),
                &[],
                &[],
                &[],
                &[],
                &cache,
                Some(crate::dispatch::Zone {
                    tables: fixture.zone,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                }),
                None,
                Some(&*fixture),
                Some(&mut *entry),
                Some(source),
                None,
                |_| core::ptr::null_mut(),
            );
            // The entry runs the switch a park owed it (#3093).
            crate::dispatch::run_owed_entry_route(
                &mut frame,
                &counters,
                core::slice::from_ref(&fixture.task),
                crate::dispatch::Zone {
                    tables: fixture.zone,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                },
                completed,
            )
        };
        crate::file::SIMULATE_COPYOUT_FAULT.with(|fault| fault.store(false, Ordering::Relaxed));
        assert_eq!(
            route,
            carrick_personality_linux::dispatch::CompletionRoute::Served
        );
        crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(false, Ordering::Relaxed));
        if check_stale {
            assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(peer_record));
            let original_blocked = peer_control.blocked();
            let original_pc = frame.elr;
            let original_x = frame.x;
            let fp = carrick_syscall_abi::LinuxFpsimdContext::empty();
            let selected = crate::signal_delivery::deliver_signal_on_syscall_return(
                &fixture.task,
                peer_control,
                &mut entry,
                &mut frame,
                fp.as_bytes(),
                &mut ArmWaitSignalMachine {
                    user_sp: peer_stack.va_at(peer_stack.len()),
                    backend: ArmWaitSignalBackend,
                },
            );
            assert_eq!(
                selected, None,
                "a parked owner's signal must not enter its runnable peer"
            );
            assert_eq!(frame.elr, original_pc);
            assert_eq!(frame.x, original_x);
            assert_eq!(peer_control.blocked(), original_blocked);
            assert!(take_signal_copies().is_empty());
            assert!(
                runtime
                    .current_signals(&fixture.task)
                    .unwrap()
                    .pending_set(member)
                    .contains(signal),
                "wrong-owner checkpoint must leave A's pending signal untouched"
            );
            drop(entry);
            let mut peer_service = fixture.process_service();
            let mut peer_context = initial;
            crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut peer_context);
            let mut checkpoints = 0;
            assert_eq!(
                crate::dispatch::final_user_return(
                    &mut frame,
                    carrick_el1_abi::Action::Served,
                    |frame| {
                        checkpoints += 1;
                        let mut peer_entry = runtime
                            .enter_registered(
                                registry(),
                                source,
                                &fixture.task,
                                fixture.address,
                                &peer_context,
                                &mut peer_service,
                            )
                            .unwrap();
                        assert_eq!(
                            crate::signal_delivery::deliver_signal_on_syscall_return(
                                &fixture.task,
                                peer_control,
                                &mut peer_entry,
                                frame,
                                fp.as_bytes(),
                                &mut ArmWaitSignalMachine {
                                    user_sp: peer_stack.va_at(peer_stack.len()),
                                    backend: ArmWaitSignalBackend,
                                },
                            ),
                            None
                        );
                        carrick_el1_abi::Action::Served
                    },
                ),
                carrick_el1_abi::Action::Served
            );
            assert_eq!(
                checkpoints, 1,
                "SVC return must enter the freshly selected peer"
            );
            assert_eq!(frame.elr, original_pc);
            assert_eq!(frame.x, original_x);
            assert_eq!(peer_control.blocked(), original_blocked);
            assert!(take_signal_copies().is_empty());
            assert!(
                runtime
                    .current_signals(&fixture.task)
                    .unwrap()
                    .pending_set(member)
                    .contains(signal)
            );
            return;
        }
    }
    assert_eq!(
        control.blocked().0 & mask_bits,
        0,
        "unblock commits before oldset output parks"
    );
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(peer_record));
    assert_eq!(fixture.task.execution.task.load(Ordering::Acquire), 42);
    assert!(
        take_signal_copies().is_empty(),
        "parked oldset has not been written"
    );
    drop(editor);
    physical.child_copy_error = None;
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                peer_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        member.id
    );
    run_as_leader(fixture);
    {
        let mut entry = runtime
            .enter_registered(
                registry(),
                source,
                &fixture.task,
                fixture.address,
                &words,
                &mut physical,
            )
            .unwrap();
        assert!(
            matches!(entry.resume_checkpoint(|_| Ok(None)).unwrap(), crate::native_process_runtime::NativeResume::Returned(result) if result.raw() == 0)
        );
    }
    let outputs = take_signal_copies();
    assert_eq!(outputs, [(oldset.va(), mask_bits.to_ne_bytes().to_vec())]);
    // The scheduler-selected record retains the original SVC context.
    // SAFETY: switch_in_full gave this lane exclusive OnCpu custody.
    let resumed_context = unsafe { *fixture.zone.record(member.id).ctx_mut() };
    crate::sched::ThreadCpu::load(&mut cpu, &mut frame, &resumed_context);
    frame.x[0] = 0;
    frame.esr = 0x54000000;
    let mut deliveries = 0;
    for _ in 0..2 {
        assert_eq!(
            crate::dispatch::final_user_return(
                &mut frame,
                carrick_el1_abi::Action::Served,
                |frame| {
                    let mut checkpoint_context = resumed_context;
                    crate::sched::ThreadCpu::save(&mut cpu, frame, &mut checkpoint_context);
                    let mut entry = runtime
                        .enter_registered(
                            registry(),
                            source,
                            &fixture.task,
                            fixture.address,
                            &checkpoint_context,
                            &mut physical,
                        )
                        .unwrap();
                    let fp = carrick_syscall_abi::LinuxFpsimdContext::empty();
                    let route = crate::signal_delivery::deliver_signal_on_syscall_return(
                        &fixture.task,
                        control,
                        &mut entry,
                        frame,
                        fp.as_bytes(),
                        &mut ArmWaitSignalMachine {
                            user_sp: stack.va_at(stack.len()),
                            backend: ArmWaitSignalBackend,
                        },
                    );
                    assert_eq!(route, None);
                    deliveries += take_signal_copies().len();
                    carrick_el1_abi::Action::Served
                }
            ),
            carrick_el1_abi::Action::Served
        );
    }
    assert_eq!(
        frame.elr, 0x700000,
        "resumed SVC must build handler before returning to EL0"
    );
    assert_eq!(
        deliveries, 1,
        "retained copyout may not redeliver the signal"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignalFrameWaitMode {
    OwnerWaitParksThenDelivers,
    OwnerWaitReleasedBeforeProbe,
    BusyOnceParksThenDelivers,
}

fn run_arm_signal_user_return_wait_witness(mode: SignalFrameWaitMode) {
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let initial = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let runtime = std::sync::Arc::new(
        NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
            source,
            &fixture.task,
            fixture.page,
            fixture.control,
            fixture.address,
            fixture.address,
            initial,
        )
        .unwrap(),
    );
    registry()
        .register_root(runtime.clone(), source, &fixture.task, fixture.address)
        .unwrap();
    let owner_record = runtime
        .task_binding(TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        })
        .unwrap()
        .record
        .id;
    let member = fixture.zone.record_ref(owner_record);
    fixture.control.bind_zone_record(member);
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                owner_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        owner_record
    );
    run_as_leader(fixture);

    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let altstack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut service = fixture.process_service();
    let ttbr0 = fixture_ttbr0(fixture);
    let task: &'static CurrentTask = &fixture.task;
    let usr1 = Signal::from_number(10).unwrap();
    fixture
        .control
        .write_altstack(carrick_personality_linux::abi::thread::AltStack {
            sp: altstack.arg(),
            size: altstack.len() as u64,
            flags: 0,
        });

    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
        with_admitted_process(
            source,
            task,
            Aarch64EntryContext::saved(&words),
            ttbr0,
            fixture.page,
            fixture.control,
            &mut service,
            |entry| {
                entry
                    .rt_sigaction(
                        Signal::SEGV,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x72_0000)),
                            flags: carrick_signal_core::policy::ActionFlags {
                                siginfo: true,
                                on_stack: true,
                                ..Default::default()
                            },
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x73_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x70_0000)),
                            flags: carrick_signal_core::policy::ActionFlags {
                                reset_hand: true,
                                restart: true,
                                ..Default::default()
                            },
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x71_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(10).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }

    let handle = crate::cow_resolver::admitted_fault_mm_handle(
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        fixture.slot,
        task,
    )
    .unwrap();
    let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
    let index = access.find(handle.mm().raw()).unwrap();
    let notifications = fixture
        .zone
        .space_entry(NonZeroU64::new(handle.mm().raw()).unwrap())
        .unwrap()
        .notifications(handle.incarnation())
        .unwrap();

    let mut held_editor = None;
    let injected_wait = match mode {
        SignalFrameWaitMode::OwnerWaitParksThenDelivers => {
            let observed = notifications
                .observe(carrick_sched_core::spaces::notification::SpaceWaitCause::Editor);
            let editor = access
                .try_begin_edit_bounded(
                    index,
                    handle.mm().raw(),
                    carrick_sched_core::EditorHolder::from_worker(90).unwrap(),
                    0,
                )
                .unwrap();
            held_editor = Some(editor);
            Some(unsafe {
                carrick_core_abi::PortalOwnerWait::from_owner(
                    handle,
                    carrick_core_abi::PortalWaitCause::Editor,
                    observed.revision(),
                )
            })
        }
        SignalFrameWaitMode::OwnerWaitReleasedBeforeProbe => {
            let observed = notifications
                .observe(carrick_sched_core::spaces::notification::SpaceWaitCause::Editor);
            let editor = access
                .try_begin_edit_bounded(
                    index,
                    handle.mm().raw(),
                    carrick_sched_core::EditorHolder::from_worker(91).unwrap(),
                    0,
                )
                .unwrap();
            let wait = unsafe {
                carrick_core_abi::PortalOwnerWait::from_owner(
                    handle,
                    carrick_core_abi::PortalWaitCause::Editor,
                    observed.revision(),
                )
            };
            drop(editor);
            Some(wait)
        }
        SignalFrameWaitMode::BusyOnceParksThenDelivers => None,
    };

    // A released-before-probe holder is refused on every attempt until
    // `RELEASED_REFUSALS` are spent: a checkpoint that rebuilt in place would
    // spend them all inside one lease.
    const RELEASED_REFUSALS: usize = 64;
    let refusals_left = std::rc::Rc::new(core::cell::Cell::new(match mode {
        SignalFrameWaitMode::OwnerWaitReleasedBeforeProbe => RELEASED_REFUSALS,
        _ => 1,
    }));
    let frame_copy_attempts = std::rc::Rc::new(core::cell::Cell::new(0usize));
    crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| {
        let refusals_left = refusals_left.clone();
        let frame_copy_attempts = frame_copy_attempts.clone();
        *hook.borrow_mut() = Some(Box::new(move |_, _, _, bytes, _| {
            if bytes.is_some() {
                frame_copy_attempts.set(frame_copy_attempts.get() + 1);
            }
            if bytes.is_some() && refusals_left.get() > 0 {
                refusals_left.set(refusals_left.get() - 1);
                return Some(Err(match mode {
                    SignalFrameWaitMode::OwnerWaitParksThenDelivers
                    | SignalFrameWaitMode::OwnerWaitReleasedBeforeProbe => {
                        NativeProcessError::OwnerWait(injected_wait.unwrap())
                    }
                    SignalFrameWaitMode::BusyOnceParksThenDelivers => NativeProcessError::Busy,
                }));
            }
            None
        }));
    });
    struct ClearHook;
    impl Drop for ClearHook {
        fn drop(&mut self) {
            crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| *hook.borrow_mut() = None);
        }
    }
    let _clear = ClearHook;

    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0xfffe,
        elr: 0x40_0004,
        far: 0x99,
        slot: u64::from(fixture.slot.raw()),
        ..Default::default()
    };
    frame.x[8] = 63; // SYS_read
    frame.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
    let sp_top = stack.va_at(stack.len());

    let run_checkpoint = |service: &mut Aarch64NativeProcessService<'static, TestStockCrossing>,
                          frame: &mut carrick_el1_abi::TrapFrame| {
        let mut saved = Box::new(Aarch64ParkedContext::ZERO);
        crate::sched::ThreadCpu::save(&mut crate::sched::FakeCpu::default(), frame, &mut saved);
        saved.native.sp_el0 = sp_top.raw();
        crate::dispatch::arm_signal_user_return_entry(
            source,
            task,
            Aarch64EntryContext::saved(&saved),
            ttbr0,
            fixture.page,
            fixture.control,
            (frame.esr, frame.x[0]),
            true,
            service,
            |process| {
                crate::arm_signal::deliver_on_user_return_at(
                    task,
                    fixture.control,
                    process,
                    frame,
                    |_, _| sp_top,
                )
            },
        )
        .unwrap()
    };

    let first_action = run_checkpoint(&mut service, &mut frame);
    match mode {
        SignalFrameWaitMode::OwnerWaitReleasedBeforeProbe => {
            // Each checkpoint makes one frame-copy attempt, then returns its
            // owned continuation and releases the lease; the released holder
            // resumes through normal re-entry, never an in-place rebuild.
            let mut action = first_action;
            let mut checkpoints = 1;
            assert_eq!(
                frame_copy_attempts.get(),
                1,
                "the first checkpoint lease made more than one frame-copy attempt"
            );
            while action != carrick_el1_abi::Action::Served {
                assert_eq!(
                    action,
                    carrick_el1_abi::Action::Idle,
                    "released holder must park the checkpoint (elr={:#x})",
                    frame.elr
                );
                assert_eq!(
                    frame_copy_attempts.get(),
                    checkpoints,
                    "one checkpoint lease made more than one frame-copy attempt"
                );
                assert!(
                    fixture.zone.slot(fixture.slot).current().is_none(),
                    "a released-holder wait must release the vCPU execution lease"
                );
                assert!(checkpoints <= RELEASED_REFUSALS, "re-entry never converged");
                // The owner checkpoint re-enters on the carrier's ACK, the
                // same path a transient Busy takes.
                let notice = fixture
                    .task
                    .service_notice
                    .take()
                    .expect("service_notice cell")
                    .expect("CarrierWork service notice published");
                let queue = fixture
                    .zone
                    .object_wait(
                        carrick_sched_core::object_wait::ObjectWaitKey::native_service(member)
                            .unwrap(),
                        &carrick_sched_core::ShortLockSpin,
                        &|owned| {
                            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                        },
                    )
                    .unwrap();
                let ticket = unsafe {
                    carrick_core_abi::service::ServiceCell::claim_notice(
                        &fixture.control.service,
                        notice,
                        NonZeroU64::MIN,
                        fixture.zone.record(owner_record).identity(),
                    )
                }
                .unwrap();
                assert!(ticket.complete(true).is_ok());
                queue
                    .notify_object(fixture.slot, &mut WakeEffects::default())
                    .unwrap();
                drop(queue);
                let counters = carrick_el1_abi::Counters::new();
                let mut cpu = ResumeCpu {
                    inner: crate::sched::FakeCpu {
                        ttbr: (ttbr0, ttbr0),
                        ..Default::default()
                    },
                    runtime: &runtime,
                    registry: registry(),
                    source,
                    task,
                    service: &mut service,
                };
                assert_eq!(
                    (Sched {
                        handoff: None,
                        zone: fixture.zone,
                        slot: fixture.slot,
                        task,
                        cpu: &mut cpu,
                        user: &crate::sched::HardwareUserWord,
                        counters: &counters,
                    })
                    .run_next(&mut frame, 0),
                    Served::Returned { switched: true }
                );
                action = run_checkpoint(&mut service, &mut frame);
                checkpoints += 1;
            }
            assert_eq!(
                frame_copy_attempts.get(),
                RELEASED_REFUSALS + 1,
                "every refusal costs exactly one attempt in its own lease"
            );
        }
        SignalFrameWaitMode::OwnerWaitParksThenDelivers => {
            assert_eq!(
                first_action,
                carrick_el1_abi::Action::Idle,
                "owner contention on signal frame write must park instead of forcing SIGSEGV (elr={:#x})",
                frame.elr
            );
            assert!(
                fixture.zone.slot(fixture.slot).current().is_none(),
                "parked signal delivery must release the vCPU execution lease"
            );
            assert!(
                fixture.zone.runnable_head(fixture.slot).is_none(),
                "owner wait must enrol on holder release rather than busy-requeueing"
            );
            drop(held_editor.take());
            assert_eq!(
                fixture.zone.runnable_head(fixture.slot),
                Some(owner_record),
                "releasing the address-space editor must wake the enrolled signal waiter"
            );
            let counters = carrick_el1_abi::Counters::new();
            let mut cpu = ResumeCpu {
                inner: crate::sched::FakeCpu {
                    ttbr: (ttbr0, ttbr0),
                    ..Default::default()
                },
                runtime: &runtime,
                registry: registry(),
                source,
                task,
                service: &mut service,
            };
            assert_eq!(
                (Sched {
                    handoff: None,
                    zone: fixture.zone,
                    slot: fixture.slot,
                    task,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                    counters: &counters,
                })
                .run_next(&mut frame, 0),
                Served::Returned { switched: true }
            );
            assert_eq!(
                run_checkpoint(&mut service, &mut frame),
                carrick_el1_abi::Action::Served
            );
        }
        SignalFrameWaitMode::BusyOnceParksThenDelivers => {
            assert_eq!(
                first_action,
                carrick_el1_abi::Action::Idle,
                "transient Busy on signal frame write must park instead of forcing SIGSEGV (elr={:#x})",
                frame.elr
            );
            assert!(fixture.zone.slot(fixture.slot).current().is_none());
            let notice = fixture
                .task
                .service_notice
                .take()
                .expect("service_notice cell")
                .expect("CarrierWork service notice published");
            let queue = fixture
                .zone
                .object_wait(
                    carrick_sched_core::object_wait::ObjectWaitKey::native_service(member).unwrap(),
                    &carrick_sched_core::ShortLockSpin,
                    &|owned| {
                        crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                    },
                )
                .unwrap();
            let ticket = unsafe {
                carrick_core_abi::service::ServiceCell::claim_notice(
                    &fixture.control.service,
                    notice,
                    NonZeroU64::MIN,
                    fixture.zone.record(owner_record).identity(),
                )
            }
            .unwrap();
            assert!(ticket.complete(true).is_ok());
            queue
                .notify_object(fixture.slot, &mut WakeEffects::default())
                .unwrap();
            drop(queue);
            let counters = carrick_el1_abi::Counters::new();
            let mut cpu = ResumeCpu {
                inner: crate::sched::FakeCpu {
                    ttbr: (ttbr0, ttbr0),
                    ..Default::default()
                },
                runtime: &runtime,
                registry: registry(),
                source,
                task,
                service: &mut service,
            };
            assert_eq!(
                (Sched {
                    handoff: None,
                    zone: fixture.zone,
                    slot: fixture.slot,
                    task,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                    counters: &counters,
                })
                .run_next(&mut frame, 0),
                Served::Returned { switched: true }
            );
            assert_eq!(
                run_checkpoint(&mut service, &mut frame),
                carrick_el1_abi::Action::Served
            );
        }
    }

    assert_eq!(
        frame.elr, 0x70_0000,
        "original SIGUSR1 handler must run (not SIGSEGV at 0x72_0000)"
    );
    assert_eq!(frame.x[0], 10, "x0 must carry SIGUSR1");
    assert_eq!(frame.x[30], 0x71_0000, "x30 must carry SA_RESTORER");

    let written_sp = sp_top.raw()
        - (core::mem::size_of::<carrick_personality_linux::signal::arm::SignalFrame>() as u64);
    let written_sp = written_sp & !15;
    let offset = (written_sp - stack.arg()) as usize;
    let sigframe: carrick_personality_linux::signal::arm::SignalFrame =
        zerocopy::FromBytes::read_from_bytes(
            &stack.as_bytes()[offset
                ..offset
                    + core::mem::size_of::<carrick_personality_linux::signal::arm::SignalFrame>()],
        )
        .unwrap();
    let saved_pc = { sigframe.rt.ucontext.uc_mcontext.pc };
    let saved_x0 = { sigframe.rt.ucontext.uc_mcontext.regs[0] };
    assert_eq!(
        saved_pc, 0x40_0000,
        "SA_RESTART must rewind saved PC exactly once"
    );
    assert_eq!(
        saved_x0, 0x99,
        "SA_RESTART must restore original syscall arg0 in saved frame"
    );

    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
        let old = with_admitted_process(
            source,
            task,
            Aarch64EntryContext::saved(&words),
            ttbr0,
            fixture.page,
            fixture.control,
            &mut service,
            |entry| entry.rt_sigaction(usr1, None).unwrap(),
        )
        .unwrap();
        assert_eq!(old.disposition, Disposition::Default);
    }
    frame.esr = 0x5600_0000;
    assert_eq!(
        run_checkpoint(&mut service, &mut frame),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(frame.elr, 0x70_0000, "signal must not be delivered twice");
}

#[test]
fn arm_signal_user_return_owner_wait_once_parks_and_delivers_original_signal() {
    run_arm_signal_user_return_wait_witness(SignalFrameWaitMode::OwnerWaitParksThenDelivers);
}

#[test]
fn arm_signal_user_return_owner_wait_released_before_probe_delivers_inline() {
    run_arm_signal_user_return_wait_witness(SignalFrameWaitMode::OwnerWaitReleasedBeforeProbe);
}

#[test]
fn arm_signal_user_return_busy_once_parks_and_delivers_original_signal() {
    run_arm_signal_user_return_wait_witness(SignalFrameWaitMode::BusyOnceParksThenDelivers);
}

#[test]
fn signal_stack_real_fault_forces_sigsegv_with_oracle_si_code_128() {
    for read_only in [false, true] {
        let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
        fixture.zone.spaces.set_idle_ttbr(0x30000);
        let source = BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        };
        let initial = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
        let runtime = std::sync::Arc::new(
            NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
                source,
                &fixture.task,
                fixture.page,
                fixture.control,
                fixture.address,
                fixture.address,
                initial,
            )
            .unwrap(),
        );
        registry()
            .register_root(runtime.clone(), source, &fixture.task, fixture.address)
            .unwrap();
        let owner_record = runtime
            .task_binding(TaskKey {
                id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
                serial: TaskSerial::from_raw_u64(11).unwrap(),
            })
            .unwrap()
            .record
            .id;
        let member = fixture.zone.record_ref(owner_record);
        fixture.control.bind_zone_record(member);
        assert!(
            fixture
                .zone
                .requeue_preempted(
                    fixture.slot,
                    owner_record,
                    &carrick_sched_core::OwedPasses::new()
                )
                .is_queued()
        );
        assert_eq!(
            fixture
                .zone
                .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
                .unwrap(),
            owner_record
        );
        run_as_leader(fixture);

        let ro_stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
        let altstack = carrick_test_support::GuestUserBuffer::zeroed(16384);
        let mut service = fixture.process_service();
        let ttbr0 = fixture_ttbr0(fixture);
        let task: &'static CurrentTask = &fixture.task;
        let bad_sp = if read_only {
            ro_stack.va_at(ro_stack.len())
        } else {
            UserVa::new(0x0000_0000_0000_2000)
        };
        let usr1 = Signal::from_number(10).unwrap();
        fixture
            .control
            .write_altstack(carrick_personality_linux::abi::thread::AltStack {
                sp: altstack.arg(),
                size: altstack.len() as u64,
                flags: 0,
            });

        {
            let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
            with_admitted_process(
                source,
                task,
                Aarch64EntryContext::saved(&words),
                ttbr0,
                fixture.page,
                fixture.control,
                &mut service,
                |entry| {
                    entry
                        .rt_sigaction(
                            Signal::SEGV,
                            Some(Action {
                                disposition: Disposition::Handler(HandlerAddress(0x72_0000)),
                                flags: carrick_signal_core::policy::ActionFlags {
                                    siginfo: true,
                                    on_stack: true,
                                    ..Default::default()
                                },
                                restorer: Some(carrick_signal_core::policy::RestorerAddress(
                                    0x73_0000,
                                )),
                                ..Default::default()
                            }),
                        )
                        .unwrap();
                    entry
                        .rt_sigaction(
                            usr1,
                            Some(Action {
                                disposition: Disposition::Handler(HandlerAddress(0x70_0000)),
                                restorer: Some(carrick_signal_core::policy::RestorerAddress(
                                    0x71_0000,
                                )),
                                ..Default::default()
                            }),
                        )
                        .unwrap();
                    entry
                        .tgkill(
                            SignalThreadSelector::from_abi(41),
                            SignalThreadSelector::from_abi(41),
                            SignalRequest::from_abi(10).unwrap(),
                            SignalInfo::Generated(None),
                        )
                        .unwrap();
                },
            )
            .unwrap();
        }

        let ro_start = ro_stack.arg();
        let ro_end = ro_start + ro_stack.len() as u64;
        let unmapped_limit = 0x1_0000_u64;
        crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_, address, _, bytes, _| {
                if bytes.is_some() {
                    if read_only && address.raw() >= ro_start && address.raw() < ro_end {
                        return Some(Err(NativeProcessError::Fault));
                    }
                    if !read_only && address.raw() < unmapped_limit {
                        return Some(Err(NativeProcessError::Fault));
                    }
                }
                None
            }));
        });
        struct ClearHook;
        impl Drop for ClearHook {
            fn drop(&mut self) {
                crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let _clear = ClearHook;

        let mut frame = carrick_el1_abi::TrapFrame {
            esr: 0x5600_0000,
            elr: 0x40_0004,
            slot: u64::from(fixture.slot.raw()),
            ..Default::default()
        };
        let mut saved = Box::new(Aarch64ParkedContext::ZERO);
        crate::sched::ThreadCpu::save(&mut crate::sched::FakeCpu::default(), &frame, &mut saved);
        saved.native.sp_el0 = bad_sp.raw();
        let action = crate::dispatch::arm_signal_user_return_entry(
            source,
            task,
            Aarch64EntryContext::saved(&saved),
            ttbr0,
            fixture.page,
            fixture.control,
            (frame.esr, frame.x[0]),
            true,
            &mut service,
            |process| {
                crate::arm_signal::deliver_on_user_return_at(
                    task,
                    fixture.control,
                    process,
                    &mut frame,
                    |_, _| bad_sp,
                )
            },
        )
        .unwrap();
        assert_eq!(action, carrick_el1_abi::Action::Served);
        assert_eq!(
            frame.elr, 0x72_0000,
            "real fault on signal stack (read_only={read_only}) must force SIGSEGV handler"
        );
        assert_eq!(frame.x[0], 11, "x0 must carry SIGSEGV (11)");
        let info_offset = (frame.x[1] - altstack.arg()) as usize;
        let siginfo: carrick_syscall_abi::LinuxSiginfo = zerocopy::FromBytes::read_from_bytes(
            &altstack.as_bytes()[info_offset
                ..info_offset + core::mem::size_of::<carrick_syscall_abi::LinuxSiginfo>()],
        )
        .unwrap();
        let si_signo = { siginfo.si_signo };
        let si_code = { siginfo.si_code };
        let si_addr = { siginfo.si_addr };
        assert_eq!(si_signo, 11);
        assert_eq!(
            si_code, 128,
            "Linux setup_rt_frame force_sigsegv sets SI_KERNEL (128)"
        );
        assert_eq!(si_addr, 0);
    }
}

/// How long one blocking wait may last before the test fails. It bounds a
/// lost wake; it is not a throughput budget, so it restarts for every wait.
const WAIT_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// Host-thread analogue of the carrier's idle wait for the two-thread
/// witness. Each thread publishes after every attempt, served or refused,
/// which is after any editor or reservation guard it held has been released
/// and its production wake delivered. A thread that was refused blocks until its
/// predicate holds; there is no spinning or sleeping, and a wake that never
/// comes fails the test at `WAIT_BOUND`.
struct ReleaseSignal {
    published: std::sync::Mutex<u64>,
    changed: std::sync::Condvar,
}

impl ReleaseSignal {
    fn new() -> Self {
        Self {
            published: std::sync::Mutex::new(0),
            changed: std::sync::Condvar::new(),
        }
    }

    fn publish(&self) {
        *self.published.lock().unwrap() += 1;
        self.changed.notify_all();
    }

    fn seen(&self) -> u64 {
        *self.published.lock().unwrap()
    }

    fn wait_until(&self, what: &str, mut ready: impl FnMut(u64) -> bool) {
        let guard = self.published.lock().unwrap();
        let (_guard, result) = self
            .changed
            .wait_timeout_while(guard, WAIT_BOUND, |count| !ready(*count))
            .unwrap();
        assert!(!result.timed_out(), "{what}: release never arrived");
    }
}

#[test]
fn two_threads_concurrent_mmap_munmap_delivers_thousand_signals_without_sigsegv() {
    use carrick_core::mm::transaction::{SelectionVenues, UserWriteRequest, UserWriteVenue};
    use carrick_core::mm::transfer::ValidatedChunk;
    use carrick_el1::fault::{NoopCowResolver, NoopPreparedResolver};
    use carrick_el1_abi::{
        FrameGrantResidencyTable, PortalGrantWindow, ReservationNodeFlags, ReservationProtection,
        ReservationRange,
    };
    use carrick_mmu_core::aarch64::GuestLeafPublication;
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
        execute_descriptor_op,
    };

    struct StackWriteVenue {
        prepared: NoopPreparedResolver,
        cow: NoopCowResolver,
        residency: Box<FrameGrantResidencyTable>,
        stack_ipa_base: u64,
        bytes: Vec<u8>,
    }
    impl UserWriteVenue<Aarch64ParkedContext> for StackWriteVenue {
        type Prepared = NoopPreparedResolver;
        type Cow = NoopCowResolver;
        type Error = NativeProcessError;
        fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
            SelectionVenues {
                prepared: &mut self.prepared,
                cow: &mut self.cow,
                residency: &self.residency,
                slot: 0,
            }
        }
        fn settle_completions(
            &mut self,
            _: &UserWriteRequest<'_>,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<NativeProcessError>> {
            Ok(())
        }
        fn supply_cow(
            &mut self,
            _: PortalGrantWindow,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<NativeProcessError>> {
            panic!("private stack pages must not request COW supply")
        }
        fn copy(&mut self, fence: &ValidatedChunk<'_, Aarch64ParkedContext>, src: &[u8]) -> bool {
            let chunk = fence.selected();
            let offset = (chunk.ipa - self.stack_ipa_base) as usize;
            self.bytes[offset..offset + src.len()].copy_from_slice(src);
            true
        }
    }

    struct UnbackedMmapMemory<'a> {
        tables: &'a crate::mm_portal::test_support::Tables,
    }
    impl carrick_el1::memory::AnonymousBackingProbe for UnbackedMmapMemory<'_> {
        fn backing(
            &mut self,
            _: carrick_guest_arch::AddressSpaceRegister,
            _: UserVa,
            _: carrick_guest_arch::GuestLen,
        ) -> carrick_el1::memory::Stage1Backing {
            carrick_el1::memory::Stage1Backing::of(carrick_el1::memory::RangeBacking::Empty)
        }
        fn stock_span(
            &mut self,
            _: ReservationMm,
            _: UserVa,
        ) -> Option<carrick_guest_arch::UserRange> {
            None
        }
    }
    impl carrick_el1::memory::AnonymousPermissionEditor for UnbackedMmapMemory<'_> {
        fn protect_and_invalidate(
            &mut self,
            _root: carrick_guest_arch::AddressSpaceRegister,
            edit: carrick_mmu_core::aarch64::GuestPermissionEdit,
        ) -> Result<(), carrick_mmu_core::aarch64::GuestPermissionEditError> {
            unsafe {
                carrick_mmu_core::aarch64::protect_existing_el1_private_pages(
                    self.tables.words.as_ptr().cast_mut(),
                    self.tables.base,
                    self.tables.words.len() * 8,
                    None,
                    edit,
                )
            }
            .map(|_| ())
        }
    }
    impl carrick_el1::memory::AnonymousRetirementEditor for UnbackedMmapMemory<'_> {
        fn retire_and_invalidate(
            &mut self,
            _: ReservationMm,
            _: carrick_guest_arch::AddressSpaceRegister,
            _: UserVa,
            _: carrick_guest_arch::GuestLen,
        ) -> Result<(), carrick_mmu_core::aarch64::GuestRetirementError> {
            Ok(())
        }
    }

    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let initial = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let runtime = std::sync::Arc::new(
        NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
            source,
            &fixture.task,
            fixture.page,
            fixture.control,
            fixture.address,
            fixture.address,
            initial,
        )
        .unwrap(),
    );
    registry()
        .register_root(runtime.clone(), source, &fixture.task, fixture.address)
        .unwrap();
    let owner_record = runtime
        .task_binding(TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        })
        .unwrap()
        .record
        .id;
    let member = fixture.zone.record_ref(owner_record);
    fixture.control.bind_zone_record(member);
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                owner_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        owner_record
    );
    run_as_leader(fixture);

    let root_gpa = fixture.address.root.address().raw();
    let stack_va = crate::mm_portal::test_support::VA;
    let stack_len = 4 * 4096_u64;
    let one = NonZeroU64::MIN;
    for word in &fixture.tables.words[1536..1536 + 4] {
        word.store(0, Ordering::Relaxed);
    }
    assert!(matches!(
        execute_descriptor_op(
            &fixture.tables.live(&fixture.maintenance),
            carrick_mmu_core::aarch64::SubstrateGpa(root_gpa),
            DescriptorOp::Prepare {
                publication: GuestLeafPublication {
                    va: stack_va,
                    ipa: crate::mm_portal::test_support::IPA,
                    len: stack_len,
                    writable: true,
                    executable: false,
                },
                resident: PageSpan::new(stack_va, stack_len),
                backing: BackingIdentity {
                    frame_id: one,
                    mapping_id: one,
                    owner_generation: one,
                    inventory_revision: one,
                },
            },
            &TableGrants::NONE,
            &mut InlineJournal::new(),
        ),
        DescriptorOutcome::Applied(_)
    ));
    let portal = Box::leak(Box::new(crate::aarch64_process::Portal::for_zone(
        NonZeroU64::MIN,
        fixture.region.table(),
        fixture.zone,
    )));
    let mm_key = ReservationMm::new(fixture.address.mm.raw().get()).unwrap();
    {
        let mut root = portal.root(mm_key, u32::from(fixture.slot.raw())).unwrap();
        let range = ReservationRange::new(stack_va, stack_va + stack_len).unwrap();
        let _ = root.retire_opaque(range);
        root.insert_opaque(
            range,
            ReservationProtection::READ_WRITE,
            ReservationNodeFlags::PRIVATE,
        )
        .unwrap();
    }

    let altstack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut service = fixture.process_service();
    let ttbr0 = fixture_ttbr0(fixture);
    let task: &'static CurrentTask = &fixture.task;
    let sp_top = UserVa::new(stack_va + stack_len);
    let usr1 = Signal::from_number(10).unwrap();
    fixture
        .control
        .write_altstack(carrick_personality_linux::abi::thread::AltStack {
            sp: altstack.arg(),
            size: altstack.len() as u64,
            flags: 0,
        });

    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
        with_admitted_process(
            source,
            task,
            Aarch64EntryContext::saved(&words),
            ttbr0,
            fixture.page,
            fixture.control,
            &mut service,
            |entry| {
                entry
                    .rt_sigaction(
                        Signal::SEGV,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x72_0000)),
                            flags: carrick_signal_core::policy::ActionFlags {
                                siginfo: true,
                                on_stack: true,
                                ..Default::default()
                            },
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x73_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x70_0000)),
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x71_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }

    let sibling_slot = SlotId::new(1);
    fixture
        .zone
        .drive(sibling_slot, 2, &carrick_sched_core::OwedPasses::new());
    fixture.zone.publish_slot(
        sibling_slot,
        1,
        Some(1),
        1,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.zone.enter_guest(sibling_slot);
    fixture
        .zone
        .install_space(sibling_slot, mm_key.raw())
        .unwrap();
    let (peer_control, peer) = imported_thread_on_slot(fixture, sibling_slot, |id| {
        id.affinity = 1 << sibling_slot.raw();
    });
    assert_eq!(
        fixture
            .zone
            .switch_in(sibling_slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        peer.id
    );
    let sibling_source = BornInZoneSource {
        zone: fixture.zone,
        slot: sibling_slot,
    };
    let sibling_task: &'static CurrentTask = Box::leak(Box::new(CurrentTask::new()));
    sibling_task.set(
        El1TaskId::from_linux_tid(42),
        carrick_el1_abi::SnapshotGeneration::from_raw(12),
        fixture.leader.file_table,
    );
    sibling_task.mm.key.store(mm_key.raw(), Ordering::Release);
    sibling_task
        .mm
        .thread_generation
        .store(102, Ordering::Release);
    sibling_task.publish_visible_pid(41);
    sibling_task.publish_root_generation(fixture.address.generation);
    sibling_task.publish_lifecycle(
        fixture.page as *const _ as u64,
        peer_control as *const _ as u64,
    );
    let peer_stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let peer_sp_top = peer_stack.va_at(peer_stack.len());
    // SAFETY: switch_in_full gave sibling_slot exclusive custody of peer.id.
    unsafe {
        let context = fixture.zone.record(peer.id).ctx_mut();
        context.native.pc = 0x50_0004;
        context.native.sp_el0 = peer_sp_top.raw();
    }
    registry()
        .register_thread(
            sibling_source,
            sibling_task,
            fixture.address,
            fixture.page,
            peer_control,
        )
        .unwrap();

    let done = core::sync::atomic::AtomicBool::new(false);
    let mmap_cycles = AtomicUsize::new(0);
    let parked_waits = AtomicUsize::new(0);
    let releases = ReleaseSignal::new();

    std::thread::scope(|scope| {
        let done_ref = &done;
        struct StopMapper<'a>(&'a core::sync::atomic::AtomicBool);
        impl Drop for StopMapper<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _stop_mapper = StopMapper(done_ref);
        let mmap_cycles_ref = &mmap_cycles;
        let releases_ref = &releases;
        let leader_slot = fixture.slot;
        let mapper_tables = &fixture.tables;
        let mapper_zone = fixture.zone;
        let mapper_reservations = fixture.region.table();
        let mapper_page = fixture.page;
        let mapper = scope.spawn(move || {
            let counters = Box::new(carrick_el1_abi::Counters::new());
            let mut sibling_service = Aarch64NativeProcessService::with_crossing(
                sibling_task,
                sibling_slot,
                mapper_zone,
                mapper_reservations,
                NonZeroU64::MIN,
                TestStockCrossing::new(&[]),
            );
            let mut peer_saved = Box::new(Aarch64ParkedContext::ZERO);
            let mut memory = UnbackedMmapMemory {
                tables: mapper_tables,
            };
            while !done_ref.load(Ordering::Acquire) {
                let access = crate::sched::object_wait::space_access(mapper_zone, sibling_slot);
                let mut map_frame = carrick_el1_abi::TrapFrame {
                    esr: 0x5600_0000,
                    elr: 0x50_0004,
                    slot: u64::from(sibling_slot.raw()),
                    ..Default::default()
                };
                map_frame.x[8] = 222;
                map_frame.x[..6].copy_from_slice(&[0, 4096, 3, 0x22, u64::MAX, 0]);
                let mapped = carrick_el1::memory::serve_delegated_anonymous(
                    &mut map_frame,
                    &counters,
                    sibling_task,
                    access,
                    mapper_reservations,
                    &mut memory,
                    None,
                );
                if mapped == carrick_el1::memory::DelegatedAnonymous::Served {
                    let mapped_va = map_frame.x[0];
                    assert!(
                        (mapped_va as i64) > 0,
                        "concurrent mmap returned error {mapped_va:#x}"
                    );
                    *peer_saved = Aarch64ParkedContext::ZERO;
                    crate::sched::ThreadCpu::save(
                        &mut crate::sched::FakeCpu::default(),
                        &map_frame,
                        &mut peer_saved,
                    );
                    peer_saved.native.sp_el0 = peer_sp_top.raw();
                    assert_eq!(
                        crate::dispatch::arm_signal_user_return_entry(
                            sibling_source,
                            sibling_task,
                            Aarch64EntryContext::saved(&peer_saved),
                            ttbr0,
                            mapper_page,
                            peer_control,
                            (map_frame.esr, map_frame.x[0]),
                            true,
                            &mut sibling_service,
                            |process| {
                                crate::arm_signal::deliver_on_user_return_at(
                                    sibling_task,
                                    peer_control,
                                    process,
                                    &mut map_frame,
                                    |_, _| peer_sp_top,
                                )
                            },
                        )
                        .unwrap(),
                        carrick_el1_abi::Action::Served
                    );
                    assert_eq!(map_frame.elr, 0x50_0004);
                    releases_ref.publish();
                    loop {
                        let access =
                            crate::sched::object_wait::space_access(mapper_zone, sibling_slot);
                        let mut unmap_frame = carrick_el1_abi::TrapFrame {
                            esr: 0x5600_0000,
                            elr: 0x50_0004,
                            slot: u64::from(sibling_slot.raw()),
                            ..Default::default()
                        };
                        unmap_frame.x[8] = 215;
                        unmap_frame.x[0] = mapped_va;
                        unmap_frame.x[1] = 4096;
                        match carrick_el1::memory::serve_delegated_anonymous(
                            &mut unmap_frame,
                            &counters,
                            sibling_task,
                            access,
                            mapper_reservations,
                            &mut memory,
                            None,
                        ) {
                            carrick_el1::memory::DelegatedAnonymous::Served => {
                                assert_eq!(unmap_frame.x[0], 0);
                                *peer_saved = Aarch64ParkedContext::ZERO;
                                crate::sched::ThreadCpu::save(
                                    &mut crate::sched::FakeCpu::default(),
                                    &unmap_frame,
                                    &mut peer_saved,
                                );
                                peer_saved.native.sp_el0 = peer_sp_top.raw();
                                assert_eq!(
                                    crate::dispatch::arm_signal_user_return_entry(
                                        sibling_source,
                                        sibling_task,
                                        Aarch64EntryContext::saved(&peer_saved),
                                        ttbr0,
                                        mapper_page,
                                        peer_control,
                                        (unmap_frame.esr, unmap_frame.x[0]),
                                        true,
                                        &mut sibling_service,
                                        |process| {
                                            crate::arm_signal::deliver_on_user_return_at(
                                                sibling_task,
                                                peer_control,
                                                process,
                                                &mut unmap_frame,
                                                |_, _| peer_sp_top,
                                            )
                                        },
                                    )
                                    .unwrap(),
                                    carrick_el1_abi::Action::Served
                                );
                                assert_eq!(unmap_frame.elr, 0x50_0004);
                                break;
                            }
                            carrick_el1::memory::DelegatedAnonymous::Contended(cause) => {
                                // Refused with nothing held: block until the
                                // other thread completes an operation.
                                // A refused attempt may itself drop guards and wake the peer.
                                releases_ref.publish();
                                let seen = releases_ref.seen();
                                releases_ref.wait_until(
                                    &format!("munmap of {mapped_va:#x} refused on {cause:?}"),
                                    |now| now > seen || done_ref.load(Ordering::Acquire),
                                );
                            }
                            other => {
                                panic!("unexpected munmap outcome {other:?} for {mapped_va:#x}");
                            }
                        }
                    }
                    mmap_cycles_ref.fetch_add(1, Ordering::Release);
                    releases_ref.publish();
                } else if let carrick_el1::memory::DelegatedAnonymous::Contended(cause) = mapped {
                    // A refused attempt may itself drop guards and wake the peer.
                    releases_ref.publish();
                    let seen = releases_ref.seen();
                    releases_ref.wait_until(&format!("mmap refused on {cause:?}"), |now| {
                        now > seen || done_ref.load(Ordering::Acquire)
                    });
                } else {
                    panic!("unexpected mmap outcome {mapped:?}");
                }
            }
        });

        releases.wait_until("mapper never started", |_| {
            mmap_cycles.load(Ordering::Acquire) > 0
        });

        let venue = core::cell::RefCell::new(StackWriteVenue {
            prepared: NoopPreparedResolver,
            cow: NoopCowResolver,
            residency: crate::mm_portal::test_support::residency(),
            stack_ipa_base: crate::mm_portal::test_support::IPA,
            bytes: vec![0; stack_len as usize],
        });
        let live_words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
        crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_, address, _, bytes, _| {
                let bytes = bytes?;
                if address.raw() < stack_va || address.raw() >= stack_va + stack_len {
                    return None;
                }
                let handle = portal
                    .admitted_handle(mm_key, u32::from(leader_slot.raw()))
                    .map_err(|err| {
                        NativeProcessError::from_user_write(
                            carrick_core::mm::transaction::UserWriteError::Owner(err),
                        )
                    });
                let handle = match handle {
                    Ok(handle) => handle,
                    Err(err) => return Some(Err(err)),
                };
                Some(
                    portal
                        .write_user_bytes(
                            UserWriteRequest {
                                handle,
                                address,
                                bytes,
                                slot: leader_slot,
                            },
                            live_words,
                            &mut *venue.borrow_mut(),
                        )
                        .map_err(NativeProcessError::from_user_write),
                )
            }));
        });
        struct ClearHook;
        impl Drop for ClearHook {
            fn drop(&mut self) {
                crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let _clear = ClearHook;

        let counters = Box::new(carrick_el1_abi::Counters::new());
        let mut saved = Box::new(Aarch64ParkedContext::ZERO);
        let words = Box::new(Aarch64ParkedContext::from_parts(
            ThreadCtx::ZERO,
            fixture.address,
        ));
        for index in 0..1_000 {
            {
                with_admitted_process(
                    source,
                    task,
                    Aarch64EntryContext::saved(&words),
                    ttbr0,
                    fixture.page,
                    fixture.control,
                    &mut service,
                    |entry| {
                        entry
                            .tgkill(
                                SignalThreadSelector::from_abi(41),
                                SignalThreadSelector::from_abi(41),
                                SignalRequest::from_abi(10).unwrap(),
                                SignalInfo::Generated(None),
                            )
                            .unwrap();
                    },
                )
                .unwrap();
            }

            let mut frame = carrick_el1_abi::TrapFrame {
                esr: 0x5600_0000,
                elr: 0x40_0004,
                slot: u64::from(fixture.slot.raw()),
                ..Default::default()
            };
            loop {
                *saved = Aarch64ParkedContext::ZERO;
                crate::sched::ThreadCpu::save(
                    &mut crate::sched::FakeCpu::default(),
                    &frame,
                    &mut saved,
                );
                saved.native.sp_el0 = sp_top.raw();
                let action = crate::dispatch::arm_signal_user_return_entry(
                    source,
                    task,
                    Aarch64EntryContext::saved(&saved),
                    ttbr0,
                    fixture.page,
                    fixture.control,
                    (frame.esr, frame.x[0]),
                    true,
                    &mut service,
                    |process| {
                        crate::arm_signal::deliver_on_user_return_at(
                            task,
                            fixture.control,
                            process,
                            &mut frame,
                            |_, _| sp_top,
                        )
                    },
                )
                .unwrap();
                releases.publish();
                match action {
                    carrick_el1_abi::Action::Served => break,
                    carrick_el1_abi::Action::Idle => {
                        let _ = crate::sched::leave_space(
                            fixture.zone,
                            fixture.slot,
                            &mut crate::sched::FakeCpu::default(),
                        );
                        parked_waits.fetch_add(1, Ordering::Relaxed);
                        if let Ok(Some(notice)) = fixture.task.service_notice.take() {
                            let queue = fixture
                                .zone
                                .object_wait(
                                    carrick_sched_core::object_wait::ObjectWaitKey::native_service(
                                        member,
                                    )
                                    .unwrap(),
                                    &carrick_sched_core::ShortLockSpin,
                                    &|owned| {
                                        crate::sched::object_wait::deliver_host_completion(
                                            owned.zone(),
                                            owned,
                                        )
                                    },
                                )
                                .unwrap();
                            let ticket = unsafe {
                                carrick_core_abi::service::ServiceCell::claim_notice(
                                    &fixture.control.service,
                                    notice,
                                    NonZeroU64::MIN,
                                    fixture.zone.record(owner_record).identity(),
                                )
                            }
                            .unwrap();
                            assert!(ticket.complete(true).is_ok());
                            queue
                                .notify_object(fixture.slot, &mut WakeEffects::default())
                                .unwrap();
                            drop(queue);
                        }
                        releases.wait_until(
                            &format!("signal {index} parked on contention was never woken"),
                            |_| {
                                matches!(
                                    fixture.zone.record(owner_record).claim(),
                                    carrick_sched_core::Claim::Queued { .. }
                                )
                            },
                        );
                        let mut cpu = ResumeCpu {
                            inner: crate::sched::FakeCpu {
                                ttbr: (ttbr0, ttbr0),
                                ..Default::default()
                            },
                            runtime: &runtime,
                            registry: registry(),
                            source,
                            task,
                            service: &mut service,
                        };
                        assert_eq!(
                            (Sched {
                                handoff: None,
                                zone: fixture.zone,
                                slot: fixture.slot,
                                task,
                                cpu: &mut cpu,
                                user: &crate::sched::HardwareUserWord,
                                counters: &counters,
                            })
                            .run_next(&mut frame, 0),
                            Served::Returned { switched: true }
                        );
                    }
                    other => panic!("unexpected signal checkpoint action {other:?}"),
                }
            }
            assert_eq!(
                frame.elr, 0x70_0000,
                "signal {index}/1000 forced SIGSEGV (elr={:#x}, x0={}) under concurrent mmap/munmap",
                frame.elr, frame.x[0]
            );
            assert_eq!(frame.x[0], 10);
            assert_ne!(fixture.control.blocked().0 & usr1.bit(), 0);
            fixture
                .control
                .init_blocked(carrick_el1_abi::BlockedMask(0));
        }

        done.store(true, Ordering::Release);
        releases.publish();
        mapper.join().unwrap();
    });
    assert!(mmap_cycles.load(Ordering::Acquire) > 0);
}

/// #2872: an `SA_RESTART` handler reruns an interrupted call from where its
/// saved context says the PC sits. A context parked at its `SVC` (an object
/// park, or a saved retry) keeps the PC; one after it rewinds exactly once.
/// Driven through the production saved-context checkpoint,
/// `checkpoint_saved_user_return`, with the production `ArmSignalMachine`.
/// Red before the fix: the `AtSyscall` context was rewound a second time,
/// to the instruction before its `SVC`.
#[test]
fn arm_sa_restart_keeps_an_at_syscall_pc_on_its_svc() {
    arm_sa_restart_reruns_interrupted_svc_once(carrick_sched_core::SavedSyscallPc::AtSyscall);
}

#[test]
fn arm_sa_restart_rewinds_an_after_syscall_pc_once() {
    arm_sa_restart_reruns_interrupted_svc_once(carrick_sched_core::SavedSyscallPc::AfterSyscall);
}

/// Deliver a caught SIGUSR1 (`SA_RESTART`) through the production
/// saved-context checkpoint to a context saved at `position`, whose call
/// was interrupted (and retained for the rerun) when `interrupted`. Returns
/// the resumed context and the handler frame's saved PC and x0.
fn arm_checkpoint_delivers_usr1(
    position: carrick_sched_core::SavedSyscallPc,
    interrupted: bool,
) -> (Aarch64ParkedContext, u64, u64) {
    const SVC: u64 = 0x40_0000;
    const ARG0: u64 = 0x99;
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let initial = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let runtime = std::sync::Arc::new(
        NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
            source,
            &fixture.task,
            fixture.page,
            fixture.control,
            fixture.address,
            fixture.address,
            initial,
        )
        .unwrap(),
    );
    registry()
        .register_root(runtime.clone(), source, &fixture.task, fixture.address)
        .unwrap();
    let owner_record = runtime
        .task_binding(TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        })
        .unwrap()
        .record
        .id;
    fixture
        .control
        .bind_zone_record(fixture.zone.record_ref(owner_record));
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                owner_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        owner_record
    );
    run_as_leader(fixture);

    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let sp_top = stack.va_at(stack.len());
    let mut service = fixture.process_service();
    let ttbr0 = fixture_ttbr0(fixture);
    let task: &'static CurrentTask = &fixture.task;
    let usr1 = Signal::from_number(10).unwrap();
    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
        with_admitted_process(
            source,
            task,
            Aarch64EntryContext::saved(&words),
            ttbr0,
            fixture.page,
            fixture.control,
            &mut service,
            |entry| {
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x70_0000)),
                            flags: carrick_signal_core::policy::ActionFlags {
                                restart: true,
                                ..Default::default()
                            },
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x71_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(10).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }

    let saved_pc = match position {
        carrick_sched_core::SavedSyscallPc::AtSyscall => SVC,
        carrick_sched_core::SavedSyscallPc::AfterSyscall => SVC + 4,
    };
    let mut native = ThreadCtx::ZERO;
    native.x[0] = ARG0;
    native.x[8] = 61; // wait4: restartable under SA_RESTART
    native.sp_el0 = sp_top.raw();
    let resumed = with_admitted_process(
        source,
        task,
        Aarch64EntryContext::saved(&after_svc(native)),
        ttbr0,
        fixture.page,
        fixture.control,
        &mut service,
        |entry| {
            // The interrupted call's own entry context, parked at `position`,
            // is retained for the signal owner; the call then answers EINTR.
            entry
                .resume_context_mut()
                .replace_saved_pc(saved_pc, position);
            if interrupted {
                entry.retain_interrupted_syscall().unwrap();
                entry
                    .resume_context_mut()
                    .set_syscall_return(carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64);
            }
            let checkpoint = crate::arm_signal::checkpoint_saved_user_return(task, entry);
            assert!(
                matches!(checkpoint, Ok(None)),
                "the handler is installed inline"
            );
            *entry.resume_context()
        },
    )
    .unwrap();

    let written_sp = sp_top.raw()
        - (core::mem::size_of::<carrick_personality_linux::signal::arm::SignalFrame>() as u64);
    let written_sp = written_sp & !15;
    let offset = (written_sp - stack.arg()) as usize;
    let sigframe: carrick_personality_linux::signal::arm::SignalFrame =
        zerocopy::FromBytes::read_from_bytes(
            &stack.as_bytes()[offset
                ..offset
                    + core::mem::size_of::<carrick_personality_linux::signal::arm::SignalFrame>()],
        )
        .unwrap();
    let restart_pc = { sigframe.rt.ucontext.uc_mcontext.pc };
    let restart_x0 = { sigframe.rt.ucontext.uc_mcontext.regs[0] };
    (resumed, restart_pc, restart_x0)
}

fn arm_sa_restart_reruns_interrupted_svc_once(position: carrick_sched_core::SavedSyscallPc) {
    const SVC: u64 = 0x40_0000;
    const ARG0: u64 = 0x99;
    let (resumed, restart_pc, restart_x0) = arm_checkpoint_delivers_usr1(position, true);
    assert_eq!(resumed.native.pc, 0x70_0000, "the SA_RESTART handler runs");
    assert_eq!(
        restart_pc, SVC,
        "sigreturn reruns the interrupted SVC itself, exactly once ({position:?})"
    );
    assert_eq!(restart_x0, ARG0, "the rerun SVC keeps its original arg0");
    assert_eq!(
        resumed.saved_syscall_pc(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall),
        "a restarted context is at its SVC: nothing may rewind it again"
    );
}

/// #2900 on ARM: a handler entry is where the thread resumes. Once the
/// production saved-context checkpoint installs a handler for a context
/// saved after its `SVC`, the resumed context names the handler as its
/// resume point, so a later rerun never rewinds it into the instruction in
/// front of the handler. Red before the fix: the handler entry kept the
/// saved context's "after `SVC`" label.
#[test]
fn arm_handler_entry_is_a_resume_point() {
    const SVC: u64 = 0x40_0000;
    let (resumed, restart_pc, _) =
        arm_checkpoint_delivers_usr1(carrick_sched_core::SavedSyscallPc::AfterSyscall, false);
    assert_eq!(resumed.native.pc, 0x70_0000, "the handler runs");
    assert_eq!(restart_pc, SVC + 4, "an uninterrupted call is not rerun");
    assert_eq!(
        resumed.saved_syscall_pc(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall)
    );
}

struct LivePositionFixture {
    fixture: &'static Fixture,
    runtime: std::sync::Arc<NativeProcessRuntime<'static, Mm, Aarch64ParkedContext>>,
    source: BornInZoneSource<'static, Aarch64ParkedContext>,
    owner_record: carrick_el1_abi::RecordId,
    member: carrick_sched_core::RecordRef,
    service: Aarch64NativeProcessService<'static, &'static TestStockCrossing>,
    ttbr0: u64,
}

fn new_live_position_fixture() -> LivePositionFixture {
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    let initial = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    let runtime = std::sync::Arc::new(
        NativeProcessRuntime::admit_fresh_root::<Aarch64Mmu>(
            source,
            &fixture.task,
            fixture.page,
            fixture.control,
            fixture.address,
            fixture.address,
            initial,
        )
        .unwrap(),
    );
    registry()
        .register_root(runtime.clone(), source, &fixture.task, fixture.address)
        .unwrap();
    let owner_record = runtime
        .task_binding(TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(41).unwrap(),
            serial: TaskSerial::from_raw_u64(11).unwrap(),
        })
        .unwrap()
        .record
        .id;
    let member = fixture.zone.record_ref(owner_record);
    fixture.control.bind_zone_record(member);
    assert!(
        fixture
            .zone
            .requeue_preempted(
                fixture.slot,
                owner_record,
                &carrick_sched_core::OwedPasses::new()
            )
            .is_queued()
    );
    assert_eq!(
        fixture
            .zone
            .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new())
            .unwrap(),
        owner_record
    );
    run_as_leader(fixture);
    let crossing = Box::leak(Box::new(TestStockCrossing::new(&[
        0x20000, 0x21000, 0x22000, 0x23000, 0x24000, 0x25000, 0x26000, 0x27000,
    ])));
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &*crossing,
    )
    .with_words(&*words);
    let ttbr0 = fixture_ttbr0(fixture);
    LivePositionFixture {
        fixture,
        runtime,
        source,
        owner_record,
        member,
        service,
        ttbr0,
    }
}

fn wake_and_resume_deferred_signal_copy(
    env: &mut LivePositionFixture,
    cpu: &mut crate::sched::FakeCpu,
    frame: &mut carrick_el1_abi::TrapFrame,
) {
    let notice = env
        .fixture
        .task
        .service_notice
        .take()
        .expect("service_notice cell")
        .expect("CarrierWork service notice published");
    let queue = env
        .fixture
        .zone
        .object_wait(
            carrick_sched_core::object_wait::ObjectWaitKey::native_service(env.member).unwrap(),
            &carrick_sched_core::ShortLockSpin,
            &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
        )
        .unwrap();
    let ticket = unsafe {
        carrick_core_abi::service::ServiceCell::claim_notice(
            &env.fixture.control.service,
            notice,
            NonZeroU64::MIN,
            env.fixture.zone.record(env.owner_record).identity(),
        )
    }
    .unwrap();
    assert!(ticket.complete(true).is_ok());
    queue
        .notify_object(env.fixture.slot, &mut WakeEffects::default())
        .unwrap();
    drop(queue);
    let counters = carrick_el1_abi::Counters::new();
    let mut resume_cpu = ResumeCpu {
        inner: core::mem::take(cpu),
        runtime: &env.runtime,
        registry: registry(),
        source: env.source,
        task: &env.fixture.task,
        service: &mut env.service,
    };
    assert_eq!(
        (Sched {
            handoff: None,
            zone: env.fixture.zone,
            slot: env.fixture.slot,
            task: &env.fixture.task,
            cpu: &mut resume_cpu,
            user: &crate::sched::HardwareUserWord,
            counters: &counters,
        })
        .run_next(frame, 0),
        Served::Returned { switched: true }
    );
    *cpu = resume_cpu.inner;
}

fn read_delivered_sigframe(
    stack: &carrick_test_support::GuestUserBuffer,
    sp_top: UserVa,
) -> carrick_personality_linux::signal::arm::SignalFrame {
    let written_sp = (sp_top.raw()
        - core::mem::size_of::<carrick_personality_linux::signal::arm::SignalFrame>() as u64)
        & !15;
    let offset = (written_sp - stack.arg()) as usize;
    zerocopy::FromBytes::read_from_bytes(
        &stack.as_bytes()[offset
            ..offset + core::mem::size_of::<carrick_personality_linux::signal::arm::SignalFrame>()],
    )
    .unwrap()
}

/// #2900 on ARM (live P0): an in-place dispatch rewind (`wait_guest_copy` ->
/// `LifecycleOutcome::Redispatch` -> `restart_syscall`) moves the live frame's
/// ELR back onto the `SVC` instruction before the EL0 return checkpoint. When
/// signal-frame copyout then defers (`Busy` once), the parked context must be
/// labelled `AtSyscall` so neither `ProcessContext::restart_syscall`,
/// `host_resume`, nor scheduler/signal resume rewinds ELR a second time.
#[test]
fn arm_live_in_place_rewind_parked_and_resumed_rewinds_once() {
    const SVC: u64 = 0x40_0000;
    let mut env = new_live_position_fixture();
    let usr1 = Signal::from_number(10).unwrap();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let sp_top = stack.va_at(stack.len());
    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, env.fixture.address);
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&words),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x70_0000)),
                            flags: carrick_signal_core::policy::ActionFlags {
                                restart: true,
                                ..Default::default()
                            },
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x71_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(10).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }

    let refusals_left = std::rc::Rc::new(core::cell::Cell::new(1usize));
    crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| {
        let refusals_left = refusals_left.clone();
        *hook.borrow_mut() = Some(Box::new(move |_, _, _, bytes, _| {
            if bytes.is_some() && refusals_left.get() > 0 {
                refusals_left.set(refusals_left.get() - 1);
                return Some(Err(NativeProcessError::Busy));
            }
            None
        }));
    });
    struct ClearHook;
    impl Drop for ClearHook {
        fn drop(&mut self) {
            crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| *hook.borrow_mut() = None);
            crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(false, Ordering::Relaxed));
        }
    }
    let _clear = ClearHook;

    let mask = carrick_test_support::GuestUserBuffer::from_value(u64::MAX);
    let old_mask = carrick_test_support::GuestUserBuffer::from_value(0xdead_beef_u64);
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    cpu.regs.sp_el0 = sp_top.raw();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x5600_0000,
        elr: SVC + 4,
        slot: u64::from(env.fixture.slot.raw()),
        ..Default::default()
    };
    frame.x[..4].copy_from_slice(&[0, mask.arg(), old_mask.arg(), 8]);
    frame.x[8] = 135; // SYS_rt_sigprocmask

    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(true, Ordering::Relaxed));
    let route = {
        let completed = crate::dispatch::dispatch_arm_syscall_with_native_process(
            &mut frame,
            &counters,
            core::slice::from_ref(&env.fixture.task),
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: env.fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(env.fixture),
            env.fixture.page,
            env.fixture.control,
            Aarch64EntryContext::saved(&saved),
            env.ttbr0,
            &mut env.service,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_result(
            &mut frame,
            &counters,
            core::slice::from_ref(&env.fixture.task),
            crate::dispatch::Zone {
                tables: env.fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
    .unwrap();
    crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(false, Ordering::Relaxed));
    let action = crate::dispatch::resolve_arm_process_route(
        route,
        &mut frame,
        &counters,
        core::slice::from_ref(&env.fixture.task),
        || false,
    );
    assert_eq!(action, carrick_el1_abi::Action::Served);
    assert_eq!(
        frame.elr, SVC,
        "in-place input preparation must rewind ELR onto the SVC once"
    );

    let checkpoint_action = crate::dispatch::final_user_return(&mut frame, action, |frame| {
        crate::dispatch::arm_signal_user_return_with_cpu(
            frame,
            &env.fixture.task,
            env.fixture.page,
            env.fixture.control,
            env.fixture.zone,
            &mut cpu,
            env.ttbr0,
            true,
            &mut env.service,
        )
    });
    assert_eq!(
        checkpoint_action,
        carrick_el1_abi::Action::Idle,
        "Busy once on signal frame copy must park the rewound frame"
    );
    assert!(env.fixture.zone.slot(env.fixture.slot).current().is_none());

    // SAFETY: the parked record is not OnCpu on any slot while we inspect it.
    let parked = unsafe { *env.fixture.zone.record(env.owner_record).ctx_mut() };
    assert_eq!(parked.native.pc, SVC);
    assert_eq!(
        parked.saved_syscall_pc(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall),
        "a frame already rewound in place must park as AtSyscall, never AfterSyscall"
    );
    let mut retried = parked;
    carrick_guest_arch::ProcessContext::restart_syscall(&mut retried);
    assert_eq!(
        retried.native.pc, SVC,
        "restarting the parked context must not rewind a second time to SVC - 4"
    );
    assert_eq!(
        parked
            .host_resume(
                carrick_sched_core::object_wait::ResumeDisposition::OwnerContinuation(
                    carrick_sched_core::object_wait::OwnerEntry::Syscall,
                )
            )
            .unwrap()
            .pc,
        SVC,
        "host syscall continuation resume must not rewind a second time to SVC - 4"
    );

    wake_and_resume_deferred_signal_copy(&mut env, &mut cpu, &mut frame);
    assert_eq!(frame.elr, SVC);
    let resumed_action = crate::dispatch::arm_signal_user_return_with_cpu(
        &mut frame,
        &env.fixture.task,
        env.fixture.page,
        env.fixture.control,
        env.fixture.zone,
        &mut cpu,
        env.ttbr0,
        true,
        &mut env.service,
    );
    assert_eq!(resumed_action, carrick_el1_abi::Action::Served);
    assert_eq!(frame.elr, 0x70_0000);
    let sigframe = read_delivered_sigframe(&stack, sp_top);
    let delivered_pc = { sigframe.rt.ucontext.uc_mcontext.pc };
    assert_eq!(
        delivered_pc, SVC,
        "sigreturn from the handler must resume at the SVC once, never SVC - 4"
    );
    // SAFETY: single-lane test owns the switched-in record.
    let after_handler = unsafe { *env.fixture.zone.record(env.owner_record).ctx_mut() };
    assert_eq!(
        after_handler.saved_syscall_pc(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall)
    );
}

/// #2900 on ARM (live P0 `ArmSignalMachine::restart`): if a live frame has
/// already been rewound to `AtSyscall` while a retained interrupted context
/// still records `AfterSyscall`, `SA_RESTART` across a deferred signal-frame
/// copy must not combine the retained `AfterSyscall` label with the already-
/// rewound `ELR` and subtract 4 a second time.
#[test]
fn arm_live_rewound_frame_sa_restart_parked_and_resumed_rewinds_once() {
    const SVC: u64 = 0x40_0000;
    const ARG0: u64 = 0x99;
    // x1..x5: marker arguments that must survive the park and the rerun
    // untouched, and never hold the call's own return PC (#2900).
    const ARGS: [u64; 5] = [0x1111, 0x2222, 0x3333, 0x4444, 0x5555];
    let mut env = new_live_position_fixture();
    let usr1 = Signal::from_number(10).unwrap();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let sp_top = stack.va_at(stack.len());
    {
        let mut native = ThreadCtx::ZERO;
        native.x[0] = ARG0;
        native.x[1..6].copy_from_slice(&ARGS);
        native.x[8] = 260; // SYS_wait4
        native.pc = SVC + 4;
        native.sp_el0 = sp_top.raw();
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&after_svc(native)),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x70_0000)),
                            flags: carrick_signal_core::policy::ActionFlags {
                                restart: true,
                                ..Default::default()
                            },
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x71_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(10).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
                entry
                    .resume_context_mut()
                    .replace_saved_pc(SVC + 4, carrick_sched_core::SavedSyscallPc::AfterSyscall);
                entry.retain_interrupted_syscall().unwrap();
            },
        )
        .unwrap();
    }

    let refusals_left = std::rc::Rc::new(core::cell::Cell::new(1usize));
    crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| {
        let refusals_left = refusals_left.clone();
        *hook.borrow_mut() = Some(Box::new(move |_, _, _, bytes, _| {
            if bytes.is_some() && refusals_left.get() > 0 {
                refusals_left.set(refusals_left.get() - 1);
                return Some(Err(NativeProcessError::Busy));
            }
            None
        }));
    });
    struct ClearHook;
    impl Drop for ClearHook {
        fn drop(&mut self) {
            crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| *hook.borrow_mut() = None);
        }
    }
    let _clear = ClearHook;

    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    cpu.regs.sp_el0 = sp_top.raw();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x5600_0000,
        elr: SVC + 4,
        slot: u64::from(env.fixture.slot.raw()),
        ..Default::default()
    };
    frame.x[8] = 260;
    frame.x[1..6].copy_from_slice(&ARGS);
    // Dispatch rewinds the live frame onto the SVC before the return checkpoint;
    // the interrupted call answers EINTR for SA_RESTART inspection.
    crate::dispatch::GuestDispatchFrame::restart_syscall(&mut frame);
    frame.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
    assert_eq!(frame.elr, SVC);

    let first =
        crate::dispatch::final_user_return(&mut frame, carrick_el1_abi::Action::Served, |frame| {
            crate::dispatch::arm_signal_user_return_with_cpu(
                frame,
                &env.fixture.task,
                env.fixture.page,
                env.fixture.control,
                env.fixture.zone,
                &mut cpu,
                env.ttbr0,
                true,
                &mut env.service,
            )
        });
    assert_eq!(first, carrick_el1_abi::Action::Idle);
    // SAFETY: parked record is off-CPU.
    let parked = unsafe { *env.fixture.zone.record(env.owner_record).ctx_mut() };
    assert_eq!(
        parked.native.pc, SVC,
        "SA_RESTART on an already-rewound frame must not rewind to SVC - 4 before parking"
    );
    assert_eq!(
        parked.saved_syscall_pc(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall)
    );

    wake_and_resume_deferred_signal_copy(&mut env, &mut cpu, &mut frame);
    let second = crate::dispatch::arm_signal_user_return_with_cpu(
        &mut frame,
        &env.fixture.task,
        env.fixture.page,
        env.fixture.control,
        env.fixture.zone,
        &mut cpu,
        env.ttbr0,
        true,
        &mut env.service,
    );
    assert_eq!(second, carrick_el1_abi::Action::Served);
    assert_eq!(frame.elr, 0x70_0000);
    let sigframe = read_delivered_sigframe(&stack, sp_top);
    let saved_pc = { sigframe.rt.ucontext.uc_mcontext.pc };
    let saved_x0 = { sigframe.rt.ucontext.uc_mcontext.regs[0] };
    assert_eq!(saved_pc, SVC, "SA_RESTART must rewind saved PC once");
    assert_eq!(saved_x0, ARG0, "SA_RESTART must restore original arg0");
    let saved_args: [u64; 5] = core::array::from_fn(|i| {
        let regs = { sigframe.rt.ucontext.uc_mcontext.regs };
        regs[i + 1]
    });
    assert_eq!(
        saved_args, ARGS,
        "the rerun's x1..x5 survive the park and the deferred copy"
    );
}

/// #2900 on ARM (live P0 IRQ resume PC): a deferred signal-frame copy on an EL0
/// interrupt return (`esr == 0`) must park the interrupted instruction's PC as
/// `AtSyscall` so nothing treats it as `AfterSyscall`.
#[test]
fn arm_irq_deferred_signal_copy_keeps_resume_label() {
    const IRQ_PC: u64 = 0x40_1234;
    let mut env = new_live_position_fixture();
    let usr1 = Signal::from_number(10).unwrap();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let sp_top = stack.va_at(stack.len());
    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, env.fixture.address);
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&words),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x70_0000)),
                            flags: carrick_signal_core::policy::ActionFlags {
                                restart: true,
                                ..Default::default()
                            },
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x71_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(10).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }

    let refusals_left = std::rc::Rc::new(core::cell::Cell::new(1usize));
    crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| {
        let refusals_left = refusals_left.clone();
        *hook.borrow_mut() = Some(Box::new(move |_, _, _, bytes, _| {
            if bytes.is_some() && refusals_left.get() > 0 {
                refusals_left.set(refusals_left.get() - 1);
                return Some(Err(NativeProcessError::Busy));
            }
            None
        }));
    });
    struct ClearHook;
    impl Drop for ClearHook {
        fn drop(&mut self) {
            crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| *hook.borrow_mut() = None);
        }
    }
    let _clear = ClearHook;

    let counters = carrick_el1_abi::Counters::new();
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    cpu.regs.sp_el0 = sp_top.raw();
    // The EL0 IRQ hook stores the interrupted instruction as a resume point.
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0,
        elr: IRQ_PC,
        slot: u64::from(env.fixture.slot.raw()),
        syscall_position: carrick_guest_arch::SavedSyscallPcWord::new(
            carrick_sched_core::SavedSyscallPc::AtSyscall,
        ),
        ..Default::default()
    };
    let task_slice = core::slice::from_ref(&env.fixture.task);
    let irq_action = crate::dispatch::dispatch_irq_with_regions(
        &mut frame,
        &counters,
        task_slice,
        crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        },
    );
    assert_eq!(irq_action, carrick_el1_abi::Action::Served);
    let checkpoint_action = crate::dispatch::final_user_return(&mut frame, irq_action, |frame| {
        crate::dispatch::arm_signal_user_return_with_cpu(
            frame,
            &env.fixture.task,
            env.fixture.page,
            env.fixture.control,
            env.fixture.zone,
            &mut cpu,
            env.ttbr0,
            true,
            &mut env.service,
        )
    });
    assert_eq!(checkpoint_action, carrick_el1_abi::Action::Idle);

    // SAFETY: parked record is off-CPU.
    let parked = unsafe { *env.fixture.zone.record(env.owner_record).ctx_mut() };
    assert_eq!(parked.native.pc, IRQ_PC);
    assert_eq!(
        parked.saved_syscall_pc(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall),
        "an EL0 IRQ resume PC must park as AtSyscall, never AfterSyscall"
    );
    let mut retried = parked;
    carrick_guest_arch::ProcessContext::restart_syscall(&mut retried);
    assert_eq!(retried.native.pc, IRQ_PC);

    wake_and_resume_deferred_signal_copy(&mut env, &mut cpu, &mut frame);
    let resumed_action = crate::dispatch::arm_signal_user_return_with_cpu(
        &mut frame,
        &env.fixture.task,
        env.fixture.page,
        env.fixture.control,
        env.fixture.zone,
        &mut cpu,
        env.ttbr0,
        true,
        &mut env.service,
    );
    assert_eq!(resumed_action, carrick_el1_abi::Action::Served);
    assert_eq!(frame.elr, 0x70_0000);
    let sigframe = read_delivered_sigframe(&stack, sp_top);
    let saved_pc = { sigframe.rt.ucontext.uc_mcontext.pc };
    assert_eq!(saved_pc, IRQ_PC);
}

/// #2900 on ARM (live P0 sigreturn-restored ELR): `rt_sigreturn` restores an
/// interrupted resume PC into `frame.elr` while `frame.esr` still names `SVC`.
/// When unblocking a second pending signal (`SIGUSR2`) defers on signal-frame
/// copyout (`Busy` once), the parked context must keep `AtSyscall`.
#[test]
fn arm_sigreturn_deferred_signal_copy_keeps_resume_label() {
    const RESTORED_PC: u64 = 0x40_5678;
    let mut env = new_live_position_fixture();
    let usr1 = Signal::from_number(10).unwrap();
    let usr2 = Signal::from_number(12).unwrap();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let sp_top = stack.va_at(stack.len());
    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, env.fixture.address);
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&words),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x70_0000)),
                            mask: carrick_signal_core::SignalSet::EMPTY.with(usr2),
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x71_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .rt_sigaction(
                        usr2,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x74_0000)),
                            flags: carrick_signal_core::policy::ActionFlags {
                                restart: true,
                                ..Default::default()
                            },
                            restorer: Some(carrick_signal_core::policy::RestorerAddress(0x71_0000)),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(10).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }

    let task_slice = core::slice::from_ref(&env.fixture.task);
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    cpu.regs.sp_el0 = sp_top.raw();

    // Deliver SIGUSR1 first on an interrupted EL0 PC (`RESTORED_PC`), writing a
    // real Linux AArch64 signal frame onto `stack` and masking SIGUSR2.
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0,
        elr: RESTORED_PC,
        slot: u64::from(env.fixture.slot.raw()),
        ..Default::default()
    };
    assert_eq!(
        crate::dispatch::arm_signal_user_return_with_cpu(
            &mut frame,
            &env.fixture.task,
            env.fixture.page,
            env.fixture.control,
            env.fixture.zone,
            &mut cpu,
            env.ttbr0,
            true,
            &mut env.service,
        ),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(frame.elr, 0x70_0000);
    assert_ne!(cpu.regs.sp_el0, sp_top.raw());

    // Queue SIGUSR2 while masked inside SIGUSR1's handler.
    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, env.fixture.address);
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&words),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(12).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }

    // Arm Busy once for SIGUSR2's signal-frame copyout when rt_sigreturn
    // unmasks it at the live EL0 return checkpoint.
    let refusals_left = std::rc::Rc::new(core::cell::Cell::new(1usize));
    crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| {
        let refusals_left = refusals_left.clone();
        *hook.borrow_mut() = Some(Box::new(move |_, _, _, bytes, _| {
            if bytes.is_some() && refusals_left.get() > 0 {
                refusals_left.set(refusals_left.get() - 1);
                return Some(Err(NativeProcessError::Busy));
            }
            None
        }));
    });
    struct ClearHook;
    impl Drop for ClearHook {
        fn drop(&mut self) {
            crate::aarch64_process::TEST_OWNER_ACCESS.with(|hook| *hook.borrow_mut() = None);
        }
    }
    let _clear = ClearHook;

    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    // The handler's restorer traps: the syscall hook stores "after its SVC".
    frame.esr = 0x5600_0000;
    frame.elr = 0x71_0004;
    frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
    );
    frame.x[8] = 139; // SYS_rt_sigreturn

    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let route = {
        let completed = crate::dispatch::dispatch_arm_syscall_with_native_process(
            &mut frame,
            &counters,
            task_slice,
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: env.fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(env.fixture),
            env.fixture.page,
            env.fixture.control,
            Aarch64EntryContext::saved(&saved),
            env.ttbr0,
            &mut env.service,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_result(
            &mut frame,
            &counters,
            task_slice,
            crate::dispatch::Zone {
                tables: env.fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
    .unwrap();
    let sigreturn_action = crate::dispatch::resolve_arm_process_route(
        route,
        &mut frame,
        &counters,
        task_slice,
        || false,
    );
    assert_eq!(sigreturn_action, carrick_el1_abi::Action::Served);
    assert_eq!(frame.elr, RESTORED_PC);
    assert_eq!(cpu.regs.sp_el0, sp_top.raw());

    let checkpoint_action =
        crate::dispatch::final_user_return(&mut frame, sigreturn_action, |frame| {
            crate::dispatch::arm_signal_user_return_with_cpu(
                frame,
                &env.fixture.task,
                env.fixture.page,
                env.fixture.control,
                env.fixture.zone,
                &mut cpu,
                env.ttbr0,
                true,
                &mut env.service,
            )
        });
    assert_eq!(checkpoint_action, carrick_el1_abi::Action::Idle);

    // SAFETY: parked record is off-CPU.
    let parked = unsafe { *env.fixture.zone.record(env.owner_record).ctx_mut() };
    assert_eq!(parked.native.pc, RESTORED_PC);
    assert_eq!(
        parked.saved_syscall_pc(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall),
        "a sigreturn-restored ELR must park as AtSyscall, never AfterSyscall"
    );
    let mut retried = parked;
    carrick_guest_arch::ProcessContext::restart_syscall(&mut retried);
    assert_eq!(retried.native.pc, RESTORED_PC);

    wake_and_resume_deferred_signal_copy(&mut env, &mut cpu, &mut frame);
    let resumed_action = crate::dispatch::arm_signal_user_return_with_cpu(
        &mut frame,
        &env.fixture.task,
        env.fixture.page,
        env.fixture.control,
        env.fixture.zone,
        &mut cpu,
        env.ttbr0,
        true,
        &mut env.service,
    );
    assert_eq!(resumed_action, carrick_el1_abi::Action::Served);
    assert_eq!(frame.elr, 0x74_0000);
    let sigframe = read_delivered_sigframe(&stack, sp_top);
    let saved_pc = { sigframe.rt.ucontext.uc_mcontext.pc };
    assert_eq!(saved_pc, RESTORED_PC);
}

/// Serve one ARM syscall through the production native dispatch
/// (`dispatch_arm_syscall_with_native_process`, which runs
/// `dispatch_syscall_with_native`) and its EL0 return gate, as the vector
/// does; return x0.
fn arm_served_syscall_and_return(
    env: &mut LivePositionFixture,
    cpu: &mut crate::sched::FakeCpu,
    nr: u64,
    args: [u64; 4],
) -> u64 {
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x5600_0000,
        elr: 0x40_0004,
        slot: u64::from(env.fixture.slot.raw()),
        ..Default::default()
    };
    frame.x[..4].copy_from_slice(&args);
    frame.x[8] = nr;
    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(cpu, &frame, &mut saved);
    let route = {
        let completed = crate::dispatch::dispatch_arm_syscall_with_native_process(
            &mut frame,
            &counters,
            core::slice::from_ref(&env.fixture.task),
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: env.fixture.zone,
                cpu: &mut *cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(env.fixture),
            env.fixture.page,
            env.fixture.control,
            Aarch64EntryContext::saved(&saved),
            env.ttbr0,
            &mut env.service,
            |_| core::ptr::null_mut(),
        );
        crate::dispatch::run_owed_entry_result(
            &mut frame,
            &counters,
            core::slice::from_ref(&env.fixture.task),
            crate::dispatch::Zone {
                tables: env.fixture.zone,
                cpu: &mut *cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
    .unwrap();
    let action = crate::dispatch::resolve_arm_process_route(
        route,
        &mut frame,
        &counters,
        core::slice::from_ref(&env.fixture.task),
        || false,
    );
    // A served call returns to EL0 through the checkpoint, with or without
    // committed host work for the capture boundary.
    let served = |action| {
        matches!(
            action,
            carrick_el1_abi::Action::Served | carrick_el1_abi::Action::ServedWithWork
        )
    };
    assert!(served(action), "syscall {nr}: {action:?}");
    let returned = crate::dispatch::final_user_return(&mut frame, action, |frame| {
        crate::dispatch::arm_signal_user_return_with_cpu(
            frame,
            &env.fixture.task,
            env.fixture.page,
            env.fixture.control,
            env.fixture.zone,
            &mut *cpu,
            env.ttbr0,
            true,
            &mut env.service,
        )
    });
    assert!(served(returned), "syscall {nr} return: {returned:?}");
    frame.x[0]
}

/// #3229 on ARM: a blocked SIGUSR1 whose action is SIG_IGN stays pending
/// (Linux keeps it, `rt_sigpending` reports it). Unblocking it owes the
/// return its checkpoint, which discards the ignored signal there, so
/// blocking it again shows nothing pending: the native oracle prints
/// `pending_before=1 pending_after=0`. The return gate once asked the wait
/// predicate, which skips ignored signals, so the return took no checkpoint
/// and the stale signal resurfaced in `rt_sigpending` (and would reach a
/// handler installed later).
#[test]
fn arm_ignored_signal_unblocked_by_a_served_call_is_discarded_at_its_return() {
    const RT_SIGPROCMASK: u64 = 135;
    const RT_SIGPENDING: u64 = 136;
    const SIG_BLOCK: u64 = 0;
    const SIG_UNBLOCK: u64 = 1;
    let mut env = new_live_position_fixture();
    let usr1 = Signal::from_number(10).unwrap();
    let usr1_bit = carrick_signal_core::SignalSet::EMPTY.with(usr1).bits();
    env.fixture
        .control
        .init_blocked(carrick_el1_abi::BlockedMask(usr1_bit));
    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, env.fixture.address);
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&words),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Ignore,
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(10).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    cpu.regs.sp_el0 = stack.va_at(stack.len()).raw();
    let mask = carrick_test_support::GuestUserBuffer::from_value(usr1_bit);
    let before = carrick_test_support::GuestUserBuffer::from_value(0_u64);
    assert_eq!(
        arm_served_syscall_and_return(&mut env, &mut cpu, RT_SIGPENDING, [before.arg(), 8, 0, 0]),
        0
    );
    assert_eq!(
        before.as_bytes(),
        usr1_bit.to_ne_bytes(),
        "setup: the blocked, ignored SIGUSR1 is pending, as on Linux"
    );
    assert_eq!(
        arm_served_syscall_and_return(
            &mut env,
            &mut cpu,
            RT_SIGPROCMASK,
            [SIG_UNBLOCK, mask.arg(), 0, 8]
        ),
        0
    );
    assert_eq!(
        arm_served_syscall_and_return(
            &mut env,
            &mut cpu,
            RT_SIGPROCMASK,
            [SIG_BLOCK, mask.arg(), 0, 8]
        ),
        0
    );
    let after = carrick_test_support::GuestUserBuffer::from_value(0xdead_beef_u64);
    assert_eq!(
        arm_served_syscall_and_return(&mut env, &mut cpu, RT_SIGPENDING, [after.arg(), 8, 0, 0]),
        0
    );
    assert_eq!(
        after.as_bytes(),
        0_u64.to_ne_bytes(),
        "an ignored signal unblocked by a served call is discarded at that call's return \
         (native: pending_before=1 pending_after=0); a stale pending entry means the return \
         took no checkpoint"
    );
}

/// Seam witness for #3270: ARM's EL1 dispatch and return-gate entries record
/// into `Counters::process_entries` by [`carrick_el1_abi::ProcessEntrySite`].
/// A ring-served syscall that owes no return work increments `Dispatch` once
/// and leaves `SyscallReturn` and `IrqReturn` at 0; a return checkpoint with
/// owed signal work increments `SyscallReturn` on an SVC frame (`esr != 0`)
/// and `IrqReturn` on an IRQ frame (`esr == 0`).
#[test]
fn arm_process_entry_census_records_dispatch_syscall_return_and_irq_return() {
    use carrick_el1_abi::ProcessEntrySite;
    const GETPPID: u64 = 173;
    const RT_SIGPROCMASK: u64 = 135;
    const SIGUSR1: u64 = 10;
    const SIG_BLOCK: u64 = 0;
    const SIG_UNBLOCK: u64 = 1;

    let counters: &'static carrick_el1_abi::Counters =
        Box::leak(Box::new(carrick_el1_abi::Counters::new()));
    let mut env = new_live_position_fixture();
    env.service.counters = Some(counters);
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    cpu.regs.sp_el0 = stack.va_at(stack.len()).raw();
    let count =
        |site: ProcessEntrySite| counters.process_entries[site as usize].load(Ordering::Relaxed);

    // 1) Clean ring-served getppid + return gate: 1 Dispatch, 0 SyscallReturn, 0 IrqReturn.
    let _ = arm_served_syscall_and_return(&mut env, &mut cpu, GETPPID, [0, 0, 0, 0]);
    assert_eq!(count(ProcessEntrySite::Dispatch), 1);
    assert_eq!(count(ProcessEntrySite::SyscallReturn), 0);
    assert_eq!(count(ProcessEntrySite::IrqReturn), 0);

    // 2) Second clean ring-served call (rt_sigprocmask query): Dispatch == 2, returns stay 0.
    let old_mask = carrick_test_support::GuestUserBuffer::from_value(0u64);
    assert_eq!(
        arm_served_syscall_and_return(
            &mut env,
            &mut cpu,
            RT_SIGPROCMASK,
            [SIG_BLOCK, 0, old_mask.arg(), 8]
        ),
        0
    );
    assert_eq!(count(ProcessEntrySite::Dispatch), 2);
    assert_eq!(count(ProcessEntrySite::SyscallReturn), 0);
    assert_eq!(count(ProcessEntrySite::IrqReturn), 0);

    // 3) Install SIG_IGN for SIGUSR1, block it, queue it, then unblock it:
    //    the unblock call's SVC return checkpoint owes signal discard work -> SyscallReturn == 1.
    let usr1 = Signal::from_number(SIGUSR1 as i32).unwrap();
    let usr1_bit = 1u64 << (SIGUSR1 - 1);
    let mask = carrick_test_support::GuestUserBuffer::from_value(usr1_bit);
    assert_eq!(
        arm_served_syscall_and_return(
            &mut env,
            &mut cpu,
            RT_SIGPROCMASK,
            [SIG_BLOCK, mask.arg(), 0, 8]
        ),
        0
    );
    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, env.fixture.address);
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&words),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Ignore,
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(SIGUSR1).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }
    assert_eq!(count(ProcessEntrySite::SyscallReturn), 0);
    assert_eq!(
        arm_served_syscall_and_return(
            &mut env,
            &mut cpu,
            RT_SIGPROCMASK,
            [SIG_UNBLOCK, mask.arg(), 0, 8]
        ),
        0
    );
    assert_eq!(count(ProcessEntrySite::SyscallReturn), 1);
    assert_eq!(count(ProcessEntrySite::IrqReturn), 0);

    // 4) Queue SIGUSR1 while unblocked and run the EL0 return gate on an IRQ frame (esr == 0):
    //    IrqReturn increments to 1 while SyscallReturn stays 1.
    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, env.fixture.address);
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&words),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(SIGUSR1).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }
    let mut irq_frame = carrick_el1_abi::TrapFrame {
        esr: 0,
        elr: 0x40_0004,
        slot: u64::from(env.fixture.slot.raw()),
        ..Default::default()
    };
    let irq_action = crate::dispatch::arm_signal_user_return_with_cpu(
        &mut irq_frame,
        &env.fixture.task,
        env.fixture.page,
        env.fixture.control,
        env.fixture.zone,
        &mut cpu,
        env.ttbr0,
        true,
        &mut env.service,
    );
    assert_eq!(irq_action, carrick_el1_abi::Action::Served);
    assert_eq!(count(ProcessEntrySite::SyscallReturn), 1);
    assert_eq!(count(ProcessEntrySite::IrqReturn), 1);
}

/// #4078 production-entry ARM witness: when `rt_sigreturn` (and other
/// ring-owned `Family::Signal` calls) traps into `dispatch_arm_syscall_with_native_process`
/// on a real `TrapFrame` while `pending_host_work` is armed, EL1 must rewind
/// `frame.elr` onto the `svc #0` instruction (`SavedSyscallPc::AtSyscall`) and
/// publish `ServedBoundary::Completed` so the carrier settles host work without
/// dispatching `rt_sigreturn` to the host or capability-refusing it with ENOSYS.
/// Once the doorbell settles, the guest's re-execution of `svc #0` restores the
/// interrupted registers, PC and SP_EL0 in ring.
///
/// Idempotency & negative witnesses: an already-rewound frame
/// (`SavedSyscallPc::AtSyscall`) keeps its PC without double-rewinding and still
/// publishes `ServedBoundary::Completed`; a corrupt `SavedSyscallPcWord` is
/// refused by `TrapFrame::rerun_after_owed_work` without modifying `frame.elr`
/// or publishing `ServedBoundary::Completed`.
#[test]
fn arm_rt_sigreturn_with_pending_host_work_rewinds_and_restores_in_ring() {
    const RESTORED_PC: u64 = 0x0000_0055_0001_2348;
    const RESTORED_X0: u64 = 0xfeed_face_cafe_babe;
    const TRAMPOLINE_SVC_PC: u64 = carrick_syscall_abi::LINUX_SIGRETURN_TRAMPOLINE_BASE + 4;
    const TRAMPOLINE_AFTER_SVC_PC: u64 = carrick_syscall_abi::LINUX_SIGRETURN_TRAMPOLINE_BASE + 8;
    const HANDLER_ARG0: u64 = 0x9abc_def0_1234_5678;

    let mut env = new_live_position_fixture();
    let usr1 = Signal::from_number(10).unwrap();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let sp_top = stack.va_at(stack.len());
    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, env.fixture.address);
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&words),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .rt_sigaction(
                        usr1,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(0x70_0000)),
                            mask: carrick_signal_core::SignalSet::EMPTY,
                            restorer: None,
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(10).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }

    let task_slice = core::slice::from_ref(&env.fixture.task);
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    cpu.regs.sp_el0 = sp_top.raw();

    // Deliver SIGUSR1 to build a real Linux ARM64 signal frame on `stack`,
    // with x30 pointing at the kernel sigreturn trampoline (`0x30_0000_0000`).
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0,
        elr: RESTORED_PC,
        slot: u64::from(env.fixture.slot.raw()),
        ..Default::default()
    };
    frame.x[0] = RESTORED_X0;
    assert_eq!(
        crate::dispatch::arm_signal_user_return_with_cpu(
            &mut frame,
            &env.fixture.task,
            env.fixture.page,
            env.fixture.control,
            env.fixture.zone,
            &mut cpu,
            env.ttbr0,
            true,
            &mut env.service,
        ),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(frame.elr, 0x70_0000);
    assert_eq!(
        frame.x[30],
        carrick_syscall_abi::LINUX_SIGRETURN_TRAMPOLINE_BASE
    );
    let handler_sp = cpu.regs.sp_el0;
    assert_ne!(handler_sp, sp_top.raw());

    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();

    // Step 1: `rt_sigreturn` from the trampoline (`0x30_0000_0004` -> `ELR = +8`)
    // arrives while `pending_host_work` is armed.
    env.fixture.task.linux.mark_pending_host_work();
    frame.esr = 0x5600_0000;
    frame.elr = TRAMPOLINE_AFTER_SVC_PC;
    frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
    );
    frame.x[0] = HANDLER_ARG0;
    frame.x[8] = 139; // SYS_rt_sigreturn

    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    let action = crate::dispatch::resolve_arm_process_route(
        route,
        &mut frame,
        &counters,
        task_slice,
        || false,
    );
    assert_eq!(action, carrick_el1_abi::Action::ServedWithWork);
    assert_eq!(
        frame.elr, TRAMPOLINE_SVC_PC,
        "owed host work must rewind rt_sigreturn back onto svc #0"
    );
    assert_eq!(
        frame.syscall_position.get(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall)
    );
    assert_eq!(
        frame.x[0], HANDLER_ARG0,
        "declining for owed work must preserve x0 unchanged"
    );
    assert_eq!(
        cpu.regs.sp_el0, handler_sp,
        "declining for owed work must not pop the signal frame before rerun"
    );
    assert_eq!(
        env.fixture.task.linux.take_served_boundary(),
        Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0: HANDLER_ARG0 }),
        "must publish RerunAfterWork so carrier settles work without host-dispatching or restarting rt_sigreturn"
    );
    assert_eq!(counters.forwarded[139].load(Ordering::Relaxed), 0);
    assert_eq!(counters.refused[139].load(Ordering::Relaxed), 0);
    assert_eq!(counters.served[139].load(Ordering::Relaxed), 0);

    // Witness idempotency: an already-rewound frame (`AtSyscall` at
    // `TRAMPOLINE_SVC_PC`) keeps its PC (never double-rewinds before `svc #0`)
    // and still publishes `Completed` via `rerun_declined_for_work` without
    // forwarding `rt_sigreturn` to the host.
    let mut already_rewound = frame;
    already_rewound.elr = TRAMPOLINE_SVC_PC;
    already_rewound.syscall_position =
        carrick_guest_arch::SavedSyscallPcWord::new(carrick_sched_core::SavedSyscallPc::AtSyscall);
    let mut saved_rewound = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &already_rewound, &mut saved_rewound);
    let _ = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut already_rewound,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved_rewound),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    assert_eq!(
        already_rewound.elr, TRAMPOLINE_SVC_PC,
        "an already-rewound frame must never be double-rewound"
    );
    assert_eq!(
        env.fixture.task.linux.take_served_boundary(),
        Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0: HANDLER_ARG0 }),
        "idempotent AtSyscall rerun must still publish RerunAfterWork, never ForwardOriginal"
    );

    // Negative witness: a frame with a corrupt syscall position word must be
    // refused by `TrapFrame::rerun_after_owed_work` without modifying `elr` or
    // publishing `ServedBoundary::Completed`.
    let mut corrupt_frame = frame;
    corrupt_frame.elr = TRAMPOLINE_AFTER_SVC_PC;
    corrupt_frame.syscall_position =
        carrick_guest_arch::SavedSyscallPcWord::from_stored(0xdead_beef);
    let mut saved_corrupt = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &corrupt_frame, &mut saved_corrupt);
    let _ = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut corrupt_frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved_corrupt),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    assert_eq!(
        corrupt_frame.elr, TRAMPOLINE_AFTER_SVC_PC,
        "refused rewind on corrupt syscall position must leave elr untouched"
    );
    assert_ne!(
        env.fixture.task.linux.take_served_boundary(),
        Some(carrick_el1_abi::ServedBoundary::Completed),
        "refused rewind must not publish Completed"
    );

    // Step 2: carrier settles host work, guest re-executes `svc #0` at
    // `TRAMPOLINE_SVC_PC` (so EL1 traps with `ELR = TRAMPOLINE_AFTER_SVC_PC`,
    // `AfterSyscall`), and EL1 restores the signal frame in ring.
    env.fixture
        .task
        .linux
        .take_host_work_doorbell()
        .expect("owed work doorbell must remain live until carrier settles it")
        .settled();
    frame.elr = TRAMPOLINE_AFTER_SVC_PC;
    frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
    );
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let rerun_route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    let rerun_action = crate::dispatch::resolve_arm_process_route(
        rerun_route,
        &mut frame,
        &counters,
        task_slice,
        || false,
    );
    assert_eq!(rerun_action, carrick_el1_abi::Action::Served);
    assert_eq!(frame.elr, RESTORED_PC);
    assert_eq!(frame.x[0], RESTORED_X0);
    assert_eq!(cpu.regs.sp_el0, sp_top.raw());
    assert_eq!(counters.served[139].load(Ordering::Relaxed), 1);
    assert_eq!(counters.refused[139].load(Ordering::Relaxed), 0);

    // Step 3: verify another `Family::Signal` call (`rt_sigaction` query, 134)
    // under `pending_host_work` also rewinds and completes in ring without
    // forwarding to the host.
    let old_action = carrick_test_support::GuestUserBuffer::zeroed(32);
    env.fixture.task.linux.mark_pending_host_work();
    let mut sigact_frame = carrick_el1_abi::TrapFrame {
        esr: 0x5600_0000,
        elr: 0x40_8008,
        slot: u64::from(env.fixture.slot.raw()),
        syscall_position: carrick_guest_arch::SavedSyscallPcWord::new(
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        ),
        ..Default::default()
    };
    sigact_frame.x[0] = 10; // SIGUSR1
    sigact_frame.x[1] = 0; // query only
    sigact_frame.x[2] = old_action.arg();
    sigact_frame.x[3] = 8;
    sigact_frame.x[8] = 134; // SYS_rt_sigaction
    crate::sched::ThreadCpu::save(&mut cpu, &sigact_frame, &mut saved);
    let sigact_route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut sigact_frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    assert_eq!(
        sigact_route,
        carrick_personality_linux::dispatch::CompletionRoute::WithWork
    );
    assert_eq!(sigact_frame.elr, 0x40_8004);
    assert_eq!(
        env.fixture.task.linux.take_served_boundary(),
        Some(carrick_el1_abi::ServedBoundary::RerunAfterWork {
            x0: sigact_frame.x[0]
        })
    );
    assert_eq!(counters.forwarded[134].load(Ordering::Relaxed), 0);
    assert_eq!(counters.served[134].load(Ordering::Relaxed), 0);
    assert_eq!(
        u64::from_le_bytes(old_action.as_bytes()[..8].try_into().unwrap()),
        0,
        "declined rt_sigaction must not copy out old_action before rerun"
    );
    env.fixture
        .task
        .linux
        .take_host_work_doorbell()
        .unwrap()
        .settled();
    sigact_frame.elr = 0x40_8008;
    sigact_frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
    );
    crate::sched::ThreadCpu::save(&mut cpu, &sigact_frame, &mut saved);
    let sigact_rerun = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut sigact_frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    // With the owed work settled, the ring's answer completes the rerun
    // (#4340): no boundary, no rewind and no forward.
    assert_eq!(
        sigact_rerun,
        carrick_personality_linux::dispatch::CompletionRoute::Served
    );
    assert_eq!(sigact_frame.elr, 0x40_8008);
    assert_eq!(env.fixture.task.linux.take_served_boundary(), None);
    assert_eq!(sigact_frame.x[0], 0);
    assert_eq!(
        u64::from_le_bytes(old_action.as_bytes()[..8].try_into().unwrap()),
        0x70_0000,
        "rerun rt_sigaction must copy out the installed SIGUSR1 handler in ring"
    );
    assert_eq!(counters.served[134].load(Ordering::Relaxed), 1);
    assert_eq!(counters.forwarded[134].load(Ordering::Relaxed), 0);
}

/// #4340: the ring's answer completes the call of a thread the ring runs. A
/// crossing would park it on a service that carries no result, and enter the
/// process twice for one call. `arm_root_setup_enters_production_process_venue`
/// pins the other side: a host-loaded root keeps its return boundary.
#[test]
fn arm_ring_thread_return_completes_in_ring() {
    const GETPPID: u64 = 173;
    let mut env = new_live_position_fixture();
    let task_slice = core::slice::from_ref(&env.fixture.task);
    let current = env
        .fixture
        .zone
        .slot(env.fixture.slot)
        .current()
        .expect("the ring runs the thread");
    assert!(env.fixture.zone.record(current).is_native_owned());
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x5600_0000,
        elr: 0x40_8008,
        slot: u64::from(env.fixture.slot.raw()),
        syscall_position: carrick_guest_arch::SavedSyscallPcWord::new(
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        ),
        ..Default::default()
    };
    frame.x[8] = GETPPID;
    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    assert_eq!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Served
    );
    assert_eq!(env.fixture.task.linux.take_served_boundary(), None);
    assert_eq!(counters.served[GETPPID as usize].load(Ordering::Relaxed), 1);
    assert_eq!(frame.x[0], 0, "the root has no parent in its namespace");
}

/// #2941 on the ARM EL1 production entry: a ring member's raw `exit` (93)
/// or `exit_group` (94) entered while its task owes host work is declined
/// before its lifecycle owner runs. The decline rewinds the unchanged call
/// onto `svc #0` and publishes `Completed`, so the venue settles the work
/// and the exit reruns in ring; it never takes the host replay
/// (`ForwardOriginal`) a host cannot serve for a member's terminal.
///
/// `wait4` (260) and `waitid` (95) rerun the same way: the host holds none of
/// the ring's children, so a replay there answers `ECHILD` for a live child.
#[test]
fn arm_exit_and_wait_with_pending_host_work_rewind_for_ring_rerun() {
    const SVC_PC: u64 = 0x0000_0055_0002_9410;
    const OPERAND0: u64 = 0x8000_0000_0000_0029;
    // Also cover `wait4(-4, ...)` whose first argument equals `-EINTR`: the
    // boundary must report `RerunAfterWork { x0: -4 }`, never `Completed`.
    for (nr, operand0) in [
        (93_u64, OPERAND0),
        (94, OPERAND0),
        (260, OPERAND0),
        (260, (-4_i64) as u64),
        (95, OPERAND0),
    ] {
        let env = new_live_position_fixture();
        let task_slice = core::slice::from_ref(&env.fixture.task);
        let mut env = env;
        let mut cpu = crate::sched::FakeCpu {
            ttbr: (env.ttbr0, env.ttbr0),
            ..Default::default()
        };
        let counters = carrick_el1_abi::Counters::new();
        let cache = carrick_el1_abi::InotifyNameCache::new();
        env.fixture.task.linux.mark_pending_host_work();
        let mut frame = carrick_el1_abi::TrapFrame {
            esr: 0x5600_0000,
            elr: SVC_PC + 4,
            slot: u64::from(env.fixture.slot.raw()),
            syscall_position: carrick_guest_arch::SavedSyscallPcWord::new(
                carrick_sched_core::SavedSyscallPc::AfterSyscall,
            ),
            ..Default::default()
        };
        frame.x[0] = operand0;
        frame.x[8] = nr;
        let mut saved = Box::new(Aarch64ParkedContext::ZERO);
        crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
        let route = crate::dispatch::dispatch_arm_syscall_with_native_process(
            &mut frame,
            &counters,
            task_slice,
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: env.fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(env.fixture),
            env.fixture.page,
            env.fixture.control,
            Aarch64EntryContext::saved(&saved),
            env.ttbr0,
            &mut env.service,
            |_| core::ptr::null_mut(),
        )
        .unwrap();
        let action = crate::dispatch::resolve_arm_process_route(
            route,
            &mut frame,
            &counters,
            task_slice,
            || false,
        );
        assert_eq!(action, carrick_el1_abi::Action::ServedWithWork, "nr={nr}");
        assert_eq!(
            frame.elr, SVC_PC,
            "nr={nr}: owed host work rewinds the call onto svc #0"
        );
        assert_eq!(
            frame.syscall_position.get(),
            Some(carrick_sched_core::SavedSyscallPc::AtSyscall),
            "nr={nr}"
        );
        assert_eq!(
            frame.x[0], operand0,
            "nr={nr}: the declined call keeps its first operand for the rerun"
        );
        assert_eq!(
            env.fixture.task.linux.take_served_boundary(),
            Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0: operand0 }),
            "nr={nr}: RerunAfterWork, never Completed or a ForwardOriginal host replay"
        );
        // `ExitDispatchHostWork` censuses raw `exit` declines only
        // (`LifecycleWorkCounters::declined`); the other calls have no bucket.
        assert_eq!(
            counters.lifecycle_declines
                [carrick_el1_abi::LifecycleDecline::ExitDispatchHostWork as usize]
                .load(Ordering::Relaxed),
            u64::from(nr == 93),
            "nr={nr}: a raw exit was declined for owed work exactly once"
        );
        assert_eq!(counters.forwarded[nr as usize].load(Ordering::Relaxed), 0);
        assert_eq!(counters.refused[nr as usize].load(Ordering::Relaxed), 0);
        assert_eq!(counters.served[nr as usize].load(Ordering::Relaxed), 0);
    }
}

/// x0 is both the first argument and the result: a family that began to
/// answer before it declined may have written it. The rerun makes the call the
/// guest made.
#[test]
fn an_arm_rerun_restores_the_first_argument() {
    const SVC_PC: u64 = 0x0000_0055_0002_9410;
    const ARGUMENT0: u64 = 0x8000_0000_0000_0104;
    let mut frame = carrick_el1_abi::TrapFrame {
        elr: SVC_PC + 4,
        syscall_position: carrick_guest_arch::SavedSyscallPcWord::new(
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        ),
        ..Default::default()
    };
    frame.x[0] = 0xbeef;
    assert!(crate::dispatch::GuestDispatchFrame::rerun_after_owed_work(
        &mut frame, ARGUMENT0
    ));
    assert_eq!((frame.x[0], frame.elr), (ARGUMENT0, SVC_PC));
}

/// #4142 on the ARM EL1 production entry: a thread `clone` (220) entered while
/// its task owes host work (such as a fairness kick or zone wake on a
/// host-loaded slot) is declined before its lifecycle owner runs. The decline
/// rewinds the unchanged call onto `svc #0` and publishes `Completed` (never
/// `ForwardOriginal`, which would route a ring thread birth to the host
/// dispatcher and crash soft A64 with `NonBlockingOutcome("CloneThread")`).
#[test]
fn arm_clone_with_pending_host_work_rewinds_for_ring_rerun() {
    const SYS_CLONE: u64 = 220;
    const SVC_PC: u64 = 0x0000_0055_0004_1420;
    const CLONE_FLAGS: u64 = 0x8000_0000_0005_0f00;
    const CHILD_STACK: u64 = 0x0000_7fff_0000_4000;

    let mut env = new_live_position_fixture();
    let task_slice = core::slice::from_ref(&env.fixture.task);
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    env.fixture.task.linux.mark_pending_host_work();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x5600_0000,
        elr: SVC_PC + 4,
        slot: u64::from(env.fixture.slot.raw()),
        syscall_position: carrick_guest_arch::SavedSyscallPcWord::new(
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        ),
        ..Default::default()
    };
    frame.x[0] = CLONE_FLAGS;
    frame.x[1] = CHILD_STACK;
    frame.x[8] = SYS_CLONE;

    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    let action = crate::dispatch::resolve_arm_process_route(
        route,
        &mut frame,
        &counters,
        task_slice,
        || false,
    );
    assert_eq!(action, carrick_el1_abi::Action::ServedWithWork);
    assert_eq!(
        frame.elr, SVC_PC,
        "owed host work must rewind clone(220) onto svc #0"
    );
    assert_eq!(
        frame.syscall_position.get(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall)
    );
    assert_eq!(
        frame.x[0], CLONE_FLAGS,
        "the declined clone must preserve its flags operand for the rerun"
    );
    assert_eq!(frame.x[1], CHILD_STACK);
    assert_eq!(
        env.fixture.task.linux.take_served_boundary(),
        Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0: CLONE_FLAGS }),
        "RerunAfterWork, never Completed or ForwardOriginal host replay of clone(220)"
    );
    assert_eq!(
        counters.lifecycle_declines
            [carrick_el1_abi::LifecycleDecline::CloneDispatchHostWork as usize]
            .load(Ordering::Relaxed),
        1,
        "clone(220) must be counted once as CloneDispatchHostWork"
    );
    assert_eq!(
        counters.forwarded[SYS_CLONE as usize].load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        counters.refused[SYS_CLONE as usize].load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        counters.served[SYS_CLONE as usize].load(Ordering::Relaxed),
        0
    );
}

/// #4078 C1 (review P1-1): enabling `TrapFrame::rerun_after_owed_work` also
/// lets ARM `Family::Unported` declines (`io_setup`, nr 0, not in the ARM
/// ring-first allowlist) rewind onto `svc #0` with `refused == 0` while
/// `pending_host_work` is armed, then settle to `-ENOSYS` counted once on
/// rerun after host work settles. Under M3 (`rerun_after_owed_work` -> false,
/// matching `main`), step 1 immediately returns `-ENOSYS` with `refused == 1`.
#[test]
fn arm_unported_io_setup_with_pending_host_work_rewinds_and_counts_enosys_once_on_rerun() {
    const SYS_IO_SETUP: u64 = 0;
    const SVC_PC: u64 = 0x40_9004;
    const AFTER_SVC_PC: u64 = 0x40_9008;
    const ARG0: u64 = 0xfeed_face_0000_1234;
    const ENOSYS_RET: u64 = carrick_abi::LINUX_ENOSYS.guest_retval() as u64;

    let mut env = new_live_position_fixture();
    let task_slice = core::slice::from_ref(&env.fixture.task);
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();

    // Step 1: `io_setup` (Unported, not allowed) arrives while
    // `pending_host_work` is armed -> rewind onto `svc #0`, preserve `x0`,
    // publish `ServedBoundary::Completed`, and count zero refusals/forwards.
    env.fixture.task.linux.mark_pending_host_work();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x5600_0000,
        elr: AFTER_SVC_PC,
        slot: u64::from(env.fixture.slot.raw()),
        syscall_position: carrick_guest_arch::SavedSyscallPcWord::new(
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        ),
        ..Default::default()
    };
    frame.x[0] = ARG0;
    frame.x[8] = SYS_IO_SETUP;

    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    let action = crate::dispatch::resolve_arm_process_route(
        route,
        &mut frame,
        &counters,
        task_slice,
        || false,
    );
    assert_eq!(
        action,
        carrick_el1_abi::Action::ServedWithWork,
        "Unported io_setup under pending_host_work must settle owed work via ServedWithWork"
    );
    assert_eq!(
        frame.elr, SVC_PC,
        "Unported io_setup under pending_host_work must rewind ELR onto svc #0"
    );
    assert_eq!(
        frame.syscall_position.get(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall)
    );
    assert_eq!(
        frame.x[0], ARG0,
        "declined Unported call must preserve x0 unchanged until rerun"
    );
    assert_eq!(
        env.fixture.task.linux.take_served_boundary(),
        Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0: ARG0 })
    );
    assert_eq!(
        counters.refused[0].load(Ordering::Relaxed),
        0,
        "rewound Unported decline must not count ENOSYS before rerun"
    );
    assert_eq!(counters.forwarded[0].load(Ordering::Relaxed), 0);
    assert_eq!(counters.served[0].load(Ordering::Relaxed), 0);

    // Step 2: settle owed host work and re-enter the same `io_setup` SVC ->
    // now completes with `-ENOSYS` counted exactly once.
    env.fixture
        .task
        .linux
        .take_host_work_doorbell()
        .unwrap()
        .settled();
    frame.elr = AFTER_SVC_PC;
    frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
    );
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let rerun_route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    let rerun_action = crate::dispatch::resolve_arm_process_route(
        rerun_route,
        &mut frame,
        &counters,
        task_slice,
        || false,
    );
    assert_eq!(rerun_action, carrick_el1_abi::Action::Served);
    assert_eq!(env.fixture.task.linux.take_served_boundary(), None);
    assert_eq!(frame.elr, AFTER_SVC_PC);
    assert_eq!(
        frame.x[0], ENOSYS_RET,
        "settled rerun of Unported io_setup must return -ENOSYS"
    );
    assert_eq!(
        counters.refused[0].load(Ordering::Relaxed),
        1,
        "settled rerun must count io_setup ENOSYS exactly once"
    );
    assert_eq!(counters.forwarded[0].load(Ordering::Relaxed), 0);
}

/// #4174 on the ARM EL1 production entry: a thread `clone(220)` entered while
/// its task owes host work is declined before `serve_clone` runs
/// (`LifecycleDecline::CloneDispatchHostWork`). The decline rewinds the
/// unchanged call onto `svc #0` and publishes `ServedBoundary::Completed`, so
/// the carrier settles owed host work and `clone` reruns in ring instead of
/// forwarding `DispatchOutcome::CloneThread` (`ForwardOriginal`) to a host
/// carrier that does not serve it (`soft_a64` / `cpl0`).
#[test]
fn arm_thread_clone_with_pending_host_work_rewinds_for_ring_rerun() {
    const SYS_CLONE: u64 = 220;
    const SVC_PC: u64 = 0x0000_0055_0004_1740;
    // Exact pthread_create flags captured on cpython-hashlib (#4174).
    const CLONE_FLAGS: u64 = 0x003d_0f00;

    let mut env = new_live_position_fixture();
    let task_slice = core::slice::from_ref(&env.fixture.task);
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    env.fixture.task.linux.mark_pending_host_work();

    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x5600_0000,
        elr: SVC_PC + 4,
        slot: u64::from(env.fixture.slot.raw()),
        syscall_position: carrick_guest_arch::SavedSyscallPcWord::new(
            carrick_sched_core::SavedSyscallPc::AfterSyscall,
        ),
        ..Default::default()
    };
    frame.x[0] = CLONE_FLAGS;
    frame.x[1] = 0x60_037f_f100;
    frame.x[2] = 0x60_037f_f950;
    frame.x[3] = 0x60_037f_f960;
    frame.x[4] = 0x60_037f_f950;
    frame.x[8] = SYS_CLONE;

    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: env.fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    let action = crate::dispatch::resolve_arm_process_route(
        route,
        &mut frame,
        &counters,
        task_slice,
        || false,
    );
    assert_eq!(action, carrick_el1_abi::Action::ServedWithWork);
    assert_eq!(
        frame.elr, SVC_PC,
        "owed host work must rewind thread clone onto svc #0"
    );
    assert_eq!(
        frame.syscall_position.get(),
        Some(carrick_sched_core::SavedSyscallPc::AtSyscall)
    );
    assert_eq!(
        frame.x[0], CLONE_FLAGS,
        "declined thread clone must preserve flags in x0 for the rerun"
    );
    assert_eq!(
        env.fixture.task.linux.take_served_boundary(),
        Some(carrick_el1_abi::ServedBoundary::RerunAfterWork { x0: CLONE_FLAGS }),
        "must publish RerunAfterWork, never Completed or ForwardOriginal host replay of clone"
    );
    assert_eq!(
        counters.lifecycle_declines
            [carrick_el1_abi::LifecycleDecline::CloneDispatchHostWork as usize]
            .load(Ordering::Relaxed),
        1,
        "CloneDispatchHostWork must be counted once"
    );
    assert_eq!(
        counters.forwarded[SYS_CLONE as usize].load(Ordering::Relaxed),
        0,
        "declined clone must never count as forwarded"
    );
    assert_eq!(
        counters.refused[SYS_CLONE as usize].load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        counters.served[SYS_CLONE as usize].load(Ordering::Relaxed),
        0
    );
}

/// #4118 production-entry ARM witness: caught-signal delivery and
/// `rt_sigreturn` each copy a ~5 KiB signal frame in EL1 and must re-anchor
/// an ongoing preemption slice at `seal_entry_exit_with`, so an EL1 signal
/// transition slower than `PREEMPT_SLICE_NS` cannot ERET to EL0 with
/// `CNTV_CVAL` already expired and livelock at zero EL0 instructions (the Go
/// `SIGURG` async-preemption stall). A no-op signal checkpoint and a failing
/// `rt_sigreturn` (`-EFAULT`) must leave an ongoing slice untouched.
#[test]
fn arm_signal_delivery_and_sigreturn_reanchor_preemption_slice() {
    const RESTORED_PC: u64 = 0x1_eeb0;
    const RESTORED_X0: u64 = 0x51a0_0001_2345_6789;
    const HANDLER_PC: u64 = 0x70_0000;
    const TRAMPOLINE_AFTER_SVC_PC: u64 = carrick_syscall_abi::LINUX_SIGRETURN_TRAMPOLINE_BASE + 8;

    let mut env = new_live_position_fixture();
    let slot = env.fixture.slot;
    let zone = env.fixture.zone;
    let sigurg = Signal::from_number(23).unwrap();
    let stack = carrick_test_support::GuestUserBuffer::zeroed(16384);
    let sp_top = stack.va_at(stack.len());

    // Queue one peer (e.g. Go's ring-owned sysmon) on this slot so an ongoing
    // preemption slice is active.
    let peer = zone
        .alloc_record(carrick_sched_core::ThreadIdentity {
            tid: 42,
            serial: 42_000,
            mm: env.fixture.task.mm.key.load(Ordering::Relaxed),
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .expect("alloc queued peer");
    assert!(zone.mark_native_owned(peer));
    assert!(
        zone.requeue_preempted(slot, peer, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    assert_eq!(zone.slot(slot).queued(), 1);

    {
        let words = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, env.fixture.address);
        with_admitted_process(
            env.source,
            &env.fixture.task,
            Aarch64EntryContext::saved(&words),
            env.ttbr0,
            env.fixture.page,
            env.fixture.control,
            &mut env.service,
            |entry| {
                entry
                    .rt_sigaction(
                        sigurg,
                        Some(Action {
                            disposition: Disposition::Handler(HandlerAddress(HANDLER_PC)),
                            mask: carrick_signal_core::SignalSet::EMPTY,
                            restorer: None,
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                entry
                    .tgkill(
                        SignalThreadSelector::from_abi(41),
                        SignalThreadSelector::from_abi(41),
                        SignalRequest::from_abi(23).unwrap(),
                        SignalInfo::Generated(None),
                    )
                    .unwrap();
            },
        )
        .unwrap();
    }

    let task_slice = core::slice::from_ref(&env.fixture.task);
    let mut cpu = crate::sched::FakeCpu {
        ttbr: (env.ttbr0, env.ttbr0),
        ..Default::default()
    };
    cpu.regs.sp_el0 = sp_top.raw();
    let slice = cpu.freq / 1000 * 2;
    let initial_since = 10_000;
    let initial_cval = initial_since + slice;
    zone.slot(slot).restart_slice(initial_since);
    zone.slot(slot).set_timer_cval(initial_cval);
    cpu.timer = Some(initial_cval);

    // Step 1: caught-signal delivery finishes after `10 * slice` (simulating a
    // slow ~20 ms EL1 frame copy-out). Sealing the return must re-anchor the
    // slice at `cpu.now + slice` rather than returning with `initial_cval <= now`.
    cpu.now = initial_since + slice * 10;
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0,
        elr: RESTORED_PC,
        slot: u64::from(slot.raw()),
        ..Default::default()
    };
    frame.x[0] = RESTORED_X0;
    assert_eq!(
        crate::dispatch::arm_signal_user_return_with_cpu(
            &mut frame,
            &env.fixture.task,
            env.fixture.page,
            env.fixture.control,
            zone,
            &mut cpu,
            env.ttbr0,
            true,
            &mut env.service,
        ),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(frame.elr, HANDLER_PC);
    assert_eq!(
        crate::dispatch::seal_entry_exit_with(
            &frame,
            carrick_el1_abi::Action::Served,
            zone,
            &mut cpu,
        ),
        crate::sched::El1Exit::Served
    );
    let delivered_cval = cpu.now + slice;
    assert_eq!(
        cpu.timer,
        Some(delivered_cval),
        "caught-signal delivery must re-anchor an expired preemption slice before ERET"
    );
    assert_eq!(zone.slot(slot).timer_cval(), delivered_cval);
    assert_eq!(zone.slot(slot).queued_since(), cpu.now);

    // Negative control 1: a no-op signal checkpoint with no pending signal
    // must not extend the ongoing slice.
    let since_after_delivery = zone.slot(slot).queued_since();
    cpu.now += slice / 4;
    assert_eq!(
        crate::dispatch::arm_signal_user_return_with_cpu(
            &mut frame,
            &env.fixture.task,
            env.fixture.page,
            env.fixture.control,
            zone,
            &mut cpu,
            env.ttbr0,
            true,
            &mut env.service,
        ),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(
        crate::dispatch::seal_entry_exit_with(
            &frame,
            carrick_el1_abi::Action::Served,
            zone,
            &mut cpu,
        ),
        crate::sched::El1Exit::Served
    );
    assert_eq!(
        cpu.timer,
        Some(delivered_cval),
        "no-op signal checkpoint must not extend an ongoing slice"
    );
    assert_eq!(zone.slot(slot).queued_since(), since_after_delivery);

    // Step 2: `rt_sigreturn` finishes after `10 * slice` (simulating ~20 ms
    // signal-frame restoration in EL1). Sealing must re-anchor the slice so
    // EL0 executes at `RESTORED_PC` instead of taking an immediate timer IRQ.
    let counters = carrick_el1_abi::Counters::new();
    let cache = carrick_el1_abi::InotifyNameCache::new();
    frame.esr = 0x5600_0000;
    frame.elr = TRAMPOLINE_AFTER_SVC_PC;
    frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
    );
    frame.x[8] = 139; // SYS_rt_sigreturn
    cpu.now = delivered_cval + slice * 10;

    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    let action = crate::dispatch::resolve_arm_process_route(
        route,
        &mut frame,
        &counters,
        task_slice,
        || false,
    );
    assert_eq!(action, carrick_el1_abi::Action::Served);
    assert_eq!(frame.elr, RESTORED_PC);
    assert_eq!(frame.x[0], RESTORED_X0);
    assert_eq!(
        crate::dispatch::seal_entry_exit_with(&frame, action, zone, &mut cpu),
        crate::sched::El1Exit::Served
    );
    let restored_cval = cpu.now + slice;
    assert_eq!(
        cpu.timer,
        Some(restored_cval),
        "rt_sigreturn must re-anchor an expired preemption slice before ERET"
    );
    assert_eq!(zone.slot(slot).timer_cval(), restored_cval);
    assert_eq!(zone.slot(slot).queued_since(), cpu.now);

    // Negative control 2: a failing `rt_sigreturn` (`-EFAULT` on a corrupt
    // signal frame) must not extend the ongoing slice.
    let since_after_sigreturn = zone.slot(slot).queued_since();
    cpu.now += slice / 4;
    let corrupt_stack = carrick_test_support::GuestUserBuffer::zeroed(8192);
    cpu.regs.sp_el0 = corrupt_stack.va_at(0).raw();
    frame.esr = 0x5600_0000;
    frame.elr = TRAMPOLINE_AFTER_SVC_PC;
    frame.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(
        carrick_sched_core::SavedSyscallPc::AfterSyscall,
    );
    frame.x[8] = 139;
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let bad_route = crate::dispatch::dispatch_arm_syscall_with_native_process(
        &mut frame,
        &counters,
        task_slice,
        &[],
        &[],
        &[],
        &[],
        &cache,
        Some(crate::dispatch::Zone {
            tables: zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        }),
        None,
        Some(env.fixture),
        env.fixture.page,
        env.fixture.control,
        Aarch64EntryContext::saved(&saved),
        env.ttbr0,
        &mut env.service,
        |_| core::ptr::null_mut(),
    )
    .unwrap();
    let bad_action = crate::dispatch::resolve_arm_process_route(
        bad_route,
        &mut frame,
        &counters,
        task_slice,
        || false,
    );
    assert_eq!(bad_action, carrick_el1_abi::Action::Served);
    assert_eq!(
        frame.x[0], RESTORED_X0,
        "failed rt_sigreturn must force SIGSEGV rather than restoring the corrupt frame"
    );
    assert_ne!(
        env.fixture.control.pending().load().0 & Signal::from_number(11).unwrap().bit(),
        0,
        "failed rt_sigreturn must pend SIGSEGV"
    );
    assert_eq!(
        crate::dispatch::seal_entry_exit_with(&frame, bad_action, zone, &mut cpu),
        crate::sched::El1Exit::Served
    );
    assert_eq!(
        cpu.timer,
        Some(restored_cval),
        "failed rt_sigreturn must not extend an ongoing slice"
    );
    assert_eq!(zone.slot(slot).queued_since(), since_after_sigreturn);

    // Drain the forced SIGSEGV so the process-wide `pending_summary_word`
    // returns to zero for subsequent tests in the same binary.
    let _ = crate::dispatch::arm_signal_user_return_with_cpu(
        &mut frame,
        &env.fixture.task,
        env.fixture.page,
        env.fixture.control,
        zone,
        &mut cpu,
        env.ttbr0,
        true,
        &mut env.service,
    );
}

#[test]
fn final_user_return_runs_checkpoint_for_marked_restart_esr() {
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0xfffe,
        ..Default::default()
    };
    let mut ran = false;
    let returned =
        crate::dispatch::final_user_return(&mut frame, carrick_el1_abi::Action::Served, |_| {
            ran = true;
            carrick_el1_abi::Action::Idle
        });
    assert!(
        ran,
        "final_user_return must run the checkpoint for esr=0xfffe"
    );
    assert_eq!(returned, carrick_el1_abi::Action::Idle);
}
