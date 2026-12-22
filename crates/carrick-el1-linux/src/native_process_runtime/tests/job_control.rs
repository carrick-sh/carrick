//! Focused runtime witnesses for #3948 L7b.3b (`GroupJobControl`, edge 2,
//! futex stop-interrupt restart custody, wait copy-before-consume, and J5a
//! restart blocks).
use super::super::*;
use super::{native_exec_fixture, words};
use carrick_el1_abi::BornInZoneSource;
use carrick_el1_abi::ipc::IpcCounterDeadline;
use carrick_personality_linux::lifecycle::ProcessNative;
use carrick_personality_linux::signal::{
    ProcessSignals, SignalInfo, SignalRequest, SignalThreadSelector,
};
use carrick_sched_core::ParkedContextWords;
use carrick_sched_core::process::job_control::{BeginStopOutcome, JobReach, JobReport};
use carrick_sched_core::process::wait::{WaitJobControl, WaitQuery};
use carrick_sched_core::process::{LinuxSignal, WaitChildClass, WaitTarget};
use carrick_sched_core::{Claim, OwedPasses};
use carrick_signal_core::policy::{Action, Disposition, HandlerAddress, SigBlockMask, Signal};
use carrick_signal_core::wait::RestartClass;

fn root_key(fixture: &super::NativeSignalFixture) -> TaskKey {
    let graph = fixture.runtime.graph.lock();
    graph.owner.tasks().values().next().unwrap().key()
}

#[test]
fn host_parked_member_op_interrupted_then_stops_at_reload() {
    let fixture = native_exec_fixture();
    let child_process = root_key(&fixture);
    let signals = fixture
        .runtime
        .graph
        .lock()
        .owner
        .task(child_process)
        .unwrap()
        .native()
        .resources()
        .signals()
        .clone();

    // Deferred reach: T0 sets no job_stop owed bit and rings no doorbell.
    let (_, def_eff) = signals
        .enqueue_with_effects(child_process, Signal::STOP, None, None, false)
        .unwrap();
    assert!(
        def_eff.stop_deferred_unreachable
            && !def_eff.wake_job_channel
            && !def_eff.reach_members
            && !def_eff.owner_doorbell
            && def_eff.notify_parent.is_none(),
        "Deferred T0 must ring nothing: {def_eff:?}"
    );
    assert!(!fixture.control.job_stop().is_owed());

    // Mark member host_loaded (edge 2), switch to JobReach::Ring, and enqueue SIGSTOP.
    {
        let mut graph = fixture.runtime.graph.lock();
        let resources = graph
            .owner
            .task_mut(child_process)
            .unwrap()
            .native_mut()
            .resources_mut();
        resources
            .members
            .iter_mut()
            .find(|m| m.record == fixture.record)
            .unwrap()
            .host_loaded = true;
    }
    let _ = signals.set_job_reach(JobReach::Ring);
    let (_, eff_stop) = signals
        .enqueue_with_effects(child_process, Signal::STOP, None, None, false)
        .unwrap();
    assert!(
        eff_stop.owner_doorbell && eff_stop.reach_members,
        "T0 under Ring with a host_loaded member must owe reach + doorbell: {eff_stop:?}"
    );
    assert!(fixture.control.job_stop().wants_checkpoint());

    let mut service = fixture.service();
    apply_job_effects_raw(
        &fixture.runtime,
        child_process,
        eff_stop,
        None,
        fixture.zone,
        fixture.slot,
        &mut service,
        Some(fixture.task),
    )
    .unwrap();
    assert!(
        fixture.task.linux.has_pending_host_work(),
        "edge 2: host_loaded member must receive the owner doorbell"
    );
    let ticket = match signals.take_checkpoint_delivery(fixture.record, SigBlockMask::NONE, false) {
        Some(crate::native_process_signals::CheckpointDelivery::Stop(t)) => t,
        _ => panic!("expected Stop at reload checkpoint"),
    };
    let (begin, _) = signals.begin_stop(ticket, false);
    assert!(matches!(begin, BeginStopOutcome::Started(_)));
    assert!(fixture.control.job_stop().is_owed());
}

#[test]
fn wait_job_event_efault_and_wnowait_keep_latch() {
    let fixture = native_exec_fixture();
    let parent_key = root_key(&fixture);
    let sigstop = LinuxSignal::for_signal_number(19).unwrap();
    let saved = words(fixture.address);

    // Fork a real child so `consume_wait(parent_key, Exact(child_key))` genuinely
    // matches the child latch when `finish_wait_job_event` tries to consume it.
    let child_key = {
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
                &saved,
                &mut service,
            )
            .unwrap();
        let LifecycleOutcome::Returned { result, .. } = entry.fork(ProcessForkChildTid::NONE)
        else {
            panic!("expected fork return");
        };
        fixture
            .runtime
            .namespace_child_key(parent_key, result.raw() as u32)
            .unwrap()
    };
    let (child_signals, child_rec) = {
        let graph = fixture.runtime.graph.lock();
        let resources = graph.owner.task(child_key).unwrap().native().resources();
        (resources.signals().clone(), resources.members[0].record)
    };
    let _ = child_signals.set_job_reach(JobReach::Ring);
    let _ = child_signals
        .enqueue_with_effects(child_key, Signal::STOP, None, None, false)
        .unwrap();
    let Some(crate::native_process_signals::CheckpointDelivery::Stop(ticket)) =
        child_signals.take_checkpoint_delivery(child_rec, SigBlockMask::NONE, false)
    else {
        panic!("expected Stop");
    };
    let (BeginStopOutcome::Started(epoch), _) = child_signals.begin_stop(ticket, false) else {
        panic!("expected Started");
    };
    let _ = child_signals.park_member_for_stop(child_rec, epoch);

    // WNOWAIT (consume = false) peeks without draining the latch.
    assert_eq!(
        child_signals.wait_job_event(true, false, false),
        Some(JobReport::Stopped(sigstop))
    );
    assert_eq!(
        child_signals.wait_job_event(true, false, false),
        Some(JobReport::Stopped(sigstop))
    );

    // Faulting copyout in finish_wait_job_event returns EFAULT and keeps the latch.
    let mut service = fixture.service();
    service.refuse_copy = true;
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
            &saved,
            &mut service,
        )
        .unwrap();
    let query = WaitQuery {
        target: WaitTarget::Any,
        class: WaitChildClass::All,
        exited: false,
        job_control: WaitJobControl {
            stopped: true,
            continued: false,
        },
    };
    let outcome = entry.finish_wait_job_event(
        query,
        UserVa::new(1), // unmapped fault address
        PendingWaitOutput::Wait4 {
            rusage: UserVa::new(0),
        },
        &fixture.address,
        NativeJobEvent {
            child_key,
            namespace_pid: 42,
            ruid: 0,
            report: JobReport::Stopped(sigstop),
        },
    );
    assert!(
        matches!(outcome, Err(NativeFailure::Fault)),
        "expected NativeFailure::Fault (EFAULT)"
    );
    drop(entry);
    assert_eq!(
        child_signals.wait_job_event(true, false, true),
        Some(JobReport::Stopped(sigstop)),
        "EFAULT on wait status copy must not consume the stop latch"
    );
    assert_eq!(child_signals.wait_job_event(true, false, true), None);
}

#[test]
fn futex_stop_interrupt_retains_untimed_ifsarestart_and_timed_never() {
    for timed in [false, true] {
        let fixture = native_exec_fixture();
        let address = 0x4000u64;
        let source = BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        };
        let record_id = fixture.record.id;
        let guard = fixture.zone.short_lock(
            ZoneTables::<ParkedContextWords>::bucket_of_with_context(1, address),
            &NativeBucketWait {
                lifetime: core::marker::PhantomData,
                probe: None,
            },
        );
        let seq = fixture.zone.next_seq(record_id);
        fixture
            .zone
            .set_deadline(record_id, if timed { 10_000 } else { 0 });
        fixture
            .zone
            .enqueue(&guard, record_id, seq, 1, address, u32::MAX, 0)
            .unwrap();
        // SAFETY: fixture holds this exact OnCpu record under its bucket guard.
        unsafe {
            *fixture.zone.record(record_id).ctx_mut() = words(fixture.address);
        }
        let binding = carrick_core::entry::binding(&fixture.task.execution, &fixture.task.mm);
        let start = carrick_core::entry::prepare_handoff(binding, source, record_id).unwrap();
        assert!(
            carrick_core::entry::publish_handoff_park(
                start,
                &guard,
                carrick_el1_abi::EntryRecordGeneration(seq),
                &OwedPasses::new(),
            )
            .is_some()
        );
        drop(guard);
        assert!(matches!(
            fixture.zone.record(record_id).claim(),
            Claim::Parked { .. }
        ));

        let mut service = fixture.service();
        interrupt_member_wait(
            &fixture.runtime,
            fixture.zone,
            fixture.slot,
            &mut service,
            fixture.record,
            None,
        )
        .unwrap();

        let expected = if timed {
            let deadline = carrick_guest_arch::CounterTick::new(10_000);
            (
                RestartClass::Never,
                InterruptedRerun::RestartSyscall(RestartBlock::Futex { deadline }),
            )
        } else {
            (RestartClass::IfSaRestart, InterruptedRerun::Entry)
        };
        let key = root_key(&fixture);
        let graph = fixture.runtime.graph.lock();
        let resources = graph.owner.task(key).unwrap().native().resources();
        let retained = resources
            .interrupted_child_waits
            .get(&fixture.record)
            .expect("futex stop interrupt must retain InterruptedChildWait");
        assert_eq!((retained.class, retained.rerun), expected);
        assert!(retained.words.is_some(), "the interrupted call's context");
    }
}

#[test]
fn j5a_restart_block_and_poll_deadline_custody() {
    let fixture = native_exec_fixture();
    let saved = words(fixture.address);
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
            &saved,
            &mut service,
        )
        .unwrap();

    // restart_syscall with no retained block returns EINTR.
    assert_eq!(
        ProcessSignals::restart_syscall(&mut *entry),
        Err(carrick_syscall_abi::LINUX_EINTR)
    );

    // Handler install clears a retained restart block.
    entry.store_restart_block(RestartBlock::Poll {
        deadline: IpcCounterDeadline::at(12345),
    });
    assert!(entry.has_poll_restart_block());
    entry.clear_restart_block();
    assert!(!entry.has_poll_restart_block());

    // Infinite poll (raw 0) preserves IpcCounterDeadline::NONE across retain/take.
    ProcessNative::retain_poll_restart(&mut *entry, 7, Some(0));
    let retained = entry.take_interrupted_child_wait().unwrap();
    assert_eq!(retained.class, RestartClass::Never);
    if let InterruptedRerun::RestartSyscall(block) = retained.rerun {
        entry.store_restart_block(block);
    } else {
        panic!("expected RestartSyscall(Poll)");
    }
    assert_eq!(
        ProcessNative::take_poll_restart_deadline(&mut *entry),
        Some(0),
        "infinite poll deadline must round-trip as raw 0 (NONE), not 1"
    );

    // Finite poll preserves its exact counter deadline.
    ProcessNative::retain_poll_restart(&mut *entry, 7, Some(99_999));
    let retained = entry.take_interrupted_child_wait().unwrap();
    if let InterruptedRerun::RestartSyscall(block) = retained.rerun {
        entry.store_restart_block(block);
    } else {
        panic!("expected RestartSyscall(Poll)");
    }
    assert_eq!(
        ProcessNative::take_poll_restart_deadline(&mut *entry),
        Some(99_999)
    );

    // A futex wait goes on to the deadline it had when the signal ended it,
    // once, and no other restart takes it (#4350).
    let deadline = carrick_guest_arch::CounterTick::new(77_777);
    let futex_call = carrick_guest_arch::NativeOrdinal::new(202);
    ProcessNative::retain_futex_restart(&mut *entry, 7, Some(deadline));
    let retained = entry.take_interrupted_child_wait().unwrap();
    assert_eq!(retained.class, RestartClass::Never);
    assert_eq!(retained.words.unwrap().syscall_return(), 7);
    let InterruptedRerun::RestartSyscall(block) = retained.rerun else {
        panic!("expected RestartSyscall(Futex)");
    };
    entry.store_restart_block(block);
    assert_eq!(
        ProcessNative::take_poll_restart_deadline(&mut *entry),
        None,
        "a poll must not take a futex wait's deadline"
    );
    assert!(ProcessNative::restart_futex_wait(&mut *entry, &mut || {
        futex_call
    }));
    assert_eq!(
        ProcessNative::take_relative_futex_wait(&mut *entry).map(|wait| wait.deadline),
        Some(deadline)
    );
    assert!(
        !ProcessNative::restart_futex_wait(&mut *entry, &mut || panic!("nothing to rename")),
        "a restart block is used once"
    );

    // A handler ends the wait: restart_syscall(2) then answers EINTR.
    entry.store_restart_block(RestartBlock::Futex { deadline });
    entry.clear_restart_block();
    assert!(!ProcessNative::restart_futex_wait(
        &mut *entry,
        &mut || panic!("nothing to rename")
    ));
    assert_eq!(
        ProcessSignals::restart_syscall(&mut *entry),
        Err(carrick_syscall_abi::LINUX_EINTR)
    );

    // Forwarded temporary mask survives peek_suspend_mask across JobStopPark.
    let usr1 = Signal::from_number(10).unwrap();
    assert!(ProcessNative::arm_wait_sigmask(&mut *entry, usr1.bit()));
    assert_eq!(entry.peek_suspend_mask(), Some(SigBlockMask::NONE));
    assert!(fixture.control.forwarded_wait_mask_armed());
    assert_eq!(fixture.control.blocked().0, usr1.bit());
    ProcessNative::disarm_wait_sigmask(&mut *entry);
    assert_eq!(fixture.control.blocked().0, 0);
}

#[test]
fn t0_before_t1_and_deferred_t0_effects() {
    let fixture = native_exec_fixture();
    let key = root_key(&fixture);
    let usr1 = Signal::from_number(10).unwrap();
    let signals = fixture
        .runtime
        .graph
        .lock()
        .owner
        .task(key)
        .unwrap()
        .native()
        .resources()
        .signals()
        .clone();
    let _ = signals.set_job_reach(JobReach::Ring);

    signals
        .install_action(
            key,
            usr1,
            Action {
                disposition: Disposition::Handler(HandlerAddress(0x400000)),
                ..Action::default()
            },
        )
        .unwrap();

    // T0 before T1: stop_wanted() is true and default SIGCONT does not interrupt.
    let _ = signals
        .enqueue_with_effects(key, Signal::STOP, None, None, false)
        .unwrap();
    assert!(signals.stop_wanted(fixture.record, SigBlockMask::NONE, false));
    let (_, cont_eff) = signals
        .enqueue_with_effects(key, Signal::CONT, None, None, false)
        .unwrap();
    assert_eq!(cont_eff.notify_parent, None);
    assert!(!signals.has_deliverable_with_init(fixture.record, SigBlockMask::NONE, false));
    assert!(!signals.stop_wanted(fixture.record, SigBlockMask::NONE, false));
}

/// #4350: a wait the host holds ends for a signal only if the sender's task
/// rings the owner-wait doorbell. Every way a thread can send one in ring must
/// ring it, and none may ring it for a thread that has no such wait.
#[test]
fn a_signal_for_a_member_in_a_host_wait_rings_the_senders_doorbell() {
    use carrick_personality_linux::signal::{
        SignalInfo, SignalProcessSelector, SignalRequest, SignalThreadSelector,
    };
    let usr1 = Signal::from_number(10).unwrap();
    for (waiting, thread_directed) in [(false, true), (true, true), (false, false), (true, false)] {
        let fixture = native_exec_fixture();
        let sibling = super::add_signal_sibling(&fixture, None, true);
        if waiting {
            sibling.control.enrol_host_wait();
        }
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
        let (request, info) = (SignalRequest::Deliver(usr1), SignalInfo::Generated(None));
        if thread_directed {
            sender
                .tgkill(
                    SignalThreadSelector::from_abi(41),
                    SignalThreadSelector::from_abi(42),
                    request,
                    info,
                )
                .unwrap();
        } else {
            sender
                .kill(SignalProcessSelector::from_abi(41), request, info)
                .unwrap();
        }
        assert!(sender.take_run_failure().is_none());
        drop(sender);
        assert_eq!(
            service.host_wait_rings,
            usize::from(waiting),
            "waiting {waiting}, thread-directed {thread_directed}"
        );
    }
}

/// #4350: a child's stop and continue send its parent `SIGCHLD`, which ends
/// the parent's host wait like any other signal.
#[test]
fn a_childs_stop_and_continue_ring_its_parents_host_wait() {
    use carrick_sched_core::process::job_control::{ChildJobNotification, JobEffects};
    let fixture = native_exec_fixture();
    let parent = root_key(&fixture);
    let saved = words(fixture.address);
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
            &saved,
            &mut service,
        )
        .unwrap();
    entry
        .rt_sigaction(
            Signal::CHLD,
            Some(Action {
                disposition: Disposition::Handler(HandlerAddress(0x4000)),
                ..Action::default()
            }),
        )
        .unwrap();
    let LifecycleOutcome::Returned { result, .. } = entry.fork(ProcessForkChildTid::NONE) else {
        panic!("expected fork return");
    };
    drop(entry);
    let child = fixture
        .runtime
        .namespace_child_key(parent, result.raw() as u32)
        .unwrap();
    let signals = fixture.runtime.current_signals(fixture.task).unwrap();
    let sigstop = LinuxSignal::for_signal_number(19).unwrap();
    let mut rung = 0;
    for waiting in [false, true] {
        if waiting {
            fixture.control.enrol_host_wait();
        }
        for notification in [
            ChildJobNotification::Stopped(sigstop),
            ChildJobNotification::Continued,
        ] {
            apply_job_effects_raw(
                &fixture.runtime,
                child,
                JobEffects {
                    notify_parent: Some(notification),
                    ..JobEffects::NONE
                },
                None,
                fixture.zone,
                fixture.slot,
                &mut service,
                Some(fixture.task),
            )
            .unwrap();
            rung += usize::from(waiting);
            assert_eq!(
                service.host_wait_rings, rung,
                "waiting {waiting}, {notification:?}"
            );
            // A handler takes it, so the next one is queued afresh.
            let (taken, ..) = signals
                .take_deliverable(fixture.record, SigBlockMask::NONE)
                .unwrap();
            assert_eq!(taken, Signal::CHLD);
        }
    }
}

/// #4350: the main thread takes a signal while it runs or is on its way
/// through the host. A thread the host loads has no record then, or one the
/// host claimed; it reads its signals before it sleeps. Only a ring thread the
/// host claimed may sleep there unseen (#4359), so its sibling takes the
/// signal, unless the host counts the wait.
#[test]
fn a_thread_on_its_way_through_the_host_takes_its_signal() {
    #[derive(Clone, Copy, Debug)]
    enum Main {
        NoRecord,
        HostLoaded,
        RingThread,
        CountedRingThread,
    }
    let usr1 = Signal::from_number(10).unwrap();
    for (main, takes) in [
        (Main::NoRecord, true),
        (Main::HostLoaded, true),
        (Main::RingThread, false),
        (Main::CountedRingThread, true),
    ] {
        let fixture = native_exec_fixture();
        let sibling = super::add_signal_sibling(&fixture, None, true);
        let zone = fixture.zone;
        let mut record = fixture.record;
        if matches!(main, Main::NoRecord | Main::HostLoaded) {
            // The host gives up the record it made for a kernel call.
            let identity = zone.record(record.id).identity();
            zone.free_record(record.id);
            if matches!(main, Main::HostLoaded) {
                record = zone.record_ref(zone.alloc_record(identity).unwrap());
                fixture.control.bind_zone_record(record);
            }
        }
        if !matches!(main, Main::NoRecord) {
            assert_eq!(
                zone.record(record.id).has_native_execution_owner(),
                !matches!(main, Main::HostLoaded),
            );
            let seq = zone.next_seq(record.id);
            zone.publish_park(record.id, seq);
            let claim = zone.claim_for_host(
                record,
                None,
                carrick_sched_core::Handback::Signal,
                &carrick_sched_core::BoundedSpin(0),
                &|_| panic!("the record waits for no object"),
                &carrick_sched_core::OwedPasses::new(),
            );
            assert!(
                matches!(
                    zone.record(record.id).claim(),
                    carrick_sched_core::Claim::Host { .. }
                ),
                "{main:?}: {claim:?}"
            );
        }
        if matches!(main, Main::CountedRingThread) {
            fixture.control.enrol_host_wait();
        }
        let process = root_key(&fixture);
        let signals = {
            let graph = fixture.runtime.graph.lock();
            let resources = graph.owner.task(process).unwrap().native().resources();
            resources.signals().clone()
        };
        signals
            .install_action(
                process,
                usr1,
                Action {
                    disposition: Disposition::Handler(HandlerAddress(0x4000)),
                    ..Action::default()
                },
            )
            .unwrap();
        let _ = signals
            .enqueue_with_effects(process, usr1, None, None, false)
            .unwrap();
        assert_eq!(
            [fixture.control, sibling.control].map(|thread| thread.given_signals().0 != 0),
            [takes, !takes],
            "{main:?}"
        );
    }
}

/// #4366: a signal ends a wait in ring whoever loads the thread. The ring puts
/// its own thread back on a run queue. A thread the host loads goes back to
/// the host, whose lane it leaves the guest for; it was left asleep.
#[test]
fn a_signal_ends_a_pipe_read_of_a_thread_the_host_loads() {
    let usr1 = Signal::from_number(10).unwrap();
    for ring_thread in [true, false] {
        let fixture = native_exec_fixture();
        let sibling = super::add_signal_sibling(&fixture, None, false);
        let zone = fixture.zone;
        if ring_thread {
            assert!(zone.mark_native_owned(sibling.record.id));
        }
        // The shared fixture pins the sibling to the leader's CPU.
        zone.record(sibling.record.id).set_affinity(0b11);
        let (region, ..) =
            super::terminal_entry_tests::park_sibling_in_a_pipe_read(&fixture, &sibling);
        let process = root_key(&fixture);
        let signals = {
            let graph = fixture.runtime.graph.lock();
            let resources = graph.owner.task(process).unwrap().native().resources();
            resources.signals().clone()
        };
        signals
            .install_action(
                process,
                usr1,
                Action {
                    disposition: Disposition::Handler(HandlerAddress(0x4000)),
                    ..Action::default()
                },
            )
            .unwrap();
        {
            let mut service = fixture.service();
            service.native_ipc = Some(region);
            let mut root = fixture
                .runtime
                .enter_registered(
                    fixture.registry,
                    BornInZoneSource {
                        zone,
                        slot: fixture.slot,
                    },
                    fixture.task,
                    fixture.address,
                    &(fixture.make_words)(fixture.address),
                    &mut service,
                )
                .unwrap();
            root.tgkill(
                SignalThreadSelector::from_abi(41),
                SignalThreadSelector::from_abi(zone.record(sibling.record.id).identity().tid),
                SignalRequest::Deliver(usr1),
                SignalInfo::Generated(None),
            )
            .unwrap();
            assert!(root.take_run_failure().is_none());
        }
        let mut handed_to_host = Vec::new();
        zone.take_completion_handbacks(&carrick_sched_core::ShortLockSpin, &mut |record| {
            handed_to_host.push(record)
        });
        let claim = zone.record(sibling.record.id).claim();
        if ring_thread {
            assert!(matches!(claim, Claim::Queued { .. }), "{claim:?}");
            assert!(handed_to_host.is_empty());
        } else {
            assert!(matches!(claim, Claim::Host { .. }), "{claim:?}");
            assert_eq!(handed_to_host, [sibling.record]);
        }
        assert_eq!(
            zone.record(sibling.record.id).handback(),
            Some(carrick_sched_core::Handback::Signal)
        );
    }
}
