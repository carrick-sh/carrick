//! Carrier-side tests of the kernel continuation model: the six that name
//! `crate::hvpatch`, the neutral host pending store, or executor internals, and so stay
//! with the carrier while the model itself lives in
//! `carrick_kernel::kernel::continuation`.

use std::sync::Arc;

use carrick_abi::{LinuxCloneFlags, SigSet, WaitSigMask};
use carrick_hal::ThreadId;

use crate::compat::SyscallArgs;
use carrick_kernel::dispatch::{DispatchOutcome, FdWaitCompletion, SyscallRequest, WaitFds};
use carrick_kernel::kernel::continuation::test_support::{
    DISPATCH_FAMILIES, await_event, bootstrap, capture, publish,
};
use carrick_kernel::kernel::continuation::*;
use carrick_kernel::kernel::{ClonePlan, Scheduler};

#[test]
fn hvpatch_launch_callgraph_never_constructs_the_compatibility_loop_future() {
    let source = include_str!("../binding.rs");
    // INVERTED for the fork-closure deletion. This used to bound the launch
    // entry between `launch_vcpu_until_exit` and `PreparedInitialRunnerTask`
    // and assert the HVPatch arm came first. Both are deleted: there is no
    // compatibility launch entry left to come second, so the invariant is
    // now that none of that text exists at all. Asserting ABSENCE is the
    // only form that keeps gating once the text is gone — a `split_once` on
    // absent text would hand the whole file to the next assertion.
    for deleted in [
        "fn launch_vcpu_until_exit",
        "fn launch_compatibility_vcpu_future",
        "fn run_vcpu_until_exit",
        "fn run_vcpu_until_exit_inner",
    ] {
        assert!(
            !source.contains(deleted),
            "the welded-thread vCPU loop is retired; `{deleted}` must not exist"
        );
    }
    // `prepare_initial_runner_handoff` and its `PreparedInitialRunnerTask`
    // are NOT part of that chain: `launch_persistent_hvpatch_job` calls them
    // to publish the initial task state and claim its start gate. Deleting
    // them with the welded loop was caught by the compiler, not by a test.
    for shared in [
        "fn prepare_initial_runner_handoff",
        "struct PreparedInitialRunnerTask",
    ] {
        assert!(
            source.contains(shared),
            "the persistent launcher's initial handoff `{shared}` must survive"
        );
    }
    let logical_job = source
        .split_once("fn prepare_hvpatch_logical_job")
        .expect("reusable logical-job constructor")
        .1
        .split_once("fn launch_persistent_hvpatch_job")
        .expect("end of reusable logical-job constructor")
        .0;
    for required in [
        "HvpatchLoopJob::production",
        "HvpatchTaskBinding::new_with_aarch64_backend",
    ] {
        assert!(
            logical_job.contains(required),
            "reusable HVPatch logical-job constructor omitted {required}"
        );
    }
    let typed_binding = include_str!("quantum.rs")
        .split_once("fn new_with_aarch64_backend")
        .expect("typed AArch64 task binding constructor")
        .1
        .split_once("fn inspect_aarch64_residency")
        .expect("end of typed AArch64 task binding constructor")
        .0;
    assert!(
        typed_binding.contains("Self::new_with_stage1_mm("),
        "the typed AArch64 binding must retain strong stage-1 MM admission"
    );

    let persistent = source
        .split_once("fn launch_persistent_hvpatch_job")
        .expect("persistent HVPatch launcher")
        .1
        .split_once("fn trap_watchdog_decision")
        .expect("end of persistent launcher")
        .0;
    for prohibited in [
        "run_vcpu_until_exit_inner",
        "OwnerThreadEngine",
        "std::thread::Builder",
    ] {
        assert!(
            !persistent.contains(prohibited),
            "persistent HVPatch launch retained compatibility authority {prohibited}"
        );
    }
    for required in [
        "prepare_hvpatch_logical_job",
        "prepare_submission",
        "start_persistent_pool",
        "dormant.activate",
    ] {
        assert!(
            persistent.contains(required),
            "persistent HVPatch launch omitted production edge {required}"
        );
    }
    let proof = persistent
        .find("logical.activation_proof()")
        .expect("consumed Kernel start-gate proof");
    let start = persistent
        .find("start_persistent_pool(")
        .expect("pool start");
    let activate = persistent
        .find("dormant.activate")
        .expect("queue activation");
    let rollback = persistent
        .find("if started_pool")
        .expect("new-pool-only rollback guard");
    let shutdown = persistent
        .find("shutdown_persistent_pool()")
        .expect("new pool close/join rollback");
    assert!(proof < start && start < activate && activate < rollback && rollback < shutdown);

    let executor_source = include_str!("../executor/binding.rs");
    let worker_prepare = executor_source
        .split_once("fn prepare_hvpatch_submission")
        .expect("worker-held HVPatch preparation API")
        .1
        .split_once("pub trait TaskBindingResolver")
        .expect("end of worker-held preparation API")
        .0;
    assert!(worker_prepare.contains("self.current"));
    assert!(worker_prepare.contains("Some(current)"));
    assert!(!worker_prepare.contains("bindings.get(&grant)"));
}

#[test]
fn static_hvpatch_continuation_closure_forbids_host_blocking_authority() {
    let continuation_source = include_str!("../../../../carrick-kernel/src/kernel/continuation.rs")
        .split("#[cfg(test)]\npub(crate) mod tests")
        .next()
        .expect("production continuation source");
    for prohibited in [
        "libc::wait",
        "libc::waitpid",
        "libc::kill",
        "libc::nanosleep",
        "ThreadWaiter",
        "make_readiness_pipe",
        "wait_for_event",
        "Duration::from_millis(2)",
        "Duration::from_secs(24 * 60 * 60)",
    ] {
        assert!(
            !continuation_source.contains(prohibited),
            "HVPatch continuation path retains prohibited host-blocking authority: {prohibited}"
        );
    }
    // 18 dispatch-produced families + `VforkParent`. The retained
    // `BlockingOpen` family owns a descriptor reservation while a FIFO open
    // is parked. It was 20 until the
    // host-pid `WaitOnProcExit`/`WaitOnProcState` families went with the
    // retired 1:1 native lane; their event codes (12, 13) stay retired rather
    // than being renumbered, so this census is the family COUNT, not the code
    // range.
    assert_eq!(DISPATCH_FAMILIES.len() + 1, 19);
    // The retired 1:1 native lane's host-pid wait is gone from the
    // continuation path: no outcome, no family, no selector, and no
    // "reject a host wait on HVPatch" guard, because the types can no longer
    // spell a Darwin pid here at all.
    for deleted in [
        "WaitOnProcExit",
        "WaitOnProcState",
        "HostPid",
        "HostProcessWaitOnHvpatch",
    ] {
        assert!(
            !continuation_source.contains(deleted),
            "the retired native lane's host-pid wait is deleted; `{deleted}` must not exist"
        );
    }
    // The transitional runner pool and its ambient thread-locals are gone.
    // Nothing on the persistent executor ever published them, so every read
    // already answered None/false; they are deleted rather than left as a
    // second, silently-inert executor identity.
    for deleted in [
        "TransitionalDedicatedRunner",
        "TransitionalRunnerPool",
        "TransitionalWorkerContext",
        "TransitionalWorkerKick",
        "run_task_quantum",
        "CURRENT_RUNNER_WORKER",
        "CURRENT_RUNNER_JOB",
        "LogicalTaskReceipt",
    ] {
        assert!(
            !continuation_source.contains(deleted),
            "the transitional runner pool is retired; `{deleted}` must not exist"
        );
    }
    assert!(!continuation_source.contains("TaskQuantumSource"));
    assert!(!continuation_source.contains("fallback_fd"));
    // REPOINTED for the fork-closure deletion. `scheduler.request_preemption()`
    // was the transitional pool's carrier-timer policy hook and its only
    // production caller; the persistent executor owns preemption itself
    // through its own `need_resched` flag, so the invariant is asserted
    // where it now lives.
    let executor_source = include_str!("../executor/pool.rs");
    assert!(
        executor_source.contains("self.need_resched.store(true, Ordering::Release);"),
        "the persistent executor must own its own preemption request"
    );

    let loop_source = include_str!("../mod.rs");
    let prepare_suspend = loop_source
        .split("fn prepare_hvpatch_continuation")
        .nth(1)
        .and_then(|tail| tail.split("fn persistent_block_exit").next())
        .expect("engine-free HVPatch continuation preparation");
    for required in [
        "ContinuationCapture::from_lease",
        "BlockedContinuation::from_dispatch_outcome",
        "BlockedContinuation::from_vfork_parent",
        "install_temporary_signal_mask",
    ] {
        assert!(
            prepare_suspend.contains(required),
            "engine-free continuation preparation misses {required}"
        );
    }
    // INVERTED for the fork-closure deletion. The engine-owning welded loop
    // and its `suspend_hvpatch_continuation` adapter used to be bounded and
    // inspected here for product boundaries and prohibited host-blocking
    // authority. `launch_vcpu_until_exit` returned unconditionally at its
    // first statement, so none of that ran; the persistent executor reaches
    // the same continuation through `persistent_block_exit`. The surviving
    // invariant is that the welded chain does not exist at all.
    for deleted in [
        "fn suspend_hvpatch_continuation",
        "async fn yield_hvpatch_quantum",
        "fn run_vcpu_until_exit",
        "fn launch_vcpu_until_exit",
        "struct OwnerThreadEngine",
        "enum CompatibilityThreadWaiter",
    ] {
        assert!(
            !loop_source.contains(deleted),
            "the welded-thread vCPU loop is retired; `{deleted}` must not exist"
        );
    }
    let dispatch = loop_source
        .split("fn redispatch_threaded_syscall_for_executor_inner")
        .nth(1)
        .and_then(|tail| tail.split("\n    fn install_hvpatch_host_alias").next())
        .expect("dispatch service body");
    assert!(
        dispatch.contains("continuation::split_blocking_dispatch_outcome(outcome)"),
        "HVPatch must split blocking outcomes through the typed blocking split at the dispatch seam"
    );
    assert!(
        dispatch.contains("BlockingDispatchSplit::Blocking(")
            && dispatch.contains("BlockingDispatchSplit::NonBlocking("),
        "HVPatch must route blocking and non-blocking halves through BlockingDispatchSplit"
    );
    let quiesce = include_str!("../quiesce.rs");
    let hvpatch_fork = quiesce
        .split("fn prepare_in_process_fork")
        .nth(1)
        .and_then(|tail| tail.split("#[cfg(test)]").next())
        .expect("HVPatch fork body");
    assert!(hvpatch_fork.contains("PreparedInProcessFork::SuspendVfork"));
    assert!(!hvpatch_fork.contains(".await"));
    assert!(!hvpatch_fork.contains("wait.wait_for_release"));
    let binding = include_str!("../binding.rs");
    let fork_wrapper = binding
        .split("fn complete_persistent_process_fork")
        .nth(1)
        .and_then(|tail| tail.split("fn finalize_persistent_process_terminal").next())
        .expect("persistent fork suspension wrapper");
    assert!(fork_wrapper.contains("HvpatchBlockInput::Vfork"));

    let threads = include_str!("../threads.rs");
    // INVERTED for the fork-closure deletion. This clause used to bound the
    // exec drain by the retired pool's ambient job thread-local and inspect
    // the executor-lease drain inside it. Only that pool ever published the
    // thread-local — never the persistent executor — so the branch never
    // ran, and the bounded drain beside it is the one that has always
    // executed. The surviving invariant is that guest-thread teardown
    // reacquires no retired runner identity.
    for deleted in [
        "TransitionalDedicatedRunner",
        "TransitionalWorkerContext",
        "await_hvpatch_sibling_jobs",
    ] {
        assert!(
            !threads.contains(deleted),
            "guest-thread teardown retains retired runner authority {deleted}"
        );
    }

    // Anchored on the reactor itself rather than on the Nth textual
    // occurrence of `ReadinessProbe::RecordLock`: an occurrence index
    // silently reaims at unrelated code the moment another match arm on
    // that variant is added anywhere earlier in the file (the diagnostic
    // renderer did exactly that), and a test that reaims is worse than no
    // test. This region is exactly the reactor body.
    let wait_service_source =
        include_str!("../../../../carrick-kernel/src/kernel/continuation/wait_service.rs");
    let record_reactor = wait_service_source
        .split("fn run_reactor")
        .nth(1)
        .and_then(|tail| tail.split("impl Drop for CarrierWaitServiceInner").next())
        .expect("shared record-lock reactor path");
    assert!(record_reactor.contains("try_drive_blocking_record_lock"));
    for prohibited in [
        "carrick_kernel::dispatch::drive_blocking_record_lock(",
        "F_SETLKW",
        "Condvar",
    ] {
        assert!(
            !record_reactor.contains(prohibited),
            "record-lock reactor retains blocking authority {prohibited}"
        );
    }

    let signal_source = include_str!("../signal.rs");
    assert!(signal_source.contains("deliver_pending_signal_with_restart"));
    assert!(loop_source.contains("continuation.install_temporary_signal_mask(context)"));
    // The resume path must stash the restart decision — but ONLY for a
    // completion the signal path itself produced. A Ready->Redispatch
    // resume stashing its default NoRestart vetoed SA_RESTART for the
    // redispatched syscall's own EINTR (waitrestart scenario A).
    assert!(loop_source.contains("let effects = result.take_resume_effects();"));
    assert!(loop_source.contains("self.continuation_restart = effects.restart;"));
    assert!(loop_source.contains("ContinuationResumeError::StaleFileSlot"));
    assert!(!loop_source.contains("TransitionalSchedulerKick"));
    assert!(!loop_source.contains("continuation_executor"));

    let net_source = include_str!("../../../../carrick-kernel/src/dispatch/net.rs");
    assert!(
        net_source.matches("this.assemble_wait(").count() >= 2,
        "pselect/ppoll must go through the ONE wait assembly, which classifies \
         every guest fd into a registration carrying both its host half and its \
         exact slot"
    );
    let wait_plan_source = include_str!("../../../../carrick-kernel/src/dispatch/wait_plan.rs");
    assert!(
        wait_plan_source.contains("self.wait_source_for(files, entry.fd, entry.requested)"),
        "the assembly classifies every requested fd at dispatch"
    );
    assert!(
        !net_source.contains("fn host_poll_target")
            && !net_source.contains("fn wait_target_for_poll"),
        "the two independently built wait lists and their -1 sentinel are retired"
    );
    let io_uring_source = include_str!("../../../../carrick-kernel/src/dispatch/ioring.rs");
    assert!(io_uring_source.contains("with_guest_slots(&files, [ring_fd, sqe.fd])"));
    // RETIRED with the 1:1 native lane's host-pid wait bodies: the only
    // `WaitFds` producer in `dispatch/proc.rs` was the retired lane's
    // `waitid(P_PIDFD)` park on a host pidfd, so there is no proc.rs fd
    // producer left to hold to this invariant. An `include_str!` clause whose
    // subject no longer exists is a test that reaims, so it is deleted rather
    // than loosened; the HVPatch `waitid` parks on the kernel graph
    // (`WaitOnHvpatchChild`), which carries no host fd at all.
    let proc_source = include_str!("../../../../carrick-kernel/src/dispatch/proc.rs");
    assert!(
        !proc_source.contains("WaitFds"),
        "proc.rs must not reintroduce a host-fd wait producer"
    );
    let fs_source = include_str!("../../../../carrick-kernel/src/dispatch/fs.rs");
    assert!(!fs_source.contains("WaitFdAuthority::Missing"));
    for required in [
        "captured_slot_authority(guest_fd)",
        "captured_slot_authority(fd)",
        "captured_slot_authority(fd.0)",
        "WaitFdAuthority::logical",
        "[in_fd.0, out_fd.0]",
        "complete_wait_fd_authority",
    ] {
        assert!(
            fs_source.contains(required),
            "fd producer misses {required}"
        );
    }
}

#[test]
fn logical_group_wait_dispatch_builds_an_any_child_continuation() {
    let _lane = carrick_kernel::dispatch::HvpatchLaneScope::force(false);
    let (process, root) = crate::hvpatch::process_context_for_tests(15_025);
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
    dispatcher.bind_hvpatch_process(Arc::new(process));
    let _child = root
        .kernel()
        .reserve_fork(
            &root,
            ClonePlan::from_flags(LinuxCloneFlags::empty()).unwrap(),
            "group-wait-child".to_owned(),
            None,
        )
        .unwrap()
        .prepare_reference(ThreadId::synthetic_for_tests(15_026))
        .unwrap()
        .commit()
        .unwrap()
        .into_parts()
        .unwrap()
        .0;
    let root = root
        .kernel()
        .context(root.task().key().id, root.thread().key().tid)
        .unwrap();
    let generation = publish(&root, 0x325);
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x4000, vec![0; 0x100]);
    let outcome = dispatcher
        .dispatch(
            &root,
            SyscallRequest::new(260, SyscallArgs::from([0, 0, 0, 0, 0, 0])),
            &mut memory,
            &crate::compat::CompatReporter::default(),
        )
        .unwrap();
    assert!(matches!(
        &outcome,
        DispatchOutcome::WaitOnHvpatchChild { target: None, .. }
    ));
    let continuation =
        BlockedContinuation::from_dispatch_outcome(outcome, capture(&root, generation))
            .expect("group wait must build without StaleChildSelector");
    assert_eq!(
        continuation.child_selector(),
        Some(ChildSelector::AnyChildOf(root.task().key()))
    );
}

#[test]
fn host_slot_signal_is_reserved_and_cancelled_into_exact_kernel_ownership() {
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "host_slot_signal_is_reserved_and_cancelled_into_exact_kernel_ownership",
    );
    let (_kernel, context) = bootstrap(153_693);
    let generation = publish(&context, 0x708);
    let signal = carrick_kernel::kernel::LinuxSignal::for_signal_number(10).expect("SIGUSR1");
    let persistent = SigSet::EMPTY.with(10);
    context.signal_authority().set_blocked(persistent);
    let mut action = carrick_abi::LinuxSigaction::empty();
    action.sa_handler = 0x3330;
    context.signal_authority().install_action(signal, action);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::Replace(SigSet::EMPTY),
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("continuation");
    let tid = context.thread().key().tid.raw();
    _signal_guard.publish_pending_for(tid, 10);
    let event = SignalReadinessProbe::from_continuation(&continuation)
        .event()
        .expect("host-slot readiness reservation");
    assert_eq!(event.reserved_signal().expect("reservation").signum(), 10);
    drop(event);
    assert_eq!(
        _signal_guard.take_pending_for(tid),
        0,
        "imported host ownership is not duplicated back into the lossy host bitmask"
    );
    let replay = context
        .signal_authority()
        .reserve_deliverable_for_wait(WaitSigMask::Replace(SigSet::EMPTY))
        .expect("abandoned reservation remains exact in Kernel pending state");
    assert_eq!(replay.signum(), 10);
    assert_eq!(replay.action(), action);
}

#[test]
fn serial_host_periodic_process_timer_keeps_other_threads_sleep_deadline() {
    use carrick_abi::LinuxTimespec;
    use carrick_core_abi::{
        EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding, SnapshotGeneration,
    };
    use carrick_el1_linux::native_process_runtime::host_test_support::{
        NativeSignalFixture, take_signal_copies,
    };
    use carrick_guest_mem::GuestMemory;
    use std::time::{Duration, Instant};
    use zerocopy::IntoBytes;
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_periodic_process_timer_keeps_other_threads_sleep_deadline",
    );

    let (kernel, leader) = bootstrap(153_799);
    let sleeper = kernel
        .reserve_thread_clone(
            &leader,
            ClonePlan::from_flags(
                LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
            )
            .unwrap(),
            None,
        )
        .unwrap()
        .prepare(ThreadId::synthetic_for_tests(153_800))
        .unwrap()
        .commit()
        .unwrap()
        .into_context()
        .unwrap();
    let control = sleeper.thread().control_slot();
    control.bind_zone_record(carrick_sched_core::RecordRef {
        id: carrick_sched_core::RecordId::from_raw(7).unwrap(),
        incarnation: 13,
    });
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let leader_generation = publish(&leader, 0x718);
    let leader_binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(leader.thread().key().tid.raw() as u64),
        generation: SnapshotGeneration::from_raw(leader_generation.raw()),
        mm: EntryMmKey::from_raw(leader.shared().mm().id().raw()),
        thread_generation: EntryThreadGeneration::from_raw(leader.thread().key().serial.raw()),
    };
    let leader_fixture = NativeSignalFixture::new(
        leader_binding,
        EntryTaskKey::from_raw(leader.task().key().id.raw() as u64),
        carrick_core_abi::BirthSerial::of_task(leader.task().key().serial),
    );
    let leader_control = leader.thread().control_slot();
    leader_control.bind_zone_record(leader_fixture.record());
    let leader_custody =
        carrick_core::lifecycle::MemberControlCustody::retain(leader_control).unwrap();
    leader_custody.commit_registration();
    leader_custody.commit_native_signal_owner();
    leader_fixture.install_handler(14, false);
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x10000, vec![0; 0x1000]);
    memory
        .write_bytes(0x10100, LinuxTimespec::new(0, 80_000_000).as_bytes())
        .unwrap();
    let request = SyscallRequest::new(101, SyscallArgs::from([0x10100, 0, 0, 0, 0, 0]));
    let outcome = carrick_kernel::dispatch::SyscallDispatcher::new()
        .dispatch(
            &sleeper,
            request,
            &mut memory,
            &crate::compat::CompatReporter::default(),
        )
        .unwrap();
    assert!(matches!(outcome, DispatchOutcome::WaitOnSleep { .. }));
    let continuation = BlockedContinuation::from_dispatch_outcome(
        outcome,
        ContinuationCapture::new(
            &sleeper,
            publish(&sleeper, 0x719),
            request,
            RestartClass::Never,
        )
        .unwrap(),
    )
    .unwrap();
    let deadline = continuation.deadline().unwrap();
    for tick in 0..3 {
        _signal_guard.publish_process_timer_signal(14, None);
        assert!(_signal_guard.claim_unblocked_pending_for(
            leader.thread().key().tid.raw(),
            carrick_abi::SigBlockMask::NONE,
        ));
        assert_eq!(
            SignalReadinessProbe::from_continuation(&continuation).event(),
            None
        );
        if tick == 0 {
            let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
            let mut producer =
                super::super::signal_ingress_producer::HostSignalIngressProducer::new();
            assert_eq!(
                producer
                    .publish(
                        &queue,
                        super::super::signal_ingress_producer::HostIngressTarget::from_context(
                            &leader
                        ),
                        |tid| _signal_guard.take_pending_event_for(tid),
                    )
                    .unwrap(),
                super::super::signal_ingress_producer::HostIngressStep::Published
            );
            let mut frame = carrick_el1_abi::TrapFrame {
                esr: 0xfffd,
                elr: 0x400004,
                ..Default::default()
            };
            frame.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
            assert_eq!(leader_fixture.drain_and_deliver(&queue, &mut frame).0, 1);
            assert_eq!(frame.elr, 0x7000, "SIGALRM handler runs on the leader");
            assert_eq!(take_signal_copies().len(), 1);
        } else {
            assert_eq!(
                _signal_guard
                    .take_pending_event_for(leader.thread().key().tid.raw())
                    .unwrap()
                    .signum,
                14
            );
        }
        assert_eq!(continuation.deadline(), Some(deadline));
        std::thread::sleep(Duration::from_millis(15));
    }
    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
    assert!(Instant::now() >= deadline);
    assert!(matches!(
        continuation
            .resume(ContinuationEvent::Timeout, &sleeper)
            .unwrap()
            .completion,
        ContinuationCompletion::ReturnWithGuestWrites(0, _)
    ));
}

#[test]
fn serial_host_native_forwarded_read_publishes_distinct_ingress_domains() {
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_native_forwarded_read_publishes_distinct_ingress_domains",
    );
    let (_kernel, context) = bootstrap(153_694);
    let generation = publish(&context, 0x709);
    let control = context.thread().control_slot();
    control.bind_zone_record(carrick_sched_core::RecordRef {
        id: carrick_sched_core::RecordId::from_raw(7).unwrap(),
        incarnation: 13,
    });
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("forwarded read continuation");
    let tid = context.thread().key().tid.raw();
    let _ = _signal_guard.take_pending_event_for(tid);
    _signal_guard.publish_pending_for(tid, 2);
    let event = SignalReadinessProbe::from_continuation(&continuation)
        .event()
        .expect("signal wakes forwarded read");
    assert!(matches!(event, ContinuationEvent::Signal));
    let queue = carrick_el1_abi::SignalIngressQueue::<2>::new();
    let mut producer = super::super::signal_ingress_producer::HostSignalIngressProducer::new();
    let target = super::super::signal_ingress_producer::HostIngressTarget::from_context(&context);
    assert_eq!(
        producer
            .publish(&queue, target, |tid| _signal_guard
                .take_pending_event_for(tid))
            .unwrap(),
        super::super::signal_ingress_producer::HostIngressStep::Published
    );
    let event = queue.take().unwrap();
    assert_eq!(event.signal().number(), 2);
    assert_eq!(event.scope(), carrick_el1_abi::ExternalSignalScope::Thread);
    assert_eq!(event.binding().generation.raw(), 1);
    assert_eq!(event.process_birth(), None);
    assert_eq!(event.process_target(), None);
    assert_eq!(_signal_guard.take_pending_for(tid), 0);

    _signal_guard.publish_process_signal(2);
    let proc_wake = SignalReadinessProbe::from_continuation(&continuation)
        .event()
        .expect("process signal wakes forwarded read");
    assert!(matches!(proc_wake, ContinuationEvent::Signal));
    let target = super::super::signal_ingress_producer::HostIngressTarget::from_context(&context);
    assert_eq!(
        producer
            .publish(&queue, target, |tid| _signal_guard
                .take_pending_event_for(tid))
            .unwrap(),
        super::super::signal_ingress_producer::HostIngressStep::Published
    );
    let proc_event = queue.take().unwrap();
    let expected_birth = carrick_core_abi::BirthSerial::of_task(context.task().key().serial);
    assert_eq!(proc_event.signal().number(), 2);
    assert_eq!(
        proc_event.scope(),
        carrick_el1_abi::ExternalSignalScope::Process
    );
    assert_eq!(proc_event.binding().generation.raw(), 1);
    assert_eq!(proc_event.process_birth(), Some(expected_birth));
    assert_ne!(proc_event.binding().generation.raw(), expected_birth.raw());
    assert_eq!(
        proc_event.process_target(),
        carrick_el1_abi::ExternalProcessTarget::new(
            carrick_core_abi::EntryTaskKey::from_raw(context.task().key().id.raw() as u64),
            expected_birth,
        )
    );
    assert_eq!(_signal_guard.take_pending_for(tid), 0);
}

#[test]
fn serial_host_native_forwarded_read_keeps_bridge_signal_for_ingress() {
    use carrick_core_abi::{
        BirthSerial, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        SnapshotGeneration,
    };
    use carrick_el1_linux::native_process_runtime::host_test_support::{
        NativeSignalFixture, take_signal_copies,
    };
    use carrick_personality_linux::signal::arm;
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_native_forwarded_read_keeps_bridge_signal_for_ingress",
    );

    for (restart, eligible, nr, tid_number) in [
        (false, true, 63, 153_694),
        (true, true, 63, 153_695),
        (true, false, 207, 153_696),
    ] {
        let (_kernel, context) = bootstrap(tid_number);
        let generation = publish(&context, 0x709);
        let process_birth = BirthSerial::of_task(context.task().key().serial);
        assert_eq!(generation.raw(), 1);
        assert_eq!(process_birth.raw(), 5);
        assert_ne!(generation.raw(), process_birth.raw());
        let control = context.thread().control_slot();
        let binding = ExecutionBinding {
            task: EntryTaskKey::from_raw(context.thread().key().tid.raw() as u64),
            generation: SnapshotGeneration::from_raw(generation.raw()),
            mm: EntryMmKey::from_raw(context.shared().mm().id().raw()),
            thread_generation: EntryThreadGeneration::from_raw(context.thread().key().serial.raw()),
        };
        let fixture = NativeSignalFixture::new(
            binding,
            EntryTaskKey::from_raw(context.task().key().id.raw() as u64),
            process_birth,
        );
        control.bind_zone_record(fixture.record());
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        fixture.install_sigint_handler(restart);
        let continuation = BlockedContinuation::from_dispatch_outcome(
            DispatchOutcome::WaitOnFds {
                fds: WaitFds::empty(),
                timeout: (!eligible).then_some(std::time::Duration::from_secs(5)),
                sig_mask: WaitSigMask::NONE,
                completion: FdWaitCompletion::Fd { on_timeout: 0 },
            },
            ContinuationCapture::new(
                &context,
                generation,
                SyscallRequest::new(nr, SyscallArgs([0x1234, 0, 0, 0, 0, 0])),
                RestartClass::RestartSyscall,
            )
            .unwrap(),
        )
        .expect("forwarded read continuation");
        assert_eq!(continuation.native_restart_eligible(), eligible);
        let tid = context.thread().key().tid.raw();
        _signal_guard.publish_process_signal(2);
        let event = SignalReadinessProbe::from_continuation(&continuation)
            .event()
            .expect("signal wakes forwarded read");
        assert!(matches!(event, ContinuationEvent::Signal));
        let mut interrupted = continuation.resume(event, &context).unwrap();
        assert!(interrupted.reserved_signal().is_none());
        assert!(matches!(
            interrupted.completion,
            ContinuationCompletion::Errno(carrick_syscall_abi::LINUX_EINTR)
        ));
        assert!(interrupted.take_resume_effects().reserved_signal.is_none());
        let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
        let mut producer = super::super::signal_ingress_producer::HostSignalIngressProducer::new();
        let target =
            super::super::signal_ingress_producer::HostIngressTarget::from_context(&context);
        assert_eq!(
            producer
                .publish(&queue, target, |tid| _signal_guard
                    .take_pending_event_for(tid))
                .unwrap(),
            super::super::signal_ingress_producer::HostIngressStep::Published
        );
        let mut frame = carrick_el1_abi::TrapFrame {
            esr: if eligible { 0xfffe } else { 0xfffd },
            elr: 0x400004,
            far: 0x1234,
            ..Default::default()
        };
        frame.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
        frame.x[8] = nr;
        let (drained, route) = fixture.drain_and_deliver(&queue, &mut frame);
        assert_eq!(drained, 1);
        assert_eq!(route, None, "handler delivery continues toward EL0");
        assert_eq!(frame.elr, 0x7000, "handler must run before return to EL0");
        let copies = take_signal_copies();
        assert_eq!(copies.len(), 1);
        let (sp, bytes) = &copies[0];
        let saved = arm::decode(bytes, *sp, true).unwrap();
        assert_eq!(
            saved.pc.raw(),
            if restart && eligible {
                0x400000
            } else {
                0x400004
            }
        );
        assert_eq!(
            saved.regs[0],
            if restart && eligible {
                0x1234
            } else {
                carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64
            }
        );
        assert_eq!(_signal_guard.take_pending_for(tid), 0);
        if eligible {
            // An interrupted restart-class checkpoint with no handler to run
            // must transparently rewind its SVC instead of returning EINTR.
            let mut second = carrick_el1_abi::TrapFrame {
                esr: 0xfffe,
                elr: 0x500004,
                far: 0x4321,
                ..Default::default()
            };
            second.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
            second.x[8] = nr;
            let (drained, route) = fixture.drain_and_deliver(&queue, &mut second);
            assert_eq!((drained, route), (0, None));
            assert_eq!((second.elr, second.x[0]), (0x500000, 0x4321));
            assert!(take_signal_copies().is_empty());
        }
    }
}

#[test]
fn serial_host_empty_native_checkpoint_restarts_forwarded_read() {
    use carrick_core_abi::{
        BirthSerial, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        SnapshotGeneration,
    };
    use carrick_el1_linux::native_process_runtime::host_test_support::NativeSignalFixture;
    use carrick_sched_core::process::TaskSerial;
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_empty_native_checkpoint_restarts_forwarded_read",
    );

    let fixture = NativeSignalFixture::new(
        ExecutionBinding {
            task: EntryTaskKey::from_raw(153_830),
            generation: SnapshotGeneration::from_raw(1),
            mm: EntryMmKey::from_raw(1),
            thread_generation: EntryThreadGeneration::from_raw(1),
        },
        EntryTaskKey::from_raw(153_830),
        BirthSerial::of_task(TaskSerial::from_raw_u64(5).unwrap()),
    );
    fixture.install_sigint_handler(true);
    let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0xfffe,
        elr: 0x400004,
        far: 0x1234,
        ..Default::default()
    };
    frame.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
    frame.x[8] = 63;
    let (drained, route) = fixture.drain_and_deliver(&queue, &mut frame);
    assert_eq!((drained, route), (0, None));
    assert_eq!(
        frame.elr, 0x400000,
        "an empty 0xfffe checkpoint must transparently restart the read"
    );
    assert_eq!(frame.x[0], 0x1234);
}

#[test]
fn serial_host_native_owned_write_park_ignores_caught_sigalrm_until_sigkill() {
    use carrick_core_abi::{
        BirthSerial, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        SnapshotGeneration,
    };
    use carrick_el1_linux::native_process_runtime::host_test_support::NativeSignalFixture;
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_native_owned_write_park_ignores_caught_sigalrm_until_sigkill",
    );

    let (_kernel, context) = bootstrap(153_831);
    let generation = publish(&context, 0x741);
    let control = context.thread().control_slot();
    let binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(context.thread().key().tid.raw() as u64),
        generation: SnapshotGeneration::from_raw(generation.raw()),
        mm: EntryMmKey::from_raw(context.shared().mm().id().raw()),
        thread_generation: EntryThreadGeneration::from_raw(context.thread().key().serial.raw()),
    };
    let fixture = NativeSignalFixture::new(
        binding,
        EntryTaskKey::from_raw(context.task().key().id.raw() as u64),
        BirthSerial::of_task(context.task().key().serial),
    );
    control.bind_zone_record(fixture.record());
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    fixture.install_handler(14, false);
    let record = fixture.record();
    fixture.zone().publish_park(record.id, 1);
    let wait = carrick_kernel::kernel::continuation::ZoneWait::new(
        fixture.zone().mint_host_zone_park(record).unwrap(),
        1,
    );
    let write = BlockedContinuation::from_killable_owner_zone_park(
        ContinuationCapture::new(
            &context,
            generation,
            SyscallRequest::new(64, SyscallArgs([1, 0x1000, 16, 0, 0, 0])),
            RestartClass::Never,
        )
        .unwrap(),
        wait,
    );
    let tid = context.thread().key().tid.raw();
    _signal_guard.publish_process_timer_signal(14, None);
    let probe = SignalReadinessProbe::from_continuation(&write);
    assert_eq!(
        probe.event(),
        None,
        "SIGALRM with a handler must not wake a parked owned write"
    );
    assert!(
        _signal_guard.claim_unblocked_pending_for(tid + 1, carrick_abi::SigBlockMask::NONE,),
        "owned write park must not consume PROC_WAKE_OWNER for SIGALRM"
    );
    assert_eq!(
        _signal_guard
            .take_pending_event_for(tid + 1)
            .unwrap()
            .signum,
        14
    );
    _signal_guard.publish_process_signal(carrick_abi::LINUX_SIGKILL);
    let event = probe.event();
    // Clean the bridge even on a red witness, before asserting.
    let pending = _signal_guard.take_pending_event_for(tid);
    assert_eq!(
        event,
        Some(ContinuationEvent::OwnerCancelled(
            carrick_kernel::kernel::continuation::OwnerWaitCancellation::NativeFatal
        )),
        "SIGKILL must wake a parked owned write"
    );
    assert_eq!(pending.unwrap().signum, carrick_abi::LINUX_SIGKILL);
}

#[test]
fn serial_host_ignored_sigint_does_not_interrupt_forwarded_read() {
    use carrick_core_abi::{
        BirthSerial, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        SnapshotGeneration,
    };
    use carrick_el1_linux::native_process_runtime::host_test_support::NativeSignalFixture;
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_ignored_sigint_does_not_interrupt_forwarded_read",
    );

    let (_kernel, context) = bootstrap(153_832);
    let generation = publish(&context, 0x742);
    let control = context.thread().control_slot();
    let binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(context.thread().key().tid.raw() as u64),
        generation: SnapshotGeneration::from_raw(generation.raw()),
        mm: EntryMmKey::from_raw(context.shared().mm().id().raw()),
        thread_generation: EntryThreadGeneration::from_raw(context.thread().key().serial.raw()),
    };
    let fixture = NativeSignalFixture::new(
        binding,
        EntryTaskKey::from_raw(context.task().key().id.raw() as u64),
        BirthSerial::of_task(context.task().key().serial),
    );
    control.bind_zone_record(fixture.record());
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    fixture.ignore_signal(2);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        ContinuationCapture::new(
            &context,
            generation,
            SyscallRequest::new(63, SyscallArgs([0x1234, 0, 0, 0, 0, 0])),
            RestartClass::RestartSyscall,
        )
        .unwrap(),
    )
    .expect("forwarded read continuation");
    let tid = context.thread().key().tid.raw();
    _signal_guard.publish_process_signal(2);
    assert_eq!(
        SignalReadinessProbe::from_continuation(&continuation).event(),
        None,
        "a background job with SIGINT ignored must not wake with EINTR on Ctrl-C"
    );
    assert_eq!(_signal_guard.take_pending_for(tid), 2);
}

#[test]
fn serial_host_sibling_stealing_process_sigint_restarts_blocked_read() {
    use carrick_core_abi::{
        BirthSerial, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        SnapshotGeneration,
    };
    use carrick_el1_linux::native_process_runtime::host_test_support::{
        NativeSignalFixture, take_signal_copies,
    };
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_sibling_stealing_process_sigint_restarts_blocked_read",
    );

    let (_kernel, context) = bootstrap(153_833);
    let generation = publish(&context, 0x743);
    let control = context.thread().control_slot();
    let binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(context.thread().key().tid.raw() as u64),
        generation: SnapshotGeneration::from_raw(generation.raw()),
        mm: EntryMmKey::from_raw(context.shared().mm().id().raw()),
        thread_generation: EntryThreadGeneration::from_raw(context.thread().key().serial.raw()),
    };
    let fixture = NativeSignalFixture::new(
        binding,
        EntryTaskKey::from_raw(context.task().key().id.raw() as u64),
        BirthSerial::of_task(context.task().key().serial),
    );
    control.bind_zone_record(fixture.record());
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    fixture.install_sigint_handler(true);
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        ContinuationCapture::new(
            &context,
            generation,
            SyscallRequest::new(63, SyscallArgs([0x1234, 0, 0, 0, 0, 0])),
            RestartClass::RestartSyscall,
        )
        .unwrap(),
    )
    .expect("forwarded read continuation");
    _signal_guard.publish_process_signal(2);
    let event = SignalReadinessProbe::from_continuation(&continuation)
        .event()
        .expect("caught SIGINT wakes forwarded read");
    let interrupted = continuation.resume(event, &context).unwrap();
    assert!(matches!(
        interrupted.completion,
        ContinuationCompletion::Errno(carrick_syscall_abi::LINUX_EINTR)
    ));
    let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
    let mut producer = super::super::signal_ingress_producer::HostSignalIngressProducer::new();
    let target = super::super::signal_ingress_producer::HostIngressTarget::from_context(&context);
    assert_eq!(
        producer
            .publish(&queue, target, |tid| _signal_guard
                .take_pending_event_for(tid))
            .unwrap(),
        super::super::signal_ingress_producer::HostIngressStep::Published
    );
    // A running sibling hits an IRQ checkpoint after ingress drains; it must not
    // cause the blocked thread's 0xfffe checkpoint to return EINTR with no handler.
    let (drained, _stolen) = fixture.drain_and_steal_on_sibling(&queue);
    assert_eq!(drained, 1);
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0xfffe,
        elr: 0x400004,
        far: 0x1234,
        ..Default::default()
    };
    frame.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
    frame.x[8] = 63;
    let (_, route) = fixture.drain_and_deliver(&queue, &mut frame);
    assert_eq!(route, None);
    assert_ne!(
        frame.x[0],
        carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64,
        "blocked read must never return EINTR when a sibling raced the checkpoint"
    );
    let _ = take_signal_copies();

    // Even when a process-scope signal in the process pending set is taken by a
    // sibling before the blocked thread's 0xfffe checkpoint runs, the blocked
    // read must transparently restart.
    assert!(fixture.enqueue_process_signal_and_steal_on_sibling(2));
    let mut stolen_frame = carrick_el1_abi::TrapFrame {
        esr: 0xfffe,
        elr: 0x400004,
        far: 0x1234,
        ..Default::default()
    };
    stolen_frame.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
    stolen_frame.x[8] = 63;
    let (drained, route) = fixture.drain_and_deliver(&queue, &mut stolen_frame);
    assert_eq!((drained, route), (0, None));
    assert_eq!(
        (stolen_frame.elr, stolen_frame.x[0]),
        (0x400000, 0x1234),
        "sibling steal must transparently restart the blocked read"
    );
    assert!(take_signal_copies().is_empty());
}

#[test]
fn serial_host_pselect_stolen_signal_restores_mask_before_guest_sigprocmask() {
    use carrick_core_abi::{
        BirthSerial, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        SnapshotGeneration,
    };
    use carrick_el1_linux::native_process_runtime::host_test_support::{
        NativeSignalFixture, take_signal_copies,
    };
    use carrick_guest_mem::GuestMemory;
    use carrick_personality_linux::abi::thread::BlockedMask;
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_pselect_stolen_signal_restores_mask_before_guest_sigprocmask",
    );

    let (_kernel, context) = bootstrap(153_834);
    let generation = publish(&context, 0x744);
    let control = context.thread().control_slot();
    control.init_blocked(BlockedMask(2)); // persistent SIGINT block
    context.signal_authority().set_blocked(SigSet::from_raw(2));
    let binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(context.thread().key().tid.raw() as u64),
        generation: SnapshotGeneration::from_raw(generation.raw()),
        mm: EntryMmKey::from_raw(context.shared().mm().id().raw()),
        thread_generation: EntryThreadGeneration::from_raw(context.thread().key().serial.raw()),
    };
    let fixture = NativeSignalFixture::new(
        binding,
        EntryTaskKey::from_raw(context.task().key().id.raw() as u64),
        BirthSerial::of_task(context.task().key().serial),
    );
    fixture.install_sigint_handler(false);
    fixture.control_slot().init_blocked(BlockedMask(2));
    control.bind_zone_record(fixture.record());
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x10000, vec![0; 0x1000]);
    memory.write_bytes(0x10100, &0u64.to_ne_bytes()).unwrap();
    let request = SyscallRequest::new(73, SyscallArgs::from([0, 0, 0, 0x10100, 8, 0]));
    let outcome = carrick_kernel::dispatch::SyscallDispatcher::new()
        .dispatch(
            &context,
            request,
            &mut memory,
            &crate::compat::CompatReporter::default(),
        )
        .unwrap();
    let continuation = BlockedContinuation::from_dispatch_outcome(
        outcome,
        ContinuationCapture::new(&context, generation, request, RestartClass::Never).unwrap(),
    )
    .unwrap();
    let masks = continuation.signal_masks();
    _signal_guard.publish_process_signal(2);
    let event = SignalReadinessProbe::from_continuation(&continuation)
        .event()
        .expect("temporary pselect/ppoll mask admits SIGINT");
    let completed = continuation.resume(event, &context).unwrap();
    assert!(matches!(
        completed.completion,
        ContinuationCompletion::Errno(carrick_syscall_abi::LINUX_EINTR)
    ));
    let _ = _signal_guard.take_pending_event_for(context.thread().key().tid.raw());
    super::super::arm_native_forwarded_wait_mask(fixture.control_slot(), masks);
    assert!(fixture.control_slot().forwarded_wait_mask_armed());
    // The signal was stolen by a sibling before the checkpoint ran. The
    // registry's locked predicate must still demand a checkpoint so the
    // temporary mask does not outlive pselect/ppoll return.
    assert!(
        fixture.registry_signal_checkpoint_needed(),
        "armed forwarded wait mask must require a native return checkpoint"
    );
    let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0xfffd,
        elr: 0x400004,
        ..Default::default()
    };
    frame.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
    frame.x[8] = 73;
    let (drained, route) = fixture.drain_and_deliver(&queue, &mut frame);
    assert_eq!((drained, route), (0, None));
    assert!(!fixture.control_slot().forwarded_wait_mask_armed());
    assert_eq!(fixture.control_slot().blocked(), BlockedMask(2));

    // Guest subsequently calls sigprocmask(SIG_SETMASK, X); X must stick across
    // later signal checkpoints instead of being overwritten by the stale mask.
    let new_mask = BlockedMask(1 << (10 - 1));
    fixture.set_blocked_mask(new_mask);
    assert_eq!(fixture.control_slot().blocked(), new_mask);
    let mut later = carrick_el1_abi::TrapFrame {
        esr: 0xfffd,
        elr: 0x400008,
        ..Default::default()
    };
    let _ = fixture.drain_and_deliver(&queue, &mut later);
    assert_eq!(
        fixture.control_slot().blocked(),
        new_mask,
        "guest sigprocmask(SIG_SETMASK, X) after pselect must stick"
    );
    assert!(take_signal_copies().is_empty());
}

#[test]
fn serial_host_ppoll_temporary_mask_delivers_then_restores_blocked_sigint() {
    use carrick_core_abi::{
        BirthSerial, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        SnapshotGeneration,
    };
    use carrick_el1_linux::native_process_runtime::host_test_support::{
        NativeSignalFixture, take_signal_copies,
    };
    use carrick_guest_mem::GuestMemory;
    use carrick_personality_linux::abi::thread::BlockedMask;
    use carrick_personality_linux::signal::arm;
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_ppoll_temporary_mask_delivers_then_restores_blocked_sigint",
    );

    let (_kernel, context) = bootstrap(153_801);
    let generation = publish(&context, 0x720);
    let control = context.thread().control_slot();
    control.init_blocked(BlockedMask(2)); // persistent SIGINT block
    context.signal_authority().set_blocked(SigSet::from_raw(2));
    let binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(context.thread().key().tid.raw() as u64),
        generation: SnapshotGeneration::from_raw(generation.raw()),
        mm: EntryMmKey::from_raw(context.shared().mm().id().raw()),
        thread_generation: EntryThreadGeneration::from_raw(context.thread().key().serial.raw()),
    };
    let fixture = NativeSignalFixture::new(
        binding,
        EntryTaskKey::from_raw(context.task().key().id.raw() as u64),
        BirthSerial::of_task(context.task().key().serial),
    );
    fixture.install_sigint_handler(false);
    fixture.control_slot().init_blocked(BlockedMask(2));
    control.bind_zone_record(fixture.record());
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x10000, vec![0; 0x1000]);
    memory.write_bytes(0x10100, &0u64.to_ne_bytes()).unwrap();
    let request = SyscallRequest::new(73, SyscallArgs::from([0, 0, 0, 0x10100, 8, 0]));
    let outcome = carrick_kernel::dispatch::SyscallDispatcher::new()
        .dispatch(
            &context,
            request,
            &mut memory,
            &crate::compat::CompatReporter::default(),
        )
        .unwrap();
    assert!(matches!(outcome, DispatchOutcome::WaitOnFds { .. }));
    let continuation = BlockedContinuation::from_dispatch_outcome(
        outcome,
        ContinuationCapture::new(&context, generation, request, RestartClass::Never).unwrap(),
    )
    .unwrap();
    assert_eq!(
        continuation.signal_masks().temporary(),
        Some(WaitSigMask::Replace(SigSet::EMPTY))
    );
    // The host-side continuation uses the temporary mask. The native owner
    // must still save the persistent mask into the signal frame.
    let masks = continuation.signal_masks();
    _signal_guard.publish_process_signal(2);
    let event = SignalReadinessProbe::from_continuation(&continuation)
        .event()
        .expect("temporary ppoll mask admits SIGINT");
    assert!(matches!(event, ContinuationEvent::Signal));
    let completed = continuation.resume(event, &context).unwrap();
    assert!(matches!(
        completed.completion,
        ContinuationCompletion::Errno(carrick_syscall_abi::LINUX_EINTR)
    ));
    super::super::arm_native_forwarded_wait_mask(fixture.control_slot(), masks);
    let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
    let mut producer = super::super::signal_ingress_producer::HostSignalIngressProducer::new();
    assert_eq!(
        producer
            .publish(
                &queue,
                super::super::signal_ingress_producer::HostIngressTarget::from_context(&context),
                |tid| _signal_guard.take_pending_event_for(tid),
            )
            .unwrap(),
        super::super::signal_ingress_producer::HostIngressStep::Published
    );
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0xfffd,
        elr: 0x400004,
        ..Default::default()
    };
    frame.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
    frame.x[8] = 73;
    assert_eq!(fixture.drain_and_deliver(&queue, &mut frame).0, 1);
    assert_eq!(frame.elr, 0x7000);
    let copies = take_signal_copies();
    assert_eq!(copies.len(), 1);
    let (sp, bytes) = &copies[0];
    let saved = arm::decode(bytes, *sp, true).unwrap();
    assert_eq!(saved.mask.signals().bits(), 2);
    assert!(!fixture.control_slot().forwarded_wait_mask_armed());
}

#[test]
fn serial_host_two_live_reads_share_one_process_signal_wake() {
    use carrick_core_abi::{
        BirthSerial, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        SnapshotGeneration,
    };
    use carrick_el1_linux::native_process_runtime::host_test_support::{
        NativeSignalFixture, take_signal_copies,
    };
    use carrick_guest_mem::GuestMemory;
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_two_live_reads_share_one_process_signal_wake",
    );

    let (kernel, leader) = bootstrap(153_697);
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::new();
    dispatcher
        .activate_file_authority(Arc::clone(&leader.resources().files()))
        .unwrap();
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x10000, vec![0; 0x1000]);
    let reporter = crate::compat::CompatReporter::default();
    let pair = dispatcher
        .dispatch(
            &leader,
            SyscallRequest::new(59, SyscallArgs::from([0x10200, 0, 0, 0, 0, 0])),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert!(matches!(pair, DispatchOutcome::Returned { value: 0 }));
    let pair = memory.read_bytes(0x10200, 8).unwrap();
    let read_fd = i32::from_ne_bytes(pair[..4].try_into().unwrap()) as u64;
    let worker = kernel
        .reserve_thread_clone(
            &leader,
            ClonePlan::from_flags(
                LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
            )
            .unwrap(),
            None,
        )
        .unwrap()
        .prepare(ThreadId::synthetic_for_tests(153_698))
        .unwrap()
        .commit()
        .unwrap()
        .into_context()
        .unwrap();
    assert_eq!(leader.task().key(), worker.task().key());
    let mut continuations = Vec::new();
    let mut fixtures = Vec::new();
    for (context, marker) in [(&leader, 0x731), (&worker, 0x732)] {
        let generation = publish(context, marker);
        let binding = ExecutionBinding {
            task: EntryTaskKey::from_raw(context.thread().key().tid.raw() as u64),
            generation: SnapshotGeneration::from_raw(generation.raw()),
            mm: EntryMmKey::from_raw(context.shared().mm().id().raw()),
            thread_generation: EntryThreadGeneration::from_raw(context.thread().key().serial.raw()),
        };
        let fixture = NativeSignalFixture::new(
            binding,
            EntryTaskKey::from_raw(context.task().key().id.raw() as u64),
            BirthSerial::of_task(context.task().key().serial),
        );
        let control = context.thread().control_slot();
        control.bind_zone_record(fixture.record());
        let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
        custody.commit_registration();
        custody.commit_native_signal_owner();
        let request = SyscallRequest::new(63, SyscallArgs::from([read_fd, 0x10300, 1, 0, 0, 0]));
        let outcome = dispatcher
            .dispatch(context, request, &mut memory, &reporter)
            .unwrap();
        assert!(matches!(outcome, DispatchOutcome::WaitOnFds { .. }));
        continuations.push(
            BlockedContinuation::from_dispatch_outcome(
                outcome,
                ContinuationCapture::new(
                    context,
                    generation,
                    request,
                    RestartClass::RestartSyscall,
                )
                .unwrap(),
            )
            .unwrap(),
        );
        fixtures.push(fixture);
    }
    fixtures[0].install_sigint_handler(true);
    fixtures[1].install_sigint_handler(true);
    _signal_guard.publish_process_signal(2);
    let selected = continuations.remove(0);
    let other = continuations.remove(0);
    let event = SignalReadinessProbe::from_continuation(&selected)
        .event()
        .expect("one host read claims the process wake");
    assert!(matches!(event, ContinuationEvent::Signal));
    let completed = selected.resume(event, &leader).unwrap();
    assert!(matches!(
        completed.completion,
        ContinuationCompletion::Errno(carrick_syscall_abi::LINUX_EINTR)
    ));
    assert_eq!(
        SignalReadinessProbe::from_continuation(&other).event(),
        None
    );
    let queue = carrick_el1_abi::SharedSignalIngressQueue::new();
    let mut producer = super::super::signal_ingress_producer::HostSignalIngressProducer::new();
    assert_eq!(
        producer
            .publish(
                &queue,
                super::super::signal_ingress_producer::HostIngressTarget::from_context(&leader),
                |tid| _signal_guard.take_pending_event_for(tid),
            )
            .unwrap(),
        super::super::signal_ingress_producer::HostIngressStep::Published
    );
    assert_eq!(
        producer
            .publish(
                &queue,
                super::super::signal_ingress_producer::HostIngressTarget::from_context(&worker),
                |tid| _signal_guard.take_pending_event_for(tid),
            )
            .unwrap(),
        super::super::signal_ingress_producer::HostIngressStep::Idle
    );
    let mut delivered = carrick_el1_abi::TrapFrame {
        esr: 0xfffe,
        elr: 0x400004,
        far: 0x1234,
        ..Default::default()
    };
    delivered.x[0] = carrick_syscall_abi::LINUX_EINTR.guest_retval() as u64;
    delivered.x[8] = 63;
    assert_eq!(fixtures[0].drain_and_deliver(&queue, &mut delivered).0, 1);
    assert_eq!(delivered.elr, 0x7000);
    assert_eq!(take_signal_copies().len(), 1);
    assert_eq!(other.deadline(), None);
    assert!(take_signal_copies().is_empty());
}

#[test]
fn serial_host_timed_recv_waiter_keeps_deadline_when_peer_claims_signal() {
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "serial_host_timed_recv_waiter_keeps_deadline_when_peer_claims_signal",
    );
    let (kernel, leader) = bootstrap(153_820);
    let worker = kernel
        .reserve_thread_clone(
            &leader,
            ClonePlan::from_flags(
                LinuxCloneFlags::THREAD | LinuxCloneFlags::SIGHAND | LinuxCloneFlags::VM,
            )
            .unwrap(),
            None,
        )
        .unwrap()
        .prepare(ThreadId::synthetic_for_tests(153_821))
        .unwrap()
        .commit()
        .unwrap()
        .into_context()
        .unwrap();
    let control = worker.thread().control_slot();
    control.bind_zone_record(carrick_sched_core::RecordRef {
        id: carrick_sched_core::RecordId::from_raw(7).unwrap(),
        incarnation: 13,
    });
    let custody = carrick_core::lifecycle::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    custody.commit_native_signal_owner();
    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: Some(std::time::Duration::from_millis(80)),
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        ContinuationCapture::new(
            &worker,
            publish(&worker, 0x721),
            SyscallRequest::new(207, SyscallArgs([0; 6])), // recvfrom, SO_RCVTIMEO
            RestartClass::RestartSyscall,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!continuation.native_restart_eligible());
    let deadline = continuation.deadline();
    _signal_guard.publish_process_signal(2);
    assert!(_signal_guard.claim_unblocked_pending_for(
        leader.thread().key().tid.raw(),
        carrick_abi::SigBlockMask::NONE,
    ));
    assert_eq!(
        SignalReadinessProbe::from_continuation(&continuation).event(),
        None
    );
    assert_eq!(continuation.deadline(), deadline);
    assert_eq!(
        _signal_guard
            .take_pending_event_for(leader.thread().key().tid.raw())
            .unwrap()
            .signum,
        2
    );
}

#[test]
fn realtime_host_slot_import_preserves_fifo_multiplicity_and_exact_cancellation_requeue() {
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "realtime_host_slot_import_preserves_fifo_multiplicity_and_exact_cancellation_requeue",
    );
    let (kernel, context) = bootstrap(15_468);
    let generation = publish(&context, 0x913);
    drop(kernel);
    let rt_a = carrick_kernel::kernel::LinuxSignal::for_signal_number(32).expect("SIGRTMIN");
    let rt_b = carrick_kernel::kernel::LinuxSignal::for_signal_number(33).expect("SIGRTMIN+1");
    for signal in [rt_a, rt_b] {
        let mut action = carrick_abi::LinuxSigaction::empty();
        action.sa_handler = 0x9000 + signal.raw() as u64;
        context.signal_authority().install_action(signal, action);
    }
    let first =
        crate::linux_abi::LinuxSiginfo::kill(32, crate::linux_abi::LINUX_SI_TKILL, 101, 201);
    let second =
        crate::linux_abi::LinuxSiginfo::kill(32, crate::linux_abi::LINUX_SI_TKILL, 102, 202);
    let other =
        crate::linux_abi::LinuxSiginfo::kill(33, crate::linux_abi::LINUX_SI_TKILL, 103, 203);
    let action_a = context.signal_authority().action(rt_a);
    let action_b = context.signal_authority().action(rt_b);
    context.thread().update_signal_state(|state| {
        state.record_routed_siginfo(rt_a, first);
        state.record_routed_siginfo(rt_a, second);
        state.record_routed_siginfo(rt_b, other);
        state.record_pending_action(rt_a, action_a);
        state.record_pending_action(rt_a, action_a);
        state.record_pending_action(rt_b, action_b);
    });
    let tid = context.thread().key().tid.raw();
    _signal_guard.publish_pending_for(tid, 32);
    _signal_guard.publish_pending_for(tid, 32);
    _signal_guard.publish_pending_for(tid, 33);

    let continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("suspended RT continuation");
    let event = SignalReadinessProbe::from_continuation(&continuation)
        .event()
        .expect("first RT readiness");
    let reserved = event.reserved_signal().expect("first RT reservation");
    assert_eq!(reserved.signum(), 32);
    assert_eq!(reserved.siginfo(), Some(first));
    assert_eq!(reserved.host_slot_tid(), Some(tid));
    let result = continuation
        .resume(event, &context)
        .expect("resume first RT interruption");
    drop(result);

    let replay = context
        .signal_authority()
        .reserve_deliverable_for_wait(WaitSigMask::NONE)
        .expect("cancelled first RT requeues exactly");
    let replay = ReservedSignal::from_kernel_reservation(context.signal_authority(), replay);
    assert_eq!(replay.siginfo(), Some(first));
    assert!(replay.consume());
    let second_reserved = context
        .signal_authority()
        .reserve_deliverable_for_wait(WaitSigMask::NONE)
        .expect("second same-signum RT instance remains queued");
    let second_reserved =
        ReservedSignal::from_kernel_reservation(context.signal_authority(), second_reserved);
    assert_eq!(second_reserved.signum(), 32);
    assert_eq!(second_reserved.siginfo(), Some(second));
    assert!(second_reserved.consume());

    let next = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("next suspended RT continuation");
    let next_event = SignalReadinessProbe::from_continuation(&next)
        .event()
        .expect("other RT signum readiness");
    let next_reserved = next_event.reserved_signal().expect("other RT reservation");
    assert_eq!(next_reserved.signum(), 33);
    assert_eq!(next_reserved.siginfo(), Some(other));
    assert!(
        context
            .thread()
            .update_signal_state(|state| state.pending_actions().is_empty())
    );
}

#[test]
fn kernel_native_guest_signal_continuation_cancels_and_delivers_without_host_sidecars() {
    let _signal_guard = super::super::signal_ingress_producer::HostSignalBridgeGuard::acquire(
        "kernel_native_guest_signal_continuation_cancels_and_delivers_without_host_sidecars",
    );
    let (kernel, context) = bootstrap(15_469);
    let generation = publish(&context, 0x914);
    let scheduler = Arc::new(Scheduler::new(Arc::clone(&kernel)));
    let service = CarrierWaitService::new(scheduler);
    let mut continuation = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("guest-signal continuation");
    let mut registration = service.prepare_registration(&continuation);
    service
        .enroll(&mut registration)
        .expect("enroll guest-signal continuation");
    let wake_token = registration.wake_token();
    continuation
        .attach_registration(registration)
        .expect("attach guest-signal registration");
    let signal = carrick_kernel::kernel::LinuxSignal::for_signal_number(32).expect("SIGRTMIN");
    let info = crate::linux_abi::LinuxSiginfo::kill(
        32,
        crate::linux_abi::LINUX_SI_TKILL,
        context.task().key().id.raw(),
        context.resources().credentials().ruid().raw(),
    );
    let ticket = match kernel.authorize_signal_target_exact(
        &context,
        context.task().key(),
        Some(context.thread().key()),
        Some(signal),
    ) {
        carrick_kernel::kernel::ExactSignalTargetAuthorization::Allowed(ticket) => ticket,
        other => panic!("exact guest signal ticket: {other:?}"),
    };
    assert_eq!(
        kernel.post_guest_thread_signal_to_authorized_target(&ticket, signal, Some(info)),
        carrick_kernel::kernel::ExactThreadSignalPost::Posted(Some(context.thread().key()))
    );
    assert_eq!(
        _signal_guard.take_pending_for(context.thread().key().tid.raw()),
        0
    );
    let event = await_event(&service, wake_token).expect("Kernel-native guest signal readiness");
    let reserved = event.reserved_signal().expect("exact guest reservation");
    assert_eq!(reserved.siginfo(), Some(info));
    assert_eq!(reserved.host_slot_tid(), None);
    let mut result = continuation
        .resume(event, &context)
        .expect("guest signal resume");
    let cancelled = result
        .take_reserved_signal()
        .expect("continuation owns exact reservation");
    drop(result);
    drop(cancelled);
    assert!(context.signal_authority().thread_pending().contains(32));

    let replay = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::WaitOnFds {
            fds: WaitFds::empty(),
            timeout: None,
            sig_mask: WaitSigMask::NONE,
            completion: FdWaitCompletion::Fd { on_timeout: 0 },
        },
        capture(&context, generation),
    )
    .expect("replay continuation");
    let replay_event = SignalReadinessProbe::from_continuation(&replay)
        .event()
        .expect("cancelled exact instance replays");
    let replay_reserved = replay_event
        .reserved_signal()
        .expect("replayed reservation");
    assert_eq!(replay_reserved.siginfo(), Some(info));
    assert!(replay_reserved.consume());
    assert!(!replay_reserved.consume());
}
