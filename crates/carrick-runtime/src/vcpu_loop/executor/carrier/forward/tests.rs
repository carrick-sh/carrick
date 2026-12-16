use std::sync::{Arc, Mutex};

use super::{
    DeferredForwardKind, DeferredSink, ForwardAction, ForwardAuthority, ForwardAuthorityRefusal,
    ForwardBinding, ForwardDecision, ForwardDisposition, ForwardHost, ForwardRequest, ForwardSeat,
    ForwardStats, GuestDeathSignal, GuestExitStatus, GuestTerminal, HostAliasForward,
    HostAliasSplit, HostContextCrossing, MemberCrossing, NeutralOutcome, ResumeEffect,
    RetainedDeferred, RetainedForward, RetainedForwardSlot, RootBinding, SeatForward,
    SeatForwardHost, SeatForwardKind, SeatServed, SharedFutexForward, StoppedSubject,
    UnservedForwardOutcomeKind, block_bound_forward, lower_forwarded_outcome, refuse_host_file,
    refuse_unserved_deferred, resume_retained_forward, route_resume_effects, serve_neutral,
    serve_retained_neutral, settle_dispatched,
};
use carrick_abi::SigSet;
use carrick_hal::TrapError;
use carrick_kernel::compat::CompatReporter;
use carrick_kernel::dispatch::{
    DispatchOutcome, StdioDispatched, SyscallDispatcher, SyscallRequest,
};
use carrick_kernel::dispatch::{FdWaitCompletion, WaitFds};
use carrick_kernel::kernel::continuation::test_support::bootstrap;
use carrick_kernel::kernel::continuation::{
    BlockedContinuationRequest, BlockingDispatchSplit, ContinuationResumeEffects, RestartDecision,
    split_blocking_dispatch_outcome,
};
use carrick_kernel::kernel::continuation::{ReservedSignal, RestartClass};

fn fd_wait() -> DispatchOutcome {
    DispatchOutcome::WaitOnFds {
        fds: WaitFds::host_readiness(Vec::new()),
        timeout: None,
        sig_mask: carrick_abi::WaitSigMask::NONE,
        completion: FdWaitCompletion::Fd { on_timeout: 0 },
    }
}

fn syscall_request() -> ForwardRequest<()> {
    ForwardRequest::Syscall(SyscallRequest::new(
        0x7_1234,
        carrick_kernel::compat::SyscallArgs::new([0x8000_0000_0000_0001, 2, 3, 4, 5, 6]),
    ))
}

/// A member's crossing of `outcome`, served by the neutral core first.
fn member(
    outcome: DispatchOutcome,
    native: u64,
) -> Result<MemberCrossing, ForwardAuthorityRefusal> {
    MemberCrossing::of(serve_neutral(outcome).expect("no broken invariant"), native)
}

/// [`settle_dispatched`] of an outcome that breaks no invariant.
fn settle(
    outcome: DispatchOutcome,
    host_context: HostContextCrossing,
    native: u64,
    request: ForwardRequest<()>,
) -> Result<ForwardDecision<()>, ForwardAuthorityRefusal> {
    settle_dispatched(outcome, host_context, native, request).expect("no broken invariant")
}

/// Predicate witness only: a behavioural host-fd refusal needs an
/// in-zone child that can own a host fd, tracked by #599 and #586.
#[test]
fn in_zone_child_host_fd_write_predicate_refuses_root_task_context() {
    assert_eq!(
        ForwardAuthority::Task.host_context_crossing(true),
        Some(HostContextCrossing::Owner { may_park: true })
    );
    assert_eq!(
        ForwardAuthority::InZoneChild.host_context_crossing(true),
        None
    );
    assert_eq!(
        ForwardAuthority::TaskMember.host_context_crossing(true),
        Some(HostContextCrossing::Member)
    );
    assert!(ForwardAuthority::TaskMember.holds_host_root_resources());
    assert!(!ForwardAuthority::InZoneChild.holds_host_root_resources());
}

/// A stopped task other than the bound one is an in-zone child whatever its
/// subject claims; the bound task is the owner or a member by its subject.
#[test]
fn authority_of_a_foreign_task_is_an_in_zone_child() {
    assert_eq!(
        ForwardAuthority::of(7_u64, 9, StoppedSubject::Leader),
        ForwardAuthority::InZoneChild
    );
    assert_eq!(
        ForwardAuthority::of(7_u64, 9, StoppedSubject::Member),
        ForwardAuthority::InZoneChild
    );
    assert_eq!(
        ForwardAuthority::of(9_u64, 9, StoppedSubject::Leader),
        ForwardAuthority::Task
    );
    assert_eq!(
        ForwardAuthority::of(9_u64, 9, StoppedSubject::Member),
        ForwardAuthority::TaskMember
    );
}

mod vfork_release {
    use carrick_kernel::dispatch::{DispatchOutcome, LinearMemory, SyscallDispatcher};
    use carrick_kernel::kernel::KernelContext;
    use carrick_kernel::kernel::continuation::test_support::bootstrap;
    use carrick_kernel::run_result::RuntimeError;

    use super::super::settle_vfork_release;
    use crate::memory::{LINUX_IDENTITY_PAGE_BASE, LINUX_IDENTITY_PAGE_SIZE};

    fn vfork_identity_page() -> LinearMemory {
        LinearMemory::new(
            LINUX_IDENTITY_PAGE_BASE,
            vec![0xa7; LINUX_IDENTITY_PAGE_SIZE as usize],
        )
    }

    #[test]
    fn vfork_release_preserves_thread_exit_code_and_identity_page() {
        let (_kernel, parent) = bootstrap(23_610);
        let dispatcher = SyscallDispatcher::new();
        let mut memory = vfork_identity_page();
        let before = memory.clone();
        let exit_code = i32::from_be_bytes([0x96, 0x31, 0xb7, 0x4d]);
        let outcome = settle_vfork_release(
            Some(DispatchOutcome::ThreadExit { code: exit_code }),
            23_611,
            &dispatcher,
            Some(&parent),
            &mut memory,
        );
        assert!(
            memory == before,
            "terminal vfork release changed the identity page"
        );
        assert!(
            matches!(&outcome, Ok(DispatchOutcome::ThreadExit { code }) if *code == exit_code),
            "terminal vfork release must preserve the full exit code, got {outcome:?}"
        );
    }

    fn assert_vfork_release_configuration_error(
        resumed: Option<DispatchOutcome>,
        parent: Option<&KernelContext>,
        expected: &str,
    ) {
        let dispatcher = SyscallDispatcher::new();
        let mut memory = vfork_identity_page();
        let before = memory.clone();
        let outcome = settle_vfork_release(resumed, 23_611, &dispatcher, parent, &mut memory);
        assert!(
            memory == before,
            "refused vfork release changed the identity page"
        );
        assert!(
            matches!(&outcome, Err(RuntimeError::Configuration(message)) if message == expected),
            "expected configuration error {expected:?}, got {outcome:?}"
        );
    }

    #[test]
    fn vfork_release_refuses_missing_completion() {
        let (_kernel, parent) = bootstrap(23_610);
        assert_vfork_release_configuration_error(
            None,
            Some(&parent),
            "vfork parent resumed without release completion",
        );
    }

    #[test]
    fn vfork_release_refuses_unrelated_completion() {
        let (_kernel, parent) = bootstrap(23_610);
        assert_vfork_release_configuration_error(
            Some(DispatchOutcome::errno(carrick_abi::LINUX_EINTR)),
            Some(&parent),
            "vfork parent resumed without release completion",
        );
    }

    #[test]
    fn vfork_release_refuses_return_without_parent_context() {
        assert_vfork_release_configuration_error(
            Some(DispatchOutcome::returned_i32(23_611)),
            None,
            "vfork parent identity restore lost Kernel context",
        );
    }
}

/// #2780: a member's finished call resumes it; a call that must wait
/// is a `Continuation` and fails closed; a process terminal is refused.
#[test]
fn member_crossing_splits_finished_from_waiting() {
    let finished = member(DispatchOutcome::Returned { value: 2 }, 1);
    assert!(matches!(
        finished,
        Ok(MemberCrossing::NonBlocking(ForwardDisposition::Return(2)))
    ));
    assert!(matches!(
        finished.and_then(MemberCrossing::settle::<()>),
        Ok(ForwardDecision::Immediate(ForwardDisposition::Return(2)))
    ));
    assert!(matches!(
        member(
            DispatchOutcome::Errno {
                errno: carrick_abi::LINUX_EBADF
            },
            1
        ),
        Ok(MemberCrossing::NonBlocking(ForwardDisposition::Refused(
            carrick_abi::LINUX_EBADF
        )))
    ));
    let waiting = member(fd_wait(), 0);
    assert!(matches!(waiting, Ok(MemberCrossing::Continuation)));
    assert!(matches!(
        waiting.and_then(MemberCrossing::settle::<()>),
        Err(ForwardAuthorityRefusal::BlockingWait)
    ));
    assert!(matches!(
        member(DispatchOutcome::Exit { code: 0 }, 231),
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 231 })
    ));
}

/// The owner's outcome settles once, for every ISA: values and errnos
/// finish now, a terminal carries its exit code, and a wait parks only on
/// a lane that holds the owner's lease. A member is never parked.
#[test]
fn settle_dispatched_parks_only_the_owner_on_its_own_lease() {
    let owner = HostContextCrossing::Owner { may_park: true };
    let value = -0x7fff_fff3_i64;
    assert!(matches!(
        settle(
            DispatchOutcome::Returned { value },
            owner,
            1,
            syscall_request()
        ),
        Ok(ForwardDecision::Immediate(ForwardDisposition::Return(v))) if v == value
    ));
    assert!(matches!(
        settle(
            DispatchOutcome::Errno {
                errno: carrick_abi::LINUX_EBADF
            },
            owner,
            1,
            syscall_request()
        ),
        Ok(ForwardDecision::Immediate(ForwardDisposition::Refused(
            carrick_abi::LINUX_EBADF
        )))
    ));
    let Ok(ForwardDecision::Immediate(ForwardDisposition::Exit(status))) = settle(
        DispatchOutcome::Exit { code: 0x1_2d },
        owner,
        60,
        syscall_request(),
    ) else {
        panic!("an owner's process exit settles as Exit");
    };
    assert_eq!(status.code(), 0x2d);
    let Ok(ForwardDecision::Immediate(ForwardDisposition::ThreadExit(status))) = settle(
        DispatchOutcome::ThreadExit { code: 0x1_2d },
        owner,
        60,
        syscall_request(),
    ) else {
        panic!("an owner's non-last thread exit settles as ThreadExit, never process Exit");
    };
    assert_eq!(status.code(), 0x2d);
    let Ok(ForwardDecision::Blocked(ForwardRequest::Syscall(request), outcome)) =
        settle(fd_wait(), owner, 7, syscall_request())
    else {
        panic!("the owner's wait parks on its own lease");
    };
    assert_eq!(
        request.number.0, 0x7_1234,
        "the parked request is the dispatched one"
    );
    assert!(matches!(
        outcome.as_outcome(),
        DispatchOutcome::WaitOnFds { .. }
    ));
    assert!(matches!(
        settle(
            fd_wait(),
            HostContextCrossing::Owner { may_park: false },
            7,
            syscall_request()
        ),
        Err(ForwardAuthorityRefusal::BlockingWait)
    ));
    assert!(matches!(
        settle(fd_wait(), HostContextCrossing::Member, 7, syscall_request()),
        Err(ForwardAuthorityRefusal::BlockingWait)
    ));
    assert!(matches!(
        settle(
            DispatchOutcome::Exit { code: 0 },
            HostContextCrossing::Member,
            231,
            syscall_request()
        ),
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 231 })
    ));
}

#[test]
fn host_readiness_capture_has_no_guest_syscall_number() {
    let request = ForwardRequest::HostReadiness(());
    assert!(request.syscall().is_none());
    assert_eq!(
        BlockedContinuationRequest::from(request).restart_class(),
        RestartClass::Never
    );
}

/// A task parks on one forward at a time: a second retain refuses and keeps
/// the first frame, and a take from an empty slot refuses.
#[test]
fn retained_forward_slot_refuses_a_second_frame_and_an_empty_take() {
    let slot = RetainedForwardSlot::<u64, ()>::default();
    assert!(slot.take().is_err(), "nothing retained yet");
    slot.retain(RetainedForward {
        frame: 0xa5a5_0000_0000_0001,
        request: ForwardRequest::HostReadiness(()),
    })
    .expect("first retain");
    assert!(
        slot.retain(RetainedForward {
            frame: 0x5a5a_0000_0000_0002,
            request: ForwardRequest::HostReadiness(()),
        })
        .is_err(),
        "a second forward is refused"
    );
    assert!(slot.is_retained().unwrap());
    assert_eq!(
        slot.take().expect("first frame").frame,
        0xa5a5_0000_0000_0001
    );
    assert!(!slot.is_retained().unwrap());
    assert!(slot.take().is_err(), "the slot is empty again");
}

/// Only the exact current root is replaced on exec: a stale predecessor
/// refuses before `rebind` runs, and the root is unchanged.
#[test]
fn root_binding_refuses_a_stale_exec_predecessor() {
    let root = Arc::new(1_u32);
    let binding = RootBinding::new(Arc::clone(&root));
    let stale = Arc::new(1_u32);
    let mut rebound = false;
    assert!(
        binding
            .replace_exec(&stale, Arc::new(2), || {
                rebound = true;
                Ok(())
            })
            .is_err()
    );
    assert!(!rebound, "a stale predecessor never rebinds");
    assert!(Arc::ptr_eq(&binding.current().unwrap(), &root));
    binding
        .replace_exec(&root, Arc::new(3), || Ok(()))
        .expect("the exact root is replaced");
    assert_eq!(*binding.current().unwrap(), 3);
}

#[test]
fn reserved_signal_refuses_guest_call_and_requeues_the_reservation() {
    let (_kernel, context) = bootstrap(162_911);
    let authority = context.signal_authority();
    let signal = carrick_kernel::kernel::LinuxSignal::for_signal_number(10).unwrap();
    authority.enqueue_thread_standard(signal, None);
    let dequeued = authority.take_lowest_in(SigSet::EMPTY.with(10)).unwrap();
    let (generation, action) = authority.action_with_generation(signal);
    let reserved = ReservedSignal::kernel(
        authority.clone(),
        dequeued,
        generation,
        action,
        SigSet::EMPTY,
    );
    let effects = ContinuationResumeEffects {
        restart: Some(RestartDecision::NoRestart),
        reserved_signal: Some(reserved),
    };
    assert_eq!(
        route_resume_effects(effects),
        ResumeEffect::Refuse(carrick_abi::LINUX_EINTR)
    );
    assert!(authority.take_lowest_in(SigSet::EMPTY.with(10)).is_some());
}

#[test]
fn restart_effect_stays_available_for_kvm_resume() {
    let effects = ContinuationResumeEffects {
        restart: Some(RestartDecision::Restart),
        reserved_signal: None,
    };
    assert_eq!(
        route_resume_effects(effects),
        ResumeEffect::Continue(Some(RestartDecision::Restart))
    );
}

/// The handback events `run` publishes for exactly the records in `watch`.
fn handbacks_of(
    watch: Vec<carrick_el1_abi::RecordRef>,
    run: impl FnOnce(),
) -> Vec<carrick_el1_abi::RecordRef> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let publisher: carrick_kernel::el1_zone::HandbackPublisher = Arc::new(move |event| {
        if let carrick_kernel::el1_zone::HandbackEvent::Ready(record) = event
            && watch.contains(&record)
        {
            sink.lock().unwrap().push(record);
        }
    });
    carrick_kernel::el1_zone::with_test_handback_publisher(publisher, run);
    Arc::try_unwrap(seen).unwrap().into_inner().unwrap()
}

fn woken_record(raw: u32, incarnation: u64) -> carrick_el1_abi::RecordRef {
    carrick_el1_abi::RecordRef {
        id: carrick_sched_core::RecordId::from_raw(raw).unwrap(),
        incarnation,
    }
}

/// #3631 L2b: a zone futex wake settles in the core for every carrier: its
/// woken waiters go back to their continuations, then the waker returns its
/// count. Before the move an owner's wake parked as a `Blocked` non-wait
/// (the run failed) and a member's was a `BlockingWait` refusal.
#[test]
fn neutral_zone_futex_wake_hands_back_its_waiters_then_returns_its_count() {
    let count = 0x7fff_0000_0000_0003_i64;
    let woken = vec![
        woken_record(0xbad, 0x8000_0000_0000_0011),
        woken_record(0x713, 0x1),
    ];
    let wake = || DispatchOutcome::ZoneFutexWoken {
        value: count,
        woken: woken.clone(),
    };
    for host_context in [
        HostContextCrossing::Owner { may_park: true },
        HostContextCrossing::Owner { may_park: false },
        HostContextCrossing::Member,
    ] {
        let mut decision = None;
        let seen = handbacks_of(woken.clone(), || {
            decision = Some(settle(wake(), host_context, 202, syscall_request()));
        });
        assert!(
            matches!(
                decision,
                Some(Ok(ForwardDecision::Immediate(ForwardDisposition::Return(v)))) if v == count
            ),
            "{host_context:?}: a zone futex wake returns its count"
        );
        assert_eq!(
            seen, woken,
            "{host_context:?}: every woken waiter is handed back, in order"
        );
    }
}

/// #3951 (#3948 §A.2): `sched_yield` is wire-in-ring on both ISAs and no
/// host crossing allowlist admits it, so a forward that dispatched it on the
/// host is a typed, counted invariant refusal on every authority, never a
/// host thread yield and never a guest result.
#[test]
fn neutral_scheduler_yield_is_a_typed_invariant_refusal_on_every_authority() {
    assert!(matches!(
        serve_neutral(DispatchOutcome::SchedulerYield),
        Ok(NeutralOutcome::Refused(
            ForwardAuthorityRefusal::HostSchedulerYield
        ))
    ));
    for host_context in [
        HostContextCrossing::Owner { may_park: true },
        HostContextCrossing::Owner { may_park: false },
        HostContextCrossing::Member,
    ] {
        assert!(
            matches!(
                settle(
                    DispatchOutcome::SchedulerYield,
                    host_context,
                    124,
                    syscall_request()
                ),
                Err(ForwardAuthorityRefusal::HostSchedulerYield)
            ),
            "{host_context:?}: sched_yield reaching a host forward is refused"
        );
    }
    assert_eq!(
        ForwardAuthorityRefusal::HostSchedulerYield.family(),
        "invariant_host_scheduler_yield"
    );
}

#[test]
fn retained_scheduler_yield_refusal_updates_run_census() {
    let stats = ForwardStats::default();
    let refusal = ForwardAuthorityRefusal::HostSchedulerYield;
    assert!(matches!(
        serve_retained_neutral(DispatchOutcome::SchedulerYield, &stats),
        Err(TrapError::Hypervisor(reason)) if reason == refusal.to_string()
    ));
    let (host, refusals) = stats.snapshot().unwrap();
    assert!(host.is_empty());
    assert_eq!(refusals, [("invariant_host_scheduler_yield", 1)].into());
    assert_eq!(stats.authority_refusals().unwrap(), [refusal]);
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = source.split_once(start).expect(start);
    let (body, _) = rest.split_once(end).expect(end);
    body
}

fn cpl0_trap_source() -> &'static str {
    between(
        include_str!("../../cpl0.rs"),
        "fn service_syscall_trap(",
        "impl<M: CarrierCpuIo, Mem: CarrierMemoryIo> CarrierSeatFactory",
    )
}

#[test]
fn cpl0_forward_trap_routes_captured_host_file_to_run_census() {
    let host_file = between(
        cpl0_trap_source(),
        "let decision = match decision",
        "Cpl0ForwardDecision::Seat(",
    );
    let host_file: String = host_file.split_whitespace().collect();
    assert!(
        host_file.contains("settle_captured_host_file(lane.seat_mut(),task,&token,")
            && host_file.contains(concat!(
                "HostFileService{dispatcher:&dispatcher,authority,",
                "resources:&binding.host_root_resources,stats:&self.stats,},"
            )),
        "the live CPL0 host-file stop must settle its record under the run census"
    );
    // The one settlement the trap and the KVM asm harness share (#4029).
    let settle: String = between(
        include_str!("../../cpl0.rs"),
        "fn settle_captured_host_file<",
        "pub fn fixture_capture_forward_serving_host_file<",
    )
    .split_whitespace()
    .collect();
    assert!(
        settle.contains(concat!(
            "letsource=serve_captured_host_file(",
            "host.dispatcher,host.authority,host.resources,record,host.stats,)?;"
        )) && settle.contains("venue.complete_host_file(address,record,source,"),
        "the host-file settlement must serve and copy back the same record using the run census"
    );
    let fixture: String = between(
        include_str!("../../cpl0.rs"),
        "pub fn fixture_capture_forward_serving_host_file<",
        "/// Settle a captured record after the stopped seat",
    )
    .split_whitespace()
    .collect();
    assert!(
        fixture.contains("capture_host_file_crossing(venue,frame,&stats)?")
            && fixture.contains("settle_captured_host_file(seat,task,&token,"),
        "the KVM asm harness must decode and settle through the trap's own functions"
    );
}

#[test]
fn cpl0_immediate_forward_routes_disposition_lowering() {
    let immediate = between(
        cpl0_trap_source(),
        "drop(dispatcher);",
        "// A physical peer parked after HLT",
    );
    assert!(
        immediate.contains("match lower_forwarded_outcome(disposition)"),
        "CPL0 immediate settlement must use the shared disposition lowering"
    );
}

#[test]
fn retained_forward_routes_neutral_service_and_disposition_lowering() {
    let resume = between(
        include_str!("../forward.rs"),
        "fn resume_retained_forward",
        "enum ResumeEffect",
    );
    assert!(
        resume.contains("match serve_retained_neutral(outcome, host.stats)?"),
        "retained resume must settle the continuation outcome against the run census"
    );
    assert!(
        resume.contains("match lower_forwarded_outcome(disposition)"),
        "retained resume must use the shared disposition lowering"
    );
}

#[test]
fn soft_a64_immediate_forward_routes_disposition_lowering() {
    let immediate = between(
        include_str!("../soft_a64.rs"),
        "fn settle_immediate<X: PoolExecutor>(",
        "fn service_syscall<X: PoolExecutor>(",
    );
    assert!(
        immediate.contains("match lower_forwarded_outcome(disposition)"),
        "soft A64 immediate settlement must use the shared disposition lowering"
    );
}

/// #3951 (#3948 L1): the one lowering every carrier applies to a settled
/// forward. Each arm is pinned with asymmetric values, so a deleted or
/// swapped arm (a thread exit lowered as a process exit, a refusal as a
/// positive value, a signal as an exit) is caught.
#[test]
fn lower_forwarded_outcome_maps_each_disposition_to_one_action() {
    const SIGSYS: i32 = 31;
    let signal = GuestDeathSignal::from_linux(SIGSYS).unwrap();
    let cases = [
        (
            ForwardDisposition::Return(0x7fff_0000_0000_0123),
            ForwardAction::Complete(0x7fff_0000_0000_0123),
        ),
        (ForwardDisposition::Return(-1), ForwardAction::Complete(-1)),
        (
            ForwardDisposition::Refused(carrick_abi::LINUX_ENOSYS),
            ForwardAction::Complete(-38),
        ),
        (
            ForwardDisposition::Exit(GuestExitStatus::from_linux_code(0x1_05)),
            ForwardAction::EndProcess(GuestTerminal::Exited(GuestExitStatus::from_linux_code(5))),
        ),
        (
            ForwardDisposition::ThreadExit(GuestExitStatus::from_linux_code(5)),
            ForwardAction::RetireThread(GuestExitStatus::from_linux_code(5)),
        ),
        (
            ForwardDisposition::Signaled(signal),
            ForwardAction::EndProcess(GuestTerminal::Signaled(signal)),
        ),
    ];
    for (disposition, action) in cases {
        assert_eq!(
            lower_forwarded_outcome(disposition),
            action,
            "{disposition:?}"
        );
    }
}

/// #3951 (#3948 L1): a host-file record whose host serve refused carries
/// the ENOSYS reply the guest sees and is counted exactly once under the
/// `host_file_venue` refusal family, never answered silently.
#[test]
fn refused_host_file_record_replies_enosys_and_counts_once() {
    use carrick_core_abi::host_file::{self, HostFileHeader, HostFileOp};
    let header = HostFileHeader {
        op: HostFileOp::Fchdir,
        table: [1, 2, 3],
        fd: 4,
        flags: 0,
        args: [0; 4],
    };
    let mut record = std::vec![0_u8; host_file::record_len(0, 0).unwrap()];
    host_file::encode(&mut record, header, &[], 0).unwrap();
    assert!(
        host_file::reply(&record).is_none(),
        "the reply starts pending"
    );
    let stats = ForwardStats::default();
    refuse_host_file(&mut record, &stats).unwrap();
    let reply = host_file::reply(&record).expect("a written refusal reply");
    assert_eq!(reply.result, carrick_abi::LINUX_ENOSYS.guest_retval());
    assert!(reply.output.is_empty());
    let (host, refusal) = stats.snapshot().unwrap();
    assert!(host.is_empty());
    assert_eq!(
        refusal.into_iter().collect::<Vec<_>>(),
        std::vec![("host_file_venue", 1)]
    );
    // A malformed record is a broken invariant, not a reply.
    let mut garbage = std::vec![0_u8; 8];
    assert!(refuse_host_file(&mut garbage, &stats).is_err());
    assert_eq!(stats.snapshot().unwrap().1, [("host_file_venue", 1)].into());
}

/// #3631 L2b: a signal death ends the owner's process with that signal (a
/// waiting parent sees WIFSIGNALED); a member's is refused like its exit,
/// and a death naming no Linux signal is a broken invariant.
#[test]
fn neutral_signal_death_ends_the_owner_with_its_signal() {
    const SIGSYS: i32 = 31;
    let owner = HostContextCrossing::Owner { may_park: true };
    let Ok(ForwardDecision::Immediate(ForwardDisposition::Signaled(signal))) = settle(
        DispatchOutcome::SignalDeath { signum: SIGSYS },
        owner,
        59,
        syscall_request(),
    ) else {
        panic!("an owner's signal death settles as that signal");
    };
    assert_eq!(i32::from(signal.signum()), SIGSYS);
    assert_eq!(signal.shell_status(), 128 + SIGSYS);
    assert!(matches!(
        settle(
            DispatchOutcome::SignalDeath { signum: 9 },
            HostContextCrossing::Member,
            0x3b,
            syscall_request()
        ),
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 0x3b })
    ));
    for signum in [0, 65, -9, 0x1_0009] {
        assert!(
            settle_dispatched(
                DispatchOutcome::SignalDeath { signum },
                owner,
                59,
                syscall_request()
            )
            .is_err(),
            "signal death {signum} names no Linux signal"
        );
    }
}

/// #3631 L2b: a memory-model outcome goes to the stopped CPU's seat, never
/// to a park: the seat decides it once the forward's venue is released.
#[test]
fn seat_outcomes_go_to_the_seat_never_a_park() {
    for tso in [true, false] {
        let Ok(ForwardDecision::Seat(forward)) = settle(
            DispatchOutcome::SetMemoryModel { tso },
            HostContextCrossing::Owner { may_park: true },
            167,
            syscall_request(),
        ) else {
            panic!("a memory-model outcome is the seat's");
        };
        assert!(matches!(forward, SeatForward::MemoryModel { tso: t } if t == tso));
        assert_eq!(forward.kind(), SeatForwardKind::MemoryModel);
    }
}

/// Shared lowering for `DispatchOutcome::MapHostAlias`: `HostAliasForward::split_outcome`
/// and `serve_neutral` -> `SeatForward::HostAlias` preserve all 9 fields
/// (`transaction`, `va`, `ipa`, `len`, `success_retval`, `payload`, `backing`,
/// `prot`, `prot_none`) across discriminating production outcomes:
/// 1. private file-backed high-VA `mmap` (non-empty `payload`, RW, `prot_none == false`,
///    owned `transaction` commits VMA),
/// 2. shared file-backed `PROT_NONE` `mmap` (`HostAliasBacking::File` shared, `prot == 0`,
///    `prot_none == true`, routed through `settle_dispatched -> serve_neutral -> SeatForward::HostAlias`),
/// 3. lazy-alias `mprotect` (`success_retval == 0 != va`, `prot == PROT_READ | PROT_EXEC`,
///    routed through `settle_dispatched -> serve_neutral -> SeatForward::HostAlias`).
///
/// Non-alias outcomes pass back unchanged.
#[test]
fn host_alias_forward_lowers_map_host_alias_through_seat_forward_and_preserves_other_outcomes() {
    use carrick_guest_mem::GuestMemory;

    let mut dispatcher = SyscallDispatcher::new();
    let context = dispatcher
        .capture_one_task_context()
        .expect("capture task context");
    let reporter = CompatReporter::default();
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x1000, vec![0u8; 0x2000]);

    // Seed a real memfd with distinctive bytes so file-backed mmaps produce
    // both a non-empty private payload and a shared PROT_NONE HostAliasBacking::File.
    let name_addr = 0x1000u64;
    memory
        .write_bytes(name_addr, b"alias-witness\0")
        .expect("seed memfd name");
    let DispatchOutcome::Returned { value: memfd_raw } = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::MEMFD_CREATE.raw(),
                carrick_kernel::compat::SyscallArgs::new([name_addr, 0, 0, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("memfd_create dispatches")
    else {
        panic!("memfd_create must return an fd");
    };
    assert!(memfd_raw >= 0, "memfd_create failed: {memfd_raw}");
    let memfd = memfd_raw as u64;

    let marker = b"carrick-host-alias-payload-marker!\xde\xad\xbe\xef\xca\xfe\xba\xbe";
    let write_addr = 0x1100u64;
    memory
        .write_bytes(write_addr, marker)
        .expect("seed marker bytes");
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::WRITE.raw(),
                    carrick_kernel::compat::SyscallArgs::new([
                        memfd,
                        write_addr,
                        marker.len() as u64,
                        0,
                        0,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("write marker to memfd"),
        DispatchOutcome::Returned {
            value: marker.len() as i64
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::FTRUNCATE.raw(),
                    carrick_kernel::compat::SyscallArgs::new([memfd, 0x8000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("ftruncate memfd to 32 KiB"),
        DispatchOutcome::Returned { value: 0 }
    );

    // 1. Private file-backed high-VA mmap -> HostAliasForward::split_outcome directly.
    //    Discriminates va, ipa, len, success_retval, non-empty payload, private backing,
    //    prot, prot_none == false, and owned transaction commit.
    let private_va: u64 = 0x0000_0100_0000_0000;
    let private_prot = carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_WRITE;
    let private_outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::MMAP.raw(),
                carrick_kernel::compat::SyscallArgs::new([
                    private_va,
                    0x4000,
                    private_prot,
                    carrick_abi::LINUX_MAP_PRIVATE | carrick_abi::LINUX_MAP_FIXED,
                    memfd,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("private file-backed high-VA mmap produces MapHostAlias");
    let expected_private_ipa = match &private_outcome {
        DispatchOutcome::MapHostAlias { ipa, .. } => *ipa,
        other => panic!("expected MapHostAlias from private file-backed mmap, got {other:?}"),
    };
    assert_ne!(expected_private_ipa.raw(), 0);
    assert_ne!(expected_private_ipa.raw(), private_va);
    let HostAliasSplit::HostAlias(alias) = HostAliasForward::split_outcome(private_outcome) else {
        panic!("MapHostAlias must lower into HostAliasSplit::HostAlias");
    };
    assert_eq!(alias.va.raw(), private_va);
    assert_eq!(alias.ipa, expected_private_ipa);
    assert_eq!(alias.len, 0x4000);
    assert_eq!(alias.success_retval, private_va as i64);
    assert_eq!(alias.payload.len(), 0x4000);
    assert_eq!(
        &alias.payload[..marker.len()],
        marker,
        "non-empty file payload must survive HostAliasForward lowering verbatim"
    );
    assert!(
        matches!(
            alias.backing,
            carrick_kernel::dispatch::HostAliasBacking::Anonymous {
                sharing: carrick_kernel::dispatch::HostAliasSharing::Private
            }
        ),
        "expected private anonymous backing for snapshot file mmap"
    );
    assert!(!alias.backing.is_shared());
    assert_eq!(alias.prot, private_prot);
    assert!(!alias.prot_none);
    // Owned transaction must be live and commit the exact VMA into dispatcher.
    assert_eq!(
        alias
            .transaction
            .with_claim_for_test(|install| dispatcher.commit_host_alias_install(install)),
        Some(Ok(())),
        "owned HostAliasTransaction must claim and commit after HostAliasForward lowering"
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::MMAP.raw(),
                    carrick_kernel::compat::SyscallArgs::new([
                        private_va,
                        0x4000,
                        carrick_abi::LINUX_PROT_READ,
                        carrick_abi::LINUX_MAP_PRIVATE
                            | carrick_abi::LINUX_MAP_ANONYMOUS
                            | carrick_abi::LINUX_MAP_FIXED_NOREPLACE,
                        u64::MAX,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("MAP_FIXED_NOREPLACE probe after commit"),
        DispatchOutcome::Errno {
            errno: carrick_abi::LINUX_EEXIST
        },
        "committed HostAliasTransaction must publish the VMA at private_va"
    );

    // 2. Shared file-backed PROT_NONE mmap -> settle_dispatched -> serve_neutral -> SeatForward::HostAlias.
    //    Discriminates prot_none == true, prot == 0, shared HostAliasBacking::File, and transaction commit.
    let shared_outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::MMAP.raw(),
                carrick_kernel::compat::SyscallArgs::new([
                    0,
                    0x8000,
                    carrick_abi::LinuxProtFlags::empty().bits(),
                    carrick_abi::LINUX_MAP_SHARED,
                    memfd,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("shared file-backed PROT_NONE mmap produces MapHostAlias");
    let (expected_shared_va, expected_shared_ipa) = match &shared_outcome {
        DispatchOutcome::MapHostAlias { va, ipa, .. } => (*va, *ipa),
        other => {
            panic!("expected MapHostAlias from shared file-backed PROT_NONE mmap, got {other:?}")
        }
    };
    assert_ne!(expected_shared_va.raw(), 0);
    assert_ne!(expected_shared_ipa.raw(), expected_shared_va.raw());
    let Ok(ForwardDecision::Seat(forward)) = settle(
        shared_outcome,
        HostContextCrossing::Owner { may_park: true },
        carrick_abi::syscall::nr::MMAP.raw(),
        syscall_request(),
    ) else {
        panic!("MapHostAlias must settle as ForwardDecision::Seat(SeatForward::HostAlias)");
    };
    assert_eq!(forward.kind(), SeatForwardKind::HostAlias);
    let SeatForward::HostAlias(shared_alias) = forward else {
        panic!("expected SeatForward::HostAlias");
    };
    assert_eq!(shared_alias.va, expected_shared_va);
    assert_eq!(shared_alias.ipa, expected_shared_ipa);
    assert_eq!(shared_alias.len, 0x8000);
    assert_eq!(shared_alias.success_retval, expected_shared_va.raw() as i64);
    assert!(shared_alias.payload.is_empty());
    assert!(
        matches!(
            shared_alias.backing,
            carrick_kernel::dispatch::HostAliasBacking::File {
                offset: 0,
                host_prot: 0,
                sharing: carrick_kernel::dispatch::HostAliasSharing::Shared,
                ..
            }
        ),
        "expected shared File backing with host_prot=0 for PROT_NONE shared file mmap"
    );
    assert!(shared_alias.backing.is_shared());
    assert_eq!(
        shared_alias.prot,
        carrick_abi::LinuxProtFlags::empty().bits()
    );
    assert!(
        shared_alias.prot_none,
        "PROT_NONE mapping must preserve prot_none == true through SeatForward::HostAlias"
    );
    assert_eq!(
        shared_alias
            .transaction
            .with_claim_for_test(|install| dispatcher.commit_host_alias_install(install)),
        Some(Ok(())),
        "shared PROT_NONE HostAliasTransaction must claim and commit"
    );

    // 3. Lazy-alias mprotect -> settle_dispatched -> serve_neutral -> SeatForward::HostAlias.
    //    Discriminates success_retval == 0 != va, prot == PROT_READ | PROT_EXEC, and transaction commit.
    let lazy_va: u64 = 0x0000_0100_0004_0000;
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::MMAP.raw(),
                    carrick_kernel::compat::SyscallArgs::new([
                        lazy_va,
                        0x4000,
                        carrick_abi::LinuxProtFlags::empty().bits(),
                        carrick_abi::LINUX_MAP_PRIVATE
                            | carrick_abi::LINUX_MAP_ANONYMOUS
                            | carrick_abi::LINUX_MAP_FIXED,
                        u64::MAX,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("anonymous PROT_NONE high-VA mmap creates lazy alias reservation"),
        DispatchOutcome::Returned {
            value: lazy_va as i64
        }
    );
    let mprotect_prot = carrick_abi::LINUX_PROT_READ | carrick_abi::LINUX_PROT_EXEC;
    let mprotect_outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::MPROTECT.raw(),
                carrick_kernel::compat::SyscallArgs::new([lazy_va, 0x4000, mprotect_prot, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("mprotect on lazy high-VA reservation produces MapHostAlias");
    let expected_mprotect_ipa = match &mprotect_outcome {
        DispatchOutcome::MapHostAlias { ipa, .. } => *ipa,
        other => panic!("expected MapHostAlias from lazy-alias mprotect, got {other:?}"),
    };
    let Ok(ForwardDecision::Seat(mprotect_forward)) = settle(
        mprotect_outcome,
        HostContextCrossing::Owner { may_park: true },
        carrick_abi::syscall::nr::MPROTECT.raw(),
        syscall_request(),
    ) else {
        panic!("mprotect MapHostAlias must settle as SeatForward::HostAlias");
    };
    let SeatForward::HostAlias(mprotect_alias) = mprotect_forward else {
        panic!("expected SeatForward::HostAlias for mprotect");
    };
    assert_eq!(mprotect_alias.va.raw(), lazy_va);
    assert_eq!(mprotect_alias.ipa, expected_mprotect_ipa);
    assert_eq!(mprotect_alias.len, 0x4000);
    assert_eq!(
        mprotect_alias.success_retval, 0,
        "mprotect MapHostAlias must preserve success_retval == 0 (distinct from va)"
    );
    assert_ne!(
        mprotect_alias.success_retval,
        mprotect_alias.va.raw() as i64
    );
    assert!(mprotect_alias.payload.is_empty());
    assert!(!mprotect_alias.backing.is_shared());
    assert_eq!(mprotect_alias.prot, mprotect_prot);
    assert!(!mprotect_alias.prot_none);
    assert_eq!(
        mprotect_alias
            .transaction
            .with_claim_for_test(|install| dispatcher.commit_host_alias_install(install)),
        Some(Ok(())),
        "mprotect HostAliasTransaction must claim and commit"
    );

    // 4. Non-alias outcomes are returned untouched by HostAliasForward::split_outcome.
    for other in [
        DispatchOutcome::Returned {
            value: -0x7fff_0000_0000_0009_i64,
        },
        DispatchOutcome::Errno {
            errno: carrick_abi::LINUX_ENOMEM,
        },
        DispatchOutcome::SetMemoryModel { tso: true },
        fd_wait(),
    ] {
        let expected_debug = format!("{other:?}");
        let HostAliasSplit::Other(returned) = HostAliasForward::split_outcome(other) else {
            panic!("non-alias outcome must not lower into HostAliasForward: {expected_debug}");
        };
        assert_eq!(format!("{returned:?}"), expected_debug);
    }
}

/// #4034: a [`DeferredSink`] runs its write only for the exact guarded
/// settlement, refuses a second stash, and refuses any other settlement,
/// leaving the embedder's writer untouched.
mod deferred_sink {
    use super::{DeferredSink, ForwardDisposition};
    use carrick_kernel::dispatch::{
        PipedOutput, PreparedStdio, StdioSink, StdioSinkWork, SyscallDispatcher,
    };
    use std::io;
    use std::sync::{Arc, Mutex};

    const BYTES: &[u8] = b"sink\n";

    struct Recording(Arc<Mutex<Vec<Vec<u8>>>>);

    impl io::Write for Recording {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().push(data.to_vec());
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn work() -> (StdioSinkWork, Arc<Mutex<Vec<Vec<u8>>>>) {
        let dispatcher = SyscallDispatcher::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        dispatcher.set_stdio_sink(StdioSink::Piped {
            stdout: PipedOutput::memory(Box::new(Recording(Arc::clone(&seen)))),
            stderr: PipedOutput::memory(Box::new(io::sink())),
        });
        let PreparedStdio::Sink(work) = dispatcher.prepare_stdio_bytes(1, BYTES) else {
            panic!("a piped write is prepared as sink work");
        };
        (work, seen)
    }

    #[test]
    fn runs_once_for_its_exact_length() {
        let (work, seen) = work();
        let mut sink = DeferredSink::default();
        assert_eq!(sink.stash(work).unwrap(), BYTES.len() as i64);
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(
            sink.run(ForwardDisposition::Return(BYTES.len() as i64))
                .unwrap(),
            ForwardDisposition::Return(BYTES.len() as i64)
        );
        assert_eq!(*seen.lock().unwrap(), vec![BYTES.to_vec()]);
    }

    #[test]
    fn empty_sink_passes_the_settlement_through() {
        let settled = ForwardDisposition::Refused(carrick_abi::LINUX_EBADF);
        assert_eq!(DeferredSink::default().run(settled).unwrap(), settled);
        assert!(DeferredSink::default().unsettled().is_ok());
    }

    #[test]
    fn refuses_a_mismatched_settlement() {
        for settled in [
            ForwardDisposition::Return(BYTES.len() as i64 - 1),
            ForwardDisposition::Refused(carrick_abi::LINUX_EIO),
        ] {
            let (work, seen) = work();
            let mut sink = DeferredSink::default();
            sink.stash(work).unwrap();
            assert!(sink.run(settled).is_err(), "{settled:?}");
            assert!(
                seen.lock().unwrap().is_empty(),
                "{settled:?} reached the writer"
            );
        }
    }

    #[test]
    fn refuses_a_second_stash_and_an_unsettled_stash() {
        let (first, seen) = work();
        let (second, _) = work();
        let mut sink = DeferredSink::default();
        sink.stash(first).unwrap();
        assert!(sink.stash(second).is_err());
        assert!(sink.unsettled().is_err());
        assert!(seen.lock().unwrap().is_empty());
    }
}

/// #4125 / #4118 P0 #4: a ring-owned member's plain forward is served under
/// the bound process's host context only when its typed stopped identity
/// matches the bound process's `TaskKey` (including `TaskSerial` generation),
/// MM, file table, carrier-mapped `lifecycle_page`, issued execution
/// generation, and `native_owned` ownership.
///
/// Negative witnesses cover:
/// 1. Foreign MM.
/// 2. Same MM, foreign task generation (`TaskSerial` mismatch on the same PID).
/// 3. Same MM, foreign `lifecycle_page` / unmapped `owner_task: None` (a
///    `vfork` child borrowing its parent's MM).
/// 4. Same MM, unissued execution generation (`0`).
/// 5. Same MM, host-owned record (`native_owned: false`).
///
/// Every refused call (`umask(0o077)` and `write(1, ..)`) fails closed with
/// `HostTaskContext` BEFORE dispatch and leaves the bound process's state
/// (verified via `umask`) byte-identical. The positive control serves the
/// exact bound member (`getpid` and `umask`).#[test]
fn member_forward_from_a_foreign_address_context_is_refused_before_dispatch() {
    use carrick_core_abi::carrier_capabilities::{
        CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue, JobControl,
        PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
    };
    use carrick_el1_abi::MetadataResolutionError;
    use carrick_guest_mem::GuestVa;
    use carrick_hal::retained_metadata::{
        RetainedMetadataBacking, RetainedMetadataExtent, RetainedMetadataMapper,
    };
    use carrick_kernel::dispatch::carrier_lifecycle::{
        CarrierLifecycleMappings, LifecyclePublication,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestPin {
        extent: carrick_el1_abi::MetadataExtent,
        host: std::ptr::NonNull<u8>,
    }
    // SAFETY: backing is retained inside TestExtent for the test's lifetime.
    unsafe impl carrick_el1_abi::PinnedMetadataExtent for TestPin {
        fn extent(&self) -> carrick_el1_abi::MetadataExtent {
            self.extent
        }
        fn host_base(&self) -> std::ptr::NonNull<u8> {
            self.host
        }
    }
    struct TestExtent {
        base: GuestVa,
        backing: Arc<dyn RetainedMetadataBacking>,
    }
    impl RetainedMetadataExtent for TestExtent {
        type Pin = TestPin;
        fn pin(&self) -> Result<TestPin, MetadataResolutionError> {
            Ok(TestPin {
                extent: carrick_el1_abi::MetadataExtent::new(
                    self.base.raw(),
                    self.backing.mapped_len() as u64,
                    1,
                )
                .ok_or(MetadataResolutionError::InvalidExtent)?,
                host: std::ptr::NonNull::new(self.backing.host_base().as_mut_ptr())
                    .ok_or(MetadataResolutionError::InvalidExtent)?,
            })
        }
        fn try_retire(self) -> Result<(), Self> {
            Ok(())
        }
    }
    struct TestMapper {
        region: carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>,
        next_index: AtomicUsize,
    }
    impl TestMapper {
        fn new() -> Self {
            let region = carrick_test_support::TestEl1Region::zeroed();
            // SAFETY: TestEl1Region owns aligned storage for ZoneTables at EL1_ZONE_OFFSET.
            let zone = unsafe {
                &*region
                    .as_ptr()
                    .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                    .cast::<carrick_el1_abi::ZoneTables>()
            };
            // SAFETY: single-threaded test bootstrap stamps carrier capabilities once.
            let caps = unsafe {
                CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
                    executors: ThreadExecutors::RingScheduled,
                    cpu_count: CpuCount::new(core::num::NonZeroU8::MIN),
                    vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::MIN),
                    counter_frequency: carrick_guest_arch::CounterFrequency::new(
                        core::num::NonZeroU64::MIN,
                    ),
                    process_fork: ProcessFork::Native,
                    exec_venue: ExecVenue::NativeSuccessor,
                    signal_delivery: SignalDelivery::Full,
                    timer_delivery: TimerDelivery::Full,
                    job_control: JobControl::Served,
                    cow_supply: CowSupply::HostOnly,
                    private_file_venue: PrivateFileVenue::HostEager,
                })
            };
            assert!(unsafe {
                zone.carrier_capabilities_slot()
                    .publish_carrier_capabilities_unchecked(caps)
            });
            Self {
                region,
                next_index: AtomicUsize::new(0),
            }
        }
    }
    impl RetainedMetadataMapper for TestMapper {
        type Extent = TestExtent;
        fn region(&self) -> Result<std::ptr::NonNull<u8>, MetadataResolutionError> {
            std::ptr::NonNull::new(self.region.as_ptr().cast_mut())
                .ok_or(MetadataResolutionError::InvalidExtent)
        }
        fn map_retained(
            &self,
            backing: Arc<dyn RetainedMetadataBacking>,
        ) -> Result<TestExtent, MetadataResolutionError> {
            let idx = self.next_index.fetch_add(1, Ordering::AcqRel);
            Ok(TestExtent {
                base: GuestVa::new(
                    carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE + (idx as u64) * 0x10_0000,
                ),
                backing,
            })
        }
    }

    let (_kernel, context) = bootstrap(4125);
    let (_other_kernel, other_context) = bootstrap(4126);
    let mappings = CarrierLifecycleMappings::new(TestMapper::new());
    let published = mappings
        .publish(0, context.thread().control_lease())
        .expect("production CarrierLifecycleMappings::publish binds process A");
    assert_eq!(published, LifecyclePublication::Published);
    let other_published = mappings
        .publish(1, other_context.thread().control_lease())
        .expect("production CarrierLifecycleMappings::publish binds process B");
    assert_eq!(other_published, LifecyclePublication::Published);

    let page = context.lifecycle_page();
    let bound_lifecycle_page = page
        .guest_page()
        .expect("CarrierLifecycleMappings::publish records guest_page on the lease")
        .raw();
    let other_lifecycle_page = other_context
        .lifecycle_page()
        .guest_page()
        .expect("CarrierLifecycleMappings::publish records guest_page for process B")
        .raw();
    assert_ne!(bound_lifecycle_page, other_lifecycle_page);

    // SAFETY: test exercises member forward authentication on a ring-stocked process.
    let _ring_owner = page
        .begin_ring_stock_admission(unsafe {
            carrick_el1_abi::RingStockOwnerProof::new_for_installed_owner()
        })
        .expect("fresh page has no committed owner")
        .expect("fresh page admits ring stock")
        .commit();

    let bound_mm = context.shared().mm().id().raw();
    let bound_files = context.resources().files().id().raw();
    let bound_task = context.task().key();
    let resolved_owner = mappings.owner_of_guest_page(bound_lifecycle_page);
    assert_eq!(
        resolved_owner,
        Some(bound_task),
        "production CarrierLifecycleMappings::owner_of_guest_page must resolve bound process TaskKey"
    );
    let other_resolved_owner = mappings.owner_of_guest_page(other_lifecycle_page);
    assert_eq!(other_resolved_owner, Some(other_context.task().key()));
    assert_ne!(other_resolved_owner, Some(bound_task));

    let bound_member = StoppedMemberIdentity {
        owner_task: resolved_owner,
        mm: bound_mm,
        file_table: bound_files,
        lifecycle_page: bound_lifecycle_page,
        execution_generation: 1,
        native_owned: true,
    };
    let foreign_mm = StoppedMemberIdentity {
        mm: bound_mm ^ 0x8000_0000_0000_0001,
        ..bound_member
    };
    let foreign_generation = StoppedMemberIdentity {
        owner_task: Some(carrick_kernel::kernel::TaskKey {
            id: bound_task.id,
            serial: carrick_sched_core::process::TaskSerial::from_raw_u64(
                bound_task.serial.raw().wrapping_add(1).max(1),
            )
            .unwrap(),
        }),
        ..bound_member
    };
    let foreign_mapped_process = StoppedMemberIdentity {
        owner_task: other_resolved_owner,
        lifecycle_page: other_lifecycle_page,
        ..bound_member
    };
    let vfork_child_same_mm = StoppedMemberIdentity {
        owner_task: mappings.owner_of_guest_page(bound_lifecycle_page + 0x4000),
        lifecycle_page: bound_lifecycle_page + 0x4000,
        ..bound_member
    };
    assert_eq!(vfork_child_same_mm.owner_task, None);
    let unissued_generation = StoppedMemberIdentity {
        execution_generation: 0,
        ..bound_member
    };
    let host_owned_record = StoppedMemberIdentity {
        native_owned: false,
        ..bound_member
    };

    let mut dispatcher = SyscallDispatcher::new();
    let mut memory = carrick_kernel::dispatch::LinearMemory::new(0x4000, vec![0x5a; 16]);
    let initial_umask = context.resources().credentials().umask();
    assert_ne!(
        initial_umask, 0o077,
        "control umask must differ from mutant value"
    );

    let umask_call = carrick_hal::RawSyscall {
        current_guest_sp: None,
        number: carrick_abi::CanonicalNr(166),
        args: [0o077, 0, 0, 0, 0, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
        native_number: carrick_abi::NativeNr(166),
    };
    let write_call = carrick_hal::RawSyscall {
        current_guest_sp: None,
        number: carrick_abi::CanonicalNr(64),
        args: [1, 0x4000, 4, 0, 0, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
        native_number: carrick_abi::NativeNr(64),
    };

    for (label, rejected) in [
        ("foreign MM", foreign_mm),
        ("same MM foreign TaskSerial generation", foreign_generation),
        (
            "same MM foreign carrier-mapped process lifecycle_page",
            foreign_mapped_process,
        ),
        ("same MM vfork child lifecycle_page", vfork_child_same_mm),
        ("same MM unissued execution generation", unissued_generation),
        ("same MM host-owned record", host_owned_record),
    ] {
        let served_write = serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            rejected,
            write_call,
        )
        .expect("an authentication refusal breaks no invariant");
        assert_eq!(
            served_write,
            Err(ForwardAuthorityRefusal::HostTaskContext { native: 64 }),
            "{label}: write must be refused before dispatch"
        );
        let served_umask = serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            rejected,
            umask_call,
        )
        .expect("an authentication refusal breaks no invariant");
        assert_eq!(
            served_umask,
            Err(ForwardAuthorityRefusal::HostTaskContext { native: 166 }),
            "{label}: umask must be refused before dispatch"
        );
        assert_eq!(
            context.resources().credentials().umask(),
            initial_umask,
            "{label}: refused member forward must leave bound process state unchanged"
        );
    }

    assert_eq!(
        serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            bound_member,
            umask_call,
        )
        .expect("bound member umask breaks no invariant"),
        Ok(i64::from(initial_umask)),
        "positive control: none of the refused calls mutated umask; bound member observes initial_umask"
    );
    let restore_umask = carrick_hal::RawSyscall {
        args: [u64::from(initial_umask), 0, 0, 0, 0, 0],
        ..umask_call
    };
    assert_eq!(
        serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            bound_member,
            restore_umask,
        )
        .expect("bound member restore umask breaks no invariant"),
        Ok(0o077),
        "positive control: bound member umask actually mutated the process umask to 0o077"
    );

    let mut getpid = |stopped| {
        serve_member_forward(
            &mut dispatcher,
            None,
            &context,
            &mut memory,
            &CompatReporter::default(),
            0,
            stopped,
            carrick_hal::RawSyscall {
                current_guest_sp: None,
                number: carrick_abi::CanonicalNr(172),
                args: [0; 6],
                guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
                native_number: carrick_abi::NativeNr(172),
            },
        )
        .expect("a member's getpid breaks no invariant")
    };
    assert_eq!(
        getpid(bound_member),
        Ok(i64::from(context.task().key().id.raw())),
        "a bound ring-owned member is served under the bound process's context"
    );
    assert_eq!(
        getpid(foreign_generation),
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 172 }),
        "same-MM foreign generation is refused for every call"
    );
    assert_eq!(
        getpid(foreign_mm),
        Err(ForwardAuthorityRefusal::HostTaskContext { native: 172 }),
        "foreign MM is refused for every call"
    );
}

/// #4118 Bug 2: `settle_shared_futex_outcome` settles `SharedFutexWake` and
/// `SharedFutexRequeue` into `DispatchOutcome::Returned` for every carrier so
/// they never fall through to `BlockedContinuation::from_dispatch_outcome` as
/// `NonBlockingOutcome`, while leaving real blocking waits untouched.
/// `ContinuationBuildError::NonBlockingOutcome` names the exact variant.
#[test]
fn settle_shared_futex_outcome_converts_wake_and_requeue_and_names_non_blocking_variants() {
    use carrick_guest_mem::{HostVa, SharedFutexLocation};
    use carrick_kernel::dispatch::SharedFutexTarget;
    use carrick_kernel::kernel::continuation::{
        BlockedContinuation, ContinuationBuildError, ContinuationCapture, RestartClass,
    };
    use std::time::Duration;

    let dispatcher = SyscallDispatcher::new();
    let target = SharedFutexTarget {
        location: SharedFutexLocation::Direct {
            word: HostVa::new(0xdead_beef_0000),
            waiter_key: 0x1122_3344,
        },
        waiter_key: 0x1122_3344,
    };
    let wake = DispatchOutcome::SharedFutexWake { target, count: 1 };
    assert!(matches!(
        settle_shared_futex_outcome(&dispatcher, wake),
        DispatchOutcome::Returned { value: 0 }
    ));
    let requeue = DispatchOutcome::SharedFutexRequeue {
        from: target,
        to: target,
        wake: 1,
        requeue: 2,
    };
    assert!(matches!(
        settle_shared_futex_outcome(&dispatcher, requeue),
        DispatchOutcome::Returned { value: 0 }
    ));
    // Negative control: a real blocking outcome passes through untouched.
    let sleep = DispatchOutcome::WaitOnSleep {
        duration: Duration::from_millis(5),
        remaining: None,
    };
    assert!(matches!(
        settle_shared_futex_outcome(&dispatcher, sleep),
        DispatchOutcome::WaitOnSleep { .. }
    ));

    // ContinuationBuildError::NonBlockingOutcome carries the exact variant name.
    let (kernel, context) = bootstrap(41183);
    let scheduler = Arc::new(crate::vcpu_loop::executor::tests::single_cpu_scheduler(
        kernel,
    ));
    let kick = Arc::new(crate::vcpu_loop::executor::WorkerKick::new(Arc::new(
        crate::vcpu_loop::executor::ReceiptLog::default(),
    )));
    let registration = scheduler
        .register_executor(kick)
        .expect("register executor");
    let generation = carrick_kernel::kernel::continuation::test_support::publish(&context, 0x4118);
    let _auth = crate::vcpu_loop::executor::tests::enqueue_root(&scheduler, &context, generation);
    let mut running = scheduler
        .try_take(&registration)
        .expect("take root")
        .expect("root runnable");
    let lease = running.take_lease();
    let capture = ContinuationCapture::from_lease(
        &context,
        &lease,
        syscall_request().syscall().unwrap(),
        RestartClass::Never,
    )
    .expect("capture lease");
    let err = BlockedContinuation::from_dispatch_outcome(
        DispatchOutcome::SharedFutexWake { target, count: 1 },
        capture,
    )
    .expect_err("SharedFutexWake is non-blocking");
    assert!(
        matches!(
            err,
            ContinuationBuildError::NonBlockingOutcome("SharedFutexWake")
        ),
        "expected NonBlockingOutcome(\"SharedFutexWake\"), got {err:?}"
    );
    assert!(
        err.to_string().contains("SharedFutexWake"),
        "display string must name the offending variant: {err}"
    );
    running.restore_lease(lease).expect("restore lease");
    scheduler
        .settle_runnable_successor(running)
        .expect("settle running");
    scheduler.close();
}

/// #4118 Bug 3c witness: when a ring-owned switched member (e.g. Go's
/// `sysmon`) exits EL1 on `Action::ServedWithWork` (`ServedBoundary::Completed`,
/// e.g. after in-ring `gettid`), `settle_el1_syscall_boundary` must return
/// `Completed(x0)` directly AND clear `served_with_work` on the slot so:
/// 1. the already-served syscall is never re-dispatched under the root
///    leader's context (which overwrote `sysmon`'s `gettid` with root's TID),
/// 2. `served_with_work` is never left stranded on slot 0 to hijack the
///    root's very next forwarded `mmap` as a bogus `Completed(args[0])`.
#[test]
fn serial_host_settle_el1_syscall_boundary_completes_served_member_without_stranding_next_forward()
{
    const SLOT: usize = 0;
    let region = carrick_test_support::TestEl1Region::zeroed();
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    let _published = host_globals.publish_el1_region(region.as_ptr());
    let dispatcher = SyscallDispatcher::new();

    let task_ptr = (region.as_ptr() as usize
        + carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
        + SLOT * core::mem::size_of::<carrick_el1_abi::CurrentTask>())
        as *const carrick_el1_abi::CurrentTask;
    // SAFETY: `TestEl1Region` allocates and zero-initializes the full EL1
    // current-task table, and `HostGlobalsLease` serializes access.
    let current_task = unsafe { &*task_ptr };

    // 1. Ring-owned member exits via Action::ServedWithWork after in-ring
    //    gettid (178) placed member TID 11941 in x0.
    current_task.linux.record_completed_with_work();
    assert!(carrick_el1_abi::peek_served_with_work(SLOT));
    let member_gettid = carrick_hal::RawSyscall {
        current_guest_sp: Some(0x7fff_0000),
        number: carrick_abi::CanonicalNr(178),
        native_number: carrick_abi::NativeNr(178),
        args: [11941, 0, 0, 0, 0, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
    };
    assert_eq!(
        settle_el1_syscall_boundary(SLOT, &dispatcher, member_gettid),
        El1SyscallBoundary::Completed(11941),
        "ring-completed ServedWithWork exit must complete with EL1's x0, never re-dispatch"
    );
    assert!(
        !carrick_el1_abi::peek_served_with_work(SLOT),
        "settling the member's ServedWithWork must clear the slot's flag"
    );

    // 2. Root's next real forwarded syscall (mmap 222) must see Forward,
    //    never a stranded Completed from the switched member.
    let root_mmap = carrick_hal::RawSyscall {
        current_guest_sp: Some(0x7fff_1000),
        number: carrick_abi::CanonicalNr(222),
        native_number: carrick_abi::NativeNr(222),
        args: [0x33c6_911b_6000, 0x10000, 3, 0x22, u64::MAX, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
    };
    assert_eq!(
        settle_el1_syscall_boundary(SLOT, &dispatcher, root_mmap),
        El1SyscallBoundary::Forward(root_mmap),
        "root's subsequent mmap must forward untouched"
    );

    // 3. ForwardOriginal restores orig_arg0 before host dispatch.
    current_task
        .linux
        .record_forward_work(0xabcd_ef01_2345_6789);
    let orig_forward = carrick_hal::RawSyscall {
        current_guest_sp: Some(0x7fff_2000),
        number: carrick_abi::CanonicalNr(222),
        native_number: carrick_abi::NativeNr(222),
        args: [0x1111, 0x2000, 3, 0x22, u64::MAX, 0],
        guest_abi: carrick_abi::LinuxGuestAbi::Aarch64,
    };
    let mut expected = orig_forward;
    expected.args[0] = 0xabcd_ef01_2345_6789;
    assert_eq!(
        settle_el1_syscall_boundary(SLOT, &dispatcher, orig_forward),
        El1SyscallBoundary::Forward(expected),
        "ForwardOriginal must restore orig_arg0 before forwarding"
    );

    // 4. ReplayOriginal (commit owed) also restores orig_arg0.
    current_task.linux.record_commit_owed(0x9876_5432_10fe_dcba);
    let mut expected_replay = orig_forward;
    expected_replay.args[0] = 0x9876_5432_10fe_dcba;
    assert_eq!(
        settle_el1_syscall_boundary(SLOT, &dispatcher, orig_forward),
        El1SyscallBoundary::Forward(expected_replay),
        "ReplayOriginal must restore orig_arg0 before forwarding"
    );
}
