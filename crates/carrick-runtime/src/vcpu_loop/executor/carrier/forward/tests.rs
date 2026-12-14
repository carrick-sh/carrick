use super::*;
use carrick_abi::SigSet;
use carrick_kernel::dispatch::{FdWaitCompletion, WaitFds};
use carrick_kernel::kernel::continuation::test_support::bootstrap;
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
    assert!(matches!(*outcome, DispatchOutcome::WaitOnFds { .. }));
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

/// The id of a real blocked continuation of a fresh task: the kernel alone
/// mints continuation ids, one per park.
fn parked_continuation_id(pid: i32, marker: u64) -> ContinuationId {
    use carrick_kernel::kernel::continuation::BlockedContinuation;
    use carrick_kernel::kernel::continuation::test_support::{capture, publish};
    let (_kernel, context) = bootstrap(pid);
    let generation = publish(&context, marker);
    BlockedContinuation::from_dispatch_outcome(fd_wait(), capture(&context, generation))
        .expect("a parked fd wait")
        .id()
}

fn readiness_forward(frame: u64) -> RetainedForward<u64, ()> {
    RetainedForward {
        frame,
        request: ForwardRequest::HostReadiness(()),
    }
}

const FIRST_FRAME: u64 = 0xa5a5_0000_0000_0001;
const SECOND_FRAME: u64 = 0x5a5a_0000_0000_0002;

/// A task parks on one forward at a time: a second retain refuses and keeps
/// the first frame, and a claim or drain of an empty slot finds nothing.
#[test]
fn retained_forward_slot_refuses_a_second_frame_and_an_empty_take() {
    let first = parked_continuation_id(162_921, 1);
    let second = parked_continuation_id(162_922, 2);
    assert_ne!(first, second, "each park has its own continuation id");
    let slot = RetainedForwardSlot::<u64, ()>::default();
    assert!(slot.claim(first).is_err(), "nothing retained yet");
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Empty);
    assert!(slot.drain().unwrap().is_none(), "nothing to drain");
    slot.retain(first, readiness_forward(FIRST_FRAME))
        .expect("first retain");
    assert!(
        slot.retain(second, readiness_forward(SECOND_FRAME))
            .is_err(),
        "a second forward is refused"
    );
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Retained(first));
    let (claim, retained) = slot.claim(first).expect("first frame");
    assert_eq!(retained.frame, FIRST_FRAME);
    slot.commit(claim).expect("commit the claimed frame");
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Empty);
    assert!(slot.claim(first).is_err(), "the slot is empty again");
}

/// Only the resume of the continuation a forward parked on claims it (W5):
/// a foreign continuation's claim and a second claim are refused with the
/// slot unchanged, and the one winner holds the forward until it commits.
#[test]
fn retained_forward_slot_gives_its_forward_to_one_claim_of_its_continuation() {
    let own = parked_continuation_id(162_923, 3);
    let foreign = parked_continuation_id(162_924, 4);
    let slot = RetainedForwardSlot::<u64, ()>::default();
    slot.retain(own, readiness_forward(FIRST_FRAME))
        .expect("retain");

    assert!(slot.claim(foreign).is_err(), "a foreign continuation");
    assert_eq!(
        slot.phase().unwrap(),
        ForwardSlotPhase::Retained(own),
        "a refused claim leaves the forward retained"
    );

    let (claim, retained) = slot.claim(own).expect("the continuation's own claim");
    assert_eq!(retained.frame, FIRST_FRAME);
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Claimed(own));
    assert!(slot.claim(own).is_err(), "a second claim finds no forward");
    assert!(slot.claim(foreign).is_err(), "nor does a foreign one");
    assert!(
        slot.retain(foreign, readiness_forward(SECOND_FRAME))
            .is_err(),
        "a claimed slot takes no second forward before its commit"
    );
    assert!(
        slot.drain().is_err(),
        "a claimed forward is its resume's to settle"
    );
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Claimed(own));

    slot.commit(claim).expect("frame commit");
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Empty);
    // The same live thread's next blocking forward retains after the commit.
    slot.retain(foreign, readiness_forward(SECOND_FRAME))
        .expect("the next forward retains after the first commit");
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Retained(foreign));
    assert!(
        slot.claim(own).is_err(),
        "the committed continuation is stale"
    );
    let (claim, retained) = slot.claim(foreign).expect("the second forward");
    assert_eq!(retained.frame, SECOND_FRAME);
    slot.commit(claim).expect("second commit");
}

/// A redispatch that blocks again parks the same frame under the new
/// continuation: the old continuation no longer claims it.
#[test]
fn retained_forward_slot_reparks_a_claimed_forward_under_its_new_continuation() {
    let first = parked_continuation_id(162_925, 5);
    let reparked = parked_continuation_id(162_926, 6);
    let slot = RetainedForwardSlot::<u64, ()>::default();
    slot.retain(first, readiness_forward(FIRST_FRAME))
        .expect("retain");
    let (claim, retained) = slot.claim(first).expect("claim");
    slot.repark(claim, reparked, retained).expect("park again");
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Retained(reparked));
    assert!(slot.claim(first).is_err(), "the first park is over");
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Retained(reparked));
    let (claim, retained) = slot.claim(reparked).expect("the re-parked forward");
    assert_eq!(retained.frame, FIRST_FRAME, "the same stopped frame");
    slot.commit(claim).expect("commit");
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Empty);
}

/// A claim settles only the slot that issued it, and only while that slot
/// is claimed by the same continuation.
#[test]
fn retained_forward_slot_refuses_a_claim_that_does_not_hold_it() {
    let own = parked_continuation_id(162_927, 7);
    let other = parked_continuation_id(162_928, 8);
    let issuer = RetainedForwardSlot::<u64, ()>::default();
    issuer
        .retain(own, readiness_forward(FIRST_FRAME))
        .expect("retain");

    // Another slot, empty: the claim commits nothing there.
    let empty = RetainedForwardSlot::<u64, ()>::default();
    let (claim, _forward) = issuer.claim(own).expect("claim");
    assert!(empty.commit(claim).is_err());
    assert_eq!(empty.phase().unwrap(), ForwardSlotPhase::Empty);
    assert_eq!(issuer.phase().unwrap(), ForwardSlotPhase::Claimed(own));

    // Another slot, claimed by another continuation: neither a commit nor a
    // re-park through the foreign claim changes it.
    let busy = RetainedForwardSlot::<u64, ()>::default();
    busy.retain(other, readiness_forward(SECOND_FRAME))
        .expect("retain");
    let (busy_claim, busy_forward) = busy.claim(other).expect("claim");
    let stale = RetainedForwardSlot::<u64, ()>::default();
    stale
        .retain(own, readiness_forward(FIRST_FRAME))
        .expect("retain");
    let (foreign_claim, foreign_forward) = stale.claim(own).expect("claim");
    assert!(busy.commit(foreign_claim).is_err());
    assert_eq!(busy.phase().unwrap(), ForwardSlotPhase::Claimed(other));
    let (foreign_claim, _) = {
        let fresh = RetainedForwardSlot::<u64, ()>::default();
        fresh.retain(own, foreign_forward).expect("retain");
        fresh.claim(own).expect("claim")
    };
    assert!(
        busy.repark(foreign_claim, own, readiness_forward(FIRST_FRAME))
            .is_err()
    );
    assert_eq!(busy.phase().unwrap(), ForwardSlotPhase::Claimed(other));
    busy.repark(busy_claim, other, busy_forward)
        .expect("its own claim still settles it");
    assert_eq!(busy.phase().unwrap(), ForwardSlotPhase::Retained(other));
}

/// A terminal, exec or cancel drain takes the parked forward out of the
/// slot, so the frame is retired by its caller and no later resume finds it.
#[test]
fn retained_forward_slot_drain_retires_the_parked_forward() {
    let parked = parked_continuation_id(162_929, 9);
    let slot = RetainedForwardSlot::<u64, ()>::default();
    slot.retain(parked, readiness_forward(FIRST_FRAME))
        .expect("retain");
    let drained = slot.drain().expect("drain").expect("the parked forward");
    assert_eq!(drained.frame, FIRST_FRAME);
    assert_eq!(slot.phase().unwrap(), ForwardSlotPhase::Empty);
    assert!(
        slot.claim(parked).is_err(),
        "a drained forward never resumes"
    );
    assert!(slot.drain().unwrap().is_none(), "one drain retires it once");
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
        "fn settle_immediate(",
        "fn service_syscall(",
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

/// #4034: a [`DeferredSink`] runs its write only for the exact guarded
/// settlement, refuses a second stash, and refuses any other settlement,
/// leaving the embedder's writer untouched.
mod deferred_sink {
    use super::*;
    use carrick_kernel::dispatch::{PipedOutput, PreparedStdio, StdioSink};
    use std::io;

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
