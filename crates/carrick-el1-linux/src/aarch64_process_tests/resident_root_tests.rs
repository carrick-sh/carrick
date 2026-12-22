//! The ARM run root as the ring's own thread (#4258 L7b.4): its first entry
//! switches its record in on the seat, a host load switches it in again, and
//! its process then has no host thread to stock, supply or retire.
use super::root_thread_stock_tests::{clone_thread, clone_thread_frame, slot_root};
use super::*;
use carrick_el1::substrate::sched::NativeEntryVenue;
use carrick_sched_core::{
    Claim, HomeRest, HomeRetention, RecordRef, RetainedHome, RetainedHomeRefusal,
    RetainedHomeTerminal, RetainedLoad,
};

/// What a carrier's load of the fixture's leader passes the slot.
pub(super) fn leader_load(fixture: &Fixture, generation: u64) -> RetainedLoad {
    RetainedLoad {
        tid: fixture.leader.tid,
        serial: fixture.leader.serial,
        mm: fixture.leader.mm,
        generation,
        file_table: fixture.leader.file_table,
    }
}

/// Load the fixture's leader on its stopped slot, as a carrier's stopped-slot
/// publication does, at execution generation `generation`.
pub(super) fn load_leader(fixture: &Fixture, retention: HomeRetention, generation: u64) {
    assert!(fixture.zone.reset_slot(fixture.slot));
    fixture
        .zone
        .retain_home(
            fixture.slot,
            retention,
            leader_load(fixture, generation),
            RetainedHomeTerminal::Clear,
        )
        .unwrap();
    fixture.task.execution.generation.store(
        carrick_core_abi::entry::SnapshotGeneration::from_raw(generation),
        Ordering::Release,
    );
}

/// A root registered by its first entry on a seat that waits for one.
pub(super) fn resident_root(fixture: &'static Fixture) -> RecordRef {
    load_leader(
        fixture,
        HomeRetention::FirstRegistration,
        fixture.leader.generation,
    );
    let mut service = fixture.process_service();
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .unwrap();
    let RetainedHome::Record(home) = fixture.zone.slot(fixture.slot).retained_home() else {
        panic!("the root's first entry retained no home");
    };
    home
}

fn refusals(fixture: &Fixture) -> u64 {
    fixture
        .zone
        .counters
        .retained_home_refusals
        .load(Ordering::Relaxed)
}

/// The first entry of a seat that opted in registers the root, commits its
/// ring stock, and leaves its record switched in: the ring's own thread, on
/// whose page no host thread retires the leader (#3972).
#[test]
fn the_first_entry_switches_the_registered_root_in() {
    let fixture = slot_root();
    let home = resident_root(fixture);
    let lane = fixture.zone.slot(fixture.slot);
    assert_eq!(lane.current(), Some(home.id));
    assert_eq!(lane.host_record(), Some(home.id));
    assert!(matches!(
        fixture.zone.record(home.id).claim(),
        Claim::OnCpu { slot, .. } if slot == fixture.slot
    ));
    assert!(fixture.page.ring_stocked());
    assert!(fixture.page.leader_is_ring_owned());
    assert_eq!(refusals(fixture), 0);

    // Every later entry is the same record's: nothing rehomes.
    let mut service = fixture.process_service();
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .unwrap();
    assert_eq!(lane.current(), Some(home.id));
    assert_eq!(lane.retained_home(), RetainedHome::Record(home));
}

/// A root whose first call waits on a futex parks on the record that entry
/// registered, and stays resident. The scheduler takes the thread's record
/// from the slot, so a home switched in only as the entry ended made it park
/// on a second, unregistered one, and the host took the root's wait over.
#[test]
fn a_first_call_that_waits_parks_the_registered_root() {
    let fixture = slot_root();
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    load_leader(
        fixture,
        HomeRetention::FirstRegistration,
        fixture.leader.generation,
    );
    let word = carrick_test_support::GuestUserBuffer::from_value(0u32);
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        ..Default::default()
    };
    frame.x[8] = crate::sched::SYS_FUTEX as u64;
    frame.x[0] = word.arg();
    frame.x[1] = crate::sched::FUTEX_WAIT_PRIVATE;
    let mut service = fixture.process_service();
    // Nothing else is runnable: the host's kick ends EL1's idle wait.
    let mut cpu = crate::sched::FakeCpu {
        pending: [carrick_el1_abi::GIC_KICK_INTID].into(),
        ..Default::default()
    };
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    let lane = fixture.zone.slot(fixture.slot);
    let parked = fixture.zone.record_ref(lane.host_record().unwrap());
    let record = fixture.zone.record(parked.id);
    assert!(matches!(record.claim(), Claim::Parked { .. }));
    assert!(record.is_native_owned(), "the ring runs it when it wakes");
    assert_eq!(lane.retained_home(), RetainedHome::Record(parked));
    assert_eq!(fixture.control.zone_record(), Some(parked));
    assert!(fixture.zone.is_resident_home(fixture.slot, parked.id));
    assert_eq!(refusals(fixture), 0);
}

/// A seat that never opted in registers and rehomes its root as before: the
/// entry's unpublished home is discarded and the leader stays the host's.
#[test]
fn an_unmarked_seat_keeps_its_root_the_hosts() {
    let fixture = slot_root();
    let mut service = fixture.process_service();
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .unwrap();
    let lane = fixture.zone.slot(fixture.slot);
    assert_eq!(lane.host_record(), None);
    assert_eq!(lane.current(), None);
    assert_eq!(lane.retained_home(), RetainedHome::None);
    assert!(fixture.page.ring_stocked());
    assert!(!fixture.page.leader_is_ring_owned());
}

/// An entry that fails before registration leaves the seat waiting for one.
#[test]
fn a_failed_first_entry_keeps_waiting_for_the_registration() {
    let fixture = slot_root();
    load_leader(
        fixture,
        HomeRetention::FirstRegistration,
        fixture.leader.generation,
    );
    let mut service = fixture.process_service();
    assert_eq!(
        fixture.enter(fixture.control, 0x123, &mut service, |_| ()),
        Err(NativeProcessError::Stale)
    );
    let lane = fixture.zone.slot(fixture.slot);
    assert_eq!(lane.host_record(), None);
    assert_eq!(lane.retained_home(), RetainedHome::AwaitingRegistration);
    assert!(!fixture.page.leader_is_ring_owned());
}

/// `NoRingStock`: a root whose admission commits no ring stock is never the
/// ring's. Its births would be the host's, so the seat stops waiting for a
/// registration, counted, and the root goes on as before.
#[test]
fn a_root_without_ring_stock_stays_the_hosts() {
    // A page built alone names no slot controls: the ring cannot stock it.
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    load_leader(
        fixture,
        HomeRetention::FirstRegistration,
        fixture.leader.generation,
    );
    let mut service = fixture.process_service();
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .unwrap();
    let lane = fixture.zone.slot(fixture.slot);
    assert!(!fixture.page.ring_stocked());
    assert!(!fixture.page.leader_is_ring_owned());
    assert_eq!(lane.retained_home(), RetainedHome::None);
    assert_eq!(lane.current(), None);
    assert_eq!(lane.host_record(), None);
    assert_eq!(refusals(fixture), 1);
}

/// A host wait takes the root off its seat and a later load, under a newer
/// execution generation, switches the same record in again. Its next entry
/// finds it registered: no entry moves the leader onto another record.
#[test]
fn a_reloaded_root_enters_on_its_registered_record() {
    let fixture = slot_root();
    let home = resident_root(fixture);
    assert_eq!(fixture.zone.rest_home(fixture.slot), HomeRest::Rested(home));
    assert_eq!(fixture.zone.record(home.id).claim(), Claim::Free);
    let generation = fixture.leader.generation + 4;
    load_leader(fixture, HomeRetention::Registered(home), generation);
    let mut service = fixture.process_service();
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .unwrap();
    let lane = fixture.zone.slot(fixture.slot);
    assert_eq!(lane.current(), Some(home.id));
    assert_eq!(
        fixture.zone.record(home.id).identity().generation,
        generation
    );
    assert_eq!(
        fixture.zone.counters.leader_rehomes.load(Ordering::Relaxed),
        0
    );
    assert_eq!(refusals(fixture), 0);
}

/// An entry or a fault that finds nobody switched in on a registered home's
/// slot is refused, and counted: a load always switches the home in, so
/// serving it would run the thread behind the ring's back (M4).
#[test]
fn an_unswitched_registered_home_is_never_entered_or_supplied() {
    let fixture = slot_root();
    load_leader(
        fixture,
        HomeRetention::FirstRegistration,
        fixture.leader.generation,
    );
    // The home parked: only the idle loop may switch it in, and until then
    // the slot has no thread to serve.
    let zone = fixture.zone;
    let home = zone.current_or_new(fixture.slot, fixture.leader).unwrap();
    assert!(zone.mark_native_owned(home));
    assert_eq!(
        zone.seat_first_registration(fixture.slot, zone.record_ref(home)),
        Ok(true)
    );
    const UADDR: u64 = 0x2000;
    let guard = zone
        .lock(
            ZoneTables::<Aarch64ParkedContext>::bucket_of_with_context(fixture.leader.mm, UADDR),
            &carrick_sched_core::BoundedSpin(1),
        )
        .unwrap();
    let seq = zone.next_seq(home);
    zone.enqueue(&guard, home, seq, fixture.leader.mm, UADDR, u32::MAX, 0)
        .unwrap();
    zone.publish_park(home, seq);
    drop(guard);
    zone.clear_current(fixture.slot);

    assert_eq!(
        NativeEntryVenue::select_fault(zone, fixture.slot, &fixture.task),
        Err(RetainedHomeRefusal::Unswitched)
    );
    assert_eq!(refusals(fixture), 1);
    let source = BornInZoneSource {
        zone,
        slot: fixture.slot,
    };
    assert_eq!(
        process_record_for_call(
            source,
            &fixture.task,
            Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
            fixture_ttbr0(fixture),
            fixture.control,
        ),
        Err(NativeProcessError::Stale)
    );
    assert_eq!(refusals(fixture), 2);
}

/// The venue of a resident root's fault is its own record's from the first
/// entry on, and stays so across a reload.
#[test]
fn a_resident_roots_fault_is_its_own_records() {
    let fixture = slot_root();
    let home = resident_root(fixture);
    let venue = || NativeEntryVenue::select_fault(fixture.zone, fixture.slot, &fixture.task);
    assert_eq!(venue(), Ok(NativeEntryVenue::NativeProcess(home.id)));
    let _ = fixture.zone.rest_home(fixture.slot);
    load_leader(
        fixture,
        HomeRetention::Registered(home),
        fixture.leader.generation + 1,
    );
    assert_eq!(venue(), Ok(NativeEntryVenue::NativeProcess(home.id)));
}

/// `exit(2)` of the fixture's leader through the production ARM dispatcher.
fn leader_raw_exit(
    fixture: &'static Fixture,
    cpu: &mut crate::sched::FakeCpu,
) -> Result<carrick_personality_linux::dispatch::CompletionRoute, NativeProcessError> {
    let mut service = fixture.process_service();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        ..Default::default()
    };
    frame.x[8] = 93;
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, cpu)
}

/// #3972: the leader's raw exit beside a live thread. A resident root has no
/// host thread to route it to, so the ring retires it like x86's: the member
/// leaves the live count, its record is gone from the seat, and no host is
/// asked to retire a thread. A root the host schedules still is.
#[test]
fn a_resident_roots_raw_exit_beside_a_live_thread_retires_in_ring() {
    use carrick_el1_abi::Lifecycle;
    use carrick_personality_linux::dispatch::CompletionRoute;
    for resident in [true, false] {
        let fixture = slot_root();
        let home = resident.then(|| resident_root(fixture));
        let mut service = fixture.process_service();
        let mut cpu = crate::sched::FakeCpu::default();
        clone_thread(fixture, &mut service, &mut cpu);
        assert_eq!(fixture.page.live(), 2);
        let route = leader_raw_exit(fixture, &mut cpu).unwrap();
        let asked = fixture
            .task
            .linux
            .take_host_work_doorbell()
            .and_then(|work| {
                let slot = work.native_terminal_slot();
                work.settled();
                slot
            });
        let Some(home) = home else {
            assert_eq!(route, CompletionRoute::HostCustody);
            continue;
        };
        assert_ne!(route, CompletionRoute::HostCustody);
        assert_eq!(asked, None, "no host retires a ring-owned leader");
        assert_eq!(fixture.page.live(), 1);
        assert!(fixture.zone.live(home).is_none(), "its record is retired");
        assert_ne!(
            fixture.zone.slot(fixture.slot).retained_home(),
            RetainedHome::Record(home)
        );
        assert_eq!(refusals(fixture), 0);
    }
}

/// M11: a resident root's births are the ring's. A page that claims a ring
/// leader without its ring stock is broken state, and its clone is refused and
/// counted: a host birth would be a thread only a host executor could run, on
/// a seat the root never gives up.
#[test]
fn a_ring_owned_leaders_unmanaged_birth_is_refused_and_counted() {
    use carrick_el1_abi::Lifecycle;
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let mut service = fixture.process_service();
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .unwrap();
    assert!(!fixture.page.ring_stocked());
    fixture.page.publish_ring_leader();
    let mut frame = clone_thread_frame();
    let mut cpu = crate::sched::FakeCpu::default();
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu)
    }));
    // Neither an errno nor a forwarded call: the refusal ends the run.
    let failure = refused
        .expect_err("a ring-owned leader's unmanaged birth is refused")
        .downcast::<crate::native_run_failure::NativeRunFailurePanic>()
        .expect("the refusal is a typed run failure");
    assert_eq!(
        failure.reason,
        carrick_core_abi::NativeRunFailureReason::NativeStale,
        "{failure:?}"
    );
    assert_eq!(
        fixture
            .zone
            .counters
            .resident_unmanaged_births
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(fixture.page.live(), 1, "nothing was born");
}

/// The ring's EL0 return boundary for the thread running on the seat: the
/// production gate, admission and delivery of `arm_signal_user_return`.
fn user_return(
    fixture: &'static Fixture,
    frame: &mut carrick_el1_abi::TrapFrame,
) -> carrick_el1_abi::Action {
    let current = fixture.zone.slot(fixture.slot).current().unwrap();
    let identity = fixture.zone.record(current).identity();
    // SAFETY: the native owner retains its lifecycle page and control slot.
    let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
    // SAFETY: see above.
    let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    let mut service = fixture.process_service();
    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(&mut crate::sched::FakeCpu::default(), frame, &mut saved);
    super::super::dispatch::arm_signal_user_return_entry(
        BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        },
        &fixture.task,
        Aarch64EntryContext::saved(&saved),
        fixture_ttbr0(fixture),
        page,
        control,
        (frame.esr, frame.x[0]),
        true,
        &mut service,
        |process| {
            super::super::arm_signal::deliver_on_user_return_at(
                &fixture.task,
                control,
                process,
                frame,
                |_, _| carrick_guest_arch::UserVa::new(0x7000),
            )
        },
    )
    .unwrap()
}

/// A default stop reaches a resident root like any ring-owned thread (#4258
/// edge 2, on L7b.3b's owner): it parks in the ring on its registered record,
/// and the seat stays the root's. A host-loaded leader would leave the stop
/// pending for a host stop path that a native signal owner never reaches.
#[test]
fn a_default_stop_parks_the_resident_root_on_its_own_record() {
    let fixture = slot_root();
    super::publish_test_carrier_record(
        fixture.zone,
        carrick_core_abi::carrier_capabilities::ProcessFork::Native,
    );
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let home = resident_root(fixture);
    // SAFETY: the root runs on this slot; the test stands in for its vCPU.
    unsafe {
        *fixture.zone.record(home.id).ctx_mut() =
            Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, fixture.address);
    }
    let mut service = fixture.process_service();
    let mut resume = fixture.process_service();
    let mut cpu = crate::sched::FakeCpu::default();
    let mut frame = svc_frame(0x40_0000);
    frame.x[8] = 129;
    // The caller stands in for an ancestor namespace, the only sender whose
    // SIGSTOP Linux delivers to a namespace's init (pid_namespaces(7)).
    frame.x[..2].copy_from_slice(&[fixture.leader.tid, 19]);
    let _ = super::born_thread_entry_tests::call_on_slot(
        fixture,
        fixture.slot,
        core::slice::from_ref(&fixture.task),
        &mut service,
        &mut resume,
        &mut frame,
        &mut cpu,
    );
    assert_eq!(frame.x[0], 0, "kill(getpid(), SIGSTOP)");
    assert!(
        fixture.control.job_stop().wants_checkpoint(),
        "the ring's stop owner reaches the resident root"
    );
    if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
        work.settled();
    }
    let _ = fixture.task.linux.take_served_boundary();
    let _ = user_return(fixture, &mut frame);
    assert!(
        matches!(fixture.zone.record(home.id).claim(), Claim::Parked { .. }),
        "the stopped root parks in the ring: {:?}",
        fixture.zone.record(home.id).claim()
    );
    assert_eq!(
        fixture.zone.slot(fixture.slot).retained_home(),
        RetainedHome::Record(home)
    );
    assert_eq!(refusals(fixture), 0);
}

/// A fault whose default action the ring takes for the resident root ends the
/// run there. The host never sees the exception, so the ring leaves what it
/// was in the root's control slot, for the run's record.
#[test]
fn a_fatal_fault_of_the_resident_root_stays_in_its_control_slot() {
    use carrick_signal_core::policy::{SigBlockMask, Signal};
    const FAULT: u64 = 0x2100_0000_0000;
    let fixture = slot_root();
    super::publish_test_carrier_record(
        fixture.zone,
        carrick_core_abi::carrier_capabilities::ProcessFork::Native,
    );
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    resident_root(fixture);
    super::super::aarch64_process::with_admitted_process(
        BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        },
        &fixture.task,
        Aarch64EntryContext::saved(&Aarch64ParkedContext::ZERO),
        fixture_ttbr0(fixture),
        fixture.page,
        fixture.control,
        &mut fixture.process_service(),
        |process| {
            process
                .force_sigsegv_info(
                    SigBlockMask::blocking_all_of(carrick_signal_core::SignalSet::from_bits(0)),
                    carrick_syscall_abi::LinuxSiginfo {
                        si_code: 2,
                        si_addr: FAULT,
                        ..carrick_syscall_abi::LinuxSiginfo::empty()
                    },
                )
                .unwrap();
        },
    )
    .unwrap();
    assert_eq!(fixture.control.synchronous_fault(), None);
    let _ = user_return(fixture, &mut svc_frame(0x40_0000));
    assert_eq!(
        fixture.control.synchronous_fault(),
        Some((Signal::SEGV, 2, FAULT, true))
    );
}
