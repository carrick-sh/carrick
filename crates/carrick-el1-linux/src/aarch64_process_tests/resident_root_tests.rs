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
    // The home parked in the entry that registered it: only the idle loop may
    // switch it in, and until then the slot has no thread to serve.
    let zone = fixture.zone;
    let home = zone.current_or_new(fixture.slot, fixture.leader).unwrap();
    assert!(zone.mark_native_owned(home));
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
    assert!(zone.keeps_entry_home(fixture.slot, zone.record_ref(home)));

    assert_eq!(
        crate::cow_resolver::fault_venue(zone, fixture.slot, &fixture.task),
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
    let venue = || crate::cow_resolver::fault_venue(fixture.zone, fixture.slot, &fixture.task);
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
