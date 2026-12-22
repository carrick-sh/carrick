//! #4378: a vfork child exits on another CPU before its parent's clone has
//! returned.
use super::super::*;
use super::{NativeSignalFixture, arm_words, native_exec_fixture_for, take_vfork_venue, words};
use carrick_el1_abi::{BornInZoneSource, SlotId};
use carrick_personality_linux::lifecycle::{LifecycleOutcome, ProcessForkChildTid, ProcessNative};
use carrick_sched_core::OwedPasses;

/// Slot 1, a second CPU looking for work beside the parent, takes the queued
/// vfork child and runs it to its exit. `false` when it finds nothing to run.
fn child_exits_on_a_peer<C: ProcessContext + 'static>(fixture: &NativeSignalFixture<C>) -> bool {
    let zone = fixture.zone;
    let slot = SlotId::new(1);
    let Some(switched) = zone.steal(slot, &OwedPasses::new()) else {
        return false;
    };
    let record = switched.record();
    let _ = zone.commit_switch_in(slot, switched);
    let task = Box::leak(Box::new(CurrentTask::new()));
    let address = {
        let graph = fixture.runtime.graph.lock();
        let (child, _) = graph.vfork_loans.only().expect("one live vfork loan");
        let row = graph.owner.task(child).unwrap();
        let resources = row.native().resources();
        assert_eq!(record, resources.record.id, "the peer selects the child");
        let mm = resources.address.mm.raw().get();
        zone.install_space(slot, mm).unwrap();
        let identity = zone.record(record).identity();
        task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(child.id.raw()),
            carrick_el1_abi::SnapshotGeneration::from_raw(identity.generation),
            identity.file_table,
        );
        task.mm.key.store(mm, Ordering::Release);
        task.mm
            .thread_generation
            .store(identity.serial, Ordering::Release);
        task.publish_visible_pid(row.metadata().namespace_pid);
        task.publish_root_generation(resources.address.generation);
        task.publish_lifecycle(identity.lifecycle_page, identity.control_slot);
        resources.address
    };
    let mut service = fixture.service();
    service.waker_slot = slot;
    let mut entry = fixture
        .runtime
        .enter_registered(
            fixture.registry,
            BornInZoneSource { zone, slot },
            task,
            address,
            &(fixture.make_words)(address),
            &mut service,
        )
        .unwrap();
    assert!(matches!(
        entry.exit_group(7),
        LifecycleOutcome::Transferred { .. }
    ));
    assert_eq!(entry.take_run_failure(), None);
    true
}

/// The parent registers its child, queues it, and only then returns from the
/// clone. A second CPU already awake can run the child to its exit in that
/// window, so the parent must hold no reference to the child's control slot
/// once the child can run: a reference left there keeps the child's record
/// from being cleared as it is returned.
fn a_parent_holds_nothing_of_a_runnable_vfork_child<C, B>(
    make_words: fn(AddressContext<RootGpa>) -> C,
) where
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
{
    let fixture: &'static NativeSignalFixture<C> =
        Box::leak(Box::new(native_exec_fixture_for::<C, B>(make_words)));
    let peer = SlotId::new(1);
    fixture.zone.drive(peer, 2, &OwedPasses::new());
    fixture
        .zone
        .publish_slot(peer, 1, None, 0, &OwedPasses::new());
    fixture.zone.enter_guest(peer);
    let _ = take_vfork_venue();
    super::OWED_PASSES_PROBE
        .with(|probe| *probe.borrow_mut() = Some(Box::new(|| child_exits_on_a_peer(fixture))));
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
            &make_words(fixture.address),
            &mut service,
        )
        .unwrap();
    let _ = entry.fork(ProcessForkChildTid::vfork(UserVa::new(0x7ffe_f000)));
    assert_eq!(entry.take_run_failure(), None);
    drop(entry);
    assert!(
        super::OWED_PASSES_PROBE.with(|probe| probe.borrow_mut().take().is_none()),
        "the child exited inside its parent's clone"
    );
    let venue = take_vfork_venue();
    assert_eq!(venue.lends.len(), 1);
    assert_eq!(venue.returns, venue.lends, "the child returned its record");
    assert_eq!(
        venue.referenced_returns,
        [],
        "nothing but the child held its control slot as it exited"
    );
    assert!(fixture.runtime.graph.lock().vfork_loans.is_empty());
}

#[test]
fn a_parent_holds_nothing_of_a_runnable_vfork_child_x86() {
    a_parent_holds_nothing_of_a_runnable_vfork_child::<
        carrick_sched_core::ParkedContextWords,
        carrick_mmu_core::x86::owner_mmu::X86Mmu,
    >(words);
}

#[test]
fn a_parent_holds_nothing_of_a_runnable_vfork_child_arm() {
    a_parent_holds_nothing_of_a_runnable_vfork_child::<
        carrick_el1_abi::Aarch64ParkedContext,
        carrick_mmu_core::owner_mmu::Aarch64Mmu,
    >(arm_words);
}
