//! The ARM root's own thread births are the ring's (#4114, #2751). Every ARM
//! carrier lays the root's lifecycle page in the one [`LifecycleSlot`]
//! shape, and the root's first process entry admits it to the shared native
//! stock owner, as x86 CPL0 and every native fork child are. The stock then
//! grows the pool past the page's own entries; the host ledger, whose page
//! never grows, no longer stocks it.
//!
//! [`LifecycleSlot`]: carrick_el1_abi::LifecycleSlot
use super::*;

/// glibc/musl `pthread_create` clone flags.
const THREAD_FLAGS: u64 = 0x003d_0f00;

/// Four more live clones than the page and one segment hold: the ninth
/// and later are born only into segments the stock linked, the 25th and
/// later only into a second one, reached through the first's link.
const LIVE_CLONES: usize =
    carrick_el1_abi::THREAD_POOL_ENTRIES + carrick_el1_abi::THREAD_POOL_SEGMENT_ENTRIES + 4;

/// A root whose page heads a slot, as every ARM carrier's root page does.
fn slot_root() -> &'static Fixture {
    let slot = Box::leak(Box::new(carrick_el1_abi::LifecycleSlot::with_hatches(
        carrick_el1_abi::LifecycleHatches::ON,
    )));
    slot.page()
        .publish_thread_executors(carrick_el1_abi::ThreadExecutors::Siblings);
    Box::leak(Box::new(Fixture::with_page(
        0x10000,
        asid(1),
        5,
        slot.page(),
    )))
}

/// One `clone(CLONE_THREAD)` by the root through the production ARM
/// syscall adapter; the child stays alive (it never runs here).
fn clone_thread(
    fixture: &'static Fixture,
    service: &mut Aarch64NativeProcessService<'static, TestStockCrossing>,
    cpu: &mut crate::sched::FakeCpu,
) -> i64 {
    let stack = Box::leak(Box::new(carrick_test_support::GuestUserBuffer::zeroed(
        8192,
    )));
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x15 << 26,
        ..Default::default()
    };
    frame.x[8] = 220;
    frame.x[..5].copy_from_slice(&[
        THREAD_FLAGS,
        stack.arg() + 8192,
        stack.arg(),
        stack.arg() + 128,
        stack.arg() + 4,
    ]);
    let route = arm_call_with_cpu(fixture, fixture.control, service, &mut frame, cpu);
    let tid = frame.x[0] as i64;
    assert!(
        route.is_ok() && tid > 0 && frame.x[0] != THREAD_FLAGS,
        "root thread clone route {route:?} result {tid}"
    );
    tid
}

/// Witness for #4114: on main the ARM root's first entry admitted no stock,
/// so its page stayed the host ledger's, which never links a segment. A
/// clone that found the page's 8 entries all live took the unmanaged path
/// (a carrier `ThreadStock` demand, then the host-issued answer), never a
/// ring birth. Here 28 live clones are all ring births and the page grew
/// by two segments.
#[test]
fn arm_root_live_clones_grow_the_ring_stock_past_its_page() {
    use carrick_el1_abi::Lifecycle;
    let fixture = slot_root();
    assert!(!fixture.page.ring_stocked());
    // The host ledger's activity, bound as a carrier binds it on a host page.
    let activity = Box::leak(Box::new(carrick_el1_abi::ThreadLedgerActivity::new()));
    // SAFETY: the leaked activity outlives every record naming the page.
    unsafe { fixture.page.bind_host_activity(activity) };
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let mut service = fixture.process_service().with_words(words);
    let mut cpu = crate::sched::FakeCpu::default();
    let mut tids = Vec::new();
    for _ in 0..LIVE_CLONES {
        tids.push(clone_thread(fixture, &mut service, &mut cpu));
    }
    assert!(
        fixture.page.ring_stocked(),
        "the root's first entry admits its page to the ring's stock owner"
    );
    assert_eq!(
        fixture.page.entry_count(),
        carrick_el1_abi::THREAD_POOL_ENTRIES + 2 * carrick_el1_abi::THREAD_POOL_SEGMENT_ENTRIES,
        "the stock linked two segments past the page's own entries"
    );
    assert_eq!(fixture.page.live(), 1 + LIVE_CLONES as u32);
    assert_eq!(
        activity.pending(),
        0,
        "ring births announced to a host ledger that never settles them"
    );
    let mut unique = tids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        unique.len(),
        LIVE_CLONES,
        "every live thread has its own tid"
    );
    assert!(!tids.contains(&i64::from(fixture.leader.tid as u32)));
}

/// A page built alone names no slot controls, so its root keeps the host
/// ledger's stock; a slot's page names exactly its own controls.
#[test]
fn slot_controls_are_only_a_slot_pages_own() {
    let alone = Box::leak(Box::new(ThreadLifecyclePage::new()));
    assert!(alone.slot_controls().is_none());
    let slot = Box::leak(Box::new(carrick_el1_abi::LifecycleSlot::with_hatches(
        carrick_el1_abi::LifecycleHatches::ON,
    )));
    let controls = slot.page().slot_controls().unwrap();
    assert_eq!(controls.len(), carrick_el1_abi::THREAD_POOL_ENTRIES + 1);
    assert_eq!(
        controls.as_ptr() as u64 - core::ptr::from_ref(slot.page()) as u64,
        carrick_el1_abi::LIFECYCLE_CONTROLS_OFFSET
    );
}

/// A root that reaches its first process entry with a host-born member
/// already on its page keeps the host ledger's stock: the member's entry has
/// that owner, so the ring's stock would be its second. The entry admits
/// (the member is imported) and the page is not marked ring-stocked.
#[test]
fn arm_root_with_host_born_members_keeps_the_host_stock() {
    let arena = Box::leak(Box::new(
        carrick_kernel::kernel::objects::TestThreadControlArena::try_new().unwrap(),
    ));
    assert!(
        arena.lifecycle().slot_controls().is_some(),
        "a host page heads a slot"
    );
    let fixture = Box::leak(Box::new(Fixture::with_page(
        0x10000,
        asid(1),
        5,
        arena.lifecycle(),
    )));
    let _sibling = imported_thread(fixture);
    let mut service = fixture.process_service();
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .expect("a root with a host-born member admits");
    assert!(!fixture.page.ring_stocked());
}
