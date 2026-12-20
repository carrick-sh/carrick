use super::MetadataStorage;
use core::alloc::Layout;
use core::sync::atomic::Ordering::Relaxed;

/// #4189 / #4171 cost witness: steady-state alloc/dealloc below the
/// high-water mark with an idle mailbox must not touch the host-shared
/// `KernelHeapGauge` or `MetadataGrantMailbox` pages.
#[test]
fn steady_state_alloc_and_dealloc_skip_host_shared_mailbox_and_gauge() {
    let gauge: &'static carrick_el1_abi::KernelHeapGauge =
        Box::leak(Box::new(carrick_el1_abi::KernelHeapGauge::new()));
    let mut storage = MetadataStorage::with_heap_gauge(gauge);
    storage.mailbox = Some(carrick_el1_abi::MetadataGrantMailbox::new());
    let mailbox = storage.mailbox.as_ref().unwrap();
    let mut backing = vec![0u128; 16 * 1024];
    storage
        .admit_bootstrap_region(backing.as_mut_ptr() as u64, backing.len() * 16)
        .unwrap();
    let big = Layout::from_size_align(4096, 16).unwrap();
    let small = Layout::from_size_align(128, 16).unwrap();
    // Raise high-water mark above steady-state churn.
    let p_big = storage.allocate(big).unwrap();
    let p_small = storage.allocate(small).unwrap();
    storage.deallocate(p_big, big);
    // p_small remains live so live != 0 across the steady-state cycle below.

    // Place sentinels in the host-shared gauge words; any unconditional
    // publish() store clobbers them.
    gauge.capacity_bytes.store(0xAAAA_0001, Relaxed);
    gauge.live_bytes.store(0xAAAA_0002, Relaxed);
    gauge.high_water_bytes.store(0xAAAA_0003, Relaxed);
    // With no request published by MetadataStorage, mailbox.state must not
    // be probed or claimed on steady-state alloc/dealloc.
    let response_state = carrick_el1_abi::METADATA_MAILBOX_RESPONSE;
    mailbox.state.store(response_state, Relaxed);

    let p = storage.allocate(small).unwrap();
    let expected_live_after_alloc = storage.diagnostics().allocated_bytes as u64;
    storage.deallocate(p, small);
    let expected_live_after_free = storage.diagnostics().allocated_bytes as u64;

    assert_eq!(
        gauge.capacity_bytes.load(Relaxed),
        0xAAAA_0001,
        "steady-state alloc/dealloc must not rewrite unchanged capacity_bytes"
    );
    assert_eq!(
        gauge.live_bytes.load(Relaxed),
        0xAAAA_0002,
        "steady-state alloc/dealloc must defer live_bytes until flush_heap_gauge"
    );
    assert_eq!(
        gauge.high_water_bytes.load(Relaxed),
        0xAAAA_0003,
        "steady-state alloc/dealloc must not rewrite unchanged high_water_bytes"
    );
    assert_eq!(
        mailbox.state.load(Relaxed),
        response_state,
        "steady-state alloc/dealloc must not probe or claim an idle mailbox"
    );
    assert!(expected_live_after_alloc > expected_live_after_free);
    storage.flush_heap_gauge();
    assert_eq!(
        gauge.live_bytes.load(Relaxed),
        expected_live_after_free,
        "flush_heap_gauge must publish the exact deferred live_bytes"
    );
    assert_eq!(
        gauge.capacity_bytes.load(Relaxed),
        0xAAAA_0001,
        "flush_heap_gauge must not rewrite unchanged capacity_bytes"
    );
    assert_eq!(
        gauge.high_water_bytes.load(Relaxed),
        0xAAAA_0003,
        "flush_heap_gauge must not rewrite unchanged high_water_bytes"
    );

    assert!(mailbox.claim_response().is_some());
    mailbox.finish_response();
    storage.deallocate(p_small, small);
    assert_eq!(gauge.live_bytes.load(Relaxed), 0);
}
