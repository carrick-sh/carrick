//! Bounded exploration of production first-entry admission, Closing, queues,
//! retirement and index reuse. Only table capacities and atomic storage differ.
//! Native-only subordinate tables stay zero/unused (no waits, timers or MM edits).
//! The handback case installs one fixed MM occupancy before spawning actors.
//!
//! Current-record handback transitions (exercised through production methods):
//!
//! | Source | Frozen publication after Transferring | Admission |
//! | --- | --- | --- |
//! | OnCpu / OnCpuRequested, unadopted birth | FirstEntryHost(incarnation) | mint authenticates the same incarnation |
//! | OnCpu / OnCpuRequested, adopted thread | Host(park sequence) | first-entry mint refused |
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use carrick_model::loom_ledger::{LoomLedger, ModelIrq};
use loom::{model::Builder, sync::Arc, thread};
use std::boxed::Box;

fn model(body: impl Fn() + Send + Sync + 'static) {
    model_with_bound(3, body);
}

fn model_composed(body: impl Fn() + Send + Sync + 'static) {
    model_with_bound(2, body);
}

fn model_with_bound(bound: usize, body: impl Fn() + Send + Sync + 'static) {
    // Focused race pairs use 3 preemptions; composed three-actor cases use
    // 2 (the repository's baseline). These are CAS/slot-lock protocols, not
    // Dekker pairs. No duration/permutation cap truncates exploration;
    // exceeding the branch budget fails the test.
    let mut builder = Builder::new();
    builder.preemption_bound = Some(bound);
    builder.max_permutations = None;
    builder.max_duration = None;
    builder.max_branches = 10_000;
    builder.check(body);
}

fn zone() -> Arc<Box<ZoneTables>> {
    // Construction uses more stack than loom's 4 KiB default coroutine.
    thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(make_zone)
        .unwrap()
        .join()
        .unwrap()
}

fn make_zone() -> Arc<Box<ZoneTables>> {
    let layout = std::alloc::Layout::new::<ZoneTables>();
    // SAFETY: native subordinate tables admit zero bytes. Before making a
    // reference, replace EVERY field containing loom atomics by constructed
    // objects; loom atomics must never be zero-initialized or byte-copied.
    unsafe {
        let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables>();
        assert!(!ptr.is_null());
        macro_rules! init {
            ($field:ident, $value:expr) => {
                core::ptr::addr_of_mut!((*ptr).$field).write($value);
            };
        }
        init!(buckets, core::array::from_fn(|_| ZoneBucket::default()));
        init!(slots, core::array::from_fn(|_| ZoneSlot::default()));
        init!(entries, core::array::from_fn(|_| ZoneEntry::default()));
        init!(
            futex_enrollments,
            core::array::from_fn(|_| FutexEnrollmentWords::default())
        );
        init!(counters, ZoneCounters::default());
        init!(timers, timer_index::Index::default());
        init!(record_map, core::array::from_fn(|_| AtomicU64::new(0)));
        init!(entry_map, core::array::from_fn(|_| AtomicU64::new(0)));
        init!(idle_map, core::array::from_fn(|_| AtomicU64::new(0)));
        init!(queued_map, core::array::from_fn(|_| AtomicU64::new(0)));
        init!(held_map, core::array::from_fn(|_| AtomicU64::new(0)));
        init!(completion_consumer, AtomicU32::new(0));
        init!(online_cpus, AtomicU64::new(0));
        init!(
            carrier_capabilities,
            CarrierCapabilitiesSlot {
                state: AtomicU32::new(0),
                facts: AtomicU64::new(0),
                frequency: AtomicU64::new(0),
                policies: AtomicU64::new(0),
            }
        );
        init!(
            delegated_host_pending,
            core::array::from_fn(|_| AtomicU64::new(0))
        );
        init!(
            records,
            core::array::from_fn(|_| ZoneRecord::new_zeroed_for_loom())
        );
        Arc::from(Box::from_raw(ptr))
    }
}

const SLOT: SlotId = SlotId::new(0);
fn birth(zone: &ZoneTables) -> RecordRef {
    let id = zone
        .alloc_host_runnable(ThreadIdentity {
            tid: 1,
            serial: 1,
            mm: 7,
            file_table: 1,
            generation: 0,
            lifecycle_page: 1,
            control_slot: 1,
            affinity_source: crate::AffinitySource::UNBOUND,
            affinity: 0,
        })
        .unwrap();
    zone.record_ref(id)
}

#[test]
fn current_handback_preserves_birth_incarnation_for_mint() {
    // Returning ordinary Host for generation zero would leave mint without
    // an incarnation-authenticated acquisition word after this handback.
    for generation in [0, 1] {
        for requested in [false, true] {
            model(move || {
                let zone = zone();
                let id = zone
                    .alloc_record(ThreadIdentity {
                        tid: 1,
                        serial: 1,
                        mm: 7,
                        file_table: 1,
                        generation,
                        lifecycle_page: 1,
                        control_slot: 1,
                        affinity_source: crate::AffinitySource::UNBOUND,
                        affinity: 0,
                    })
                    .unwrap();
                let record = zone.record_ref(id);
                // A host-owned thread switches in only on a slot whose
                // executor has a task of its address space loaded.
                zone.publish_slot(SLOT, 7, None, 0, &OwedPasses::new());
                assert!(
                    zone.occupancy
                        .replace(occupancy::ExecutionSlot::zone(SLOT), 0, 7)
                );
                assert!(
                    zone.requeue_preempted(SLOT, id, &OwedPasses::new())
                        .is_queued()
                );
                assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(id));
                let seq = zone.record(id).claim().seq();
                if requested {
                    assert_eq!(
                        zone.claim_for_host(
                            record,
                            None,
                            Handback::Signal,
                            &SpinForever,
                            &|owned| {
                                let _ = owned.into_parts();
                            },
                            &OwedPasses::new()
                        ),
                        HostClaim::El1Held { slot: SLOT }
                    );
                    assert_eq!(
                        zone.record(id).claim(),
                        Claim::OnCpuRequested { slot: SLOT, seq }
                    );
                } else {
                    assert_eq!(zone.record(id).claim(), Claim::OnCpu { slot: SLOT, seq });
                }
                let mint_zone = zone.clone();
                let minter = thread::spawn(move || {
                    if let Some(custody) = mint_zone.claim_current_first_entry_activation(record) {
                        assert_eq!(generation, 0, "adopted thread admitted as a birth");
                        assert!(mint_zone.slot(SLOT).current().is_none());
                        assert_eq!(custody.record(), record);
                        assert!(mint_zone.release_first_entry_activation(custody));
                    }
                });
                assert_eq!(zone.handback_current(SLOT, id), CurrentHandback::HandedBack);
                minter.join().unwrap();
                assert!(zone.slot(SLOT).current().is_none());
                if generation == 0 {
                    assert_eq!(
                        zone.record(id).claim(),
                        Claim::FirstEntryHost {
                            incarnation: record.incarnation
                        }
                    );
                    let custody = zone.claim_current_first_entry_activation(record).unwrap();
                    finish(&zone, custody, &AtomicU32::new(0));
                } else {
                    assert_eq!(zone.record(id).claim(), Claim::Host { seq });
                    assert!(zone.claim_current_first_entry_activation(record).is_none());
                    zone.free_record(id);
                    assert_eq!(zone.record(id).claim(), Claim::Free);
                }
            });
        }
    }
}

#[test]
fn release_races_closing_without_losing_custody() {
    model(|| {
        let zone = zone();
        let record = birth(&zone);
        let custody = zone.claim_first_entry_placement(record).unwrap();
        let producer_zone = zone.clone();
        let producer = thread::spawn(move || {
            let custody = producer_zone
                .place_first_entry(custody, &OwedPasses::new())
                .unwrap_err();
            producer_zone.release_first_entry_placement(custody)
        });
        let closing_zone = zone.clone();
        let closing = thread::spawn(move || {
            closing_zone.claim_for_host(
                record,
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            )
        });
        let released = producer.join().unwrap();
        closing.join().unwrap();
        assert!(released, "P1 release consumed custody after request CAS");
        assert!(
            matches!(zone.record(record.id).claim(), Claim::FirstEntryHost { .. }),
            "Closing has no eligible owner: {:?}",
            zone.record(record.id).claim()
        );
    });
}

#[test]
fn requested_fallback_on_wfi_owes_a_kick() {
    model(|| {
        let zone = zone();
        let record = birth(&zone);
        zone.record(record.id)
            .last_slot
            .store(SLOT.plus_one(), Ordering::Relaxed);
        let custody = zone.claim_first_entry_placement(record).unwrap();
        // The sleeping/away last driver is ineligible for normal placement.
        assert!(zone.enter_idle(SLOT, true, &OwedPasses::new()));
        assert_eq!(
            zone.claim_for_host(
                record,
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Deferred
        );
        let placement = zone
            .place_first_entry(custody, &OwedPasses::new())
            .ok()
            .unwrap();
        assert!(placement.resched, "WFI receipt must force the vCPU out");
        assert_eq!(placement.slot, SLOT);
        assert!(
            zone.take_resched(SLOT),
            "P1 queued record behind WFI without kick debt"
        );
    });
}

fn stale_admission(placement: bool) {
    model(move || {
        let zone = zone();
        let old = birth(&zone);
        let stale_zone = zone.clone();
        let stale = thread::spawn(move || {
            if placement {
                if let Some(custody) = stale_zone.claim_first_entry_placement(old) {
                    assert_eq!(
                        stale_zone.record(old.id).incarnation(),
                        old.incarnation,
                        "P1 placement token for recycled incarnation"
                    );
                    assert!(stale_zone.release_first_entry_placement(custody));
                }
            } else if let Some(custody) = stale_zone.claim_current_first_entry_activation(old) {
                assert_eq!(
                    stale_zone.record(old.id).incarnation(),
                    old.incarnation,
                    "P1 activation token for recycled incarnation"
                );
                assert!(stale_zone.release_first_entry_activation(custody));
            }
        });
        // A real executor may finish the old birth before stale admission's
        // CAS. Reuse the same allocator index, not a fabricated old token.
        if let Some(custody) = zone.claim_current_first_entry_activation(old) {
            assert!(zone.free_first_entry_activation(custody));
            let new = birth(&zone);
            assert_eq!(new.id, old.id);
            assert_ne!(new.incarnation, old.incarnation);
        }
        stale.join().unwrap();
        assert!(matches!(
            zone.record(old.id).claim(),
            Claim::FirstEntryHost { .. }
        ));
    });
}
#[test]
fn mint_rejects_recycled_incarnation() {
    stale_admission(false);
}
#[test]
fn placement_rejects_recycled_incarnation() {
    stale_admission(true);
}

/// Adapter effects are counted only while holding real scheduler activation
/// custody. The graph/ledger adoption itself is covered by kernel/runtime
/// contract tests, not replaced by a second graph in this model.
fn finish(zone: &ZoneTables, custody: FirstEntryActivation, deliveries: &AtomicU32) {
    let record = custody.record();
    assert_eq!(zone.record(record.id).incarnation(), record.incarnation);
    assert!(
        zone.first_entry_links_clear_for_test(record, &SpinForever, &OwedPasses::new())
            .unwrap()
    );
    assert_eq!(
        deliveries.fetch_add(1, Ordering::AcqRel),
        0,
        "duplicate adoption/delivery"
    );
    // Production graph adoption does not rewrite this zone birth's
    // generation. Keep its eligibility bytes unchanged until retirement.
    assert!(
        zone.free_first_entry_activation(custody),
        "retirement refused"
    );
    assert_eq!(zone.record(record.id).claim(), Claim::Free);
    assert_eq!(
        zone.record(record.id).incarnation(),
        record.incarnation + 1,
        "retirement must advance the exact incarnation once"
    );
    assert_eq!(
        zone.slot(SLOT).head.load(Ordering::Acquire),
        NIL,
        "linked after free"
    );
    assert_eq!(
        zone.slot(SLOT).tail.load(Ordering::Acquire),
        NIL,
        "tail linked after free"
    );
    assert_eq!(zone.slot(SLOT).len.load(Ordering::Acquire), 0);
}

#[test]
fn producer_closing_executor_and_second_birth_complete_once() {
    model_composed(|| {
        let zone = zone();
        {
            let record = birth(&zone);
            let deliveries = Arc::new(AtomicU32::new(0));
            let producer_zone = zone.clone();
            let producer = thread::spawn(move || {
                if let Some(custody) = producer_zone.claim_first_entry_placement(record)
                    && let Err(custody) =
                        producer_zone.place_first_entry(custody, &OwedPasses::new())
                {
                    assert!(producer_zone.release_first_entry_placement(custody));
                }
            });
            let closing_zone = zone.clone();
            let closing = thread::spawn(move || {
                closing_zone.claim_for_host(
                    record,
                    None,
                    Handback::Control,
                    &SpinForever,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new(),
                )
            });
            if let Some(custody) = zone.claim_current_first_entry_activation(record) {
                finish(&zone, custody, &deliveries);
            }
            producer.join().unwrap();
            closing.join().unwrap();
            let state = zone.record(record.id).claim();
            assert!(
                matches!(state, Claim::FirstEntryHost { .. } | Claim::Free),
                "Closing has no eligible or terminal record: {state:?}"
            );
            if !matches!(state, Claim::Free) {
                finish(
                    &zone,
                    zone.claim_current_first_entry_activation(record).unwrap(),
                    &deliveries,
                );
            }
            assert_eq!(deliveries.load(Ordering::Acquire), 1);
            let replacement = birth(&zone);
            assert_eq!(replacement.id, record.id);
            assert_ne!(replacement.incarnation, record.incarnation);
            assert!(zone.claim_current_first_entry_activation(record).is_none());
            let next_delivery = AtomicU32::new(0);
            finish(
                &zone,
                zone.claim_current_first_entry_activation(replacement)
                    .unwrap(),
                &next_delivery,
            );
            assert_eq!(next_delivery.load(Ordering::Acquire), 1);
        }
    });
}

#[test]
fn two_executors_take_mint_and_retire_one_service_delivery() {
    model(|| {
        let zone = zone();
        let record = birth(&zone);
        zone.drive(SLOT, 1, &OwedPasses::new());
        let custody = zone.claim_first_entry_placement(record).unwrap();
        assert!(zone.place_first_entry(custody, &OwedPasses::new()).is_ok());
        let deliveries = Arc::new(AtomicU32::new(0));
        let peer_zone = zone.clone();
        let peer_deliveries = deliveries.clone();
        let peer = thread::spawn(move || {
            if let Some(custody) = peer_zone.claim_current_first_entry_activation(record) {
                finish(&peer_zone, custody, &peer_deliveries);
            }
        });
        if let Some(head) = zone.take_service_head_for_executor(SLOT, &OwedPasses::new()) {
            match head {
                ServiceHead::FirstEntry(custody) => finish(&zone, custody, &deliveries),
                ServiceHead::Record(_) => panic!("birth lost activation custody"),
            }
        }
        peer.join().unwrap();
        assert_eq!(deliveries.load(Ordering::Acquire), 1);
        assert_eq!(zone.record(record.id).claim(), Claim::Free);
        assert_eq!(zone.slot(SLOT).len.load(Ordering::Acquire), 0);
    });
}

#[test]
fn wfi_entry_races_fallback_publication() {
    model(|| {
        let zone = zone();
        let record = birth(&zone);
        let sleeper_zone = zone.clone();
        let sleeper =
            thread::spawn(move || sleeper_zone.enter_idle(SLOT, true, &OwedPasses::new()));
        let placement = zone
            .requeue_on(SLOT, record.id, &OwedPasses::new())
            .unwrap();
        let sleeping = sleeper.join().unwrap();
        assert!(
            !sleeping || placement.resched,
            "missing physical-kick receipt"
        );
        assert!(
            !sleeping || zone.take_resched(SLOT),
            "P1 sleep and fallback publication missed each other"
        );
        assert_eq!(zone.slot(SLOT).len.load(Ordering::Acquire), 1);
    });
}

#[test]
fn closing_producer_executor_sleep_and_reuse_preserve_delivery() {
    model_composed(|| {
        let zone = zone();
        let record = birth(&zone);
        zone.record(record.id)
            .last_slot
            .store(SLOT.plus_one(), Ordering::Relaxed);
        zone.drive(SLOT, 1, &OwedPasses::new());
        let deliveries = AtomicU32::new(0);
        let kicks = Arc::new(AtomicU32::new(0));
        let producer_zone = zone.clone();
        let producer_kicks = kicks.clone();
        let producer = thread::spawn(move || {
            if let Some(custody) = producer_zone.claim_first_entry_placement(record) {
                match producer_zone.place_first_entry(custody, &OwedPasses::new()) {
                    Ok(placement) => {
                        if placement.resched {
                            assert!(producer_zone.take_resched(placement.slot));
                            assert_eq!(producer_kicks.fetch_add(1, Ordering::AcqRel), 0);
                        }
                    }
                    Err(custody) => assert!(producer_zone.release_first_entry_placement(custody)),
                }
            }
        });
        let closing_zone = zone.clone();
        let closing = thread::spawn(move || {
            closing_zone.claim_for_host(
                record,
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            )
        });
        zone.enter_idle(SLOT, true, &OwedPasses::new());
        if let Some(ServiceHead::FirstEntry(custody)) =
            zone.take_service_head_for_executor(SLOT, &OwedPasses::new())
        {
            finish(&zone, custody, &deliveries);
        }
        producer.join().unwrap();
        closing.join().unwrap();
        match zone.record(record.id).claim() {
            Claim::Queued { slot, .. } => {
                assert!(
                    zone.slot(slot).state() != SlotState::IdleWfi
                        || zone.slot(slot).resched_owed.load(Ordering::Acquire) != 0
                        || kicks.load(Ordering::Acquire) == 1,
                    "queued behind WFI with neither owed nor delivered kick"
                );
                match zone
                    .take_service_head_for_executor(slot, &OwedPasses::new())
                    .unwrap()
                {
                    ServiceHead::FirstEntry(custody) => finish(&zone, custody, &deliveries),
                    ServiceHead::Record(_) => panic!("birth escaped activation custody"),
                }
            }
            Claim::FirstEntryHost { .. } => finish(
                &zone,
                zone.claim_current_first_entry_activation(record).unwrap(),
                &deliveries,
            ),
            Claim::Free => {}
            state => panic!("Closing cannot complete from {state:?}"),
        }
        assert_eq!(deliveries.load(Ordering::Acquire), 1);
        let replacement = birth(&zone);
        assert_ne!(record.incarnation, replacement.incarnation);
        assert!(zone.claim_current_first_entry_activation(record).is_none());
        assert!(zone.claim_first_entry_placement(record).is_none());
        finish(
            &zone,
            zone.claim_current_first_entry_activation(replacement)
                .unwrap(),
            &AtomicU32::new(0),
        );
    });
}

#[test]
fn stale_placement_releases_replacement_despite_its_closing_request() {
    model(|| {
        let zone = zone();
        let old = birth(&zone);
        let stale_zone = zone.clone();
        let stale = thread::spawn(move || {
            if let Some(custody) = stale_zone.claim_first_entry_placement(old) {
                assert_eq!(stale_zone.record(old.id).incarnation(), old.incarnation);
                assert!(stale_zone.release_first_entry_placement(custody));
            }
        });
        if let Some(custody) = zone.claim_current_first_entry_activation(old) {
            assert!(zone.free_first_entry_activation(custody));
            let replacement = birth(&zone);
            let closing_zone = zone.clone();
            let closing = thread::spawn(move || {
                closing_zone.claim_for_host(
                    replacement,
                    None,
                    Handback::Control,
                    &SpinForever,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new(),
                )
            });
            closing.join().unwrap();
        }
        stale.join().unwrap();
        assert!(
            matches!(zone.record(old.id).claim(), Claim::FirstEntryHost { .. }),
            "rejected stale acquisition poisoned replacement custody"
        );
    });
}

#[test]
fn closing_republishes_while_producer_and_executor_contend() {
    model_composed(|| {
        let zone = zone();
        let record = birth(&zone);
        zone.drive(SLOT, 1, &OwedPasses::new());
        zone.record(record.id)
            .last_slot
            .store(SLOT.plus_one(), Ordering::Relaxed);
        let deliveries = AtomicU32::new(0);
        let producer_zone = zone.clone();
        let producer = thread::spawn(move || {
            if let Some(custody) = producer_zone.claim_first_entry_placement(record)
                && let Err(custody) = producer_zone.place_first_entry(custody, &OwedPasses::new())
            {
                assert!(producer_zone.release_first_entry_placement(custody));
            }
        });
        let closing_zone = zone.clone();
        let closing = thread::spawn(move || {
            let claim = closing_zone.claim_for_host(
                record,
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            );
            // The real handback adapter routes Claimed/AlreadyHost records
            // through first-entry admission; Deferred belongs to its owner.
            if matches!(claim, HostClaim::Claimed | HostClaim::AlreadyHost)
                && let Some(custody) = closing_zone.claim_first_entry_placement(record)
                && let Err(custody) = closing_zone.place_first_entry(custody, &OwedPasses::new())
            {
                assert!(closing_zone.release_first_entry_placement(custody));
            }
        });
        if let Some(ServiceHead::FirstEntry(custody)) =
            zone.take_service_head_for_executor(SLOT, &OwedPasses::new())
        {
            finish(&zone, custody, &deliveries);
        } else if let Some(custody) = zone.claim_current_first_entry_activation(record) {
            finish(&zone, custody, &deliveries);
        }
        producer.join().unwrap();
        closing.join().unwrap();
        match zone.record(record.id).claim() {
            Claim::Queued { slot, .. } => {
                match zone
                    .take_service_head_for_executor(slot, &OwedPasses::new())
                    .unwrap()
                {
                    ServiceHead::FirstEntry(custody) => finish(&zone, custody, &deliveries),
                    ServiceHead::Record(_) => panic!("republished birth lost activation custody"),
                }
            }
            Claim::FirstEntryHost { .. } => finish(
                &zone,
                zone.claim_current_first_entry_activation(record).unwrap(),
                &deliveries,
            ),
            Claim::Free => {}
            state => panic!("Closing left an ineligible record: {state:?}"),
        }
        assert_eq!(deliveries.load(Ordering::Acquire), 1);
        assert_eq!(zone.slot(SLOT).head.load(Ordering::Acquire), NIL);
        assert_eq!(zone.slot(SLOT).tail.load(Ordering::Acquire), NIL);
    });
}

#[test]
fn stale_mint_cannot_consume_reused_service_head_delivery() {
    model(|| {
        let zone = zone();
        let old = birth(&zone);
        zone.drive(SLOT, 1, &OwedPasses::new());
        let stale_zone = zone.clone();
        let stale = thread::spawn(move || {
            if let Some(custody) = stale_zone.claim_current_first_entry_activation(old) {
                assert_eq!(stale_zone.record(old.id).incarnation(), old.incarnation);
                assert!(stale_zone.release_first_entry_activation(custody));
            }
        });
        if let Some(custody) = zone.claim_current_first_entry_activation(old) {
            assert!(zone.free_first_entry_activation(custody));
            let replacement = birth(&zone);
            assert_eq!(replacement.id, old.id);
            assert!(
                zone.place_from_host(replacement.id, &OwedPasses::new())
                    .is_some()
            );
            // A stale caller owns no adoption of the replacement. Taking its
            // real service head therefore owes a real first-entry delivery,
            // not merely an unqueued Host state that nobody will rediscover.
            match zone.take_service_head_for_executor(SLOT, &OwedPasses::new()) {
                Some(ServiceHead::FirstEntry(custody)) => {
                    finish(&zone, custody, &AtomicU32::new(0));
                }
                _ => panic!("stale mint consumed the replacement's service delivery"),
            }
        }
        stale.join().unwrap();
    });
}

#[test]
fn delayed_closing_cannot_overwrite_replacement_handback() {
    model(|| {
        let zone = zone();
        let old = birth(&zone);
        let custody = zone.claim_first_entry_placement(old).unwrap();
        let closing_zone = zone.clone();
        let closing = thread::spawn(move || {
            closing_zone.claim_for_host(
                old,
                None,
                Handback::Control,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            )
        });
        let custody = zone
            .place_first_entry(custody, &OwedPasses::new())
            .unwrap_err();
        assert!(zone.release_first_entry_placement(custody));
        finish(
            &zone,
            zone.claim_current_first_entry_activation(old).unwrap(),
            &AtomicU32::new(0),
        );
        let replacement = birth(&zone);
        assert_eq!(replacement.id, old.id);
        closing.join().unwrap();
        assert_eq!(
            zone.record(replacement.id).handback(),
            Some(Handback::Service),
            "old Closing overwrote replacement handback after reuse"
        );
        finish(
            &zone,
            zone.claim_current_first_entry_activation(replacement)
                .unwrap(),
            &AtomicU32::new(0),
        );
    });
}

/// Two live members enter group exit while a host claim targets the sibling.
/// The process-owner election and live units are bounded atomic venues; the
/// target's claim, release, incarnation and absent-record read are production
/// ZoneTables operations. The owner's unrelated record is outside this model.
#[test]
fn concurrent_group_exit_keeps_direct_load_terminal_intent_before_release() {
    model_composed(|| {
        let zone = zone();
        zone.publish_slot(SLOT, 7, None, 0, &OwedPasses::new());
        assert!(
            zone.occupancy
                .replace(occupancy::ExecutionSlot::zone(SLOT), 0, 7)
        );
        let id = zone
            .alloc_record(ThreadIdentity {
                tid: 42,
                serial: 102,
                mm: 7,
                file_table: 1,
                generation: 1,
                lifecycle_page: 1,
                control_slot: 1,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 1,
            })
            .unwrap();
        let record = zone.record_ref(id);
        assert!(
            zone.requeue_preempted(SLOT, id, &OwedPasses::new())
                .is_queued()
        );
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(id));
        let owner = Arc::new(AtomicU32::new(0));
        let live = Arc::new(AtomicU32::new(2));
        let intent = Arc::new(AtomicU32::new(0));
        let root_owner = owner.clone();
        let root_live = live.clone();
        let root = thread::spawn(move || {
            let _ = root_owner.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
            assert!(root_live.fetch_sub(1, Ordering::AcqRel) > 0);
        });
        let member_zone = zone.clone();
        let member_live = live.clone();
        let member_intent = intent.clone();
        let member = thread::spawn(move || {
            let _ = owner.compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire);
            assert!(member_live.fetch_sub(1, Ordering::AcqRel) > 0);
            assert_eq!(
                member_zone.release_current_with(
                    SLOT,
                    id,
                    &SpinForever,
                    || {
                        member_intent.fetch_or(1, Ordering::Release);
                        true
                    },
                    &OwedPasses::new()
                ),
                Some(CurrentRelease::Released)
            );
        });
        let _ = zone.claim_for_host(
            record,
            None,
            Handback::Control,
            &SpinForever,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
        );
        if zone.live(record).is_none() {
            assert_eq!(
                intent.load(Ordering::Acquire),
                1,
                "DirectLoad observed absence before terminal intent"
            );
        }
        root.join().unwrap();
        member.join().unwrap();
        assert_eq!(live.load(Ordering::Acquire), 0);
    });
}

#[test]
fn native_hold_races_driver_cpu_publication() {
    model(|| {
        let zone = zone();
        let id = zone
            .alloc_record(ThreadIdentity {
                tid: 1,
                serial: 1,
                mm: 7,
                file_table: 1,
                generation: 1,
                lifecycle_page: 0,
                control_slot: 0,
                affinity_source: AffinitySource::UNBOUND,
                affinity: 2,
            })
            .unwrap();
        assert!(zone.mark_native_owned(id));
        let seq = zone.next_seq(id);
        zone.publish_park(id, seq);
        let record = zone.record_ref(id);
        assert_eq!(
            zone.claim_for_host(
                record,
                None,
                Handback::Woken,
                &SpinForever,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Claimed
        );
        let publisher = zone.clone();
        let actor = thread::spawn(move || {
            publisher.drive_and_publish(
                SLOT,
                1,
                7,
                Some(1),
                AffinitySource::UNBOUND,
                &OwedPasses::new(),
            );
        });
        assert!(
            zone.place_native_handback(record, &OwedPasses::new())
                .is_some()
        );
        actor.join().unwrap();
        assert_eq!(zone.slot(SLOT).driver(), Some(1));
        assert_eq!(zone.slot(SLOT).cpu.load(Ordering::Acquire), 2);
        assert!(zone.record(id).allows_cpu(2));
        assert_eq!(zone.record(id).home(), None);
        assert_eq!(zone.record(id).claim(), Claim::Queued { slot: SLOT, seq });
        assert_eq!(zone.slot(SLOT).queued(), 1);
    });
}

/// #3053: a migration that finds no idle slot and an idle scan that starts
/// meanwhile must see each other. `take_idle_work`'s contract: the peer
/// queues a thread and then reads `idle_map`; the scan publishes its idle
/// bit and then reads the run queues. A thread the migration unlinks while
/// it looks for an idle slot is on no queue for that scan, so the scan may
/// sleep past it when the migration then puts it back: the x86 leader-slice
/// witness hung that way behind a held fork.
///
/// On the shared ledger (#3061 S1): the scan's pass drains its vector,
/// probes its wait, scans and halts against [`ModelIrq`]; the migration
/// publishes the thread for the scan once `migrate_queued` has put it on a
/// run queue again and sends the vectors its effects owe. I1 fails any
/// execution in which the scan sleeps past that publication with no vector
/// for it. The migration publishes only when it put the thread back or
/// moved it: the thread is still queued, or its effects owe a vector
/// (which only a put-back's or a move's kick adds). A scan that took the
/// thread first leaves the migration nothing to put back, and nothing is
/// published for it.
///
/// The ledger judges only what the actors report, so the model also records
/// the production outcome itself: a scan that sleeps while the thread is
/// queued and no vector was sent to it is the #3053 lost wake. It is
/// recorded in [`MIGRATION_LOST_WAKE`] for the ledger's end check and
/// cleared once that check passes, so the mutant's test can require that
/// the execution its I1 failed ended in that outcome. (It is a record, not
/// an assertion: the ghost publication follows `migrate_queued`'s return,
/// so a scan that runs entirely after it probes the later epoch, and the
/// ledger, not the record, is the judge.)
fn migration_vs_idle_scan(judge: Judge) {
    // Two preemptions reach the lost wake (the migration pops, the scan
    // runs and sleeps, the migration puts back); a third leaves the
    // exhaustive run past the loom timeout.
    model_composed(move || {
        let zone = zone();
        let thief = SlotId::new(1);
        for (slot, cpu) in [(SLOT, 0u32), (thief, 1u32)] {
            zone.drive(slot, u64::from(slot.raw()) + 1, &OwedPasses::new());
            zone.publish_slot(slot, 7, Some(cpu), 0, &OwedPasses::new());
            let here = ExecutionSlot::zone(slot);
            zone.occupancy.vacate_any(here);
            assert!(zone.occupancy.replace(here, 0, 7));
            zone.enter_guest(slot);
        }
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 2,
                serial: 20,
                mm: 7,
                file_table: 1,
                generation: 1,
                lifecycle_page: 0,
                control_slot: 0,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
            })
            .unwrap();
        assert!(
            zone.requeue_preempted(SLOT, record, &OwedPasses::new())
                .is_queued()
        );
        let ledger = Arc::new(LoomLedger::new());
        let scan_zone = zone.clone();
        let scan_ledger = ledger.clone();
        let scanner = thread::spawn(move || {
            let irq = ModelIrq::new(&scan_ledger);
            let me = thief.index();
            irq.drain(me);
            irq.probe(me);
            if scan_zone
                .take_idle_work(thief, &OwedPasses::new())
                .is_some()
            {
                return Scan::Took;
            }
            if !scan_zone.enter_idle(thief, true, &OwedPasses::new()) {
                return Scan::Refused;
            }
            if irq.halt(me) {
                Scan::Slept
            } else {
                Scan::Woke
            }
        });
        let mut effects = WakeEffects::default();
        zone.migrate_queued(SLOT, &mut effects);
        let kicked = effects.sgi_slots().any(|slot| slot == thief);
        // Each vector the migration owes is a publication on its target's
        // wait, then its send. A thread queued again with no vector for the
        // scan is still published for it: the put-back made it visible.
        let irq = ModelIrq::new(&ledger);
        for slot in effects.sgi_slots() {
            ledger.publish(SLOT.index(), ModelIrq::wait(slot.index()));
            irq.send(slot.index());
        }
        if !kicked && matches!(zone.record(record).claim(), Claim::Queued { .. }) {
            ledger.publish(SLOT.index(), ModelIrq::wait(thief.index()));
        }
        let scan = scanner.join().unwrap();
        let queued = zone.slot(SLOT).queued() + zone.slot(thief).queued();
        // Conservation: the thread is on exactly one run queue, or the scan
        // took it.
        assert_eq!(
            queued + usize::from(scan == Scan::Took),
            1,
            "the thread was lost or duplicated: {:?}, {scan:?}",
            zone.record(record).claim()
        );
        let slept = scan == Scan::Slept;
        MIGRATION_LOST_WAKE.set(slept && queued == 1 && !kicked);
        ledger.finish();
        MIGRATION_LOST_WAKE.set(false);
        if judge == Judge::LedgerAndOutcome {
            // Main's outcome check (#3086): a scan that slept was kicked.
            assert!(
                !slept || kicked,
                "the idle slot sleeps with no kick while {:?} waits on slot 0",
                zone.record(record).claim()
            );
        }
    });
}

/// How the scan's pass ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scan {
    Took,
    Refused,
    Slept,
    Woke,
}

/// Which checks judge an execution of [`migration_vs_idle_scan`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Judge {
    /// The ledger's I1 only: what the mutant's I1 kill is measured on.
    Ledger,
    /// The ledger, then main's outcome check (`!slept || kicked`), which
    /// also sees a lost wake whose ghost publication came after the scan's
    /// probe (the scan ran wholly after `migrate_queued` returned).
    LedgerAndOutcome,
}

std::thread_local! {
    /// Set by [`migration_vs_idle_scan`] while the ledger judges an
    /// execution that ended in the #3053 lost wake (the scan asleep, the
    /// thread queued, no vector sent to it); it stays set only if that
    /// judgment failed. A std thread-local, outside the model: loom runs
    /// every model thread on the test's own OS thread (the mutant switch
    /// relies on the same), so each test sees only its own executions
    /// while `cargo test` runs the three in parallel.
    static MIGRATION_LOST_WAKE: core::cell::Cell<bool> =
        const { core::cell::Cell::new(false) };
}

#[test]
fn migration_and_idle_scan_never_lose_the_queued_thread() {
    migration_vs_idle_scan(Judge::LedgerAndOutcome);
}

/// Mutant S1 (#3061): with the put-back's kick gone, the model fails, on
/// I1 (a lost wake) and not on any other check, and the execution it fails
/// ends in the #3053 outcome: the scan asleep with the thread queued and
/// no vector sent to it.
#[test]
fn put_back_with_no_kick_is_killed_by_i1() {
    MIGRATION_LOST_WAKE.set(false);
    let payload = std::panic::catch_unwind(|| {
        carrick_model::mutant::with(Mutant::PutBackNoKick, || {
            migration_vs_idle_scan(Judge::Ledger)
        })
    })
    .expect_err("mutant PutBackNoKick survived the migration/idle-scan model");
    let message = payload
        .downcast_ref::<std::string::String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).into()))
        .unwrap_or_default();
    assert!(
        message.starts_with("I1: "),
        "mutant PutBackNoKick was killed by something other than I1: {message:?}"
    );
    assert!(
        MIGRATION_LOST_WAKE.get(),
        "the I1 came from an execution that did not end in the lost wake"
    );
}

/// Mutant S1 under the full judgment: the ledger or main's outcome check
/// fails it, with one of their two messages and nothing else.
#[test]
fn put_back_with_no_kick_fails_the_ledger_or_the_outcome_check() {
    let payload = std::panic::catch_unwind(|| {
        carrick_model::mutant::with(Mutant::PutBackNoKick, || {
            migration_vs_idle_scan(Judge::LedgerAndOutcome)
        })
    })
    .expect_err("mutant PutBackNoKick survived the full migration/idle-scan judgment");
    let message = payload
        .downcast_ref::<std::string::String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).into()))
        .unwrap_or_default();
    assert!(
        message.starts_with("I1: ") || message.starts_with("the idle slot sleeps with no kick"),
        "mutant PutBackNoKick failed some other check: {message:?}"
    );
}

/// #3083: an idle scan that finds a victim's run-queue lock busy must not
/// read the victim's queue as empty. `steal_from` takes the victim's lock
/// with a bounded spin and returns `None` when the spin runs out, so the
/// scan reports nothing to steal and its `enter_idle(_, true)` sleeps while
/// the victim's thread stays queued. The holder here only takes and drops
/// the lock (any short critical section on the victim: a waker's push, a
/// peer thief's steal), so it owes the thief nothing. Contention is "not
/// now": the scan must stay owed, never end empty.
#[test]
fn busy_victim_lock_never_lets_an_idle_scan_sleep_past_its_thread() {
    model(|| {
        let zone = zone();
        let thief = SlotId::new(1);
        for (slot, cpu) in [(SLOT, 0u32), (thief, 1u32)] {
            zone.drive(slot, u64::from(slot.raw()) + 1, &OwedPasses::new());
            zone.publish_slot(slot, 7, Some(cpu), 0, &OwedPasses::new());
            let here = ExecutionSlot::zone(slot);
            zone.occupancy.vacate_any(here);
            assert!(zone.occupancy.replace(here, 0, 7));
            zone.enter_guest(slot);
        }
        let record = zone
            .alloc_record(ThreadIdentity {
                tid: 2,
                serial: 20,
                mm: 7,
                file_table: 1,
                generation: 1,
                lifecycle_page: 0,
                control_slot: 0,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
            })
            .unwrap();
        assert!(
            zone.requeue_preempted(SLOT, record, &OwedPasses::new())
                .is_queued()
        );
        let holder_zone = zone.clone();
        let holder = thread::spawn(move || {
            // The release fills the holder's own sink; the holder's caller
            // sends what it owes.
            let passes = OwedPasses::new();
            drop(holder_zone.slot_lock(SLOT, &SpinForever, &passes));
            let mut sent = WakeEffects::default();
            passes.fold_into(&mut sent);
            sent
        });
        let scan_zone = zone.clone();
        let scanner = thread::spawn(move || {
            if scan_zone
                .take_idle_work(thief, &OwedPasses::new())
                .is_some()
            {
                return false;
            }
            scan_zone.enter_idle(thief, true, &OwedPasses::new())
        });
        let sent = holder.join().unwrap();
        let sleeping = scanner.join().unwrap();
        // A scan that gave up on the busy lock is owed another pass by its
        // release: the reschedule its pre-WFI recheck reads, and the SGI
        // (for a WFI that already began) in the releaser's own effects.
        let owed = sent.sgi_slots().any(|slot| slot == thief) && zone.take_resched(thief);
        assert!(
            !sleeping || owed,
            "the idle slot sleeps after a busy victim lock, owed no pass, while {:?} waits on slot 0",
            zone.record(record).claim()
        );
    });
}

fn live_context_snapshot_parked_wake_and_reuse_model() {
    model(|| {
        let zone = zone();
        let uaddr = 0x7000_u64;
        let bucket = ZoneTables::bucket_of(7, uaddr);
        let id = zone
            .alloc_record(ThreadIdentity {
                tid: 11,
                serial: 110,
                mm: 7,
                file_table: 1,
                generation: 1,
                lifecycle_page: 0,
                control_slot: 0,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
            })
            .unwrap();
        let first_ref = zone.record_ref(id);
        // SAFETY: freshly allocated unpublished record.
        unsafe {
            let ctx = zone.record(id).ctx_mut();
            ctx.pc = 0x1111_0000;
            ctx.pstate = 0x6000_0000;
            ctx.x[0] = 0xaaaa_1111;
            ctx.x[8] = 98;
        }
        {
            let guard = zone.lock(bucket, &SpinForever).unwrap();
            let seq = zone.next_seq(id);
            zone.enqueue(&guard, id, seq, 7, uaddr, u32::MAX, 0)
                .unwrap();
            zone.publish_park(id, seq);
        }

        let census_zone = zone.clone();
        let census = thread::spawn(move || {
            let passes = OwedPasses::new();
            let snap = census_zone.live_context_snapshot(first_ref, &passes);
            passes.expect_none().unwrap();
            snap
        });

        let mut woken = [const { WakeRecord::Empty }; 2];
        {
            let guard = zone.lock(bucket, &SpinForever).unwrap();
            assert_eq!(zone.wake(&guard, 7, uaddr, u32::MAX, 1, &mut woken), 1);
        }
        let ready = woken[0]
            .take_ready(&SpinForever, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        assert_eq!(ready, first_ref);
        zone.free_record(id);

        let reused = zone
            .alloc_record(ThreadIdentity {
                tid: 22,
                serial: 220,
                mm: 7,
                file_table: 1,
                generation: 1,
                lifecycle_page: 0,
                control_slot: 0,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
            })
            .unwrap();
        assert_eq!(reused, id);
        // SAFETY: freshly allocated unpublished record.
        unsafe {
            let ctx = zone.record(reused).ctx_mut();
            ctx.pc = 0x2222_0000;
            ctx.pstate = 0x8000_0000;
            ctx.x[0] = 0xbbbb_2222;
            ctx.x[8] = 220;
        }
        {
            let guard = zone.lock(bucket, &SpinForever).unwrap();
            let seq = zone.next_seq(reused);
            zone.enqueue(&guard, reused, seq, 7, uaddr, u32::MAX, 0)
                .unwrap();
            zone.publish_park(reused, seq);
        }

        if let Some(snap) = census.join().unwrap() {
            assert_eq!(snap.claim, Claim::Parked { seq: 1 });
            assert_eq!(snap.identity.tid, 11);
            assert_eq!(snap.identity.serial, 110);
            assert_eq!(snap.registers.pc, 0x1111_0000);
            assert_eq!(snap.registers.flags, 0x6000_0000);
            assert_eq!(snap.registers.args[0], 0xaaaa_1111);
            assert_eq!(snap.registers.number, 98);
        }
    });
}

#[test]
fn live_context_snapshot_parked_wake_and_reuse_is_race_free() {
    live_context_snapshot_parked_wake_and_reuse_model();
}

#[test]
fn live_context_snapshot_parked_without_bucket_lock_is_killed_by_loom() {
    let payload = std::panic::catch_unwind(|| {
        carrick_model::mutant::with(Mutant::CensusSkipsQueueLock, || {
            live_context_snapshot_parked_wake_and_reuse_model();
        });
    })
    .expect_err("mutant CensusSkipsQueueLock survived the parked wake/reuse loom model");
    let message = payload
        .downcast_ref::<std::string::String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).into()))
        .unwrap_or_default();
    assert!(
        message.contains("Causality") || message.contains("assertion"),
        "unexpected failure for CensusSkipsQueueLock (parked): {message:?}"
    );
}

fn live_context_snapshot_queued_switch_and_reuse_model() {
    model(|| {
        let zone = zone();
        zone.drive(SLOT, 1, &OwedPasses::new());
        zone.publish_slot(SLOT, 7, Some(0), 0, &OwedPasses::new());
        let here = ExecutionSlot::zone(SLOT);
        zone.occupancy.vacate_any(here);
        assert!(zone.occupancy.replace(here, 0, 7));
        zone.enter_guest(SLOT);

        let id = zone
            .alloc_record(ThreadIdentity {
                tid: 31,
                serial: 310,
                mm: 7,
                file_table: 1,
                generation: 1,
                lifecycle_page: 0,
                control_slot: 0,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
            })
            .unwrap();
        let first_ref = zone.record_ref(id);
        // SAFETY: freshly allocated unpublished record.
        unsafe {
            let ctx = zone.record(id).ctx_mut();
            ctx.pc = 0x3333_0000;
            ctx.pstate = 0x6000_0000;
            ctx.x[0] = 0xcccc_3333;
            ctx.x[8] = 64;
        }
        assert!(
            zone.requeue_preempted(SLOT, id, &OwedPasses::new())
                .is_queued()
        );

        let census_zone = zone.clone();
        let census = thread::spawn(move || {
            let passes = OwedPasses::new();
            let snap = census_zone.live_context_snapshot(first_ref, &passes);
            passes.expect_none().unwrap();
            snap
        });

        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(id));
        // SAFETY: SLOT exclusively owns the switched-in OnCpu record.
        unsafe {
            let ctx = zone.record(id).ctx_mut();
            ctx.pc = 0xdead_0000;
            ctx.x[0] = 0xdead_0001;
        }
        assert_eq!(zone.handback_current(SLOT, id), CurrentHandback::HandedBack);
        zone.free_record(id);

        let reused = zone
            .alloc_record(ThreadIdentity {
                tid: 42,
                serial: 420,
                mm: 7,
                file_table: 1,
                generation: 1,
                lifecycle_page: 0,
                control_slot: 0,
                affinity_source: crate::AffinitySource::UNBOUND,
                affinity: 0,
            })
            .unwrap();
        assert_eq!(reused, id);
        // SAFETY: freshly allocated unpublished record.
        unsafe {
            let ctx = zone.record(reused).ctx_mut();
            ctx.pc = 0x4444_0000;
            ctx.pstate = 0x8000_0000;
            ctx.x[0] = 0xdddd_4444;
            ctx.x[8] = 220;
        }
        assert!(
            zone.requeue_preempted(SLOT, reused, &OwedPasses::new())
                .is_queued()
        );

        if let Some(snap) = census.join().unwrap() {
            assert_eq!(snap.claim, Claim::Queued { slot: SLOT, seq: 1 });
            assert_eq!(snap.identity.tid, 31);
            assert_eq!(snap.identity.serial, 310);
            assert_eq!(snap.registers.pc, 0x3333_0000);
            assert_eq!(snap.registers.flags, 0x6000_0000);
            assert_eq!(snap.registers.args[0], 0xcccc_3333);
            assert_eq!(snap.registers.number, 64);
        }
    });
}

#[test]
fn live_context_snapshot_queued_switch_and_reuse_is_race_free() {
    live_context_snapshot_queued_switch_and_reuse_model();
}

#[test]
fn live_context_snapshot_queued_without_slot_lock_is_killed_by_loom() {
    let payload = std::panic::catch_unwind(|| {
        carrick_model::mutant::with(Mutant::CensusSkipsQueueLock, || {
            live_context_snapshot_queued_switch_and_reuse_model();
        });
    })
    .expect_err("mutant CensusSkipsQueueLock survived the queued switch/reuse loom model");
    let message = payload
        .downcast_ref::<std::string::String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).into()))
        .unwrap_or_default();
    assert!(
        message.contains("Causality") || message.contains("assertion"),
        "unexpected failure for CensusSkipsQueueLock (queued): {message:?}"
    );
}
