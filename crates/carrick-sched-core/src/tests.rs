#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::boxed::Box;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::vec::Vec;

struct HostWait;

impl LockWait for HostWait {
    fn wait(&self, attempt: u32) -> bool {
        if attempt > 64 {
            std::thread::yield_now();
        } else {
            core::hint::spin_loop();
        }
        true
    }
}

/// The host loading a task of `mm` on `slot` (or leaving it idle with 0):
/// its published slot state and, as the host's occupancy authority does,
/// the slot's occupancy word.
fn host_publish(zone: &ZoneTables, slot: SlotId, mm: u64, cpu: Option<u32>, affinity: u64) {
    // The executor that loads it drives the slot (one executor per slot).
    zone.drive(slot, u64::from(slot.raw()) + 1, &OwedPasses::new());
    zone.publish_slot(slot, mm, cpu, affinity, &OwedPasses::new());
    let here = ExecutionSlot::zone(slot);
    zone.occupancy.vacate_any(here);
    if mm != 0 {
        assert!(zone.occupancy.replace(here, 0, mm));
    }
}

/// A zeroed zone on the heap: all-zero is the valid empty state, exactly as
/// the host maps it in the EL1 region.
fn zone() -> Box<ZoneTables> {
    let layout = std::alloc::Layout::new::<ZoneTables>();
    // SAFETY: ZoneTables is atomics and plain data; all-zero is valid.
    unsafe {
        let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables>();
        assert!(!ptr.is_null());
        Box::from_raw(ptr)
    }
}

#[test]
fn zone_birth_issuer_is_shared_by_borrows_and_isolated_between_carriers() {
    let first = zone();
    let second = zone();
    let host = first.serial_issuer();
    let native_graph = first.serial_issuer();
    let another_graph = first.serial_issuer();
    assert_eq!(host.allocate(), core::num::NonZeroU64::new(1));
    let reserved = host.allocate().unwrap();
    assert_eq!(native_graph.allocate(), core::num::NonZeroU64::new(3));
    native_graph.advance_past(reserved);
    assert_eq!(another_graph.allocate(), core::num::NonZeroU64::new(4));
    assert_eq!(host.allocate(), core::num::NonZeroU64::new(5));
    assert_eq!(
        second.serial_issuer().allocate(),
        core::num::NonZeroU64::new(1)
    );
    assert!(
        ZoneTables::<ThreadCtx>::serial_issuer_offset().is_multiple_of(core::mem::align_of::<
            process::identity_allocator::SerialIssuerWord,
        >())
    );
}

const MM: u64 = 7;
const OTHER_MM: u64 = 9;
const SLOT: SlotId = SlotId::new(3);

fn identity(tid: u64) -> ThreadIdentity {
    ThreadIdentity {
        tid,
        serial: tid * 10,
        mm: MM,
        file_table: 99,
        generation: 1,
        affinity_source: crate::AffinitySource::UNBOUND,
        affinity: 0,
        lifecycle_page: 0,
        control_slot: 0,
    }
}

/// Park thread `tid` on `uaddr` the way both venues do: lock, (value checked
/// by the caller), write the context, queue, publish, unlock.
fn park(zone: &ZoneTables, tid: u64, uaddr: u64) -> RecordId {
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
        .unwrap();
    let record = zone.alloc_record(identity(tid)).unwrap();
    // SAFETY: freshly allocated; this party owns it until publish_park.
    unsafe { zone.record(record).ctx_mut().x[0] = uaddr };
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, MM, uaddr, u32::MAX, 0)
        .unwrap();
    zone.publish_park(record, seq);
    record
}

#[test]
fn parked_census_names_wait_key_resume_owner_and_saved_pc() {
    let zone = zone();
    let address = 0x7000;
    let record = zone.alloc_record(identity(41)).unwrap();
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, address), &HostWait)
        .unwrap();
    // SAFETY: exclusively owned unpublished record, before park publication.
    unsafe {
        let ctx = zone.record(record).ctx_mut();
        ctx.pc = 0x401000;
        ctx.x[8] = 98;
        ctx.x[0] = address;
        ctx.x[1] = 0x80;
        zone.record(record)
            .publish_owner_continuation(object_wait::OwnerEntry::Syscall);
    }
    zone.enqueue(&guard, record, 1, MM, address, u32::MAX, 0)
        .unwrap();
    zone.publish_park(record, 1);
    drop(guard);
    let mut census = std::string::String::new();
    zone.write_census(&mut census).unwrap();
    assert!(
        census.contains("first_wait_mm=7 first_wait_address=0x7000"),
        "{census}"
    );
    assert!(
        census.contains("resume=OwnerContinuation(Syscall) saved_pc=0x401000"),
        "{census}"
    );
    assert!(
        census.contains("lifecycle_page=0x0 control_slot=0x0"),
        "{census}"
    );
    // #2646: the saved syscall number and arguments, the wait queue it is
    // linked on, and the slot maps are part of the same census.
    assert!(
        census.lines().any(|line| line.starts_with("zone record ")
            && line.ends_with(" saved_nr=98 saved_args=[7000, 80, 0, 0, 0, 0]")),
        "one parked record per census line: {census}"
    );
    let bucket = ZoneTables::bucket_of(MM, address);
    let line = census
        .lines()
        .find(|line| line.starts_with(&std::format!("zone futex bucket {bucket}: head=")))
        .unwrap_or_else(|| panic!("{census}"));
    assert!(line.ends_with(" len=1 locked=false"), "{line}");
    assert!(
        census.contains("zone maps: idle_slots=[] queued_slots=[] held_records=[]"),
        "{census}"
    );
    zone.enter_idle(SLOT, false, &OwedPasses::new());
    let mut idle = std::string::String::new();
    zone.write_census(&mut idle).unwrap();
    assert!(
        idle.contains("zone maps: idle_slots=[3] queued_slots=[]"),
        "{idle}"
    );
    assert_eq!(zone.record(record).claim(), Claim::Parked { seq: 1 });
    assert_eq!(zone.record(record).entry_count(), 1);
}

#[test]
fn parked_census_refuses_a_busy_bucket_without_claiming_the_record() {
    let zone = zone();
    let record = park(&zone, 41, 0x7000);
    let reference = zone.record_ref(record);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x7000), &HostWait)
        .unwrap();
    let mut census = std::string::String::new();
    zone.write_census(&mut census).unwrap();
    assert!(census.contains("wait_key_and_pc=unavailable-busy-or-changed-or-unlinked"));
    assert_eq!(zone.record_ref(record), reference);
    assert_eq!(zone.record(record).claim(), Claim::Parked { seq: 1 });
    drop(guard);
    let wait = zone.parked_futex_snapshot(reference).unwrap();
    assert_eq!(
        (wait.mm, wait.scheduler_address, wait.registers.pc),
        (MM, 0x7000, 0)
    );
    wake(&zone, 0x7000, 1, Waker::Host);
    zone.free_record(record);
    let replacement = park(&zone, 42, 0x9000);
    assert_eq!(replacement, record);
    assert!(zone.parked_futex_snapshot(reference).is_none());
}

#[test]
fn parked_futex_snapshot_with_wait_reports_sp_pc_and_busy_then_success() {
    let zone = zone();
    let address = 0x7000;
    let record = zone.alloc_record(identity(41)).unwrap();
    let bucket = ZoneTables::bucket_of(MM, address);
    let guard = zone.lock(bucket, &HostWait).unwrap();
    // SAFETY: exclusively owned unpublished record before park publication.
    unsafe {
        let ctx = zone.record(record).ctx_mut();
        ctx.x[8] = 98;
        ctx.x[0] = address;
        ctx.x[1] = 0x80;
        ctx.x[2] = 0;
        ctx.sp_el0 = 0x7fff_1230;
        ctx.pc = 0x40_1000;
    }
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, MM, address, u32::MAX, 0)
        .unwrap();
    zone.publish_park(record, seq);
    let reference = zone.record_ref(record);

    // Busy once while bucket lock is held, then success after unlock.
    assert_eq!(
        zone.parked_futex_snapshot_with_wait(reference, &BoundedSpin(0)),
        Err(ParkedSnapshotBusy)
    );
    drop(guard);
    let snap = zone
        .parked_futex_snapshot_with_wait(reference, &BoundedSpin(0))
        .expect("uncontended snapshot")
        .expect("parked futex record");
    assert_eq!(snap.registers.number, 98);
    assert_eq!(snap.registers.args[0..3], [address, 0x80, 0]);
    assert_eq!(snap.registers.sp, 0x7fff_1230);
    assert_eq!(snap.registers.pc, 0x40_1000);
}

fn wake(zone: &ZoneTables, uaddr: u64, count: u32, waker: Waker) -> Vec<RecordId> {
    // An EL1 waker runs a thread of the process: its slot has the address
    // space installed.
    if let Waker::El1 { slot } = waker
        && zone.slot(slot).mm() == 0
    {
        host_publish(zone, slot, MM, None, 0);
    }
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
        .unwrap();
    if let Waker::El1 { slot } = waker {
        // The records this EL1 wake collected under its one bucket hold,
        // in queue order, as `wake_placed` takes them. A wake a host
        // claimant flagged between collection and delivery goes to its host
        // continuation; the waker then owes the host boundary, which this
        // runs.
        let mut effects = WakeEffects::default();
        let list = zone.collect_wakes(&guard, MM, uaddr, u32::MAX, count, slot);
        let ids = list.records();
        list.release(guard).deliver(&mut effects);
        if effects.handed_to_host {
            zone.take_completion_handbacks(&HostWait, &mut |_| {});
        }
        return ids;
    }
    let mut woken = [const { WakeRecord::Empty }; 64];
    let n = zone.wake(&guard, MM, uaddr, u32::MAX, count, &mut woken);
    drop(guard);
    woken[..n as usize]
        .iter_mut()
        .filter_map(|r| {
            r.take_ready(&HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .map(|r| r.id)
        })
        .collect()
}

/// Drain `slot` as its executor does at an exit: (handed back, discarded).
fn drain(zone: &ZoneTables, slot: SlotId) -> (Vec<RecordId>, Vec<RecordId>, SlotDrain) {
    let mut woken = Vec::new();
    let mut discarded = Vec::new();
    let drain = zone.drain_slot(
        slot,
        &mut |record, discard| {
            if discard {
                discarded.push(record.id);
            } else {
                woken.push(record.id);
            }
        },
        &OwedPasses::new(),
    );
    (woken, discarded, drain)
}

#[test]
fn claim_word_round_trips() {
    for claim in [
        Claim::Free,
        Claim::Parked { seq: 9 },
        Claim::Queued {
            slot: SlotId::new(255),
            seq: u32::MAX,
        },
        Claim::OnCpu {
            slot: SlotId::new(1),
            seq: 2,
        },
        Claim::OnCpuRequested {
            slot: SlotId::new(255),
            seq: u32::MAX,
        },
        Claim::Host { seq: 77 },
        Claim::Held { seq: 77 },
        Claim::FirstEntryHost {
            incarnation: u64::MAX >> 4,
        },
        Claim::Placing {
            incarnation: 77,
            host_requested: false,
        },
        Claim::Placing {
            incarnation: 77,
            host_requested: true,
        },
        Claim::Activating { incarnation: 78 },
        Claim::Retiring { incarnation: 79 },
        Claim::Transferring {
            seq: u32::MAX,
            cancelled: false,
            host_requested: false,
        },
        Claim::Transferring {
            seq: u32::MAX,
            cancelled: false,
            host_requested: true,
        },
        Claim::Transferring {
            seq: u32::MAX,
            cancelled: true,
            host_requested: false,
        },
    ] {
        assert_eq!(Claim::decode(claim.encode()), claim);
    }
}

#[test]
fn first_entry_ownership_transition_table_is_exhaustive() {
    let states = [
        Claim::Free,
        Claim::Parked { seq: 7 },
        Claim::Queued { slot: SLOT, seq: 7 },
        Claim::OnCpu { slot: SLOT, seq: 7 },
        Claim::OnCpuRequested { slot: SLOT, seq: 7 },
        Claim::Transferring {
            seq: 7,
            cancelled: false,
            host_requested: false,
        },
        Claim::Transferring {
            seq: 7,
            cancelled: false,
            host_requested: true,
        },
        Claim::Transferring {
            seq: 7,
            cancelled: true,
            host_requested: false,
        },
        Claim::Host { seq: 7 },
        Claim::FirstEntryHost { incarnation: 7 },
        Claim::Placing {
            incarnation: 7,
            host_requested: false,
        },
        Claim::Placing {
            incarnation: 7,
            host_requested: true,
        },
        Claim::Activating { incarnation: 7 },
        Claim::Retiring { incarnation: 7 },
    ];
    let operations = [
        FirstEntryOperation::AdmitPlacement,
        FirstEntryOperation::MintActivation,
        FirstEntryOperation::Release,
        FirstEntryOperation::Retire,
        FirstEntryOperation::FinishRetire,
    ];
    for state in states {
        for operation in operations {
            let expected = match (state, operation) {
                (Claim::FirstEntryHost { incarnation }, FirstEntryOperation::AdmitPlacement) => {
                    Some(Claim::Placing {
                        incarnation,
                        host_requested: false,
                    })
                }
                (Claim::FirstEntryHost { incarnation }, FirstEntryOperation::MintActivation) => {
                    Some(Claim::Activating { incarnation })
                }
                (
                    Claim::Placing { incarnation, .. } | Claim::Activating { incarnation },
                    FirstEntryOperation::Release,
                ) => Some(Claim::FirstEntryHost { incarnation }),
                (Claim::Activating { incarnation }, FirstEntryOperation::Retire) => {
                    Some(Claim::Retiring { incarnation })
                }
                (Claim::Retiring { .. }, FirstEntryOperation::FinishRetire) => Some(Claim::Free),
                _ => None,
            };
            assert_eq!(
                first_entry_transition(state, operation),
                expected,
                "{state:?} {operation:?}"
            );
        }
    }
}

#[test]
fn first_entry_activation_mint_has_exactly_one_concurrent_winner() {
    let zone = Arc::new(zone());
    let record = zone
        .alloc_host_runnable(ThreadIdentity {
            generation: 0,
            lifecycle_page: 1,
            control_slot: 1,
            ..identity(902)
        })
        .unwrap();
    let record = zone.record_ref(record);
    let barrier = Arc::new(std::sync::Barrier::new(9));
    let mut threads = Vec::new();
    for _ in 0..8 {
        let zone = Arc::clone(&zone);
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            zone.claim_current_first_entry_activation(record)
        }));
    }
    barrier.wait();
    let mut winner = None;
    for thread in threads {
        if let Some(custody) = thread.join().unwrap() {
            assert!(winner.replace(custody).is_none());
        }
    }
    let custody = winner.expect("one mint must win");
    assert!(zone.claim_current_first_entry_activation(record).is_none());
    assert!(zone.free_first_entry_activation(custody));
    assert!(zone.live(record).is_none());
}

// Match the exact table and record so unrelated parallel tests never pause.
struct MintPause {
    arrived: std::sync::Mutex<usize>,
    changed: std::sync::Condvar,
    released: AtomicBool,
}

static MINT_PAUSE: std::sync::Mutex<Option<(usize, RecordRef, Arc<MintPause>)>> =
    std::sync::Mutex::new(None);

impl MintPause {
    fn wait_for(&self, count: usize) {
        let (arrived, timeout) = self
            .changed
            .wait_timeout_while(
                self.arrived.lock().unwrap(),
                std::time::Duration::from_secs(5),
                |arrived| *arrived < count,
            )
            .unwrap();
        let seen = *arrived;
        drop(arrived);
        assert!(
            !timeout.timed_out(),
            "mint arrivals timed out: {seen}/{count}"
        );
    }

    fn release(&self) {
        let _guard = self.arrived.lock().unwrap();
        self.released.store(true, Ordering::Release);
        self.changed.notify_all();
    }
}

pub(super) fn pause_activation_mint(table: usize, record: RecordRef) {
    let pause = MINT_PAUSE
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|(owner, target, pause)| {
            (*owner == table && *target == record).then(|| Arc::clone(pause))
        });
    if let Some(pause) = pause {
        let mut arrived = pause.arrived.lock().unwrap();
        *arrived += 1;
        pause.changed.notify_all();
        let (guard, timeout) = pause
            .changed
            .wait_timeout_while(arrived, std::time::Duration::from_secs(5), |_| {
                !pause.released.load(Ordering::Acquire)
            })
            .unwrap();
        drop(guard);
        assert!(!timeout.timed_out(), "activation mint pause timed out");
    }
}

#[test]
fn first_entry_witness_repeated_mint() {
    first_entry_mint_witness(false);
}

#[test]
fn first_entry_witness_two_concurrent_mints() {
    first_entry_mint_witness(true);
}

fn first_entry_mint_witness(concurrent: bool) {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 1);
    zone.enter_guest(SLOT);
    zone.enter_idle(SLOT, true, &OwedPasses::new());
    let record = zone
        .alloc_host_runnable(ThreadIdentity {
            generation: 0,
            lifecycle_page: 1,
            control_slot: 1,
            ..identity(904)
        })
        .unwrap();
    let record = zone.record_ref(record);
    assert!(
        zone.place_from_host(record.id, &OwedPasses::new())
            .is_some()
    );
    assert_eq!(
        zone.first_entry_links_clear_for_test(record, &HostWait, &OwedPasses::new()),
        Some(false)
    );
    // Deliver through the real service queue before minting current-record
    // custody. Retirement must leave that previously linked queue empty.
    assert_eq!(
        zone.take_service_head(SLOT, &OwedPasses::new()),
        Some(record)
    );
    assert_eq!(zone.take_service_head(SLOT, &OwedPasses::new()), None);
    assert_eq!(zone.counters.service_adoptions.load(Ordering::Relaxed), 1);
    let custody = if concurrent {
        let pause = Arc::new(MintPause {
            arrived: std::sync::Mutex::new(0),
            changed: std::sync::Condvar::new(),
            released: AtomicBool::new(false),
        });
        struct Disarm(Arc<MintPause>);
        impl Drop for Disarm {
            fn drop(&mut self) {
                self.0.release();
                *MINT_PAUSE.lock().unwrap() = None;
            }
        }
        let _disarm = Disarm(Arc::clone(&pause));
        *MINT_PAUSE.lock().unwrap() = Some((
            &*zone as *const ZoneTables as usize,
            record,
            Arc::clone(&pause),
        ));
        std::thread::scope(|scope| {
            let first = scope.spawn(|| zone.claim_current_first_entry_activation(record));
            let second = scope.spawn(|| zone.claim_current_first_entry_activation(record));
            // Both production calls have read Host and are immediately before
            // their mint operation. A start barrier alone cannot prove this.
            pause.wait_for(2);
            pause.release();
            let first = first.join().unwrap();
            let second = second.join().unwrap();
            assert_eq!(
                usize::from(first.is_some()) + usize::from(second.is_some()),
                1,
                "exactly one activation mint may succeed"
            );
            first.or(second).unwrap()
        })
    } else {
        zone.claim_current_first_entry_activation(record).unwrap()
    };
    for _ in 0..2 {
        assert!(
            zone.claim_current_first_entry_activation(record).is_none(),
            "a held activation must reject repeated minting"
        );
    }
    assert_eq!(
        zone.claim_for_host(
            record,
            None,
            Handback::Control,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Deferred
    );
    assert_eq!(
        zone.first_entry_links_clear_for_test(record, &HostWait, &OwedPasses::new()),
        Some(true)
    );
    assert!(zone.free_first_entry_activation(custody));
    assert!(zone.live(record).is_none());
    assert_eq!(zone.record(record.id).claim(), Claim::Free);
    assert!(zone.claim_current_first_entry_activation(record).is_none());
    for raw in 0..ZONE_SLOTS {
        let slot = SlotId::new(raw as u8);
        assert_eq!(zone.runnable_head(slot), None);
        assert_eq!(zone.slot(slot).tail.load(Ordering::Acquire), NIL);
        assert!(
            zone.take_service_head_for_executor(slot, &OwedPasses::new())
                .is_none()
        );
    }
    assert_eq!(zone.record(record.id).next.load(Ordering::Acquire), NIL);
}

#[test]
fn closing_request_preempts_admitted_first_entry_placement() {
    let zone = zone();
    let record = zone
        .alloc_host_runnable(ThreadIdentity {
            generation: 0,
            lifecycle_page: 1,
            control_slot: 1,
            ..identity(903)
        })
        .unwrap();
    let record = zone.record_ref(record);
    let placement = zone.claim_first_entry_placement(record).unwrap();
    assert_eq!(
        zone.claim_for_host(
            record,
            None,
            Handback::Control,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Deferred
    );
    assert!(matches!(
        zone.record(record.id).claim(),
        Claim::Placing {
            host_requested: true,
            ..
        }
    ));
    let placement = match zone.place_first_entry(placement, &OwedPasses::new()) {
        Ok(_) => panic!("requested placement was published"),
        Err(placement) => placement,
    };
    assert!(zone.release_first_entry_placement(placement));
    assert!(matches!(
        zone.record(record.id).claim(),
        Claim::FirstEntryHost { .. }
    ));
    // The request is consumed, and settles the handback the way every host
    // claim does (`settle_claimed_handback`): a host-runnable birth keeps its
    // settled `Service`, so a request never becomes the return of a call
    // the thread is not parked in (#4099).
    assert!(!zone.record(record.id).host_wanted());
    assert_eq!(zone.record(record.id).handback(), Some(Handback::Service));
    let activation = zone.claim_current_first_entry_activation(record).unwrap();
    assert!(zone.free_first_entry_activation(activation));
    assert!(zone.live(record).is_none());
}

/// #4099: the same closing request on a birth parked in a wait, whose
/// handback is not settled (a host claim ended its park with `Control`),
/// takes the request's kind when its placement is released.
#[test]
fn closing_request_ends_an_unsettled_first_entry_park_with_its_kind() {
    let zone = zone();
    let uaddr = 0x7100;
    let id = zone
        .alloc_record(ThreadIdentity {
            generation: 0,
            lifecycle_page: 1,
            control_slot: 1,
            ..identity(904)
        })
        .unwrap();
    let seq = {
        let guard = zone
            .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
            .unwrap();
        let seq = zone.next_seq(id);
        zone.enqueue(&guard, id, seq, MM, uaddr, u32::MAX, 0)
            .unwrap();
        zone.publish_park(id, seq);
        seq
    };
    let record = zone.record_ref(id);
    let claim = |seq, kind| {
        zone.claim_for_host(
            record,
            seq,
            kind,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
        )
    };
    assert_eq!(claim(Some(seq), Handback::Control), HostClaim::Claimed);
    assert!(matches!(
        zone.record(id).claim(),
        Claim::FirstEntryHost { .. }
    ));
    assert_eq!(zone.record(id).handback(), Some(Handback::Control));
    let placement = zone.claim_first_entry_placement(record).unwrap();
    assert_eq!(claim(None, Handback::Signal), HostClaim::Deferred);
    assert!(zone.release_first_entry_placement(placement));
    assert!(!zone.record(id).host_wanted());
    assert_eq!(zone.record(id).handback(), Some(Handback::Signal));
    let activation = zone.claim_current_first_entry_activation(record).unwrap();
    assert!(zone.free_first_entry_activation(activation));
    assert!(zone.live(record).is_none());
}

#[test]
fn wake_is_fifo_and_counts_only_waiters_on_the_address() {
    let zone = zone();
    let a = park(&zone, 1, 0x1000);
    let b = park(&zone, 2, 0x1000);
    let _other = park(&zone, 3, 0x2000);
    let woken = wake(&zone, 0x1000, 1, Waker::Host);
    assert_eq!(woken, [a]);
    assert_eq!(zone.record(a).claim(), Claim::Host { seq: 1 });
    assert_eq!(zone.record(a).handback(), Some(Handback::Woken));
    let woken = wake(&zone, 0x1000, 5, Waker::Host);
    assert_eq!(woken, [b]);
    assert!(wake(&zone, 0x1000, 5, Waker::Host).is_empty());
}

#[test]
fn bitsets_select_waiters() {
    let zone = zone();
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x40), &HostWait)
        .unwrap();
    let record = zone.alloc_record(identity(1)).unwrap();
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, MM, 0x40, 0b10, 0)
        .unwrap();
    zone.publish_park(record, seq);
    let mut woken = [const { WakeRecord::Empty }; 4];
    assert_eq!(zone.wake(&guard, MM, 0x40, 0b01, 1, &mut woken), 0);
    assert_eq!(zone.wake(&guard, MM, 0x40, 0b10, 1, &mut woken), 1);
    drop(guard);
    assert_eq!(
        woken[0]
            .take_ready(&HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .map(|r| r.id),
        Some(record)
    );
}

#[test]
fn el1_wake_queues_on_the_slot_and_switch_in_takes_it() {
    let zone = zone();
    let a = park(&zone, 1, 0x1000);
    let woken = wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    assert_eq!(woken, [a]);
    assert_eq!(zone.record(a).claim(), Claim::Queued { slot: SLOT, seq: 1 });
    assert_eq!(zone.slot(SLOT).queued(), 1);
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(a));
    assert_eq!(zone.record(a).claim(), Claim::OnCpu { slot: SLOT, seq: 1 });
    assert_eq!(zone.slot(SLOT).current(), Some(a));
    assert_eq!(zone.slot(SLOT).queued(), 0);
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), None);
}

/// #1941: an EL1 wake of a `futex_waitv` park (a host park on several
/// futexes) finishes in the ring. The waker takes the record's transfer and
/// removes the woken entry under the bucket lock, and queues the record on
/// the completion chain; the host boundary it owes unlinks the other entry
/// and hands the record to its continuation with the woken index. It is
/// never refused: a refused wake forwarded, and a ring-owned fork child's
/// forward answered ENOSYS.
#[test]
fn el1_hands_a_multi_entry_waiter_to_its_host_continuation() {
    let zone = zone();
    let waitv = |zone: &ZoneTables, tid| {
        let record = zone.alloc_record(identity(tid)).unwrap();
        let seq = zone.next_seq(record);
        for (index, uaddr) in [(0u32, 0x10u64), (1, 0x20)] {
            let guard = zone
                .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
                .unwrap();
            zone.enqueue(&guard, record, seq, MM, uaddr, u32::MAX, index)
                .unwrap();
        }
        zone.publish_park(record, seq);
        (record, seq)
    };
    let (record, seq) = waitv(&zone, 1);
    host_publish(&zone, SLOT, MM, None, 0);
    let (woken, effects) = wake_effects(&zone, 0x20, 1, SLOT);
    assert_eq!(woken, [record], "an EL1 wake is never refused");
    assert!(effects.handed_to_host && effects.owes_host_boundary());
    assert!(!effects.queued_own && !effects.misplaced);
    assert!(matches!(
        zone.record(record).claim(),
        Claim::Transferring { seq: s, cancelled: false, .. } if s == seq
    ));
    assert_eq!(
        zone.record(record).entry_count(),
        1,
        "the other entry stays"
    );
    // The other futex no longer matches it.
    assert!(wake(&zone, 0x10, 1, Waker::Host).is_empty());
    // The host boundary settles the chain: the other entry goes, and the
    // record reaches its continuation woken with the index that fired.
    let mut handed = Vec::new();
    zone.take_completion_handbacks(&HostWait, &mut |r| handed.push(r.id));
    assert_eq!(handed, [record]);
    assert_eq!(zone.record(record).entry_count(), 0);
    assert_eq!(zone.record(record).claim(), Claim::Host { seq });
    assert_eq!(zone.record(record).result(), 1);
    assert_eq!(zone.record(record).handback(), Some(Handback::Woken));
    zone.free_record(record);

    // The host wakes one through either futex; its result is that index,
    // and unlink_all removes the other entry.
    let (record, _) = waitv(&zone, 2);
    assert_eq!(wake(&zone, 0x20, 1, Waker::Host), [record]);
    assert_eq!(zone.record(record).result(), 1);
    zone.unlink_all(record, &HostWait, &|owned| {
        let _ = owned.into_parts();
    });
    assert_eq!(zone.record(record).entry_count(), 0);
    assert!(wake(&zone, 0x10, 1, Waker::Host).is_empty());
}

/// futexforkwakegroups / LTP futex_wake02: `FUTEX_WAKE(9)` with more
/// waiters must wake exactly nine. The run queue is unbounded (EL1 plan 1d),
/// so EL1 serves any count itself; 1b-1c refused beyond eight.
#[test]
fn el1_wakes_any_count_and_exactly_that_many() {
    let zone = zone();
    let parked: Vec<_> = (0..20).map(|tid| park(&zone, 200 + tid, 0x5000)).collect();
    host_publish(&zone, SLOT, MM, None, 0);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x5000), &HostWait)
        .unwrap();
    assert_eq!(
        zone.wake_placed(
            guard,
            MM,
            0x5000,
            u32::MAX,
            9,
            SLOT,
            &mut crate::WakeEffects::default(),
        ),
        9
    );
    let queued = parked
        .iter()
        .filter(|r| matches!(zone.record(**r).claim(), Claim::Queued { .. }))
        .count();
    assert_eq!(queued, 9);
    assert_eq!(zone.slot(SLOT).queued(), 9);
    // FIFO: the first nine parked are queued, in order.
    for (index, record) in parked.iter().take(9).enumerate() {
        assert_eq!(
            zone.switch_in(SLOT, &OwedPasses::new()),
            Some(*record),
            "position {index}"
        );
    }
    // The host takes batches of its buffer and its caller loops.
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x5000), &HostWait)
        .unwrap();
    let mut small = [const { WakeRecord::Empty }; 1];
    assert_eq!(zone.wake(&guard, MM, 0x5000, u32::MAX, 5, &mut small), 1);
    drop(guard);
    assert!(
        small[0]
            .take_ready(&HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .is_some()
    );
}

/// #3191: a wake delivers the waking entry's index verbatim, all 32 bits.
/// An entry's index is the caller's word: the x86 child wait parks its
/// wake result there (`WakeRetval::to_slot`, a negative errno has the
/// top bit set). The wake chain once borrowed bit 31 as its waitv flag and
/// panicked on such an index ("a futex_waitv index fits below the waitv
/// flag"), a CPL0 kernel panic under `wait4` on KVM. Both the EL1 wake
/// (`wake_placed`) and the carrier's (`wake_host`) go through the chain.
#[test]
fn a_futex_wake_delivers_an_entry_index_with_its_top_bit_set() {
    const ECHILD_SLOT: u32 = (-10i32) as u32;
    for host in [false, true] {
        let zone = zone();
        let uaddr = 0x5000;
        let guard = zone
            .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
            .unwrap();
        let record = zone.alloc_record(identity(300)).unwrap();
        // SAFETY: freshly allocated; this party owns it until publish_park.
        unsafe { zone.record(record).ctx_mut().x[0] = uaddr };
        let seq = zone.next_seq(record);
        zone.enqueue(&guard, record, seq, MM, uaddr, u32::MAX, ECHILD_SLOT)
            .unwrap();
        zone.publish_park(record, seq);
        drop(guard);
        host_publish(&zone, SLOT, MM, None, 0);
        let guard = zone
            .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
            .unwrap();
        if host {
            let mut transfers = Vec::new();
            assert_eq!(
                zone.wake_host(
                    guard,
                    MM,
                    uaddr,
                    u32::MAX,
                    1,
                    false,
                    &mut |transfer| transfers.push(transfer),
                    &mut |_| panic!("an unplaced host wake hands its record back"),
                    &OwedPasses::new()
                ),
                1
            );
            assert_eq!(transfers.len(), 1, "the host wake handed its record over");
            let woken = transfers.pop().unwrap().finish(&HostWait, &|owned| {
                let _ = owned.into_parts();
            });
            assert!(woken.is_some(), "the handed-over record finishes once");
        } else {
            assert_eq!(
                zone.wake_placed(
                    guard,
                    MM,
                    uaddr,
                    u32::MAX,
                    1,
                    SLOT,
                    &mut crate::WakeEffects::default(),
                ),
                1
            );
            assert!(matches!(zone.record(record).claim(), Claim::Queued { .. }));
        }
        assert_eq!(
            zone.record(record).result(),
            u64::from(ECHILD_SLOT),
            "host={host}: the wake must deliver the entry's whole index"
        );
    }
}

#[test]
fn host_claims_parked_but_is_refused_by_el1_held() {
    let zone = zone();
    let a = park(&zone, 1, 0x1000);
    let r = zone.record_ref(a);
    assert_eq!(
        zone.claim_for_host(
            r,
            None,
            Handback::Signal,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    assert_eq!(zone.record(a).handback(), Some(Handback::Signal));
    assert_eq!(zone.record(a).entry_count(), 0);
    // Claimed records are no longer wakeable.
    assert!(wake(&zone, 0x1000, 1, Waker::Host).is_empty());
    assert_eq!(
        zone.claim_for_host(
            r,
            None,
            Handback::Control,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::AlreadyHost
    );

    // Queued, not running: the host takes it off the run queue, and it keeps
    // its wake's result (the signal acts after it resumes).
    let b = park(&zone, 2, 0x1000);
    let _ = wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    assert_eq!(
        zone.claim_for_host(
            zone.record_ref(b),
            None,
            Handback::Signal,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    assert_eq!(zone.record(b).handback(), Some(Handback::Woken));
    assert_eq!(zone.runnable_head(SLOT), None);
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), None);

    // Running on a vCPU: refused, the slot is kicked.
    let c = park(&zone, 3, 0x1000);
    let _ = wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(c));
    assert_eq!(
        zone.claim_for_host(
            zone.record_ref(c),
            None,
            Handback::Signal,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::El1Held { slot: SLOT }
    );
}

#[test]
fn a_timeout_claims_only_the_park_that_armed_it() {
    let zone = zone();
    let a = park(&zone, 1, 0x1000);
    let r = zone.record_ref(a);
    let armed = zone.record(a).claim().seq();
    // EL1 wakes it, runs it, and it parks again (a later park, untimed).
    let _ = wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(a));
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x1000), &HostWait)
        .unwrap();
    let seq = zone.next_seq(a);
    zone.enqueue(&guard, a, seq, MM, 0x1000, u32::MAX, 0)
        .unwrap();
    zone.publish_park(a, seq);
    drop(guard);
    zone.clear_current(SLOT);
    assert_ne!(seq, armed);
    assert_eq!(
        zone.claim_for_host(
            r,
            Some(armed),
            Handback::Timeout,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Stale
    );
    assert_eq!(
        zone.claim_for_host(
            r,
            None,
            Handback::Signal,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
}

#[test]
fn drain_slot_hands_back_queued_and_reports_the_switched_in_record() {
    let zone = zone();
    let a = park(&zone, 1, 0x1000);
    let b = park(&zone, 2, 0x1000);
    let _ = wake(&zone, 0x1000, 2, Waker::El1 { slot: SLOT });
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(a));
    let (woken, discarded, drain) = drain(&zone, SLOT);
    assert_eq!(woken, [b]);
    assert!(discarded.is_empty());
    assert_eq!(drain.discarded, 0);
    assert_eq!(zone.record(b).claim(), Claim::Host { seq: 1 });
    assert_eq!(zone.record(b).handback(), Some(Handback::Woken));
    assert_eq!(drain.current, Some(a));
    assert_eq!(zone.handback_current(SLOT, a), CurrentHandback::HandedBack);
    assert_eq!(zone.record(a).handback(), Some(Handback::Resumed));
    assert!(zone.reset_slot(SLOT));
}

#[test]
fn requeue_moves_waiters_to_the_new_address() {
    let zone = zone();
    let a = park(&zone, 1, 0x1000);
    let b = park(&zone, 2, 0x1000);
    let from = ZoneTables::bucket_of(MM, 0x1000);
    let to = ZoneTables::bucket_of(MM, 0x5000);
    let moved = if from == to {
        let guard = zone.lock(from, &HostWait).unwrap();
        zone.requeue(&guard, &guard, MM, 0x1000, 0x5000, 1)
    } else {
        let (first, second) = if from < to { (from, to) } else { (to, from) };
        let g1 = zone.lock(first, &HostWait).unwrap();
        let g2 = zone.lock(second, &HostWait).unwrap();
        let (fg, tg) = if from < to { (&g1, &g2) } else { (&g2, &g1) };
        zone.requeue(fg, tg, MM, 0x1000, 0x5000, 1)
    };
    assert_eq!(moved, 1);
    assert_eq!(wake(&zone, 0x5000, 5, Waker::Host), [a]);
    assert_eq!(wake(&zone, 0x1000, 5, Waker::Host), [b]);
}

/// A callback may be preempted before it inspects its argument. Publishing
/// Host makes cancellation eligible, so the core must supply the identity
/// from before that publication rather than asking its consumer to recover it.
#[test]
fn drain_handback_identity_survives_reuse_before_the_consumer_runs() {
    let zone = zone();
    let record = park(&zone, 1, 0x1000);
    let expected = zone.record_ref(record);
    let _ = wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    let mut observed = None;
    zone.drain_slot(
        SLOT,
        &mut |handed, discard| {
            assert!(!discard);
            // Model cancellation and reuse while the consumer is descheduled.
            assert_eq!(
                zone.claim_for_host(
                    expected,
                    None,
                    Handback::Cancelled,
                    &HostWait,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new()
                ),
                HostClaim::AlreadyHost,
            );
            zone.free_record(record);
            let replacement = zone.alloc_record(identity(2)).unwrap();
            assert_eq!(replacement, record);
            let seq = zone.next_seq(replacement);
            zone.publish_park(replacement, seq);
            assert_ne!(zone.record_ref(replacement), expected);
            observed = Some(handed);
        },
        &OwedPasses::new(),
    );
    assert_eq!(
        observed,
        Some(expected),
        "handback acquired a replacement identity"
    );
}

#[test]
fn host_wake_batch_keeps_identity_after_return_and_reuse() {
    let zone = zone();
    let record = park(&zone, 1, 0x1000);
    let expected = zone.record_ref(record);
    let mut batch = [const { WakeRecord::Empty }; 1];
    {
        let guard = zone
            .lock(ZoneTables::bucket_of(MM, 0x1000), &HostWait)
            .unwrap();
        assert_eq!(zone.wake(&guard, MM, 0x1000, u32::MAX, 1, &mut batch), 1);
    }
    let ready = batch[0]
        .take_ready(&HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
    zone.free_record(record);
    assert_eq!(zone.alloc_record(identity(2)).unwrap(), record);
    let seq = zone.next_seq(record);
    zone.publish_park(record, seq);
    assert_eq!(
        ready, expected,
        "returned batch acquired a replacement identity"
    );
}

#[test]
fn service_take_keeps_identity_after_return_and_reuse() {
    let zone = zone();
    let record = service_record(&zone, 1);
    let expected = zone.record_ref(record);
    assert!(zone.requeue_on(SLOT, record, &OwedPasses::new()).is_some());
    let taken = zone.take_service_head(SLOT, &OwedPasses::new()).unwrap();
    zone.free_record(record);
    assert_eq!(zone.alloc_record(identity(2)).unwrap(), record);
    let seq = zone.next_seq(record);
    zone.publish_park(record, seq);
    assert_eq!(
        taken, expected,
        "returned service acquired a replacement identity"
    );
}

#[test]
fn records_are_reused_with_a_new_incarnation() {
    let zone = zone();
    let a = park(&zone, 1, 0x1000);
    let r = zone.record_ref(a);
    assert_eq!(
        zone.claim_for_host(
            r,
            None,
            Handback::Cancelled,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    zone.free_record(a);
    assert!(zone.live(r).is_none());
    let again = park(&zone, 2, 0x1000);
    assert_eq!(again, a, "the freed index is reused");
    assert!(zone.live(r).is_none(), "the old reference stays dead");
    assert_eq!(
        zone.claim_for_host(
            r,
            None,
            Handback::Signal,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Stale
    );
}

/// The ownership invariant under contention: an EL1 waker and host
/// claimants (signals) race for the same parked records (and take queued
/// ones off the run queue); every record ends with exactly one owner, and no
/// record is both on a run queue and host owned.
#[test]
fn concurrent_el1_wakes_and_host_claims_give_each_record_one_owner() {
    const ROUNDS: usize = 2_000;
    let zone: Arc<Box<ZoneTables>> = Arc::new(zone());
    for round in 0..ROUNDS {
        let uaddr = 0x1000 + (round as u64 % 7) * 4;
        let records: Vec<_> = (0..4).map(|t| park(&zone, t + 1, uaddr)).collect();
        let refs: Vec<_> = records.iter().map(|r| zone.record_ref(*r)).collect();
        let go = Arc::new(AtomicBool::new(false));
        let el1 = {
            let zone = Arc::clone(&zone);
            let go = Arc::clone(&go);
            std::thread::spawn(move || {
                while !go.load(Ordering::Acquire) {}
                wake(&zone, uaddr, 2, Waker::El1 { slot: SLOT })
            })
        };
        let host = {
            let zone = Arc::clone(&zone);
            let go = Arc::clone(&go);
            let refs = refs.clone();
            std::thread::spawn(move || {
                while !go.load(Ordering::Acquire) {}
                // Deferred: the claim met a wake's `Transferring` custody
                // between its collection under the bucket and its delivery;
                // that wake hands the record to the host (the waker's owed
                // host boundary publishes it), so it is host-owned too.
                refs.iter()
                    .filter(|r| {
                        matches!(
                            zone.claim_for_host(
                                **r,
                                None,
                                Handback::Signal,
                                &HostWait,
                                &|owned| {
                                    let _ = owned.into_parts();
                                },
                                &OwedPasses::new(),
                            ),
                            HostClaim::Claimed | HostClaim::Deferred
                        )
                    })
                    .count()
            })
        };
        go.store(true, Ordering::Release);
        let el1_woken = el1.join().unwrap();
        let host_claimed = host.join().unwrap();
        let mut queued = 0;
        let mut host = 0;
        for record in &records {
            match zone.record(*record).claim() {
                Claim::Queued { slot, .. } => {
                    assert_eq!(slot, SLOT);
                    queued += 1;
                }
                Claim::Host { .. } => host += 1,
                other => panic!("round {round}: record left {other:?}"),
            }
        }
        // A host claim may also take a thread EL1 woke off the run queue:
        // every queued record is on the queue, none host owned is.
        assert!(queued <= el1_woken.len(), "round {round}");
        assert_eq!(host, host_claimed, "round {round}");
        assert_eq!(queued + host, records.len(), "round {round}");
        let (drained, _, _) = drain(&zone, SLOT);
        assert_eq!(drained.len(), queued, "round {round}");
        for record in &records {
            zone.unlink_all(*record, &HostWait, &|owned| {
                let _ = owned.into_parts();
            });
            zone.free_record(*record);
        }
    }
}

/// A record the host retired while EL1 held it is never switched to, and the
/// slot's executor discards it instead of handing it back.
#[test]
fn a_cancelled_record_is_discarded_not_run() {
    let zone = zone();
    let a = park(&zone, 1, 0x1000);
    let b = park(&zone, 2, 0x1000);
    let _ = wake(&zone, 0x1000, 2, Waker::El1 { slot: SLOT });
    // The host retired `a`'s thread while EL1 held it (a vCPU was running
    // it when the claim was refused; it is queued again since).
    zone.record(a)
        .request_cancel(zone.record_ref(a).incarnation);
    assert_eq!(
        zone.runnable_head(SLOT),
        Some(b),
        "the cancelled head is skipped, not run"
    );
    let (woken, discarded, _) = drain(&zone, SLOT);
    assert_eq!(discarded, [a]);
    assert_eq!(woken, [b]);
    assert_eq!(zone.record(a).handback(), Some(Handback::Cancelled));
}

// ---------------------------------------------------------------------------
// EL1 plan 1c: scheduling across vCPU slots.

const OTHER: SlotId = SlotId::new(5);

/// A slot the host loaded a thread of `MM` on, bound to guest CPU `cpu`,
/// and entered.
fn enter(zone: &ZoneTables, slot: SlotId, cpu: u32) {
    assert!(zone.reset_slot(slot));
    host_publish(zone, slot, MM, Some(cpu), 0);
    zone.enter_guest(slot);
}

fn wake_effects(
    zone: &ZoneTables,
    uaddr: u64,
    count: u32,
    slot: SlotId,
) -> (Vec<RecordId>, WakeEffects) {
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
        .unwrap();
    let mut effects = WakeEffects::default();
    let list = zone.collect_wakes(&guard, MM, uaddr, u32::MAX, count, slot);
    let result = list.records();
    list.release(guard).deliver(&mut effects);
    (result, effects)
}

/// Park the thread running on `slot` the way EL1 does: its (home or own)
/// record, published parked on `uaddr`.
fn el1_park(zone: &ZoneTables, slot: SlotId, tid: u64, uaddr: u64, deadline: u64) -> RecordId {
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
        .unwrap();
    let record = zone.current_or_new(slot, identity(tid)).unwrap();
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, MM, uaddr, u32::MAX, 0)
        .unwrap();
    zone.set_deadline(record, deadline);
    if deadline != 0 {
        zone.arm_timer(slot, record, seq).unwrap();
    }
    zone.publish_park(record, seq);
    drop(guard);
    zone.clear_current(slot);
    record
}

#[test]
fn slot_ids_encode_as_plus_one_words() {
    assert_eq!(SlotId::from_plus_one(0), None);
    assert_eq!(SlotId::from_plus_one(SLOT.plus_one()), Some(SLOT));
    assert_eq!(SlotId::from_plus_one(256), Some(SlotId::new(255)));
    assert_eq!(SlotId::from_plus_one(257), None);
}

/// A woken thread goes to an idle slot of the same address space, not to
/// the waker's queue; an idle slot in WFI gets an SGI, a polling one none.
#[test]
fn el1_wake_places_a_floating_thread_on_an_idle_slot() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    zone.slot(OTHER).set_sgi_target(0x5_0001);
    let a = park(&zone, 1, 0x1000);
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    let (woken, effects) = wake_effects(&zone, 0x1000, 1, SLOT);
    assert_eq!(woken, [a]);
    assert_eq!(
        zone.record(a).claim(),
        Claim::Queued {
            slot: OTHER,
            seq: 1
        }
    );
    assert_eq!(zone.slot(OTHER).queued(), 1);
    assert_eq!(zone.slot(SLOT).queued(), 0);
    assert_eq!(
        effects.sgi_slots().count(),
        0,
        "a polling slot needs no SGI"
    );
    assert!(!effects.queued_own && !effects.misplaced);
    assert_eq!(zone.counters.el1_cross_wakes.load(Ordering::Relaxed), 1);
    // The idle slot runs it.
    let switched = zone.switch_in_full(OTHER, &OwedPasses::new()).unwrap();
    assert_eq!(switched.record(), a);
    assert!(!switched.home);
    assert_eq!(zone.commit_switch_in(OTHER, switched), Some(0));
    assert_eq!(zone.record(a).last_slot(), Some(OTHER));

    // Parked in WFI: the waker must send the SGI.
    let b = park(&zone, 2, 0x2000);
    zone.leave_idle(OTHER);
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    assert!(zone.enter_idle(OTHER, true, &OwedPasses::new()));
    let (woken, effects) = wake_effects(&zone, 0x2000, 1, SLOT);
    assert_eq!(woken, [b]);
    assert_eq!(effects.sgi_slots().collect::<Vec<_>>(), [OTHER]);
}

/// A slot does not park in WFI while its queue holds a thread: the check
/// and the state change are one step under the slot's lock.
#[test]
fn enter_idle_refuses_wfi_with_a_queued_thread() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let a = park(&zone, 1, 0x1000);
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    let (woken, _) = wake_effects(&zone, 0x1000, 1, SLOT);
    assert_eq!(woken, [a]);
    assert!(
        !zone.enter_idle(OTHER, true, &OwedPasses::new()),
        "a queued thread must run first"
    );
    assert_eq!(zone.slot(OTHER).state(), SlotState::IdleSpin);
}

/// A home record runs only on its home slot. Its home queues it (with an
/// SGI when it is running a thread), refuses it when stopped at a host exit
/// (the wake forwards), and switching it back in frees it.
#[test]
fn a_home_record_runs_only_on_its_home_slot() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    zone.slot(OTHER).set_sgi_target(0x77);
    // The thread the host loaded on OTHER parks in EL1: its home record.
    let home = el1_park(&zone, OTHER, 9, 0x3000, 0);
    assert_eq!(zone.record(home).home(), Some(OTHER));
    assert_eq!(zone.slot(OTHER).host_record(), Some(home));
    // A slot SLOT would also take it, but the home record goes home even
    // though OTHER is running (not idle): it gets an SGI.
    let (woken, effects) = wake_effects(&zone, 0x3000, 1, SLOT);
    assert_eq!(woken, [home]);
    assert_eq!(
        zone.record(home).claim(),
        Claim::Queued {
            slot: OTHER,
            seq: 1
        }
    );
    assert_eq!(effects.sgi_slots().collect::<Vec<_>>(), [OTHER]);
    let switched = zone.switch_in_full(OTHER, &OwedPasses::new()).unwrap();
    assert!(switched.home);
    let _ = zone.commit_switch_in(OTHER, switched);
    assert_eq!(
        zone.slot(OTHER).current(),
        Some(home),
        "the loaded thread runs its record"
    );

    // Stopped at a host exit: the wake still finishes in the ring (#1941),
    // and the thread still goes home, where its executor runs it on its way
    // back to the guest. Never on the waker's slot, which would run it on
    // the wrong vCPU and which no host boundary relocates (#1961 review).
    let home = el1_park(&zone, OTHER, 9, 0x3000, 0);
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    let (woken, effects) = wake_effects(&zone, 0x3000, 1, SLOT);
    assert_eq!(woken, [home]);
    assert_eq!(
        zone.record(home).claim(),
        Claim::Queued {
            slot: OTHER,
            seq: 2
        }
    );
    assert!(!effects.queued_own && !effects.owes_host_boundary());
    assert_eq!(
        effects.sgi_slots().count(),
        0,
        "a stopped slot takes no SGI"
    );
    assert_eq!(zone.counters.el1_misplaced.load(Ordering::Relaxed), 0);
    zone.enter_guest(OTHER);
    assert_eq!(
        zone.switch_in_full(SLOT, &OwedPasses::new()),
        None,
        "never run on the waker"
    );
    let switched = zone.switch_in_full(OTHER, &OwedPasses::new()).unwrap();
    assert_eq!(switched.record(), home);
    assert!(switched.home);
    let _ = zone.commit_switch_in(OTHER, switched);
}

fn park_pinned(zone: &ZoneTables, tid: u64, uaddr: u64, affinity: u64) -> (RecordId, u32) {
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
        .unwrap();
    let pinned = zone
        .alloc_record(ThreadIdentity {
            affinity,
            ..identity(tid)
        })
        .unwrap();
    let seq = zone.next_seq(pinned);
    zone.enqueue(&guard, pinned, seq, MM, uaddr, u32::MAX, 0)
        .unwrap();
    zone.publish_park(pinned, seq);
    (pinned, seq)
}

/// #1941: a floating thread whose affinity excludes the waker's CPU goes to
/// the busy slot of a CPU it may run on, with a reschedule SGI (the host's
/// `place_in_guest` choice), never refused.
#[test]
fn el1_queues_a_pinned_thread_on_its_busy_cpu() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let (pinned, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
    // OTHER (CPU 1) is running a thread, not idle.
    assert_eq!(zone.placement(pinned, SLOT), Some(OTHER));
    let (woken, effects) = wake_effects(&zone, 0x4000, 1, SLOT);
    assert_eq!(woken, [pinned]);
    assert_eq!(
        zone.record(pinned).claim(),
        Claim::Queued { slot: OTHER, seq }
    );
    assert_eq!(effects.sgi_slots().collect::<Vec<_>>(), [OTHER]);
    assert!(!effects.queued_own && !effects.owes_host_boundary());
}

/// A floating thread whose affinity excludes the waker's CPU, with no slot
/// in the guest that may run it, is still woken in the ring (#1941): queued
/// on the live slot of its CPU, stopped at a host exit, whose driver runs it
/// when it comes back (#1961 review). A thread no driven slot may run, whose
/// affinity excludes the waker's CPU, goes to the host, never to the waker's
/// queue (#1961 second review, P0-1). An idle slot of its CPU takes it
/// directly.
#[test]
fn el1_honours_affinity_for_floating_threads() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    // CPU 1's slot is stopped at a host exit.
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    let (pinned, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
    assert_eq!(zone.placement(pinned, SLOT), None);
    let (woken, effects) = wake_effects(&zone, 0x4000, 1, SLOT);
    assert_eq!(woken, [pinned], "an EL1 wake is never refused");
    assert_eq!(
        zone.record(pinned).claim(),
        Claim::Queued { slot: OTHER, seq }
    );
    assert!(!effects.queued_own && !effects.owes_host_boundary());
    assert_eq!(
        zone.switch_in_full(SLOT, &OwedPasses::new()),
        None,
        "never run on the waker"
    );
    // No slot of CPU 2 exists: the host takes it, never the waker's queue.
    let (unrunnable, seq) = park_pinned(&zone, 5, 0x4200, 1 << 2);
    let (woken, effects) = wake_effects(&zone, 0x4200, 1, SLOT);
    assert_eq!(woken, [unrunnable]);
    assert_handed_to_host(&zone, unrunnable, seq, effects);
    // CPU 1's slot returns and idles: it takes the next pinned thread.
    assert_eq!(zone.switch_in(OTHER, &OwedPasses::new()).unwrap(), pinned);
    zone.clear_current(OTHER);
    zone.enter_guest(OTHER);
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    let (pinned, seq) = park_pinned(&zone, 4, 0x4100, 1 << 1);
    assert_eq!(zone.placement(pinned, SLOT), Some(OTHER));
    let (woken, effects) = wake_effects(&zone, 0x4100, 1, SLOT);
    assert_eq!(woken, [pinned]);
    assert_eq!(
        zone.record(pinned).claim(),
        Claim::Queued { slot: OTHER, seq }
    );
    assert!(!effects.misplaced);
}

/// `record` (park `seq`), woken by an EL1 wake with `effects`, went to the
/// host through the carrier's completion chain: on no run queue, the waker
/// owes the host its boundary, and the boundary hands it over exactly once.
fn assert_handed_to_host(zone: &ZoneTables, record: RecordId, seq: u32, effects: WakeEffects) {
    assert_eq!(
        zone.record(record).claim(),
        Claim::Transferring {
            seq,
            cancelled: false,
            host_requested: false
        },
        "handed to the host, never queued where it may not run"
    );
    assert!(effects.handed_to_host && effects.owes_host_boundary());
    assert!(!effects.queued_own && !effects.misplaced);
    assert_eq!(zone.record(record).entry_count(), 0);
    let mut handed = Vec::new();
    zone.take_completion_handbacks(&HostWait, &mut |r| handed.push(r.id));
    assert_eq!(handed, [record], "the host boundary hands it over once");
    assert_eq!(zone.record(record).claim(), Claim::Host { seq });
    assert_eq!(zone.record(record).handback(), Some(Handback::Woken));
}

/// #1961 second review, P0-1: a floating thread that last ran on the
/// waker's slot, whose affinity now excludes the waker's CPU, with no slot
/// an executor drives on a CPU it may run on, is handed to the host. It used
/// to be queued on the waker's slot, `misplaced`, where nothing relocates it:
/// x86 ran it on the forbidden CPU and ARM bounced it between `switch_in`
/// and `unswitch`.
#[test]
fn an_excluded_waiter_no_driven_slot_may_run_goes_to_the_host() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    // CPU 1's slot ran the waiter last, and its driver left it since.
    enter(&zone, OTHER, 1);
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    assert!(zone.leave_slot(
        OTHER,
        u64::from(OTHER.raw()) + 1,
        &mut |_| {},
        &mut |_| {},
        &OwedPasses::new()
    ));
    for last in [SLOT, OTHER] {
        let (pinned, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
        zone.record(pinned)
            .last_slot
            .store(last.plus_one(), Ordering::Relaxed);
        let (woken, effects) = wake_effects(&zone, 0x4000, 1, SLOT);
        assert_eq!(woken, [pinned], "an EL1 wake is never refused");
        assert_handed_to_host(&zone, pinned, seq, effects);
        assert_eq!(zone.slot(SLOT).queued(), 0, "never on the waker's queue");
        assert_eq!(
            zone.slot(OTHER).queued(),
            0,
            "never on a slot nobody drives"
        );
        assert_eq!(zone.counters.el1_misplaced.load(Ordering::Relaxed), 0);
        zone.free_record(pinned);
    }
}

/// A thread whose bound affinity this venue cannot read (a host-only
/// binding read in CPL0, here a guest-only one read on the host) is placed
/// nowhere by affinity, but no CPU refuses it either: the wake keeps it on
/// the waker's queue for the waker's executor, never on the completion
/// chain (which x86 never settles).
#[test]
fn an_unreadable_affinity_excludes_no_cpu() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let authority = crate::affinity::AffinityAuthority::new();
    authority.initialize(1 << 1);
    // SAFETY: the authority outlives the zone's use of the record; the host
    // venue never reads the guest alias.
    let source = unsafe {
        AffinitySource::from_aliases(
            0,
            core::ptr::from_ref(&authority).expose_provenance() as u64,
        )
    };
    assert!(source.is_bound() && source.load().is_none());
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x4000), &HostWait)
        .unwrap();
    let thread = zone
        .alloc_record(ThreadIdentity {
            affinity_source: source,
            ..identity(3)
        })
        .unwrap();
    let seq = zone.next_seq(thread);
    zone.enqueue(&guard, thread, seq, MM, 0x4000, u32::MAX, 0)
        .unwrap();
    zone.publish_park(thread, seq);
    drop(guard);
    let (woken, effects) = wake_effects(&zone, 0x4000, 1, SLOT);
    assert_eq!(woken, [thread]);
    assert_eq!(
        zone.record(thread).claim(),
        Claim::Queued { slot: SLOT, seq },
        "kept on the waker for its executor, not handed to the host"
    );
    assert!(effects.queued_own && !effects.handed_to_host);
}

/// #1961 second review, P0-2 (the #1892/#1902 kick): a floating thread
/// queued on the slot whose driver is away on the host gets every live slot
/// its affinity allows kicked, which may have become live on its CPU since
/// the choice: such a slot steals it sooner than the away driver returns.
#[test]
fn an_excluded_waiter_queued_on_an_away_slot_kicks_live_peers_of_its_cpu() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    assert!(zone.step_away(
        OTHER,
        u64::from(OTHER.raw()) + 1,
        &mut |_| {},
        &mut |_| {},
        &OwedPasses::new()
    ));
    // THIRD runs on CPU 1 too, an address space the waiter's is not.
    host_publish(&zone, THIRD, MM + 1, Some(1), 0);
    zone.enter_guest(THIRD);
    let (pinned, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
    zone.record(pinned)
        .last_slot
        .store(OTHER.plus_one(), Ordering::Relaxed);
    let (woken, effects) = wake_effects(&zone, 0x4000, 1, SLOT);
    assert_eq!(woken, [pinned]);
    assert_eq!(
        zone.record(pinned).claim(),
        Claim::Queued { slot: OTHER, seq },
        "queued for the away driver, which comes back to its slot"
    );
    assert_eq!(effects.sgi_slots().collect::<Vec<_>>(), [THIRD]);
    assert!(zone.take_resched(THIRD), "the live peer owes a reschedule");
    assert!(!zone.take_resched(SLOT));
    assert!(!effects.owes_host_boundary());
}

/// #1961 second review, P0-2: the slot a wake chose for a floating thread
/// whose affinity excludes the waker's CPU loses its driver between the
/// choice and the wake taking its lock (`leave_slot` stores `drive = 0`
/// under that lock). The wake re-checks the custody under the lock and
/// hands the thread to the host, never stranding it on the abandoned
/// slot. Both orders of the race give that verdict.
///
/// #3191: the waker reaches OTHER's lock only after it released the futex
/// bucket (a wake collects under the bucket and places after it), so the
/// test orders on the waker's slot-lock attempt, and the bucket is free
/// while the waker waits for the slot. Before #3191 the waker spun on the
/// slot lock with the bucket held, and this test ordered on that.
#[test]
fn a_slot_left_between_choice_and_lock_never_strands_the_waiter() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    let (pinned, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
    zone.record(pinned)
        .last_slot
        .store(OTHER.plus_one(), Ordering::Relaxed);
    let bucket = ZoneTables::bucket_of(MM, 0x4000);
    let held_passes = OwedPasses::new();
    let held = zone.slot_lock(OTHER, &HostWait, &held_passes).unwrap();
    let (attempted, probe) = std::sync::mpsc::sync_channel(1);
    let (woken, effects) = std::thread::scope(|scope| {
        let waker = scope.spawn(|| {
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| {
                *observer = Some(Box::new(move |slot| {
                    if slot == OTHER {
                        let _ = attempted.try_send(());
                    }
                }));
            });
            let result = wake_effects(&zone, 0x4000, 1, SLOT);
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| *observer = None);
            result
        });
        // The waker chose OTHER (live, last ran there) and now waits for
        // its lock, before OTHER's driver leaves.
        probe
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(
            zone.lock(bucket, &BoundedSpin(0)).is_some(),
            "the waker waits for a slot lock with the futex bucket held"
        );
        // `leave_slot`'s locked step, under the lock this test holds.
        assert_eq!(zone.slot(OTHER).driver(), Some(u64::from(OTHER.raw()) + 1));
        zone.slot(OTHER).drive.store(0, Ordering::Release);
        drop(held);
        waker.join().unwrap()
    });
    assert_eq!(woken, [pinned]);
    assert_handed_to_host(&zone, pinned, seq, effects);
    assert_eq!(zone.slot(OTHER).queued(), 0, "never on the left slot");
}

/// Readiness and interruption return to the native owner; host continuations
/// and native control settlement keep their existing publication routes.
#[test]
fn native_readiness_handback_preserves_the_execution_owner() {
    for native in [false, true] {
        for kind in [
            Handback::Resumed,
            Handback::Woken,
            Handback::Signal,
            Handback::Timeout,
            Handback::Control,
            Handback::GroupStop,
            Handback::Cancelled,
            Handback::Service,
        ] {
            let zone = zone();
            host_publish(&zone, SLOT, MM, Some(0), 1);
            let record = zone.alloc_record(identity(3)).unwrap();
            if native {
                assert!(zone.mark_native_owned(record));
            }
            let exact = zone.record_ref(record);
            zone.publish_park(record, zone.next_seq(record));
            if native && matches!(kind, Handback::Control | Handback::GroupStop) {
                // §2.1 rule 1 (L7b.3a): a native-owned record with no host
                // continuation refuses GroupStop/Control without publishing.
                assert_eq!(
                    zone.claim_for_host(
                        exact,
                        None,
                        kind,
                        &HostWait,
                        &|owned| {
                            let _ = owned.into_parts();
                        },
                        &OwedPasses::new()
                    ),
                    HostClaim::Deferred
                );
                assert!(!zone.record(record).host_wanted());
                assert_eq!(
                    zone.counters
                        .native_host_claim_refusals
                        .load(Ordering::Relaxed),
                    1
                );
                let _proof = zone.mint_host_zone_park(exact).unwrap();
            }
            assert_eq!(
                zone.claim_for_host(
                    exact,
                    None,
                    kind,
                    &HostWait,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new()
                ),
                HostClaim::Claimed
            );
            let native_ready = native
                && matches!(
                    kind,
                    Handback::Resumed | Handback::Woken | Handback::Signal | Handback::Timeout
                );
            assert_eq!(zone.record(record).needs_native_handback(), native_ready);
            let stale = RecordRef {
                incarnation: exact.incarnation + 1,
                ..exact
            };
            assert!(
                zone.place_native_handback(stale, &OwedPasses::new())
                    .is_none()
            );
            assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
            let placed = zone.place_native_handback(exact, &OwedPasses::new());
            assert_eq!(placed.is_some(), native_ready);
            if native_ready {
                assert_eq!(
                    match placed.unwrap() {
                        NativePlacement::Placed(p) => p.slot,
                        NativePlacement::Held => panic!("expected placement"),
                    },
                    SLOT
                );
                assert_eq!(zone.slot(SLOT).queued(), 1);
                assert!(
                    zone.place_native_handback(exact, &OwedPasses::new())
                        .is_none(),
                    "one queue entry"
                );
                assert_eq!(zone.slot(SLOT).queued(), 1);
            } else {
                assert_eq!(zone.slot(SLOT).queued(), 0);
                assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
            }
            assert_eq!(zone.record(record).handback(), Some(kind));
        }
    }
}

#[test]
fn host_places_a_native_owned_wake_on_a_stopped_live_slot() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let record = zone.alloc_record(identity(3)).unwrap();
    assert!(zone.mark_native_owned(record));
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x4400), &HostWait)
        .unwrap();
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, MM, 0x4400, u32::MAX, 0)
        .unwrap();
    zone.publish_park(record, seq);
    let mut woken = [const { WakeRecord::Empty }; 1];
    assert_eq!(zone.wake(&guard, MM, 0x4400, u32::MAX, 1, &mut woken), 1);
    drop(guard);
    assert_eq!(
        woken[0]
            .take_ready(&HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .map(|r| r.id),
        Some(record)
    );
    assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
    assert_eq!(
        zone.place_from_host(record, &OwedPasses::new())
            .unwrap()
            .slot,
        SLOT
    );
    assert_eq!(
        zone.record(record).claim(),
        Claim::Queued { slot: SLOT, seq }
    );
}

/// The slot's timer ends its home thread's timed park with the caller-supplied
/// result, once; a waker that wins the record first leaves the timer nothing to
/// claim.
#[test]
fn the_slot_timer_ends_a_timed_park_once() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let a = el1_park(&zone, SLOT, 1, 0x1000, 500);
    assert_eq!(zone.timer_deadline(SLOT), Some(500));
    assert_eq!(
        zone.expire_timer(
            SLOT,
            499,
            0xdead_beef,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default()
        ),
        Ok(false)
    );
    assert_eq!(
        zone.expire_timer(
            SLOT,
            500,
            0xdead_beef,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default()
        ),
        Ok(true)
    );
    assert_eq!(zone.record(a).claim(), Claim::Queued { slot: SLOT, seq: 1 });
    assert_eq!(zone.record(a).entry_count(), 0);
    assert_eq!(zone.timer_deadline(SLOT), None);
    assert_eq!(
        zone.expire_timer(
            SLOT,
            900,
            0xdead_beef,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default()
        ),
        Ok(false)
    );
    let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
    assert!(switched.home);
    assert_eq!(zone.commit_switch_in(SLOT, switched), Some(0xdead_beef));
    // Woken before the deadline: the timer finds the park over.
    let b = el1_park(&zone, SLOT, 1, 0x1000, 500);
    assert_eq!(b, a, "the loaded thread parks into its record again");
    assert!(!zone.enter_idle(SLOT, false, &OwedPasses::new()));
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x1000), &HostWait)
        .unwrap();
    let mut woken = [const { WakeRecord::Empty }; 4];
    assert_eq!(zone.wake(&guard, MM, 0x1000, u32::MAX, 1, &mut woken), 1);
    drop(guard);
    assert_eq!(
        woken[0]
            .take_ready(&HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .map(|r| r.id),
        Some(b)
    );
    assert!(matches!(zone.record(b).claim(), Claim::Host { .. }));
    assert_eq!(
        zone.expire_timer(
            SLOT,
            900,
            0xdead_beef,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default()
        ),
        Ok(false)
    );
    assert_eq!(zone.counters.el1_timeouts.load(Ordering::Relaxed), 1);
}

/// Arbitrary non-Linux caller results propagate through expire_timer without
/// assuming Linux errno values.
#[test]
fn arbitrary_non_linux_caller_result_propagates_on_timer_expiration() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let arbitrary_result: u64 = 0xCAFE_BABE_DEAD_BEEF;
    let a = el1_park(&zone, SLOT, 1, 0x2000, 1000);
    assert_eq!(zone.timer_deadline(SLOT), Some(1000));
    assert_eq!(
        zone.expire_timer(
            SLOT,
            1000,
            arbitrary_result,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default()
        ),
        Ok(true)
    );
    assert_eq!(zone.record(a).claim(), Claim::Queued { slot: SLOT, seq: 1 });
    let switched = zone
        .switch_in_full(SLOT, &OwedPasses::new())
        .expect("switched in");
    assert_eq!(
        zone.commit_switch_in(SLOT, switched),
        Some(arbitrary_result)
    );
}

/// Preemption: the running thread (the host-loaded one, so a fresh home
/// record) goes to the tail and resumes later with its registers untouched;
/// the executor hands a preempted thread back as `Resumed`, a woken one as
/// `Woken`.
#[test]
fn a_preempted_thread_resumes_without_a_result() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let b = park(&zone, 2, 0x1000);
    let (woken, effects) = wake_effects(&zone, 0x1000, 1, SLOT);
    assert_eq!(woken, [b]);
    assert!(effects.queued_own);
    // Tick: preempt the host-loaded thread, switch B in.
    let a = zone.current_or_new(SLOT, identity(1)).unwrap();
    let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
    assert_eq!(switched.record(), b);
    let _ = zone.commit_switch_in(SLOT, switched);
    assert!(
        zone.requeue_preempted(SLOT, a, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(zone.record(a).claim(), Claim::Queued { slot: SLOT, seq: 1 });
    assert_eq!(zone.slot(SLOT).current(), Some(b));
    // Next tick: B is preempted, A (home) comes back without a result.
    let prev = zone.current_or_new(SLOT, identity(2)).unwrap();
    assert_eq!(prev, b);
    let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
    assert_eq!(switched.record(), a);
    assert_eq!(switched.result(), None);
    assert!(switched.home);
    assert!(
        zone.requeue_preempted(SLOT, b, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(zone.counters.el1_preemptions.load(Ordering::Relaxed), 2);
    // An exit now hands B back as preempted.
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let (woken, _, _) = drain(&zone, SLOT);
    assert_eq!(woken, [b]);
    assert_eq!(zone.record(b).handback(), Some(Handback::Resumed));
}

/// #2354: a guest `sched_yield` is a turn boundary exactly while a runnable
/// thread waits on the caller's slot. Two live threads on one slot take
/// turns by yields alone, each yield requeueing its caller at the tail and
/// switching the head in (the x86 owner's order; ARM switches first).
#[test]
fn a_yield_hands_the_slot_to_a_queued_sibling_and_back() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let a = zone.current_or_new(SLOT, identity(1)).unwrap();
    assert_eq!(zone.yield_turn(SLOT), YieldTurn::Keep, "nothing waits");
    let b = park(&zone, 2, 0x1000);
    let _ = wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    for (yielder, next) in [(a, b), (b, a), (a, b)] {
        assert_eq!(zone.yield_turn(SLOT), YieldTurn::Rotate);
        assert!(
            zone.requeue_preempted(SLOT, yielder, &OwedPasses::new())
                .is_queued()
        );
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(next));
        assert_eq!(zone.slot(SLOT).current(), Some(next));
        assert_eq!(zone.runnable_head(SLOT), Some(yielder));
    }
    assert_eq!(zone.counters.el1_preemptions.load(Ordering::Relaxed), 3);
}

/// A tick moves a queued floating thread to an idle slot instead of making
/// it wait for the running one.
#[test]
fn a_tick_migrates_queued_threads_to_idle_slots() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    zone.slot(OTHER).set_sgi_target(0x42);
    let b = park(&zone, 2, 0x1000);
    let (woken, _) = wake_effects(&zone, 0x1000, 1, SLOT);
    assert_eq!(woken, [b]);
    assert_eq!(zone.slot(SLOT).queued(), 1);
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    assert!(zone.enter_idle(OTHER, true, &OwedPasses::new()));
    let mut effects = WakeEffects::default();
    assert_eq!(zone.migrate_queued(SLOT, &mut effects), 1);
    assert_eq!(zone.slot(SLOT).queued(), 0);
    assert_eq!(
        zone.record(b).claim(),
        Claim::Queued {
            slot: OTHER,
            seq: 1
        }
    );
    assert_eq!(effects.sgi_slots().collect::<Vec<_>>(), [OTHER]);
}

/// The executor's exit transition and cross-slot queueing are serialized by
/// the slot lock: under contention, every thread another vCPU queued on a
/// slot is either drained by that slot's executor or was never queued there
/// (the waker fell back to its own queue). None is stranded.
#[test]
fn cross_slot_wakes_never_strand_a_thread_on_a_stopped_slot() {
    const ROUNDS: usize = 2_000;
    let zone: Arc<Box<ZoneTables>> = Arc::new(zone());
    for round in 0..ROUNDS {
        enter(&zone, SLOT, 0);
        enter(&zone, OTHER, 1);
        assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
        let uaddr = 0x1000 + (round as u64 % 5) * 4;
        let records: Vec<_> = (0..4).map(|t| park(&zone, t + 1, uaddr)).collect();
        let go = Arc::new(AtomicBool::new(false));
        let el1 = {
            let zone = Arc::clone(&zone);
            let go = Arc::clone(&go);
            std::thread::spawn(move || {
                while !go.load(Ordering::Acquire) {}
                let mut total = 0;
                for _ in 0..4 {
                    let (woken, _) = wake_effects(&zone, uaddr, 1, SLOT);
                    total += woken.len();
                }
                total
            })
        };
        let host = {
            let zone = Arc::clone(&zone);
            let go = Arc::clone(&go);
            std::thread::spawn(move || {
                while !go.load(Ordering::Acquire) {}
                zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
                drain(&zone, OTHER).2.woken
            })
        };
        go.store(true, Ordering::Release);
        let woken = el1.join().unwrap();
        let drained = host.join().unwrap();
        let mut own = 0;
        for record in &records {
            match zone.record(*record).claim() {
                Claim::Queued { slot, .. } => {
                    assert_eq!(slot, SLOT, "round {round}: stranded on a stopped slot");
                    own += 1;
                }
                Claim::Host { .. } | Claim::Parked { .. } => {}
                other => panic!("round {round}: {other:?}"),
            }
        }
        assert_eq!(zone.slot(OTHER).queued(), 0, "round {round}");
        assert_eq!(own + drained, woken, "round {round}");
        zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
        let _ = drain(&zone, SLOT);
        for record in &records {
            zone.unlink_all(*record, &HostWait, &|owned| {
                let _ = owned.into_parts();
            });
            zone.free_record(*record);
        }
    }
}

// ---------------------------------------------------------------------------
// EL1 plan 1d: host-runnable threads in the guest's run queues, stealing and
// host placement.

const THIRD: SlotId = SlotId::new(9);

/// A thread the host made runnable (its record host-owned, handback
/// `Service`), as the host venue creates one for a completed host wait.
fn service_record(zone: &ZoneTables, tid: u64) -> RecordId {
    let record = zone.alloc_record(identity(tid)).unwrap();
    let seq = zone.next_seq(record);
    zone.publish_park(record, seq);
    assert_eq!(
        zone.claim_for_host(
            zone.record_ref(record),
            None,
            Handback::Service,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    assert!(zone.record(record).needs_host());
    record
}

/// The run queue is a FIFO of any length, and a record can leave from the
/// middle (a thief) without breaking the order of the rest.
#[test]
fn run_queue_is_unbounded_fifo_and_survives_removal_from_the_middle() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let parked: Vec<_> = (0..40).map(|tid| park(&zone, 300 + tid, 0x6000)).collect();
    assert_eq!(wake(&zone, 0x6000, 40, Waker::El1 { slot: SLOT }).len(), 40);
    assert_eq!(zone.slot(SLOT).queued(), 40);
    // An idle thief of the same address space takes the head (the oldest).
    enter(&zone, OTHER, 1);
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    let stolen = zone.steal(OTHER, &OwedPasses::new()).unwrap();
    assert_eq!(stolen.record(), parked[0]);
    let _ = zone.commit_switch_in(OTHER, stolen);
    assert_eq!(zone.slot(SLOT).queued(), 39);
    for record in &parked[1..] {
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(*record));
    }
    assert_eq!(zone.slot(SLOT).queued(), 0);
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), None);
}

/// A thread that needs its executor is never switched in at EL0: the slot
/// sees it at its head and leaves for the host instead.
#[test]
fn a_service_record_is_never_switched_in() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let service = service_record(&zone, 1);
    let placed = zone.place_from_host(service, &OwedPasses::new()).unwrap();
    assert_eq!(placed.slot, SLOT);
    assert!(zone.head_needs_host(SLOT));
    assert_eq!(zone.switch_in_full(SLOT, &OwedPasses::new()), None);
    assert_eq!(zone.slot(SLOT).queued(), 1);
    // Its executor takes it at the exit, still a service record.
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let (woken, _, _) = drain(&zone, SLOT);
    assert_eq!(woken, [service]);
    assert_eq!(zone.record(service).handback(), Some(Handback::Service));
}

/// An idle executor may install a native record's MM. That installation is
/// not host execution custody for another record sharing the same MM.
/// Otherwise the next host-owned thread can fault/forward with no executor
/// to settle it, and the driver's error path parks with that record OnCpu.
#[test]
fn idle_native_mm_does_not_license_a_host_owned_successor() {
    for native_successor in [false, true] {
        let zone = zone();
        host_publish(&zone, SLOT, 0, Some(0), 0);
        zone.enter_guest(SLOT);
        let space = zone.spaces.publish_closed(MM, 0x1000, 0x1000).unwrap();
        zone.spaces.open(space);
        let first = zone.alloc_record(identity(1)).unwrap();
        assert!(zone.mark_native_owned(first));
        assert!(
            zone.requeue_preempted(SLOT, first, &OwedPasses::new())
                .is_queued()
        );
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(first));
        assert!(zone.install_space(SLOT, MM).is_some());
        assert_eq!(
            zone.release_current(SLOT, first, &HostWait, &OwedPasses::new()),
            CurrentRelease::Released
        );

        let next = zone.alloc_record(identity(2)).unwrap();
        if native_successor {
            assert!(zone.mark_native_owned(next));
        }
        assert!(
            zone.requeue_preempted(SLOT, next, &OwedPasses::new())
                .is_queued()
        );
        assert!(!zone.executor_has_task(SLOT));
        assert_eq!(zone.installed_space(SLOT), MM);
        if native_successor {
            assert!(!zone.head_needs_host(SLOT));
            assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(next));
        } else {
            assert!(
                zone.head_needs_host(SLOT),
                "same MM cannot supply host custody"
            );
            assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), None);
            assert_eq!(zone.slot(SLOT).current(), None);
            zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
            assert_eq!(
                zone.take_service_head(SLOT, &OwedPasses::new()).unwrap().id,
                next
            );
            assert!(zone.leave_slot(
                SLOT,
                u64::from(SLOT.raw()) + 1,
                &mut |_| {},
                &mut |_| {},
                &OwedPasses::new()
            ));
        }
    }
}

#[test]
fn idle_native_mm_steals_host_work_without_switching_it_in() {
    let zone = zone();
    enter(&zone, OTHER, 1);
    host_publish(&zone, SLOT, 0, Some(0), 0);
    zone.enter_guest(SLOT);
    let space = zone.spaces.publish_closed(MM, 0x1000, 0x1000).unwrap();
    zone.spaces.open(space);
    assert!(zone.install_space(SLOT, MM).is_some());
    let record = zone.alloc_record(identity(2)).unwrap();
    // SAFETY: this record is freshly allocated and unpublished.
    unsafe { zone.record(record).ctx_mut().x[0] = 0xabcdef };
    assert!(
        zone.requeue_preempted(OTHER, record, &OwedPasses::new())
            .is_queued()
    );
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());

    assert_eq!(zone.steal(SLOT, &OwedPasses::new()), None);
    assert_eq!(zone.slot(SLOT).current(), None);
    assert!(zone.head_needs_host(SLOT));
    assert_eq!(zone.runnable_head(OTHER), None);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    assert_eq!(
        zone.take_service_head(SLOT, &OwedPasses::new()).unwrap().id,
        record
    );
    // SAFETY: taking the service head gave this executor exclusive custody.
    assert_eq!(unsafe { zone.record(record).ctx_mut().x[0] }, 0xabcdef);
    assert!(zone.leave_slot(
        SLOT,
        u64::from(SLOT.raw()) + 1,
        &mut |_| {},
        &mut |_| {},
        &OwedPasses::new()
    ));
}

/// Host placement: a service thread goes to an idle slot of any address
/// space; a thread ready at EL0 only to a slot running its address space,
/// else nowhere (the host serves it). A running or WFI target owes a
/// reschedule SGI, which its run loop takes once.
#[test]
fn host_placement_respects_address_spaces_and_owes_resched_sgis() {
    let zone = zone();
    // SLOT runs MM; OTHER idles with no address space (an executor waiting
    // in the guest); THIRD runs another process.
    enter(&zone, SLOT, 0);
    assert!(zone.reset_slot(OTHER));
    host_publish(&zone, OTHER, 0, Some(1), 0);
    zone.enter_guest(OTHER);
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    assert!(zone.enter_idle(OTHER, true, &OwedPasses::new()));
    assert!(zone.reset_slot(THIRD));
    host_publish(&zone, THIRD, MM + 1, Some(2), 0);
    zone.enter_guest(THIRD);

    let service = service_record(&zone, 1);
    let placed = zone.place_from_host(service, &OwedPasses::new()).unwrap();
    assert_eq!(placed.slot, OTHER, "the idle slot takes a service thread");
    assert!(placed.resched, "a WFI slot needs its SGI");
    assert!(zone.take_resched(OTHER));
    assert!(!zone.take_resched(OTHER), "taken once");

    // A woken thread of MM: OTHER (no address space) cannot run it at EL0;
    // SLOT (running MM) can.
    let ready = park(&zone, 2, 0x7000);
    assert_eq!(wake(&zone, 0x7000, 1, Waker::Host), [ready]);
    let placed = zone.place_from_host(ready, &OwedPasses::new()).unwrap();
    assert_eq!(placed.slot, SLOT);
    assert!(
        placed.resched,
        "a running slot needs its SGI to start a slice"
    );
    assert_eq!(
        zone.record(ready).claim(),
        Claim::Queued { slot: SLOT, seq: 1 }
    );

    // With SLOT stopped at an exit, nothing runs MM: the host keeps it.
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let stranded = park(&zone, 3, 0x7004);
    assert_eq!(wake(&zone, 0x7004, 1, Waker::Host), [stranded]);
    assert_eq!(zone.place_from_host(stranded, &OwedPasses::new()), None);
    assert_eq!(zone.record(stranded).claim(), Claim::Host { seq: 1 });

    // A service thread with every slot stopped still goes to a slot: its
    // executor serves it before it runs the vCPU again.
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    zone.leave_guest(THIRD, &HostWait, &OwedPasses::new());
    let late = service_record(&zone, 4);
    let placed = zone.place_from_host(late, &OwedPasses::new()).unwrap();
    assert!(!placed.resched, "a stopped slot needs no SGI");
    assert_eq!(
        zone.counters
            .host_service_placements
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        zone.counters.host_ready_placements.load(Ordering::Relaxed),
        1
    );
}

/// #2306/#2360: the one slice policy every ISA's timer programs. Nothing
/// queued: no slice. A thread queued from another vCPU (no stamp yet)
/// starts the wait now; a stamped wait keeps its start, so a slice already
/// over reads as past, for the caller to take at once.
#[test]
fn a_slice_ends_only_while_a_thread_waits_behind_the_running_one() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    assert_eq!(zone.slice_end(SLOT, 1_000, 50), None);
    let running = zone.alloc_record(identity(40)).unwrap();
    let waiting = zone.alloc_record(identity(41)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, running, &OwedPasses::new())
            .is_queued()
    );
    assert!(
        zone.requeue_preempted(SLOT, waiting, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in_full(SLOT, &OwedPasses::new())
            .map(|s| s.record),
        Some(running)
    );
    assert_eq!(zone.slot(SLOT).queued_since(), 0);
    assert_eq!(zone.slice_end(SLOT, 1_000, 50), Some(1_050));
    assert_eq!(zone.slot(SLOT).queued_since(), 1_000);
    assert_eq!(
        zone.slice_end(SLOT, 2_000, 50),
        Some(1_050),
        "a stamped wait keeps its start"
    );
    assert_eq!(
        zone.switch_in_full(SLOT, &OwedPasses::new())
            .map(|s| s.record),
        Some(waiting)
    );
    assert_eq!(zone.slice_end(SLOT, 2_000, 50), None);
}

/// #2306: a peer migrates its run queue while this slot is between its
/// wake and its next scan, so the migration finds no idle slot and the
/// queued thread stays behind the peer's running one. The idle scan every
/// ISA runs before it sleeps takes it; a scan of its own queue alone, the
/// x86 scheduler's before #2306, finds nothing and would sleep past it.
#[test]
fn an_idle_scan_takes_a_thread_its_peers_migration_left_queued() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let running = zone.alloc_record(identity(40)).unwrap();
    let stranded = zone.alloc_record(identity(41)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, running, &OwedPasses::new())
            .is_queued()
    );
    assert!(
        zone.requeue_preempted(SLOT, stranded, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in_full(SLOT, &OwedPasses::new())
            .map(|s| s.record),
        Some(running)
    );
    // OTHER is in the guest but not idle (woken, not yet scanning).
    let mut effects = WakeEffects::default();
    assert_eq!(zone.migrate_queued(SLOT, &mut effects), 0);
    assert_eq!(effects, WakeEffects::default());
    assert_eq!(
        zone.switch_in_full(OTHER, &OwedPasses::new()),
        None,
        "its own queue is empty"
    );
    let taken = zone.take_idle_work(OTHER, &OwedPasses::new()).unwrap();
    assert_eq!(taken.record(), stranded);
    let _ = zone.commit_switch_in(OTHER, taken);
    assert_eq!(
        zone.record(stranded).claim(),
        Claim::OnCpu {
            slot: OTHER,
            seq: 1
        }
    );
    assert_eq!(zone.slot(SLOT).queued(), 0);
    assert_eq!(zone.counters.el1_steals.load(Ordering::Relaxed), 1);
}

/// #2306, the other order: the slot published itself idle before a peer's
/// migration read the idle map, so the migration placed the thread on the
/// slot's own queue, whose sleep is then refused until its scan takes it.
#[test]
fn a_migration_after_an_idle_scan_published_places_the_thread_there() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let running = zone.alloc_record(identity(40)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, running, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in_full(SLOT, &OwedPasses::new())
            .map(|s| s.record),
        Some(running)
    );
    assert_eq!(
        zone.take_idle_work(OTHER, &OwedPasses::new()),
        None,
        "nothing to take yet"
    );
    let late = zone.alloc_record(identity(42)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, late, &OwedPasses::new())
            .is_queued()
    );
    let mut effects = WakeEffects::default();
    assert_eq!(zone.migrate_queued(SLOT, &mut effects), 1);
    assert!(
        !zone.enter_idle(OTHER, true, &OwedPasses::new()),
        "a queued thread refuses sleep"
    );
    assert_eq!(
        zone.take_idle_work(OTHER, &OwedPasses::new())
            .map(|s| s.record),
        Some(late)
    );
    assert_eq!(zone.counters.el1_steals.load(Ordering::Relaxed), 0);
}

/// #3083: the idle slot's scan ran while a peer's migration had the
/// thread off every run queue, and the slot now holds its own lock to
/// decide its sleep. The migration finds the slot idle, cannot take its
/// lock, and puts the thread back on its own queue: the put-back owes the
/// idle slot a kick, or the slot sleeps past the thread (main owed none).
#[test]
fn a_migration_put_back_kicks_an_idle_slot_it_could_not_place_on() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let running = zone.alloc_record(identity(40)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, running, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.switch_in_full(SLOT, &OwedPasses::new())
            .map(|s| s.record),
        Some(running)
    );
    let stranded = zone.alloc_record(identity(41)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, stranded, &OwedPasses::new())
            .is_queued()
    );
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    let held_passes = OwedPasses::new();
    let held = zone.slot_lock(OTHER, &SpinForever, &held_passes).unwrap();
    let mut effects = WakeEffects::default();
    assert_eq!(zone.migrate_queued(SLOT, &mut effects), 0);
    drop(held);
    assert_eq!(
        zone.record(stranded).claim(),
        Claim::Queued { slot: SLOT, seq: 1 },
        "put back on its own queue"
    );
    assert_eq!(
        effects.sgi_slots().collect::<Vec<_>>(),
        [OTHER],
        "the idle slot is owed a kick"
    );
}

/// #3653: an EL1 wake whose placement found an idle slot that may run the
/// thread, but could not take that slot's lock (its scan holds it to decide
/// its sleep), queues the thread on the waker's own run queue. That queueing
/// is the other half of the idle scan's pair: it owes the idle slot a kick,
/// or the slot sleeps in WFI past a thread stranded behind a waker that does
/// not reschedule soon (a held settlement doorbell, a long crossing). Main
/// owed none: the KVM witness found the woken thread queued on the holder's
/// slot and the idle slot in WFI for the hold's whole bound.
#[test]
fn an_el1_wake_queued_on_the_waker_kicks_an_idle_slot_it_could_not_place_on() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let woken = park(&zone, 41, 0x8000);
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    let held_passes = OwedPasses::new();
    let held = zone.slot_lock(OTHER, &SpinForever, &held_passes).unwrap();
    let (records, effects) = wake_effects(&zone, 0x8000, 1, SLOT);
    drop(held);
    assert_eq!(records, [woken]);
    assert_eq!(
        zone.record(woken).claim(),
        Claim::Queued { slot: SLOT, seq: 1 },
        "the idle slot's lock was busy: queued on the waker's own run queue"
    );
    assert!(effects.queued_own);
    assert_eq!(
        effects.sgi_slots().collect::<Vec<_>>(),
        [OTHER],
        "the idle slot is owed a kick"
    );
    // The kicked scan steals it.
    let taken = zone.take_idle_work(OTHER, &OwedPasses::new()).unwrap();
    assert_eq!(taken.record(), woken);
    let _ = zone.commit_switch_in(OTHER, taken);
    assert_eq!(zone.counters.el1_steals.load(Ordering::Relaxed), 1);
}

/// Stealing never takes a home record or a record needing the thief's host
/// executor. Such a move would wake an idle vCPU only to exit immediately.
#[test]
fn stealing_takes_only_what_the_thief_may_run() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    // A home record of OTHER, woken by SLOT: queued on OTHER.
    let home = el1_park(&zone, OTHER, 9, 0x8000, 0);
    let (woken, _) = wake_effects(&zone, 0x8000, 1, SLOT);
    assert_eq!(woken, [home]);
    assert!(zone.reset_slot(THIRD));
    host_publish(&zone, THIRD, MM, Some(2), 0);
    zone.enter_guest(THIRD);
    assert!(!zone.enter_idle(THIRD, false, &OwedPasses::new()));
    assert_eq!(
        zone.steal(THIRD, &OwedPasses::new()),
        None,
        "a home record is not stolen"
    );
    // A service thread on OTHER moves to the idle thief's queue.
    let service = service_record(&zone, 5);
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    let placed = zone.place_from_host(service, &OwedPasses::new()).unwrap();
    assert_eq!(placed.slot, THIRD, "the idle slot is chosen first");
    assert!(zone.head_needs_host(THIRD));
    // An idle slot of another address space leaves both records on THIRD:
    // it cannot install MM and would have to exit for its executor.
    let foreign = SlotId::new(11);
    assert!(zone.reset_slot(foreign));
    host_publish(&zone, foreign, MM + 7, Some(3), 0);
    zone.enter_guest(foreign);
    assert!(!zone.enter_idle(foreign, false, &OwedPasses::new()));
    let ready = park(&zone, 6, 0x8004);
    let (woken, _) = wake_effects(&zone, 0x8004, 1, SLOT);
    assert_eq!(woken, [ready]);
    assert!(matches!(zone.record(ready).claim(), Claim::Queued { .. }));
    assert_eq!(zone.steal(foreign, &OwedPasses::new()), None);
    assert!(!zone.head_needs_host(foreign));
    assert_eq!(zone.steal(foreign, &OwedPasses::new()), None);
    assert_eq!(
        zone.record(ready).claim(),
        Claim::Queued {
            slot: THIRD,
            seq: 1
        },
        "the EL0 thread remains on the vCPU that can run it"
    );
    assert_eq!(zone.counters.el1_steals.load(Ordering::Relaxed), 0);
    assert_eq!(zone.runnable_head(THIRD), Some(service));
    // THIRD's executor retains its service record.
    zone.leave_guest(THIRD, &HostWait, &OwedPasses::new());
    assert_eq!(
        zone.take_service_head(THIRD, &OwedPasses::new())
            .map(|r| r.id),
        Some(service)
    );
    assert_eq!(zone.counters.foreign_adoptions.load(Ordering::Relaxed), 0);
}

/// Two live process queues must activate reserved born capacity on cold
/// executors instead of serializing compute siblings on their parent's CPU.
#[test]
fn idle_executors_adopt_born_records_from_two_live_process_queues() {
    let zone = zone();
    for (victim, mm, thief, cpu, tid) in [
        (SLOT, MM, SlotId::new(10), 0, 40),
        (OTHER, MM + 1, SlotId::new(11), 1, 50),
    ] {
        host_publish(&zone, victim, mm, Some(cpu), 0);
        zone.enter_guest(victim);
        let born = zone
            .alloc_record(ThreadIdentity {
                mm,
                generation: 0,
                lifecycle_page: 0x1000 + mm * 4096,
                control_slot: 0x2000 + mm * 4096,
                ..identity(tid)
            })
            .unwrap();
        assert!(
            zone.requeue_preempted(victim, born, &OwedPasses::new())
                .is_queued()
        );
        host_publish(&zone, thief, 0, Some(cpu + 2), 0);
        zone.enter_guest(thief);
        assert!(!zone.enter_idle(thief, false, &OwedPasses::new()));
        assert_eq!(
            zone.steal(thief, &OwedPasses::new()),
            None,
            "cold adoption belongs to the executor"
        );
        assert_eq!(
            zone.runnable_head(thief),
            Some(born),
            "pre-reserved birth must reach idle execution capacity"
        );
        assert_eq!(
            zone.take_service_head(thief, &OwedPasses::new())
                .unwrap()
                .id,
            born
        );
        assert_eq!(zone.record(born).identity().mm, mm);
        assert_eq!(zone.record(born).identity().generation, 0);
        assert_eq!(zone.runnable_head(victim), None);
    }
}

#[test]
fn queued_births_wake_cold_executors_for_both_live_processes() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 0);
    host_publish(&zone, OTHER, MM + 1, Some(1), 0);
    zone.enter_guest(SLOT);
    zone.enter_guest(OTHER);
    for (victim, mm, thief, cpu, tid) in [
        (SLOT, MM, SlotId::new(10), 2, 40),
        (OTHER, MM + 1, SlotId::new(11), 3, 50),
    ] {
        let born = zone
            .alloc_record(ThreadIdentity {
                mm,
                generation: 0,
                lifecycle_page: 0x1000 + mm * 4096,
                control_slot: 0x2000 + mm * 4096,
                ..identity(tid)
            })
            .unwrap();
        assert!(
            zone.requeue_preempted(victim, born, &OwedPasses::new())
                .is_queued()
        );
        host_publish(&zone, thief, 0, Some(cpu), 0);
        zone.enter_guest(thief);
        zone.enter_idle(thief, true, &OwedPasses::new());
        let mut effects = WakeEffects::default();
        assert_eq!(
            zone.migrate_queued(victim, &mut effects),
            1,
            "a born thread must wake pre-reserved cold execution capacity"
        );
        assert!(effects.sgi_slots().any(|slot| slot == thief));
        assert_eq!(
            zone.take_service_head(thief, &OwedPasses::new())
                .unwrap()
                .id,
            born
        );
        assert_eq!(zone.record(born).identity().mm, mm);
        assert_eq!(zone.runnable_head(victim), None);
        zone.leave_guest(thief, &HostWait, &OwedPasses::new());
    }
}

/// A service thread the host placed on a stopped slot (its vCPU out of the
/// guest, its executor on the host) must not wait there for an executor that
/// may not come back to that vCPU: an idle vCPU takes it onto its own queue
/// and leaves for its executor. Every vCPU was busy on the host when the
/// thread became runnable, so it went to a live stopped slot; the vCPUs
/// that then came back idle are the only ones that can reach it.
#[test]
fn an_idle_vcpu_rescues_service_work_from_a_stopped_slot() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let service = service_record(&zone, 5);
    let placed = zone.place_from_host(service, &OwedPasses::new()).unwrap();
    assert_eq!(placed.slot, SLOT, "the only live slot is stopped");
    assert!(!placed.resched);
    enter(&zone, OTHER, 1);
    assert!(!zone.enter_idle(OTHER, false, &OwedPasses::new()));
    assert_eq!(
        zone.steal(OTHER, &OwedPasses::new()),
        None,
        "EL1 never runs a service thread"
    );
    assert_eq!(zone.runnable_head(SLOT), None);
    assert_eq!(zone.runnable_head(OTHER), Some(service));
    assert!(zone.head_needs_host(OTHER));
    assert_eq!(zone.counters.el1_steals.load(Ordering::Relaxed), 1);
}

/// The executor sweeps records of retired threads off its run queue at an
/// exit, and takes a service thread from the head.
#[test]
fn an_executor_sweeps_cancelled_records_and_takes_its_service_head() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let a = park(&zone, 1, 0x1000);
    let _ = wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    zone.record(a)
        .request_cancel(zone.record_ref(a).incarnation);
    let service = zone.alloc_host_runnable(identity(2)).unwrap();
    assert_eq!(
        zone.place_from_host(service, &OwedPasses::new())
            .map(|p| p.slot),
        Some(SLOT)
    );
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    assert_eq!(
        zone.head_demand(SLOT),
        HeadDemand::Load(zone.record_ref(service)),
        "the cancelled record ahead of it holds nothing back"
    );
    assert_eq!(
        zone.take_service_head(SLOT, &OwedPasses::new())
            .map(|r| r.id),
        Some(service),
        "the executor takes the thread EL1 left for"
    );
    assert_eq!(zone.record(service).claim(), Claim::Host { seq: 1 });
    assert_eq!(
        zone.head_demand(SLOT),
        HeadDemand::Drain(zone.record_ref(a)),
        "only the sweep is left"
    );
    assert_eq!(
        zone.take_service_head(SLOT, &OwedPasses::new()),
        None,
        "a cancelled record is swept, never loaded"
    );
    assert_eq!(zone.sweep_cancelled(SLOT, &OwedPasses::new()), 1);
    assert_eq!(zone.record(a).claim(), Claim::Free);
    assert_eq!(zone.head_demand(SLOT), HeadDemand::Ring);
    assert_eq!(zone.slot(SLOT).queued(), 0);
}

/// A stop interrupts the thread, but cannot replace the custody of its
/// scheduler row. The host must still recognize and claim that exact row.
#[test]
fn group_stop_preserves_queued_service_custody() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let service = zone.alloc_host_runnable(identity(2)).unwrap();
    let record = zone.record_ref(service);
    assert_eq!(
        zone.place_from_host(service, &OwedPasses::new())
            .map(|p| p.slot),
        Some(SLOT)
    );
    assert_eq!(
        zone.claim_for_host(
            record,
            None,
            Handback::GroupStop,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    let rec = zone.live(record).unwrap();
    assert_eq!(rec.handback(), Some(Handback::Service));
    assert_eq!(
        rec.host_wanted.kind(record.incarnation),
        Some(Handback::GroupStop)
    );
    assert!(matches!(rec.claim(), Claim::Host { .. }));
    assert_eq!(zone.runnable_head(SLOT), None);
    zone.free_record(service);
    assert!(zone.live(record).is_none());
}

// ---------------------------------------------------------------------------
// EL1 plan 1d: the host places ready threads in the guest, never through a
// host-owned state a claimant could take for runnable.

fn host_wake(
    zone: &ZoneTables,
    uaddr: u64,
    count: u32,
    place: bool,
) -> (u32, Vec<RecordId>, Vec<HostPlacement>) {
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
        .unwrap();
    let mut handed = Vec::new();
    let mut placed = Vec::new();
    let n = zone.wake_host(
        guard,
        MM,
        uaddr,
        u32::MAX,
        count,
        place,
        &mut |record| handed.push(record),
        &mut |placement| placed.push(placement),
        &OwedPasses::new(),
    );
    let handed = handed
        .into_iter()
        .filter_map(|transfer| {
            transfer
                .finish(&HostWait, &|owned| {
                    let _ = owned.into_parts();
                })
                .map(|r| r.id)
        })
        .collect();
    (n, handed, placed)
}

#[test]
fn a_host_wake_queues_the_waiter_in_the_guest_directly() {
    let zone = zone();
    enter(&zone, OTHER, 1);
    let a = park(&zone, 1, 0x1000);
    let (n, handed, placed) = host_wake(&zone, 0x1000, 1, true);
    assert_eq!(n, 1);
    assert!(handed.is_empty(), "placed, not handed back");
    assert_eq!(placed.len(), 1);
    assert_eq!(placed[0].slot, OTHER);
    assert!(matches!(zone.record(a).claim(), Claim::Queued { slot, .. } if slot == OTHER));
    assert_eq!(zone.record(a).handback(), Some(Handback::Woken));
    assert_eq!(zone.record(a).entry_count(), 0);
    assert_eq!(zone.counters.host_wakes.load(Ordering::Relaxed), 0);

    // No slot in the guest runs its address space: host owned, handed back.
    let b = park(&zone, 2, 0x2000);
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    let (n, handed, placed) = host_wake(&zone, 0x2000, 1, true);
    assert_eq!((n, handed.as_slice(), placed.len()), (1, [b].as_slice(), 0));
    assert!(matches!(zone.record(b).claim(), Claim::Host { .. }));

    // The hatch (`place` false) never queues in the guest.
    zone.enter_guest(OTHER);
    let c = park(&zone, 3, 0x3000);
    let (_, handed, placed) = host_wake(&zone, 0x3000, 1, false);
    assert_eq!((handed.as_slice(), placed.len()), ([c].as_slice(), 0));
}

#[test]
fn relocation_moves_queued_threads_between_run_queues_without_host_ownership() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let a = park(&zone, 1, 0x1000);
    let b = park(&zone, 2, 0x1000);
    let _ = wake(&zone, 0x1000, 2, Waker::El1 { slot: SLOT });
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let mut handed = Vec::new();
    let mut placed = Vec::new();
    let moved = zone.relocate(
        SLOT,
        None,
        &mut |record, discard| handed.push((record.id, discard)),
        &mut |placement| placed.push(placement),
        &OwedPasses::new(),
    );
    assert_eq!(moved, 2);
    assert!(handed.is_empty());
    assert_eq!(placed.len(), 2);
    for record in [a, b] {
        assert!(matches!(zone.record(record).claim(), Claim::Queued { slot, .. } if slot == OTHER));
    }
    assert_eq!(zone.runnable_head(SLOT), None);
    assert_eq!(zone.runnable_head(OTHER), Some(a));

    // Nowhere to go: host owned and handed back, a retired thread discarded.
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    zone.record(b)
        .request_cancel(zone.record_ref(b).incarnation);
    let moved = zone.relocate(
        OTHER,
        None,
        &mut |record, discard| handed.push((record.id, discard)),
        &mut |placement| placed.push(placement),
        &OwedPasses::new(),
    );
    assert_eq!(moved, 2);
    assert_eq!(handed, [(a, false), (b, true)]);
    assert!(matches!(zone.record(a).claim(), Claim::Host { .. }));
    assert_eq!(zone.record(a).handback(), Some(Handback::Woken));
    assert_eq!(zone.record(b).handback(), Some(Handback::Cancelled));
}

/// A thread the host loads on a slot starts a fresh slice: the slot's slice
/// start from what it ran before would preempt it at the first tick (EL1
/// restarts the slice at its next look when the start is 0).
#[test]
fn a_host_load_starts_a_fresh_slice() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    zone.slot(SLOT).restart_slice(1_000);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    assert!(zone.reset_slot(SLOT));
    assert_eq!(zone.slot(SLOT).queued_since(), 0);
}

/// Contract kernel.el1.slot-liveness: a stopped slot with a switched record
/// still needs its driver. Abandonment must fail until the record is handed
/// back or parked; otherwise rebinding can erase the slot side of `OnCpu`.
#[test]
fn a_driver_cannot_leave_while_a_switched_record_is_current() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    zone.drive(SLOT, 7, &OwedPasses::new());
    let record = park(&zone, 1, 0x1000);
    wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let mut taken = Vec::new();
    let mut placed = Vec::new();

    assert!(!zone.leave_slot(
        SLOT,
        7,
        &mut |r| taken.push(r.id),
        &mut |p| placed.push(p),
        &OwedPasses::new()
    ));
    assert_eq!(zone.slot(SLOT).driver(), Some(7));
    assert_eq!(zone.slot(SLOT).current(), Some(record));
    assert!(matches!(
        zone.record(record).claim(),
        Claim::OnCpu { slot: SLOT, .. }
    ));
    assert!(taken.is_empty());
    assert!(placed.is_empty());
}

/// A slot follows its mailbox lease, which a task carries between executors:
/// the executor that stopped driving a slot vacates it (its queue leaves,
/// no placement chooses it), unless another executor drives it now.
#[test]
fn only_the_executor_still_driving_a_slot_vacates_it() {
    let zone = zone();
    enter(&zone, OTHER, 1);
    enter(&zone, SLOT, 0);
    zone.drive(SLOT, 7, &OwedPasses::new());
    let service = service_record(&zone, 5);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    zone.enter_guest(OTHER);
    // Queue a service thread on SLOT directly (its executor was about to take
    // it when its lease moved away).
    assert!(zone.requeue_on(SLOT, service, &OwedPasses::new()).is_some());
    let mut taken = Vec::new();
    let mut placed = Vec::new();
    // Another executor drives the slot now: nothing happens.
    zone.drive(SLOT, 9, &OwedPasses::new());
    assert!(!zone.leave_slot(
        SLOT,
        7,
        &mut |r| taken.push(r.id),
        &mut |p| placed.push(p),
        &OwedPasses::new()
    ));
    assert_eq!(zone.runnable_head(SLOT), Some(service));
    // The executor still driving it leaves: the queue goes, the slot is
    // no longer live for placements.
    assert!(zone.leave_slot(
        SLOT,
        9,
        &mut |r| taken.push(r.id),
        &mut |p| placed.push(p),
        &OwedPasses::new()
    ));
    assert_eq!(taken, [service]);
    assert_eq!(zone.runnable_head(SLOT), None);
    assert_eq!(
        zone.place_from_host(service, &OwedPasses::new())
            .map(|p| p.slot),
        Some(OTHER)
    );
}

/// Contract kernel.el1.slot-liveness: a slot takes work that needs an
/// executor only while an executor that comes back to it drives it.
/// Publishing a slot or entering its vCPU says nothing about who comes back
/// (the host publishes as it loads, EL1 state follows the vCPU): only a drive
/// makes a slot live.
#[test]
fn only_a_drive_makes_a_slot_live() {
    let zone = zone();
    assert!(zone.reset_slot(SLOT));
    zone.publish_slot(SLOT, MM, Some(0), 0, &OwedPasses::new());
    zone.enter_guest(SLOT);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    assert!(!zone.slot(SLOT).is_live());
    let service = service_record(&zone, 5);
    assert_eq!(
        zone.place_from_host(service, &OwedPasses::new()),
        None,
        "nobody drives the slot"
    );
    zone.drive(SLOT, 7, &OwedPasses::new());
    assert!(zone.slot(SLOT).is_live());
    assert_eq!(zone.slot(SLOT).driver(), Some(7));
    assert_eq!(
        zone.place_from_host(service, &OwedPasses::new())
            .map(|p| p.slot),
        Some(SLOT)
    );
}

/// Contract kernel.el1.slot-liveness: an executor that steps away for a
/// blocking host wait keeps its slot but takes no new work there until it
/// steps back; a service thread nobody else takes may wait for it. Only the
/// executor driving the slot steps away or back: a stale executor whose
/// slot another executor drove and left must not make it live again.
#[test]
fn only_its_driver_steps_away_from_and_back_to_a_slot() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    zone.drive(SLOT, 7, &OwedPasses::new());
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let mut taken = Vec::new();
    let mut placed = Vec::new();
    assert!(!zone.step_away(
        SLOT,
        9,
        &mut |r| taken.push(r.id),
        &mut |p| placed.push(p),
        &OwedPasses::new()
    ));
    assert!(zone.slot(SLOT).is_live());
    assert!(zone.step_away(
        SLOT,
        7,
        &mut |r| taken.push(r.id),
        &mut |p| placed.push(p),
        &OwedPasses::new()
    ));
    assert!(!zone.slot(SLOT).is_live());
    assert_eq!(zone.slot(SLOT).driver(), Some(7), "away, not gone");
    let service = service_record(&zone, 5);
    assert_eq!(zone.place_from_host(service, &OwedPasses::new()), None);
    assert!(
        zone.requeue_on(SLOT, service, &OwedPasses::new()).is_some(),
        "it waits for its driver"
    );
    zone.step_back(SLOT, 9, &OwedPasses::new());
    assert!(!zone.slot(SLOT).is_live());
    zone.step_back(SLOT, 7, &OwedPasses::new());
    assert!(zone.slot(SLOT).is_live());
    assert_eq!(
        zone.take_service_head(SLOT, &OwedPasses::new())
            .map(|r| r.id),
        Some(service)
    );

    // Another executor drives the slot, then leaves it: the first one's
    // late return finds nothing to come back to.
    zone.drive(SLOT, 9, &OwedPasses::new());
    assert!(zone.leave_slot(
        SLOT,
        9,
        &mut |r| taken.push(r.id),
        &mut |p| placed.push(p),
        &OwedPasses::new()
    ));
    zone.step_back(SLOT, 7, &OwedPasses::new());
    assert!(!zone.slot(SLOT).is_live());
    assert_eq!(zone.slot(SLOT).driver(), None);
}

/// Contract `kernel.el1.address-space-switch`: the Dekker pair between EL1
/// installing an address space on its vCPU (publish the slot's occupancy
/// word, then read the space's gate) and a page-table pause of that space
/// (raise the gate, then scan the occupancy words and wait for each vCPU
/// found to leave the space). More vCPUs than a pause can keep up with
/// switch between two published spaces through the maintenance root, as
/// EL1 does; any vCPU that runs `Y` while the pauser believes `Y` drained is
/// a violation. With `check_gate` false (the negative control) the install
/// skips the gate read.
fn el1_installs_race_pauses(check_gate: bool) -> (u32, u32) {
    const VCPUS: usize = 6;
    const ROUNDS: u32 = 3_000;
    const MIN_ENTRIES: u32 = 50_000;
    const Y: u64 = 0x1111;
    const Z: u64 = 0x2222;
    let zone: Arc<ZoneTables> = Arc::from(zone());
    zone.spaces.set_idle_ttbr(0x4000_0000);
    for key in [Y, Z] {
        let index = zone
            .spaces
            .publish_closed(key, key << 12, key << 12)
            .unwrap();
        zone.spaces.open(index);
    }
    let y = zone.spaces.find(Y).unwrap();
    let drained = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let violations = Arc::new(core::sync::atomic::AtomicU32::new(0));
    let entries = Arc::new(core::sync::atomic::AtomicU32::new(0));
    let mut vcpus = Vec::new();
    for id in 0..VCPUS {
        let (zone, drained, stop, violations, entries) = (
            zone.clone(),
            drained.clone(),
            stop.clone(),
            violations.clone(),
            entries.clone(),
        );
        vcpus.push(std::thread::spawn(move || {
            let slot = SlotId::new(id as u8);
            let here = ExecutionSlot::zone(slot);
            let mut turn = id;
            while !stop.load(Ordering::Relaxed) {
                turn += 1;
                let to = if turn % 2 == 0 { Y } else { Z };
                // To the maintenance root: the slot holds nothing.
                zone.release_space(slot);
                let installed = if check_gate {
                    zone.install_space(slot, to).is_some()
                } else {
                    let from = zone.occupancy.running_raw(here);
                    zone.occupancy.replace(here, from, to)
                };
                if !installed {
                    continue;
                }
                if to == Y {
                    entries.fetch_add(1, Ordering::Relaxed);
                    for _ in 0..3 {
                        if drained.load(Ordering::SeqCst) {
                            violations.fetch_add(1, Ordering::Relaxed);
                        }
                        for _ in 0..16 {
                            core::hint::spin_loop();
                        }
                    }
                }
            }
            zone.release_space(slot);
        }));
    }
    let mut rounds = 0;
    while rounds < ROUNDS || entries.load(Ordering::Relaxed) < MIN_ENTRIES {
        rounds += 1;
        zone.spaces.raise(y);
        let mut pending = Vec::new();
        zone.occupancy
            .for_each_running(AddressSpaceKey::from_raw(Y).unwrap(), |slot| {
                pending.push(slot)
            });
        // A pause kicks each vCPU found and waits for it to leave the guest;
        // here a vCPU leaves `Y` by itself at its next turn.
        for slot in pending {
            while zone.occupancy.running_raw(slot) == Y {
                core::hint::spin_loop();
            }
        }
        drained.store(true, Ordering::SeqCst);
        for _ in 0..500 {
            core::hint::spin_loop();
        }
        drained.store(false, Ordering::SeqCst);
        zone.spaces.lower(y);
        for _ in 0..200 {
            core::hint::spin_loop();
        }
    }
    stop.store(true, Ordering::Relaxed);
    for vcpu in vcpus {
        vcpu.join().unwrap();
    }
    (
        entries.load(Ordering::Relaxed),
        violations.load(Ordering::Relaxed),
    )
}

#[test]
fn a_pause_never_misses_an_el1_address_space_install() {
    let (entries, violations) = el1_installs_race_pauses(true);
    assert!(entries > 0, "the vCPUs ran the paused space between pauses");
    assert_eq!(violations, 0);
}

/// Negative control: an install that does not read the gate is caught.
#[test]
fn an_install_that_skips_the_gate_is_caught() {
    let (_, violations) = el1_installs_race_pauses(false);
    assert!(violations > 0, "the stress must detect a missing gate read");
}

/// Retirement closes the gate for good: no install after it, and one
/// published before it is visible to the scan that follows.
#[test]
fn a_closed_space_is_never_installed_again() {
    let zone = zone();
    zone.spaces.set_idle_ttbr(0x4000_0000);
    let index = zone.spaces.publish_closed(MM, 0x7000, 0x7000).unwrap();
    assert_eq!(
        zone.install_space(SLOT, MM),
        None,
        "closed while publishing"
    );
    zone.spaces.open(index);
    assert!(zone.install_space(SLOT, MM).is_some());
    zone.spaces.close(index);
    let mut found = Vec::new();
    zone.occupancy
        .for_each_running(AddressSpaceKey::from_raw(MM).unwrap(), |slot| {
            found.push(slot)
        });
    assert_eq!(
        found,
        [ExecutionSlot::zone(SLOT)],
        "the scan sees the earlier install"
    );
    zone.release_space(SLOT);
    assert_eq!(zone.install_space(SLOT, MM), None);
    assert_eq!(zone.installed_space(SLOT), 0);
}

/// #3030: the slot vacate a retiring space's custody waits for reports
/// itself. An open space leaving a slot is `Open`; a closed one, or one
/// whose entry was retired while it stayed installed, is `Retiring`, so its
/// owner hears the absence that makes the custody reclaimable; an empty
/// slot reports `Nothing`.
#[test]
fn release_space_reports_whether_the_space_that_left_is_retiring() {
    let zone = zone();
    zone.spaces.set_idle_ttbr(0x4000_0000);
    let other = SlotId::new(1);
    assert_eq!(zone.release_space(SLOT), VacatedSpace::Nothing);
    let index = zone.spaces.publish_closed(MM, 0x7000, 0x7000).unwrap();
    zone.spaces.open(index);
    assert!(zone.install_space(SLOT, MM).is_some());
    assert_eq!(zone.release_space(SLOT), VacatedSpace::Open);
    assert_eq!(zone.release_space(SLOT), VacatedSpace::Nothing);

    // Both slots run the space; it closes while both are installed: the
    // first to leave and the last both read it retiring.
    assert!(zone.install_space(SLOT, MM).is_some());
    assert!(zone.install_space(other, MM).is_some());
    zone.spaces.close(index);
    assert_eq!(zone.release_space(other), VacatedSpace::Retiring);
    assert_eq!(zone.release_space(SLOT), VacatedSpace::Retiring);

    // An entry retired while a slot still names it is retiring too.
    let index = zone.spaces.publish_closed(MM + 1, 0x8000, 0x8000).unwrap();
    zone.spaces.open(index);
    assert!(zone.install_space(SLOT, MM + 1).is_some());
    zone.spaces.close(index);
    zone.spaces.free(index);
    assert_eq!(zone.spaces.find(MM + 1), None);
    assert_eq!(zone.release_space(SLOT), VacatedSpace::Retiring);
}

/// A synthetic EL1 save area for a thread EL1 parked (a private futex wait,
/// exactly as `park` above does it), with a distinctive, fully populated
/// [`ThreadCtx`] so a reader must round-trip every field, not just prove
/// SOMETHING came back.
fn distinctive_ctx(seed: u64) -> ThreadCtx {
    let mut ctx = ThreadCtx::ZERO;
    for (index, slot) in ctx.x.iter_mut().enumerate() {
        *slot = seed.wrapping_mul(0x1000).wrapping_add(index as u64);
    }
    ctx.pc = seed.wrapping_mul(0x2000);
    ctx.pstate = seed.wrapping_mul(0x3000);
    ctx.sp_el0 = seed.wrapping_mul(0x4000);
    ctx.tpidr_el0 = seed.wrapping_mul(0x5000);
    ctx.tpidrro_el0 = seed.wrapping_mul(0x6000);
    ctx.contextidr_el1 = seed.wrapping_mul(0x7000);
    for (index, slot) in ctx.v.iter_mut().enumerate() {
        *slot = (seed as u128)
            .wrapping_mul(0x1_0000)
            .wrapping_add(index as u128);
    }
    ctx.fpsr = seed.wrapping_mul(0x8000);
    ctx.fpcr = seed.wrapping_mul(0x9000);
    ctx
}

/// Park `tid` (as `park` does) and overwrite its save area with a
/// distinctive, fully populated context.
fn park_with_ctx(zone: &ZoneTables, tid: u64, uaddr: u64, ctx: ThreadCtx) -> RecordId {
    let record = park(zone, tid, uaddr);
    // SAFETY: this test is the only party touching the zone; the record is
    // `Parked` (nobody else may claim a park this test never wakes).
    unsafe {
        *zone.record(record).ctx_mut() = ctx;
    }
    record
}

/// The EL1 save-area reader crash capture relies on: a thread EL1 holds
/// parked answers with its exact, fully populated context, attributed to
/// the exact `(mm, tid, serial)` a post-mortem reader asked for -- and never
/// to a DIFFERENT thread parked at the same time.
///
/// This is the red-first case for "parked-EL1-thread registers are absent
/// from crash snapshots": before `ZoneTables::read_parked_context` existed,
/// there was no way to answer this question at all, and a crash-capture
/// quorum polling a thread in this exact state (`Claim::Parked`, no vote,
/// not a live host safe-point participant) either hung on `Waiting` forever
/// (if still marked a participant) or silently dropped the thread's
/// `NT_PRSTATUS` note (if not) -- never attributed real registers to it.
#[test]
fn read_parked_context_finds_and_attributes_the_exact_thread() {
    let zone = zone();
    let ctx_a = distinctive_ctx(1);
    let ctx_b = distinctive_ctx(2);
    // Two threads parked at once: the reader must not confuse them.
    let record_a = park_with_ctx(&zone, 101, 0x1000, ctx_a);
    let record_b = park_with_ctx(&zone, 202, 0x2000, ctx_b);
    let identity_a = zone.record(record_a).identity();
    let identity_b = zone.record(record_b).identity();

    // SAFETY: a single-threaded test with no concurrent EL1/host claimant --
    // the authentication the real caller (crash capture) provides via a
    // quiesce barrier holds trivially here.
    let read_a =
        unsafe { zone.read_parked_context(identity_a.mm, identity_a.tid, identity_a.serial) };
    let ParkedContextRead::Found(found_a) = read_a else {
        panic!("expected thread A's parked context, got {read_a:?}");
    };
    assert_eq!(found_a, ctx_a, "thread A's exact save area, not thread B's");

    let read_b =
        unsafe { zone.read_parked_context(identity_b.mm, identity_b.tid, identity_b.serial) };
    let ParkedContextRead::Found(found_b) = read_b else {
        panic!("expected thread B's parked context, got {read_b:?}");
    };
    assert_eq!(found_b, ctx_b, "thread B's exact save area, not thread A's");
}

/// A thread that is not parked (wrong identity, or truly absent) answers
/// `NotParked`, never a synthesized or borrowed register file: the caller's
/// own safe-point protocol (publish/withdraw) owns that thread instead.
#[test]
fn read_parked_context_reports_not_parked_for_an_unmatched_identity() {
    let zone = zone();
    let ctx = distinctive_ctx(3);
    let record = park_with_ctx(&zone, 303, 0x3000, ctx);
    let identity = zone.record(record).identity();

    // Right mm and serial, wrong tid.
    let wrong_tid =
        unsafe { zone.read_parked_context(identity.mm, identity.tid + 1, identity.serial) };
    assert!(matches!(wrong_tid, ParkedContextRead::NotParked));

    // Right tid and serial, wrong mm: a different address space must never
    // be answered from this record even if the numeric ids happen to align.
    let wrong_mm =
        unsafe { zone.read_parked_context(identity.mm + 1, identity.tid, identity.serial) };
    assert!(matches!(wrong_mm, ParkedContextRead::NotParked));

    // A thread EL1 woke (`Claim::Queued`, no longer `Parked`) must not
    // answer from its now-stale-for-this-purpose record either: its
    // registers belong to whichever safe point resumes it, not to this
    // reader.
    let woken = park(&zone, 505, 0x5000);
    let woken_identity = zone.record(woken).identity();
    assert_eq!(wake(&zone, 0x5000, 1, Waker::El1 { slot: SLOT }), [woken]);
    assert!(matches!(zone.record(woken).claim(), Claim::Queued { .. }));
    let no_longer_parked = unsafe {
        zone.read_parked_context(woken_identity.mm, woken_identity.tid, woken_identity.serial)
    };
    assert!(matches!(no_longer_parked, ParkedContextRead::NotParked));
}

/// A target slot can run a placed waiter as soon as its queue lock is
/// released; publication must therefore finish removing its futex entry.
#[test]
fn guest_wake_publication_has_no_remaining_futex_entry() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    for population in [1, 8, 32] {
        let records: Vec<_> = (0..population)
            .map(|i| park(&zone, 100 + i, 0x1000))
            .collect();
        let guard = zone
            .lock(ZoneTables::bucket_of(MM, 0x1000), &HostWait)
            .unwrap();
        let mut remaining_entries = Vec::new();
        let mut unexpected_handbacks = Vec::new();
        let count = zone.wake_host(
            guard,
            MM,
            0x1000,
            u32::MAX,
            population as u32,
            true,
            &mut |record| unexpected_handbacks.push(record),
            &mut |placement| {
                // This is the real consumer boundary, after the target's
                // lock was released. Take the waiter like a target vCPU.
                let record = zone.switch_in(placement.slot, &OwedPasses::new()).unwrap();
                remaining_entries.push(zone.record(record).entry_count());
            },
            &OwedPasses::new(),
        );
        assert_eq!(count, population as u32);
        assert!(unexpected_handbacks.is_empty());
        assert_eq!(
            remaining_entries,
            std::vec![0; population as usize],
            "runnable publication left futex queue entries attached"
        );
        for record in records {
            zone.free_record(record);
        }
    }
}

#[test]
fn host_claim_is_not_published_before_queue_cleanup() {
    struct ObserveWait(std::sync::mpsc::Sender<()>);
    impl LockWait for ObserveWait {
        fn wait(&self, attempt: u32) -> bool {
            if attempt == 1 {
                let _ = self.0.send(());
            }
            std::thread::yield_now();
            true
        }
    }
    let zone = zone();
    let id = park(&zone, 1, 0x1000);
    let original = zone.record_ref(id);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x1000), &HostWait)
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let observed = std::thread::scope(|scope| {
        let zone = &zone;
        let producer = scope.spawn(move || {
            zone.claim_for_host(
                original,
                None,
                Handback::Signal,
                &ObserveWait(tx),
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            )
        });
        // Observe the real unlink lock boundary, without sleeps or a guest
        // scheduler hook. Release the bucket before assertions or joining.
        let reached = rx.recv_timeout(std::time::Duration::from_secs(5));
        let claim = zone.record(id).claim();
        let entries = zone.record(id).entry_count();
        drop(guard);
        let result = producer.join().unwrap();
        reached.unwrap();
        assert_eq!(result, HostClaim::Claimed);
        (claim, entries)
    });
    assert_eq!(zone.record(id).entry_count(), 0);
    assert_eq!(zone.record(id).handback(), Some(Handback::Signal));
    assert_eq!(observed.1, 1, "producer paused before queue cleanup");
    assert!(
        !matches!(observed.0, Claim::Host { .. }),
        "Host exposed while producer still owns queue cleanup: {:?}",
        observed.0
    );
}

#[test]
fn host_claim_cleanup_does_not_unlink_a_replacement_waiter() {
    struct ObserveWait(std::sync::mpsc::Sender<()>);
    impl LockWait for ObserveWait {
        fn wait(&self, attempt: u32) -> bool {
            if attempt == 1 {
                let _ = self.0.send(());
            }
            std::thread::yield_now();
            true
        }
    }
    let zone = zone();
    let address = 0x1000;
    let id = park(&zone, 1, address);
    let original = zone.record_ref(id);
    let bucket = ZoneTables::bucket_of(MM, address);
    let replacement_address = (0x2000..0x3000)
        .step_by(4)
        .find(|addr| ZoneTables::bucket_of(MM, *addr) != bucket)
        .unwrap();
    let guard = zone.lock(bucket, &HostWait).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let replacement = std::thread::scope(|scope| {
        let zone = &zone;
        let producer = scope.spawn(move || {
            zone.claim_for_host(
                original,
                None,
                Handback::Signal,
                &ObserveWait(tx),
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            )
        });
        let reached = rx.recv_timeout(std::time::Duration::from_secs(5));
        if reached.is_err() {
            drop(guard);
            let _ = producer.join();
            panic!("claim did not reach queue cleanup");
        }
        // Same cancellation decision as el1_zone::cancel: AlreadyHost
        // permits free, although this producer is still in unlink_all.
        let cancellation = zone.claim_for_host(
            original,
            None,
            Handback::Cancelled,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
        );
        let replacement = if matches!(cancellation, HostClaim::Claimed | HostClaim::AlreadyHost) {
            zone.free_record(id);
            Some(park(zone, 2, replacement_address))
        } else {
            None
        };
        drop(guard);
        let completion = producer.join().unwrap();
        assert_eq!(
            completion,
            if replacement.is_some() {
                HostClaim::Claimed
            } else {
                HostClaim::Stale
            }
        );
        replacement
    });
    if let Some(replacement) = replacement {
        assert_eq!(replacement, id, "fixture must reuse the retired slot");
        assert_ne!(zone.record_ref(replacement), original);
        assert!(matches!(
            zone.record(replacement).claim(),
            Claim::Parked { .. }
        ));
        assert_eq!(
            zone.record(replacement).entry_count(),
            1,
            "old producer removed the replacement waiter's queue entry"
        );
        assert_eq!(
            wake(&zone, replacement_address, 1, Waker::Host),
            [replacement]
        );
    } else {
        assert_eq!(zone.record(id).entry_count(), 0);
        assert!(
            zone.live(original).is_none(),
            "producer must retire a cancelled transfer"
        );
        assert_eq!(
            zone.alloc_record(identity(3)).unwrap(),
            id,
            "retirement must release the slot"
        );
    }
}

#[test]
fn host_wake_transfer_owns_waitv_cleanup_until_completion() {
    for cancel in [false, true] {
        let zone = zone();
        let addresses = [
            0x1000,
            (0x2000..0x3000)
                .step_by(4)
                .find(|addr| ZoneTables::bucket_of(MM, *addr) != ZoneTables::bucket_of(MM, 0x1000))
                .unwrap(),
        ];
        let record = zone.alloc_record(identity(1)).unwrap();
        let seq = zone.next_seq(record);
        // The fixture has no competing parker; both entries precede publish.
        for (index, address) in addresses.iter().enumerate() {
            let guard = zone
                .lock(ZoneTables::bucket_of(MM, *address), &HostWait)
                .unwrap();
            zone.enqueue(&guard, record, seq, MM, *address, u32::MAX, index as u32)
                .unwrap();
        }
        zone.publish_park(record, seq);
        let original = zone.record_ref(record);
        let mut pending = Vec::new();
        let guard = zone
            .lock(ZoneTables::bucket_of(MM, addresses[1]), &HostWait)
            .unwrap();
        assert_eq!(
            zone.wake_host(
                guard,
                MM,
                addresses[1],
                u32::MAX,
                1,
                false,
                &mut |transfer| pending.push(transfer),
                &mut |_| panic!("host-only wake placed in guest"),
                &OwedPasses::new()
            ),
            1
        );
        assert_eq!(zone.record(record).entry_count(), 1);
        assert!(matches!(
            zone.record(record).claim(),
            Claim::Transferring { .. }
        ));
        assert_eq!(
            zone.claim_for_host(
                original,
                None,
                if cancel {
                    Handback::Cancelled
                } else {
                    Handback::Signal
                },
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Deferred
        );
        assert!(zone.live(original).is_some());
        let ready = pending.pop().unwrap().finish(&HostWait, &|owned| {
            let _ = owned.into_parts();
        });
        assert_eq!(zone.record(record).entry_count(), 0);
        for address in addresses {
            let guard = zone
                .lock(ZoneTables::bucket_of(MM, address), &HostWait)
                .unwrap();
            assert_eq!(zone.buckets[guard.bucket()].len.load(Ordering::Relaxed), 0);
        }
        if cancel {
            assert!(ready.is_none());
            assert!(zone.live(original).is_none());
            assert_eq!(zone.alloc_record(identity(2)).unwrap(), record);
        } else {
            assert_eq!(ready, Some(original));
            assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
            assert_eq!(zone.record(record).result(), 1);
            assert_eq!(zone.record(record).handback(), Some(Handback::Woken));
        }
    }
}

#[test]
fn a_host_request_during_transfer_prevents_guest_relocation() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let record = park(&zone, 1, 0x1000);
    let _ = wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    let original = zone.record_ref(record);
    let Claim::Queued { slot, .. } = zone.record(record).claim() else {
        panic!("not queued")
    };
    let held_passes = OwedPasses::new();
    let guard = zone.slot_lock(slot, &HostWait, &held_passes).unwrap();
    let transfer = zone
        .begin_host_transfer(original, zone.record(record).claim())
        .unwrap();
    assert!(zone.remove_locked(&guard, record));
    drop(guard);
    assert_eq!(
        zone.claim_for_host(
            original,
            None,
            Handback::Control,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Deferred
    );
    let transfer = match transfer.place_in_guest(slot, &OwedPasses::new()) {
        Err(transfer) => transfer,
        Ok(_) => panic!("pending host request lost to guest placement"),
    };
    assert_eq!(
        transfer.finish(&HostWait, &|owned| {
            let _ = owned.into_parts();
        }),
        Some(original)
    );
    assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
}

#[test]
fn cancelled_on_cpu_claim_is_retired_by_the_next_handback() {
    let zone = zone();
    let record = park(&zone, 1, 0x1000);
    let _ = wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
    let original = zone.record_ref(record);
    assert_eq!(
        zone.claim_for_host(
            original,
            None,
            Handback::Cancelled,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::El1Held { slot: SLOT }
    );
    // The vCPU can hand it back before the host handles El1Held. The
    // cancellation intent must already belong to this incarnation.
    assert_eq!(
        zone.handback_current(SLOT, record),
        CurrentHandback::Retired
    );
    assert!(zone.live(original).is_none());
    assert_eq!(zone.alloc_record(identity(2)).unwrap(), record);
}

#[test]
fn an_admitted_cancel_request_does_not_cancel_a_reused_record() {
    let zone = zone();
    let record = service_record(&zone, 1);
    let original = zone.record_ref(record);
    let admitted = zone.live(original).unwrap();
    // Preemption between the live check and the request store, as in the
    // host's former El1Held cancellation follow-up.
    zone.free_record(record);
    assert_eq!(zone.alloc_host_runnable(identity(2)).unwrap(), record);
    admitted.request_cancel(original.incarnation);
    assert!(
        !zone.record(record).is_cancelled(),
        "late cancellation reached replacement"
    );
}

#[test]
fn exhausted_record_incarnation_is_never_reallocated() {
    let zone = zone();
    let record = zone.alloc_host_runnable(identity(1)).unwrap();
    zone.record(record)
        .incarnation
        .store(u64::MAX, Ordering::Release);
    zone.free_record(record);
    assert_eq!(
        zone.record(record).incarnation(),
        u64::MAX,
        "incarnation exhaustion must not wrap to an old request identity"
    );
    assert_ne!(zone.alloc_host_runnable(identity(2)).unwrap(), record);
}

#[test]
fn late_host_requests_neither_target_nor_mask_a_new_incarnation() {
    let zone = zone();
    let record = park(&zone, 1, 0x1000);
    let original = zone.record_ref(record);
    let admitted = zone.live(original).unwrap();
    assert_eq!(
        zone.claim_for_host(
            original,
            None,
            Handback::Control,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    zone.free_record(record);
    assert_eq!(park(&zone, 2, 0x1000), record);
    let replacement = zone.record_ref(record);
    admitted
        .host_wanted
        .publish(original.incarnation, Handback::Control);
    assert!(!zone.record(record).host_wanted());
    admitted
        .host_wanted
        .publish(replacement.incarnation, Handback::Control);
    admitted
        .host_wanted
        .publish(original.incarnation, Handback::Control);
    assert!(
        zone.record(record).host_wanted(),
        "old publisher masked current request"
    );
    admitted.cancelled.publish(replacement.incarnation);
    admitted.cancelled.publish(original.incarnation);
    assert!(
        zone.record(record).is_cancelled(),
        "old publisher masked current cancellation"
    );
}

#[test]
fn host_request_wins_against_enrolled_guest_park() {
    for kind in [Handback::Signal, Handback::Control, Handback::Cancelled] {
        let zone = zone();
        let record = park(&zone, 1, 0x1000);
        wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        let original = zone.record_ref(record);
        let guard = zone
            .lock(ZoneTables::bucket_of(MM, 0x2000), &HostWait)
            .unwrap();
        let seq = zone.next_seq(record);
        zone.enqueue(&guard, record, seq, MM, 0x2000, u32::MAX, 0)
            .unwrap();
        zone.set_deadline(record, 100);
        zone.arm_timer(SLOT, record, seq).unwrap();
        assert_eq!(
            zone.claim_for_host(
                original,
                None,
                kind,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::El1Held { slot: SLOT }
        );
        assert!(!zone.publish_guest_park(&guard, SLOT, record, seq));
        assert_eq!(zone.record(record).entry_count(), 0);
        assert!(zone.timer_owner(SLOT).is_none());
        assert_eq!(zone.slot(SLOT).current(), Some(record));
        drop(guard);
        assert_eq!(
            zone.handback_current(SLOT, record),
            if kind == Handback::Cancelled {
                CurrentHandback::Retired
            } else {
                CurrentHandback::HandedBack
            }
        );
    }
}

/// #1467: an object-queue park publishes only from the claim its enrollment
/// observed. A host request that lands after the observation (OnCpu ->
/// OnCpuRequested, no queue lock) must refuse the park and keep the request,
/// never be overwritten by an unconditional Parked store.
#[test]
fn host_request_after_observation_refuses_the_object_park() {
    for kind in [Handback::Signal, Handback::Control, Handback::Cancelled] {
        let zone = zone();
        let record = park(&zone, 1, 0x1000);
        wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        let original = zone.record_ref(record);
        let observed = zone.record(record).claim();
        assert!(matches!(observed, Claim::OnCpu { .. }));
        let seq = zone.next_seq(record);
        assert_eq!(
            zone.claim_for_host(
                original,
                None,
                kind,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::El1Held { slot: SLOT }
        );
        assert!(!zone.publish_object_park(record, seq, observed));
        assert!(matches!(
            zone.record(record).claim(),
            Claim::OnCpuRequested { .. }
        ));
        assert!(zone.record(record).host_wanted(), "request was lost");
        assert_eq!(zone.slot(SLOT).current(), Some(record));
        assert_eq!(
            zone.handback_current(SLOT, record),
            if kind == Handback::Cancelled {
                CurrentHandback::Retired
            } else {
                CurrentHandback::HandedBack
            }
        );
    }

    let zone = zone();
    let record = park(&zone, 1, 0x1000);
    wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
    let observed = zone.record(record).claim();
    let seq = zone.next_seq(record);
    assert!(zone.publish_object_park(record, seq, observed));
    assert_eq!(zone.record(record).claim(), Claim::Parked { seq });
    assert!(!zone.record(record).host_wanted());
}

#[test]
fn host_request_after_guest_park_claims_the_published_wait() {
    let zone = zone();
    let record = park(&zone, 1, 0x1000);
    wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
    let original = zone.record_ref(record);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x2000), &HostWait)
        .unwrap();
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, MM, 0x2000, u32::MAX, 0)
        .unwrap();
    assert!(zone.publish_guest_park(&guard, SLOT, record, seq));
    drop(guard);
    zone.clear_current(SLOT);
    assert_eq!(
        zone.claim_for_host(
            original,
            None,
            Handback::Signal,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    assert_eq!(zone.record(record).entry_count(), 0);
    assert_eq!(zone.record(record).handback(), Some(Handback::Signal));
}

#[test]
fn requested_running_records_survive_preemption_and_unswitch() {
    for preempt in [false, true] {
        let zone = zone();
        let record = park(&zone, 1, 0x1000);
        wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT });
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        let original = zone.record_ref(record);
        assert_eq!(
            zone.claim_for_host(
                original,
                None,
                Handback::Signal,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::El1Held { slot: SLOT }
        );
        if preempt {
            assert!(
                zone.requeue_preempted(SLOT, record, &OwedPasses::new())
                    .is_queued()
            );
        } else {
            let _ = zone
                .running_record(SLOT, record)
                .is_some_and(|running| running.unswitch(&OwedPasses::new()));
        }
        assert_eq!(zone.slot(SLOT).current(), None);
        assert_eq!(zone.slot(SLOT).queued(), 1);
        let mut handed = Vec::new();
        assert_eq!(
            zone.take_host_wanted(SLOT, &mut |ready| handed.push(ready), &OwedPasses::new()),
            1
        );
        assert_eq!(handed, [original]);
        assert_eq!(zone.slot(SLOT).queued(), 0);
        assert_eq!(zone.record(record).entry_count(), 0);
    }
}

mod ipc_wait {
    use super::*;
    use crate::object_wait::*;

    fn key(index: u32, generation: u64) -> ObjectWaitKey {
        ObjectWaitKey::new(index, generation).unwrap()
    }

    fn token(index: u64) -> OperationToken {
        OperationToken::new(index, 9).unwrap()
    }

    fn object_park(zone: &ZoneTables, key: ObjectWaitKey, tid: u64) -> RecordId {
        let guard = zone
            .object_wait(key, &HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let record = zone.alloc_record(identity(tid)).unwrap();
        // SAFETY: newly allocated context, not yet published.
        unsafe {
            let ctx = zone.record(record).ctx_mut();
            ctx.x[0] = 0xfeed;
            ctx.pc = 0x8000;
        }
        guard.park(guard.snapshot(), record, token(tid)).unwrap();
        record
    }

    #[test]
    fn parked_object_snapshot_with_wait_reports_sp_pc_and_busy_then_success() {
        let zone = zone();
        let key = key(7, 1);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let guard = zone
            .object_wait(key, &HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let record = zone.alloc_record(identity(77)).unwrap();
        // SAFETY: newly allocated context before park publication.
        unsafe {
            let ctx = zone.record(record).ctx_mut();
            ctx.x[8] = 63;
            ctx.x[0] = 3;
            ctx.x[1] = 0x5000;
            ctx.x[2] = 1;
            ctx.sp_el0 = 0x7fff_4560;
            ctx.pc = 0x8040;
        }
        guard.park(guard.snapshot(), record, token(77)).unwrap();
        let reference = zone.record_ref(record);

        // Busy once while object-wait queue lock is held, then success after unlock.
        assert_eq!(
            zone.parked_object_snapshot_with_wait(reference, &BoundedSpin(0), &|owned| {
                let _ = owned.into_parts();
            }),
            Err(ParkedSnapshotBusy)
        );
        drop(guard);
        let regs = zone
            .parked_object_snapshot_with_wait(reference, &BoundedSpin(0), &|owned| {
                let _ = owned.into_parts();
            })
            .expect("uncontended object snapshot")
            .expect("parked object record");
        assert_eq!(regs.number, 63);
        assert_eq!(regs.args[0..3], [3, 0x5000, 1]);
        assert_eq!(regs.sp, 0x7fff_4560);
        assert_eq!(regs.pc, 0x8040);
    }

    fn notify(zone: &ZoneTables, key: ObjectWaitKey) -> (ObjectWakeReport, WakeEffects) {
        let guard = zone
            .object_wait(key, &HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let mut effects = WakeEffects::default();
        let report = guard.notify_object(SLOT, &mut effects).unwrap();
        (report, effects)
    }

    #[test]
    fn el1_ipc_wait_recheck_preserves_pending_result() {
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let key = key(1, 1);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = object_park(&zone, key, 17);
        assert_eq!(notify(&zone, key).0.queued, 1);
        let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
        assert_eq!(switched.record(), record);
        assert_eq!(
            switched.result(),
            None,
            "readiness is not a completed zero-byte read"
        );
        assert_eq!(zone.record(record).handback(), Some(Handback::Resumed));
        // SAFETY: switched record is exclusively owned here.
        unsafe {
            assert_eq!(zone.record(record).ctx_mut().x[0], 0xfeed);
            assert_eq!(zone.record(record).take_object_operation(), Some(token(17)));
            assert_eq!(zone.record(record).take_object_operation(), None);
        }
    }

    #[test]
    fn el1_ipc_wait_check_enroll_park_race() {
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let key = key(1, 1);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let snapshot = zone
            .object_wait(key, &HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap()
            .snapshot();
        // Readiness changes after the predicate check, before enrollment;
        // notification has no waiters but must invalidate the observation.
        assert_eq!(notify(&zone, key).0.visited, 0);
        let record = zone.alloc_record(identity(1)).unwrap();
        let guard = zone
            .object_wait(key, &HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        let (error, operation) = guard.park(snapshot, record, token(1)).unwrap_err();
        assert_eq!(error, ObjectWaitError::Changed);
        assert!(!zone.record(record).has_object_operation());
        guard.park(guard.snapshot(), record, operation).unwrap();
        drop(guard);
        assert_eq!(notify(&zone, key).0.queued, 1);
    }

    #[test]
    fn el1_ipc_wait_object_and_record_reuse_reject_stale_identity() {
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let old = key(1, 7);
        let new = key(1, 8);
        zone.bind_object_wait(old, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = object_park(&zone, old, 1);
        let stale = zone.record_ref(record);
        assert_eq!(
            zone.bind_object_wait(new, &HostWait, &|owned| {
                let _ = owned.into_parts();
            }),
            Err(ObjectWaitError::Occupied)
        );
        assert_eq!(
            zone.claim_for_host(
                stale,
                None,
                Handback::Cancelled,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Claimed
        );
        zone.free_record(record);
        assert!(
            zone.live(stale).is_some(),
            "cannot recycle a pinned operation"
        );
        // SAFETY: host owns the claimed and unlinked record.
        assert_eq!(
            unsafe { zone.record(record).take_object_operation() },
            Some(token(1))
        );
        zone.free_record(record);
        assert!(zone.live(stale).is_none());
        zone.bind_object_wait(new, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        assert!(matches!(
            zone.object_wait(old, &HostWait, &|owned| {
                let _ = owned.into_parts();
            }),
            Err(ObjectWaitError::Stale)
        ));
        assert_eq!(
            zone.bind_object_wait(old, &HostWait, &|owned| {
                let _ = owned.into_parts();
            }),
            Err(ObjectWaitError::Stale)
        );
        let replacement = object_park(&zone, new, 2);
        assert_eq!(
            zone.claim_for_host(
                stale,
                None,
                Handback::Control,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Stale
        );
        assert!(matches!(
            zone.record(replacement).claim(),
            Claim::Parked { .. }
        ));
    }

    #[test]
    fn el1_ipc_wait_wake_signal_control_have_one_owner() {
        for kind in [Handback::Signal, Handback::Control, Handback::Cancelled] {
            for host_first in [true, false] {
                let zone = zone();
                host_publish(&zone, SLOT, MM, None, 0);
                zone.enter_guest(SLOT);
                let key = key(1, 1);
                zone.bind_object_wait(key, &HostWait, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
                let record = object_park(&zone, key, 1);
                if !host_first {
                    assert_eq!(notify(&zone, key).0.queued, 1);
                }
                assert_eq!(
                    zone.claim_for_host(
                        zone.record_ref(record),
                        None,
                        kind,
                        &HostWait,
                        &|owned| {
                            let _ = owned.into_parts();
                        },
                        &OwedPasses::new()
                    ),
                    HostClaim::Claimed
                );
                assert_eq!(notify(&zone, key).0.queued, 0);
                assert_eq!(zone.record(record).handback(), Some(kind));
                assert!(zone.switch_in_full(SLOT, &OwedPasses::new()).is_none());
                // SAFETY: host owns it; both wait/run queues detached it.
                unsafe {
                    assert_eq!(zone.record(record).take_object_operation(), Some(token(1)));
                    assert_eq!(zone.record(record).take_object_operation(), None);
                }
                zone.free_record(record);
            }
        }
    }

    #[test]
    fn el1_ipc_wait_scales_with_affected_waiters_not_population() {
        for n in [1, 8, 64] {
            let zone = zone();
            host_publish(&zone, SLOT, MM, None, 0);
            zone.enter_guest(SLOT);
            let affected = key(1, 1);
            let unrelated = key(2, 1);
            zone.bind_object_wait(affected, &HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            zone.bind_object_wait(unrelated, &HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            for tid in 1..=128 {
                object_park(&zone, unrelated, tid);
            }
            for tid in 129..129 + n {
                object_park(&zone, affected, tid);
            }
            let (report, effects) = notify(&zone, affected);
            assert_eq!(
                report,
                ObjectWakeReport {
                    visited: n as u32,
                    queued: n as u32,
                    deferred: 0
                }
            );
            assert!(effects.queued_own);
            assert!(!effects.misplaced);
            assert_eq!(
                zone.slot(SLOT).queued(),
                n as usize,
                "one execution slot serves all waiters"
            );
            assert_eq!(
                zone.counters
                    .host_service_placements
                    .load(Ordering::Relaxed),
                0
            );
            assert_eq!(zone.counters.host_wakes.load(Ordering::Relaxed), 0);
            for _ in 0..n {
                let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
                assert_eq!(switched.result(), None);
                let rec = zone.record(switched.record());
                // SAFETY: this slot owns this OnCpu record.
                assert!(unsafe { rec.take_object_operation() }.is_some());
                assert_eq!(
                    zone.release_current(SLOT, switched.record(), &HostWait, &OwedPasses::new()),
                    CurrentRelease::Released
                );
            }
            assert_eq!(notify(&zone, affected).0.visited, 0);
        }
    }

    #[test]
    fn el1_ipc_wait_concurrent_notify_and_control_detach_once() {
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let key = key(1, 1);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let records: Vec<_> = (1..=64).map(|tid| object_park(&zone, key, tid)).collect();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                notify(&zone, key);
            });
            barrier.wait();
            for record in &records {
                assert_eq!(
                    zone.claim_for_host(
                        zone.record_ref(*record),
                        None,
                        Handback::Control,
                        &HostWait,
                        &|owned| {
                            let _ = owned.into_parts();
                        },
                        &OwedPasses::new()
                    ),
                    HostClaim::Claimed
                );
                // SAFETY: control claimed and detached this exact record.
                let operation = unsafe { zone.record(*record).take_object_operation() }.unwrap();
                assert_eq!(operation.index(), zone.record(*record).identity().tid);
                zone.free_record(*record);
            }
        });
        assert_eq!(notify(&zone, key).0.visited, 0);
        assert_eq!(zone.slot(SLOT).queued(), 0);
    }

    #[test]
    fn el1_ipc_wait_never_aliases_a_private_futex() {
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let key = key(MM as u32, 0x1000);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let object = object_park(&zone, key, 1);
        let futex = park(&zone, 2, 0x1000);
        assert_eq!(wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT }), [futex]);
        assert!(matches!(zone.record(object).claim(), Claim::Parked { .. }));
        assert_eq!(notify(&zone, key).0.queued, 1);
        assert_eq!(zone.record(futex).handback(), Some(Handback::Woken));
        assert_eq!(zone.record(object).handback(), Some(Handback::Resumed));
    }
    #[test]
    fn el1_ipc_wait_interruption_requires_adapter_settlement() {
        for kind in [Handback::Signal, Handback::Control] {
            let zone = zone();
            host_publish(&zone, SLOT, MM, None, 0);
            zone.enter_guest(SLOT);
            let key = key(1, 1);
            zone.bind_object_wait(key, &HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
            let record = object_park(&zone, key, 1);
            assert_eq!(
                zone.claim_for_host(
                    zone.record_ref(record),
                    None,
                    kind,
                    &HostWait,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                    &OwedPasses::new()
                ),
                HostClaim::Claimed
            );
            assert!(
                zone.record(record).needs_host(),
                "pending interruption must not become a zero-byte completion"
            );
        }
    }

    #[test]
    fn el1_ipc_wait_cancelled_pin_reaches_adapter_before_recycling() {
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let key = key(1, 1);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = object_park(&zone, key, 1);
        notify(&zone, key);
        zone.record(record)
            .request_cancel(zone.record_ref(record).incarnation);
        assert_eq!(zone.sweep_cancelled(SLOT, &OwedPasses::new()), 0);
        assert!(zone.head_needs_host(SLOT));
        assert!(zone.switch_in_full(SLOT, &OwedPasses::new()).is_none());
        let mut taken = Vec::new();
        assert_eq!(
            zone.take_host_wanted(SLOT, &mut |r| taken.push(r), &OwedPasses::new()),
            1
        );
        assert_eq!(taken, [zone.record_ref(record)]);
        assert_eq!(zone.record(record).handback(), Some(Handback::Cancelled));
        // SAFETY: host took the detached record.
        assert!(unsafe { zone.record(record).take_object_operation() }.is_some());
        zone.free_record(record);
        assert_eq!(zone.record(record).claim(), Claim::Free);
    }

    /// The loaded thread parks its pending object operation in EL1 (its
    /// home record), the object becomes ready and EL1 switches the thread
    /// back in at its SVC; the vCPU then leaves for the host before that SVC
    /// re-executes (host work was pending after the switch, so EL1 left with
    /// `ServedWithWork`; or a kick stopped it at EL0). The host boundary must
    /// leave nothing switched in on the slot, so the thread can be loaded on
    /// it again, and must keep the operation, which never resumed: the record
    /// goes back to the head of the run queue for the host to settle.
    #[test]
    fn a_host_boundary_requeues_the_own_record_switched_in_at_its_operation() {
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let key = key(5, 1);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = zone.current_or_new(SLOT, identity(23)).unwrap();
        {
            let guard = zone
                .object_wait(key, &HostWait, &|owned| {
                    let _ = owned.into_parts();
                })
                .unwrap();
            // SAFETY: the slot's new home record, not yet published.
            unsafe { zone.record(record).ctx_mut().pc = 0x8000 };
            guard.park(guard.snapshot(), record, token(23)).unwrap();
        }
        zone.clear_current(SLOT);
        assert_eq!(notify(&zone, key).0.queued, 1);
        let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
        assert_eq!(switched.record(), record);
        assert!(switched.home);
        zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
        assert_eq!(zone.slot(SLOT).current(), Some(record));
        assert_eq!(zone.slot(SLOT).host_record(), Some(record));
        assert_eq!(
            zone.release_current(SLOT, record, &HostWait, &OwedPasses::new()),
            CurrentRelease::Requeued,
            "an operation EL1 never re-entered must not be retired"
        );
        assert_eq!(zone.slot(SLOT).current(), None);
        assert_eq!(zone.slot(SLOT).host_record(), Some(record));
        assert_eq!(zone.slot(SLOT).queued(), 1);
        assert!(matches!(zone.record(record).claim(), Claim::Queued { slot, .. } if slot == SLOT));
        assert!(zone.record(record).has_object_operation());
        // SAFETY: the record is untouched since the switch-in restored it.
        assert_eq!(unsafe { zone.record(record).ctx_mut().pc }, 0x8000);
        assert!(
            zone.reset_slot(SLOT),
            "the slot still held the switched-in record after the host boundary"
        );
    }

    struct ReleaseProbe<'a> {
        zone: &'a ZoneTables,
        record: RecordId,
        commits: &'a AtomicU32,
        rollbacks: &'a AtomicU32,
    }
    impl RecordRelease for ReleaseProbe<'_> {
        fn commit(&mut self) -> bool {
            assert_eq!(self.rollbacks.load(Ordering::Acquire), 0);
            self.commits.fetch_add(1, Ordering::AcqRel);
            true
        }
        fn rollback(&mut self) {
            assert!(matches!(
                self.zone.record(self.record).claim(),
                Claim::Queued { .. }
            ));
            assert_eq!(
                self.zone.slot(SLOT).queued(),
                0,
                "rollback ran after queue publication"
            );
            self.rollbacks.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn requeue_rollback_is_after_cas_and_before_queue_publication() {
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let key = key(47, 1);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = object_park(&zone, key, 71);
        notify(&zone, key);
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        let peer = zone.alloc_record(identity(72)).unwrap();
        assert!(
            zone.requeue_preempted(SlotId::new(4), peer, &OwedPasses::new())
                .is_queued()
        );
        let commits = AtomicU32::new(0);
        let rollbacks = AtomicU32::new(0);
        let (published, observe) = std::sync::mpsc::sync_channel(1);
        std::thread::scope(|scope| {
            let reader_zone = &*zone;
            let observed_rollbacks = &rollbacks;
            let observed_commits = &commits;
            let reader = scope.spawn(move || {
                observe
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
                let held_passes = OwedPasses::new();
                let guard = reader_zone
                    .slot_lock(SLOT, &HostWait, &held_passes)
                    .unwrap();
                assert_eq!(reader_zone.slot(SLOT).queued(), 1);
                assert_eq!(observed_rollbacks.load(Ordering::Acquire), 1);
                assert_eq!(observed_commits.load(Ordering::Acquire), 0);
                drop(guard);
            });
            assert_eq!(
                zone.release_current_with(
                    SLOT,
                    record,
                    &HostWait,
                    ReleaseProbe {
                        zone: &zone,
                        record,
                        commits: &commits,
                        rollbacks: &rollbacks
                    },
                    &OwedPasses::new()
                ),
                Some(CurrentRelease::Requeued)
            );
            published.send(()).unwrap();
            reader.join().unwrap();
        });
        assert_eq!(zone.slot(SlotId::new(4)).queued(), 1);
    }

    #[test]
    fn losing_requeue_cas_never_rolls_back_the_terminal_commit() {
        // Pause at the actual lock acquisition, after unswitch captured its
        // expected claim. Advance that claim adversarially while excluded;
        // both CAS attempts must lose without invoking rollback.
        struct Pause {
            reached: std::sync::mpsc::SyncSender<()>,
            resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
            once: AtomicBool,
        }
        impl LockWait for Pause {
            fn wait(&self, _: u32) -> bool {
                if !self.once.swap(true, Ordering::AcqRel) {
                    self.reached.send(()).unwrap();
                    self.resume
                        .lock()
                        .unwrap()
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                }
                true
            }
        }
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let key = key(48, 1);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = object_park(&zone, key, 81);
        notify(&zone, key);
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        let peer = zone.alloc_record(identity(82)).unwrap();
        assert!(
            zone.requeue_preempted(SlotId::new(4), peer, &OwedPasses::new())
                .is_queued()
        );
        let commits = AtomicU32::new(0);
        let rollbacks = AtomicU32::new(0);
        let (reached, blocked) = std::sync::mpsc::sync_channel(1);
        let (resume, resumed) = std::sync::mpsc::sync_channel(1);
        let wait = Pause {
            reached,
            resume: std::sync::Mutex::new(resumed),
            once: AtomicBool::new(false),
        };
        std::thread::scope(|scope| {
            let held_passes = OwedPasses::new();
            let guard = zone.slot_lock(SLOT, &HostWait, &held_passes).unwrap();
            let writer = scope.spawn(|| {
                zone.release_current_with(
                    SLOT,
                    record,
                    &wait,
                    ReleaseProbe {
                        zone: &zone,
                        record,
                        commits: &commits,
                        rollbacks: &rollbacks,
                    },
                    &OwedPasses::new(),
                )
            });
            blocked
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let from = zone.record(record).claim();
            assert!(zone.record(record).cas(
                from,
                Claim::OnCpu {
                    slot: SLOT,
                    seq: from.seq() + 1
                }
            ));
            drop(guard);
            resume.send(()).unwrap();
            assert_eq!(writer.join().unwrap(), Some(CurrentRelease::Released));
        });
        assert_eq!(commits.load(Ordering::Acquire), 1);
        assert_eq!(rollbacks.load(Ordering::Acquire), 0);
        assert_eq!(zone.slot(SLOT).queued(), 0);
        assert_eq!(zone.slot(SlotId::new(4)).queued(), 1);
    }

    #[test]
    fn cancelled_current_object_retains_cleanup_authority_through_host_transfer() {
        let zone = zone();
        host_publish(&zone, SLOT, MM, None, 0);
        zone.enter_guest(SLOT);
        let key = key(41, 1);
        zone.bind_object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
        let record = object_park(&zone, key, 71);
        assert_eq!(notify(&zone, key).0.queued, 1);
        assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
        let identity = zone.record_ref(record);
        zone.record(record).request_cancel(identity.incarnation);
        assert_eq!(
            zone.handback_current(SLOT, record),
            CurrentHandback::HandedBack
        );
        assert_eq!(zone.record_ref(record), identity);
        assert!(matches!(zone.record(record).claim(), Claim::Host { .. }));
        assert_eq!(zone.record(record).handback(), Some(Handback::Cancelled));
        // SAFETY: the exact host transfer owns the detached operation.
        assert!(unsafe { zone.record(record).take_object_operation() }.is_some());
        zone.free_record(record);
        assert_eq!(zone.record(record).claim(), Claim::Free);
    }
}

#[test]
fn contended_timer_expiry_rearms_without_consuming_the_park() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let record = el1_park(&zone, SLOT, 1, 0x1000, 500);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x1000), &HostWait)
        .unwrap();
    assert_eq!(
        zone.expire_timer_and_rearm(
            SLOT,
            500,
            123,
            10,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default()
        ),
        Some(510)
    );
    assert_eq!(zone.timer_deadline(SLOT), Some(500));
    assert_eq!(zone.record(record).claim(), Claim::Parked { seq: 1 });
    drop(guard);
    assert_eq!(
        zone.expire_timer_and_rearm(
            SLOT,
            510,
            123,
            10,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default()
        ),
        None
    );
    let selected = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
    assert_eq!(zone.commit_switch_in(SLOT, selected), Some(123));
}

/// A parent no guest slot may run (the waker's slot runs another address
/// space) is woken once, in the ring: queued on the waker misplaced, for
/// its host exit to hand over (#1941; it used to be refused and forwarded).
#[test]
fn unplaceable_parent_is_woken_once_in_ring() {
    let zone = zone();
    let address = 0x3210;
    let parent = park(&zone, 41, address);
    host_publish(&zone, SLOT, 0, Some(0), 1);
    zone.enter_guest(SLOT);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, address), &HostWait)
        .unwrap();
    let mut effects = WakeEffects::default();
    assert_eq!(
        zone.wake_placed(guard, MM, address, u32::MAX, 1, SLOT, &mut effects),
        1
    );
    assert!(effects.misplaced && effects.queued_own);
    assert!(matches!(
        zone.record(parent).claim(),
        Claim::Queued { slot: SLOT, .. }
    ));
    assert!(wake(&zone, address, 1, Waker::Host).is_empty());
    assert_eq!(zone.counters.host_wakes.load(Ordering::Acquire), 0);
    assert_eq!(zone.counters.el1_misplaced.load(Ordering::Acquire), 1);
    assert_eq!(zone.record(parent).entry_count(), 0);
    assert_eq!(zone.record(parent).handback(), Some(Handback::Woken));
}

#[test]
fn unhome_preserves_distinct_slot_host_record() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 1);
    zone.enter_guest(SLOT);
    let root = zone.current_or_new(SLOT, identity(41)).unwrap();
    let child = zone.alloc_record(identity(42)).unwrap();
    assert_eq!(zone.slot(SLOT).host_record(), Some(root));
    assert_eq!(zone.record(root).home(), Some(SLOT));
    assert_eq!(zone.unhome(SLOT, child, 3), None);
    assert_eq!(zone.record(child).affinity.load(Ordering::Acquire), 3);
    assert_eq!(
        zone.slot(SLOT).host_record(),
        Some(root),
        "unhoming or updating affinity for a distinct record on SLOT must not clobber SLOT's home record"
    );
    assert_eq!(zone.unhome(SLOT, root, 1), None);
    assert_eq!(zone.record(root).home(), None);
    assert_eq!(zone.slot(SLOT).host_record(), None);
}

#[test]
fn carrier_capabilities_are_required_and_immutable_after_publication() {
    use carrick_guest_arch::carrier_capabilities::{
        CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue, JobControl,
        PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
    };
    let zone = zone();
    assert_eq!(zone.carrier_capabilities(), None);
    let value = unsafe {
        CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
            executors: ThreadExecutors::RingScheduled,
            cpu_count: CpuCount::new(core::num::NonZeroU8::new(2).expect("two CPUs")),
            vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::new(2).expect("two seats")),
            counter_frequency: carrick_guest_arch::CounterFrequency::new(
                core::num::NonZeroU64::new(1_000_000_000).expect("frequency"),
            ),
            process_fork: ProcessFork::Native,
            exec_venue: ExecVenue::NativeSuccessor,
            signal_delivery: SignalDelivery::Full,
            timer_delivery: TimerDelivery::Full,
            job_control: JobControl::Served,
            cow_supply: CowSupply::HostOnly,
            private_file_venue: PrivateFileVenue::HostEager,
            host_thread_birth: carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
        })
    };
    assert!(unsafe {
        zone.carrier_capabilities_slot()
            .publish_carrier_capabilities_unchecked(value)
    });
    assert_eq!(zone.carrier_capabilities(), Some(value));
    assert!(!unsafe {
        zone.carrier_capabilities_slot()
            .publish_carrier_capabilities_unchecked(value)
    });
    assert_eq!(zone.carrier_capabilities(), Some(value));
}

#[test]
fn encoded_carrier_capabilities_slot_matches_mapped_publication_byte_for_byte() {
    use carrick_guest_arch::carrier_capabilities::{
        CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue, JobControl,
        PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
    };
    // Carriers that populate boot memory by GPA writes (soft AArch64's bare
    // image harness) stamp this encoded image instead of publishing on a
    // mapped zone. Every word, the policy nibbles included, must match.
    let value = unsafe {
        CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
            executors: ThreadExecutors::RootOnly,
            cpu_count: CpuCount::new(core::num::NonZeroU8::new(3).expect("three CPUs")),
            vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::new(5).expect("five seats")),
            counter_frequency: carrick_guest_arch::CounterFrequency::new(
                core::num::NonZeroU64::new(0x8000_0000_0000_0001).expect("frequency"),
            ),
            process_fork: ProcessFork::Refused,
            exec_venue: ExecVenue::NativeSuccessor,
            signal_delivery: SignalDelivery::DefaultActionOnly,
            timer_delivery: TimerDelivery::Full,
            job_control: JobControl::Refused,
            cow_supply: CowSupply::HostOnly,
            private_file_venue: PrivateFileVenue::HostEager,
            host_thread_birth: carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
        })
    };
    let staging = CarrierCapabilitiesSlot::new();
    assert!(unsafe { staging.publish_carrier_capabilities_unchecked(value) });
    let encoded = staging.encoded().expect("published staging slot");
    let zone = zone();
    assert!(unsafe {
        zone.carrier_capabilities_slot()
            .publish_carrier_capabilities_unchecked(value)
    });
    let offset = ZoneTables::<ThreadCtx>::carrier_capabilities_offset();
    // SAFETY: the slot is 32 initialized bytes inside the live zone and is
    // immutable after publication.
    let mapped = unsafe {
        core::slice::from_raw_parts(
            core::ptr::from_ref::<ZoneTables>(&zone)
                .cast::<u8>()
                .add(offset),
            encoded.len(),
        )
    };
    assert_eq!(&encoded[..], mapped);
    assert_ne!(
        &encoded[24..32],
        &[0u8; 8],
        "the policy word must be stamped, or every policy row fails closed"
    );
}

/// Ported from main's `stamp_el1_carrier_capabilities_publishes_carrier_cpu_count`
/// (#3627): on S1 every backend stamps through the HAL mint and then publishes
/// the online mask from the stamped record, so the stamp's CPU count is what
/// EL1's affinity venue sees, and a repeated publication keeps it.
#[test]
fn stamped_carrier_topology_publishes_the_stamped_cpu_count() {
    use carrick_guest_arch::carrier_capabilities::{
        CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue, JobControl,
        PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
    };
    let zone = zone();
    assert_eq!(zone.publish_stamped_carrier_topology(), None);
    assert_eq!(zone.carrier_cpu_count(), None);
    assert_eq!(zone.carrier_affinity_mask(), None);
    let value = unsafe {
        CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
            executors: ThreadExecutors::RootOnly,
            cpu_count: CpuCount::new(core::num::NonZeroU8::new(3).expect("three CPUs")),
            vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::new(3).expect("three seats")),
            counter_frequency: carrick_guest_arch::CounterFrequency::new(
                core::num::NonZeroU64::new(1_000_000_000).expect("frequency"),
            ),
            process_fork: ProcessFork::Native,
            exec_venue: ExecVenue::NativeSuccessor,
            signal_delivery: SignalDelivery::Full,
            timer_delivery: TimerDelivery::Full,
            job_control: JobControl::Served,
            cow_supply: CowSupply::HostOnly,
            private_file_venue: PrivateFileVenue::HostEager,
            host_thread_birth: carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
        })
    };
    assert!(unsafe {
        zone.carrier_capabilities_slot()
            .publish_carrier_capabilities_unchecked(value)
    });
    assert_eq!(zone.publish_stamped_carrier_topology(), Some(3));
    assert_eq!(zone.carrier_cpu_count(), Some(3));
    assert_eq!(zone.carrier_affinity_mask(), Some(0b111));
    assert_eq!(zone.publish_stamped_carrier_topology(), Some(3));
    assert_eq!(zone.carrier_cpu_count(), Some(3));
    assert_eq!(zone.carrier_affinity_mask(), Some(0b111));
}

#[test]
fn carrier_cpu_policy_survives_slot_churn() {
    let zone = zone();
    zone.publish_carrier_cpu_count(4);
    assert_eq!(zone.carrier_affinity_mask(), Some(15));
    assert_eq!(zone.carrier_cpu_count(), Some(4));
    let slot = SlotId::new(0);
    zone.publish_slot(slot, MM, Some(1), 2, &OwedPasses::new());
    assert_eq!(zone.slot(slot).bound_cpu(), Some(1));
    zone.publish_slot(slot, 0, None, 0, &OwedPasses::new());
    assert_eq!(zone.slot(slot).bound_cpu(), None);
    assert_eq!(zone.carrier_affinity_mask(), Some(15));
    assert_eq!(zone.carrier_cpu_count(), Some(4));
    zone.publish_carrier_cpu_count(64);
    assert_eq!(zone.carrier_affinity_mask(), Some(u64::MAX));
    assert_eq!(zone.carrier_cpu_count(), Some(64));
}

#[test]
fn unpublished_carrier_topology_cannot_invent_cpu_zero() {
    let zone = zone();
    assert_eq!(zone.carrier_affinity_mask(), None);
    assert_eq!(zone.carrier_cpu_count(), None);
    zone.drive(SLOT, 1, &OwedPasses::new());
    zone.publish_slot(SLOT, MM, Some(3), 1 << 3, &OwedPasses::new());
    assert_eq!(zone.carrier_affinity_mask(), None);
    assert_eq!(zone.carrier_cpu_count(), None);
}

#[test]
fn unpublished_live_affinity_does_not_restrict_placement() {
    let zone = zone();
    let authority = crate::affinity::AffinityAuthority::new();
    // SAFETY: the authority remains in place until the record is freed below.
    let source = unsafe { AffinitySource::from_authority(&authority) };
    let record = zone
        .alloc_record(ThreadIdentity {
            affinity_source: source,
            ..identity(3)
        })
        .unwrap();
    let rec = zone.record(record);
    assert_eq!(rec.affinity(), 0);
    assert!(rec.allows_cpu(1));
    assert!(rec.allows_cpu(2));

    // A published nonempty mask takes effect through the same live alias.
    authority.initialize(1);
    assert!(rec.allows_cpu(1));
    assert!(!rec.allows_cpu(2));
    assert!(authority.initialize_quiescent(3));
    assert!(rec.allows_cpu(2));
    zone.free_record(record);
}

#[test]
fn missing_venue_affinity_alias_refuses_placement() {
    let zone = zone();
    let authority = crate::affinity::AffinityAuthority::new();
    authority.initialize(3);
    // SAFETY: the guest alias names retained storage, but this host venue has
    // no alias. Refuse without dereferencing the other venue's address.
    let source = unsafe {
        AffinitySource::from_aliases(
            0,
            core::ptr::from_ref(&authority).expose_provenance() as u64,
        )
    };
    let record = zone
        .alloc_record(ThreadIdentity {
            affinity_source: source,
            ..identity(3)
        })
        .unwrap();
    assert_eq!(source.load(), None);
    assert!(!zone.record(record).allows_cpu(2));
    zone.free_record(record);
}

#[test]
fn live_affinity_sources_control_record_placement_and_the_host_loaded_slot() {
    use crate::affinity::{AffinityAuthority, AffinityNotification, AffinityNotifier};
    struct NoResidency;
    impl AffinityNotifier for NoResidency {
        fn notify(&mut self, _: AffinityNotification) {}
    }
    let authority = AffinityAuthority::new();
    authority.initialize(3);
    // SAFETY: this stack cell remains initialized and unmoved until all test
    // records and slot bindings below are retired.
    let source = unsafe { AffinitySource::from_authority(&authority) };
    let zone = zone();
    zone.publish_slot_with_affinity(SLOT, MM, Some(1), source, &OwedPasses::new());
    let record = zone
        .alloc_record(ThreadIdentity {
            affinity: 3,
            affinity_source: source,
            ..identity(41)
        })
        .unwrap();
    authority.change(1, &mut NoResidency);
    assert_eq!(zone.record(record).affinity(), 1);
    assert_eq!(zone.record(record).identity().affinity, 1);
    assert!(!zone.record(record).allows_cpu(2));
    assert!(zone.record(record).allows_cpu(1));
    assert_eq!(zone.slot(SLOT).affinity(), 1);
    assert!(zone.slot(SLOT).affinity_excludes_cpu());
    zone.record(record).set_affinity(3);
    zone.set_slot_affinity(SLOT, 3);
    let _ = zone.unhome(SLOT, record, 3);
    assert_eq!(zone.record(record).affinity(), 1);
    assert_eq!(zone.slot(SLOT).affinity(), 1);
    authority.change(2, &mut NoResidency);
    assert_eq!(zone.record(record).identity().affinity, 2);
    assert!(!zone.slot(SLOT).affinity_excludes_cpu());
    zone.free_record(record);
    zone.publish_slot_with_affinity(SLOT, 0, None, AffinitySource::UNBOUND, &OwedPasses::new());
}

#[test]
fn switched_sibling_mask_cannot_replace_the_host_loaded_affinity_source() {
    use crate::affinity::{AffinityAuthority, AffinityNotification, AffinityNotifier};
    struct NoResidency;
    impl AffinityNotifier for NoResidency {
        fn notify(&mut self, _: AffinityNotification) {}
    }
    let loaded = AffinityAuthority::new();
    let sibling = AffinityAuthority::new();
    loaded.initialize(3);
    sibling.initialize(3);
    // SAFETY: both initialized cells stay unmoved until the records and slot
    // sources are cleared below, and this fixture uses identical aliases.
    let loaded_source = unsafe { AffinitySource::from_authority(&loaded) };
    let sibling_source = unsafe { AffinitySource::from_authority(&sibling) };
    let zone = zone();
    zone.publish_slot_with_affinity(SLOT, MM, Some(1), loaded_source, &OwedPasses::new());
    let record = zone
        .alloc_record(ThreadIdentity {
            affinity_source: sibling_source,
            ..identity(42)
        })
        .unwrap();
    sibling.change(1, &mut NoResidency);
    zone.set_slot_affinity(SLOT, 1);
    assert_eq!(zone.slot(SLOT).affinity(), 3);
    assert!(!zone.slot(SLOT).affinity_excludes_cpu());
    assert_eq!(zone.record(record).affinity(), 1);
    assert!(!zone.record(record).allows_cpu(2));
    loaded.change(2, &mut NoResidency);
    assert_eq!(zone.slot(SLOT).affinity(), 2);
    assert_eq!(zone.record(record).identity().affinity, 1);
    zone.free_record(record);
    zone.publish_slot_with_affinity(SLOT, 0, None, AffinitySource::UNBOUND, &OwedPasses::new());
}

#[test]
fn host_only_affinity_is_not_an_el1_residency() {
    let zone = zone();
    let authority = crate::affinity::AffinityAuthority::new();
    authority.initialize(1);
    // SAFETY: the host allocation stays live; EL1 has no mapping for it.
    let source = unsafe {
        crate::AffinitySource::from_aliases(
            core::ptr::from_ref(&authority).expose_provenance() as u64,
            0,
        )
    };
    zone.publish_slot_with_affinity(SLOT, MM, Some(1), source, &OwedPasses::new());
    assert!(
        !zone.slot(SLOT).affinity_excludes_cpu(),
        "host-only placement must not force an EL1 exit on every interrupt"
    );
}

#[test]
fn switched_affinity_change_prompts_only_the_exact_excluded_owner() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(1), 3);
    zone.enter_guest(SLOT);
    let record = zone.alloc_record(identity(703)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, record, &OwedPasses::new())
            .is_queued()
    );
    zone.switch_in(SLOT, &OwedPasses::new()).unwrap();
    let reference = zone.record_ref(record);
    zone.record(record).set_affinity(1);
    let mut effects = WakeEffects::default();
    zone.affinity_change_effects(reference, zone.record(record).affinity(), &mut effects);
    assert_eq!(effects.sgi_slots().collect::<Vec<_>>(), [SLOT]);
    zone.record(record).set_affinity(3);
    let mut effects = WakeEffects::default();
    zone.affinity_change_effects(reference, zone.record(record).affinity(), &mut effects);
    assert_eq!(effects, WakeEffects::default());
    let _ = zone
        .running_record(SLOT, record)
        .is_some_and(|running| running.unswitch(&OwedPasses::new()));
    zone.record(record).set_affinity(1);
    zone.affinity_change_effects(reference, zone.record(record).affinity(), &mut effects);
    assert_eq!(effects, WakeEffects::default());
}

// #978: an exit loser never resumes its object operation. The
// cancellation owner must retire metadata receipts without an adapter.
#[test]
fn cancelled_metadata_wait_releases_record_without_resume() {
    cancelled_metadata_wait(false);
}

#[test]
fn adopted_first_entry_settles_detached_metadata_receipt() {
    first_entry_operation_retirement(true);
}

#[test]
fn first_entry_retirement_preserves_detached_adapter_receipt() {
    first_entry_operation_retirement(false);
}

fn first_entry_operation_retirement(metadata: bool) {
    use crate::object_wait::{ObjectWaitKey, OperationToken, OwnedObjectWakeEffects};
    let zone = zone();
    let key = ObjectWaitKey::metadata_request(17).unwrap();
    let complete = |owned: OwnedObjectWakeEffects<'_>| {
        let _ = owned.defer_handbacks();
    };
    zone.bind_object_wait_with_completion(key, &HostWait, &complete)
        .unwrap();
    let id = zone
        .alloc_record(ThreadIdentity {
            generation: 0,
            lifecycle_page: 1,
            control_slot: 1,
            ..identity(1572)
        })
        .unwrap();
    let record = zone.record_ref(id);
    let queue = zone
        .object_wait_with_completion(key, &HostWait, &complete)
        .unwrap();
    queue
        .park_rechecked(
            queue.snapshot(),
            id,
            if metadata {
                OperationToken::metadata_request(17).unwrap()
            } else {
                OperationToken::new(1572, 17).unwrap()
            },
            || true,
        )
        .unwrap();
    let mut handed = Vec::new();
    queue
        .notify_object_host(
            &mut |record| handed.push(record),
            &mut |_| {},
            &OwedPasses::new(),
        )
        .unwrap();
    drop(queue);
    assert_eq!(handed, [record]);
    assert!(zone.record(id).has_object_operation());
    let activation = zone.claim_current_first_entry_activation(record).unwrap();
    // The host adoption has retained the saved retry context. This receipt
    // has no endpoint pin and no adapter that could ever resume the old record.
    assert!(zone.free_first_entry_activation(activation));
    if !metadata {
        // Adapter-owned tokens keep their endpoint pin until the adapter runs.
        assert!(zone.live(record).is_some());
        assert!(zone.record(id).has_adapter_operation());
        assert_eq!(zone.record(id).incarnation(), record.incarnation);
        return;
    }
    assert!(
        zone.live(record).is_none(),
        "adopted metadata receipt stranded a retiring first entry"
    );
    assert!(!zone.record(id).has_object_operation());
    assert_ne!(zone.record(id).incarnation(), record.incarnation);
}

#[test]
fn cancelled_deferred_metadata_wait_releases_record_without_resume() {
    cancelled_metadata_wait(true);
}

fn cancelled_metadata_wait(deferred: bool) {
    use crate::object_wait::{ObjectWaitKey, OperationToken, OwnedObjectWakeEffects};
    let zone = zone();
    let key = ObjectWaitKey::metadata_request(17).unwrap();
    let complete = |owned: OwnedObjectWakeEffects<'_>| {
        let _ = owned.defer_handbacks();
    };
    zone.bind_object_wait_with_completion(key, &HostWait, &complete)
        .unwrap();
    let source = zone
        .admit_object_notification(key, &HostWait, &complete)
        .unwrap();
    let id = zone.alloc_record(identity(101)).unwrap();
    let record = zone.record_ref(id);
    {
        let guard = zone
            .object_wait_with_completion(key, &HostWait, &complete)
            .unwrap();
        guard
            .park_host_rechecked(
                guard.snapshot(),
                id,
                OperationToken::metadata_request(17).unwrap(),
                || true,
            )
            .unwrap();
    }
    if deferred {
        source.publish(Waker::El1 { slot: SLOT }, &complete);
        assert!(matches!(
            zone.record(id).claim(),
            Claim::Transferring { .. }
        ));
        assert_eq!(
            zone.claim_for_host(
                record,
                None,
                Handback::Control,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Deferred
        );
    } else {
        assert_eq!(
            zone.claim_for_host(
                record,
                None,
                Handback::Control,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Claimed
        );
    }
    match zone.claim_for_host(
        record,
        None,
        Handback::Cancelled,
        &HostWait,
        &|owned| {
            let _ = owned.into_parts();
        },
        &OwedPasses::new(),
    ) {
        HostClaim::Claimed | HostClaim::AlreadyHost => zone.free_record(id),
        HostClaim::Deferred | HostClaim::Stale => {}
        other => panic!("unexpected cancellation: {other:?}"),
    }
    let mut delivered = 0;
    zone.take_completion_handbacks(&HostWait, &mut |_| delivered += 1);
    assert_eq!(
        delivered, 0,
        "no continuation remains to consume cancellation"
    );
    assert!(
        zone.live(record).is_none(),
        "cancelled metadata operation leaked {:?}",
        zone.record(id).object_wait_census()
    );
    assert_eq!(zone.record(id).incarnation(), record.incarnation + 1);
    let replacement = zone.alloc_record(identity(102)).unwrap();
    assert_eq!(replacement, id);
    let live = zone.record_ref(replacement);
    {
        let guard = zone
            .object_wait_with_completion(key, &HostWait, &complete)
            .unwrap();
        guard
            .park_host_rechecked(
                guard.snapshot(),
                replacement,
                OperationToken::metadata_request(17).unwrap(),
                || true,
            )
            .unwrap();
    }
    assert_eq!(
        zone.claim_for_host(
            record,
            None,
            Handback::Cancelled,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Stale
    );
    assert!(!zone.record(replacement).is_cancelled());
    assert!(zone.record(replacement).has_object_operation());
    match zone.claim_for_host(
        live,
        None,
        Handback::Cancelled,
        &HostWait,
        &|owned| {
            let _ = owned.into_parts();
        },
        &OwedPasses::new(),
    ) {
        HostClaim::Claimed | HostClaim::AlreadyHost => zone.free_record(replacement),
        other => panic!("unexpected replacement cancellation: {other:?}"),
    }
    assert!(zone.live(live).is_none());
}

#[test]
fn interrupt_parked_futex_wakes_single_entry_user_return_with_eintr() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, None, 0);
    let record = park(&zone, 41, 0x7000);
    let reference = zone.record_ref(record);
    let stale = RecordRef {
        id: record,
        incarnation: reference.incarnation + 1,
    };
    let mut effects = WakeEffects::default();
    assert!(!zone.interrupt_parked_futex(
        stale,
        SLOT,
        (-4i64) as u64,
        &ShortLockSpin,
        &mut effects,
        &OwedPasses::new(),
        |_| {},
    ));
    assert!(zone.interrupt_parked_futex(
        reference,
        SLOT,
        (-4i64) as u64,
        &ShortLockSpin,
        &mut effects,
        &OwedPasses::new(),
        |_| {},
    ));
    assert_eq!(zone.record(record).entry_count(), 0);
    assert_eq!(
        zone.counters.host_claims[Handback::Signal as usize].load(Ordering::Relaxed),
        1,
        "signal futex interruption must record a Signal claim"
    );
    let selected = zone
        .switch_in_full(SLOT, &OwedPasses::new())
        .expect("interrupted futex waiter must become runnable");
    assert_eq!(selected.record(), record);
    assert_eq!(
        zone.commit_switch_in(SLOT, selected)
            .map(|value| value as i64),
        Some(-4)
    );
}

/// #4350: what a woken thread's checkpoint must find is written in `retain`,
/// and no CPU can take the thread before `retain` returns. A lost claim never
/// runs it.
#[test]
fn an_interrupted_futex_wait_is_retained_before_any_cpu_can_take_the_thread() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let record = zone.record_ref(el1_park(&zone, SLOT, 41, 0x7000, 500));
    // SAFETY: the parked record has no other user in this one-threaded test.
    let saved = unsafe {
        let context = zone.record(record.id).ctx_mut();
        context.x[0] = 0x7000;
        *context
    };
    let interrupt = |record, retain: &mut dyn FnMut(InterruptedPark<ThreadCtx>)| {
        zone.interrupt_parked_futex(
            record,
            OTHER,
            (-4i64) as u64,
            &ShortLockSpin,
            &mut WakeEffects::default(),
            &OwedPasses::new(),
            retain,
        )
    };
    let mut retained = 0;
    assert!(interrupt(record, &mut |park| {
        retained += 1;
        assert_eq!(park.context, saved, "the interrupted call's own context");
        assert_eq!(park.deadline, Some(500), "the wait's first deadline");
        assert!(!park.object_operation);
        for slot in [SLOT, OTHER] {
            assert!(
                zone.switch_in_full(slot, &OwedPasses::new()).is_none(),
                "a CPU took the thread before its record was written"
            );
        }
    }));
    assert_eq!(retained, 1);
    let (slot, selected) = [SLOT, OTHER]
        .into_iter()
        .find_map(|slot| Some((slot, zone.switch_in_full(slot, &OwedPasses::new())?)))
        .expect("the thread runs once its record is written");
    assert_eq!(selected.record(), record.id);
    assert_eq!(
        zone.commit_switch_in(slot, selected)
            .map(|value| value as i64),
        Some(-4)
    );
    assert!(!interrupt(record, &mut |_| panic!("no claim, no record")));
}

#[test]
fn interrupt_parked_futex_preserves_a_resumed_waiters_new_timer() {
    let zone: Arc<ZoneTables> = Arc::from(zone());
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let record = el1_park(&zone, SLOT, 41, 0x7000, 500);
    let reparked = Arc::new(AtomicBool::new(false));
    let consumer = zone.clone();
    let consumed = reparked.clone();
    timer_index::BEFORE_CANCEL.with(|probe| {
        *probe.borrow_mut() = Some(Box::new(move || {
            // A queue consumer may run as soon as publication exposes it.
            // Exercise an actual switch and timed re-park at that boundary.
            if let Some(selected) = consumer.switch_in_full(SLOT, &OwedPasses::new()) {
                assert_eq!(selected.record(), record);
                assert_eq!(
                    consumer.commit_switch_in(SLOT, selected),
                    Some((-4i64) as u64)
                );
                assert_eq!(el1_park(&consumer, SLOT, 41, 0x8000, 900), record);
                consumed.store(true, Ordering::Release);
            }
        }));
    });
    assert!(zone.interrupt_parked_futex(
        zone.record_ref(record),
        OTHER,
        (-4i64) as u64,
        &ShortLockSpin,
        &mut WakeEffects::default(),
        &OwedPasses::new(),
        |_| {},
    ));
    if !reparked.load(Ordering::Acquire) {
        let selected = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
        assert_eq!(selected.record(), record);
        assert_eq!(zone.commit_switch_in(SLOT, selected), Some((-4i64) as u64));
        assert_eq!(el1_park(&zone, SLOT, 41, 0x8000, 900), record);
    }
    assert_eq!(zone.timer_deadline(SLOT), Some(900));
    assert_eq!(
        zone.expire_timer(
            SLOT,
            900,
            0xbeef,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default()
        ),
        Ok(true)
    );
    let selected = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
    assert_eq!(selected.record(), record);
    assert_eq!(zone.commit_switch_in(SLOT, selected), Some(0xbeef));
}

#[test]
fn interrupt_parked_futex_rechecks_claim_after_futex_enrollment() {
    use std::sync::mpsc;
    use std::time::Duration;
    struct PublicationWait {
        ready: mpsc::SyncSender<()>,
        notified: AtomicBool,
    }
    impl ShortLockWait for PublicationWait {
        fn wait_short(&self, _: u32) {
            if !self.notified.swap(true, Ordering::AcqRel) {
                self.ready.send(()).unwrap();
            }
            core::hint::spin_loop();
        }
    }
    let zone: Arc<ZoneTables> = Arc::from(zone());
    enter(&zone, SLOT, 0);
    let record = zone.current_or_new(SLOT, identity(41)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, record, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()).unwrap(), record);
    let guard = zone.short_lock(ZoneTables::bucket_of(MM, 0x7000), &ShortLockSpin);
    let seq = zone.next_seq(record);
    zone.enqueue(&guard, record, seq, MM, 0x7000, u32::MAX, 0)
        .unwrap();
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let waker = zone.clone();
    let sender = std::thread::spawn(move || {
        let wait = PublicationWait {
            ready: ready_tx,
            notified: AtomicBool::new(false),
        };
        let interrupted = waker.interrupt_parked_futex(
            waker.record_ref(record),
            SLOT,
            (-4i64) as u64,
            &wait,
            &mut WakeEffects::default(),
            &OwedPasses::new(),
            |_| {},
        );
        // On the bad implementation, OnCpu is read before the bucket lock.
        if !wait.notified.swap(true, Ordering::AcqRel) {
            wait.ready.send(()).unwrap();
        }
        done_tx.send(interrupted).unwrap();
    });
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(zone.publish_guest_park(&guard, SLOT, record, seq));
    zone.clear_current(SLOT);
    drop(guard);
    let interrupted = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    sender.join().unwrap();
    assert!(
        interrupted,
        "sender must observe park publication under the bucket lock"
    );
    assert_eq!(zone.record(record).entry_count(), 0);
    let selected = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
    assert_eq!(selected.record(), record);
    assert_eq!(
        zone.commit_switch_in(SLOT, selected)
            .map(|value| value as i64),
        Some(-4)
    );
}

/// A native process's freshly allocated thread birth (generation 0 with a
/// lifecycle page and control slot), committed to the ring the way
/// `serve_clone` does: issued and native-owned before it is runnable.
fn native_birth(zone: &ZoneTables, tid: u64) -> RecordId {
    let id = zone
        .alloc_record(ThreadIdentity {
            generation: 0,
            lifecycle_page: 1,
            control_slot: 1,
            ..identity(tid)
        })
        .unwrap();
    assert!(zone.record(id).is_unadopted_birth());
    assert!(
        !zone.mark_native_owned(id),
        "a native owner never adopts a generation-0 birth"
    );
    assert!(zone.issue_native_birth(id));
    assert_eq!(
        zone.record(id).identity().generation,
        FIRST_EXECUTION_GENERATION
    );
    assert!(!zone.record(id).is_unadopted_birth());
    assert!(zone.record(id).has_native_execution_owner());
    id
}

/// #1100: the native birth issuer refuses anything but a fresh, unpublished
/// unadopted birth, so it can never re-issue a live execution.
#[test]
fn native_birth_issuer_refuses_issued_or_published_records() {
    let zone = zone();
    host_publish(&zone, SLOT, 0, Some(0), 0);
    zone.enter_guest(SLOT);
    let issued = zone.alloc_record(identity(5)).unwrap();
    assert!(!zone.issue_native_birth(issued), "already issued");
    let born = zone
        .alloc_record(ThreadIdentity {
            generation: 0,
            lifecycle_page: 1,
            control_slot: 1,
            ..identity(6)
        })
        .unwrap();
    assert!(
        zone.requeue_preempted(SLOT, born, &OwedPasses::new())
            .is_queued()
    );
    assert!(!zone.issue_native_birth(born), "already published");
    assert!(zone.record(born).is_unadopted_birth());
    assert!(!zone.record(born).is_native_owned());
}

/// #1100: a native fork child's thread birth has no host thread for an
/// executor to adopt. Its first entry belongs to the ring, so EL1 must
/// switch it in, never leave the vCPU for an executor that drops it.
/// Red before the fix: `head_needs_host` was true for every unadopted birth.
#[test]
fn native_birth_first_entry_stays_with_the_ring() {
    let zone = zone();
    host_publish(&zone, SLOT, 0, Some(0), 0);
    zone.enter_guest(SLOT);
    let space = zone.spaces.publish_closed(MM, 0x1000, 0x1000).unwrap();
    zone.spaces.open(space);
    let born = native_birth(&zone, 7);
    // EL1 `enqueue_born`.
    assert!(
        zone.requeue_preempted(SLOT, born, &OwedPasses::new())
            .is_queued()
    );
    assert!(!zone.record(born).needs_host_first_entry());
    assert!(
        !zone.head_needs_host(SLOT),
        "a native birth at the head must not send the vCPU to an executor"
    );
    assert!(
        zone.take_service_head_for_executor(SLOT, &OwedPasses::new())
            .is_none()
    );
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(born));
    assert!(matches!(zone.record(born).claim(), Claim::OnCpu { slot, .. } if slot == SLOT));
}

/// #1100, "not now once, then success": the child's MM is closed when its
/// birth reaches the head. The birth is the ring's and no executor could run
/// it either, so it stays queued under its gate (#4258 rule 2): never taken
/// as host custody, and run once the MM opens.
/// Red before #4258's typed head: the slot left for its executor, which
/// adopted the birth and handed it back in a loop.
#[test]
fn native_birth_behind_a_closed_gate_waits_in_ring_then_runs() {
    let zone = zone();
    host_publish(&zone, SLOT, 0, Some(0), 0);
    zone.enter_guest(SLOT);
    let space = zone.spaces.publish_closed(MM, 0x1000, 0x1000).unwrap();
    let born = native_birth(&zone, 8);
    assert!(
        zone.requeue_preempted(SLOT, born, &OwedPasses::new())
            .is_queued()
    );
    let queued = zone.record(born).claim();
    assert_eq!(
        zone.head_demand(SLOT),
        HeadDemand::Gate,
        "a closed MM is not runnable now"
    );
    assert!(!zone.head_needs_host(SLOT));
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), None);
    assert!(
        zone.take_service_head_for_executor(SLOT, &OwedPasses::new())
            .is_none(),
        "the executor cannot run it either"
    );
    assert_eq!(zone.record(born).claim(), queued);
    zone.spaces.open(space);
    assert_eq!(zone.head_demand(SLOT), HeadDemand::Ring);
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(born));
}

/// #4258 §2.1 rule 2: what a slot's run-queue head needs, one arm each.
#[test]
fn head_demand_names_what_a_run_queue_head_needs() {
    let zone = zone();
    let passes = OwedPasses::new();
    host_publish(&zone, SLOT, MM, Some(0), 0);
    zone.enter_guest(SLOT);
    let space = zone
        .spaces
        .publish_closed(OTHER_MM, 0x1000, 0x1000)
        .unwrap();
    assert_eq!(zone.head_demand(SLOT), HeadDemand::Ring, "an empty queue");

    // Ring-owned, its space closed: its gate, and no executor, runs it.
    let gated = zone
        .alloc_record(ThreadIdentity {
            mm: OTHER_MM,
            ..identity(3)
        })
        .unwrap();
    assert!(zone.mark_native_owned(gated));
    assert!(zone.requeue_preempted(SLOT, gated, &passes).is_queued());
    assert_eq!(zone.head_demand(SLOT), HeadDemand::Gate);

    // A ring-owned thread behind it runs: the gate holds back only its own.
    let ring = zone.alloc_record(identity(4)).unwrap();
    assert!(zone.mark_native_owned(ring));
    zone.record(ring).claim.store(
        Claim::Host {
            seq: zone.next_seq(ring),
        }
        .encode(),
        Ordering::Release,
    );
    assert!(
        zone.place_from_host(ring, &passes)
            .is_some_and(|placed| placed.slot == SLOT)
    );
    assert_eq!(zone.head_demand(SLOT), HeadDemand::Ring);
    assert_eq!(zone.runnable_head(SLOT), Some(ring));

    // The host asks for it: the executor drains it, never loads it.
    let ring_ref = zone.record_ref(ring);
    zone.record(ring)
        .host_wanted
        .publish(ring_ref.incarnation, Handback::Signal);
    assert_eq!(zone.head_demand(SLOT), HeadDemand::Drain(ring_ref));
    let mut taken = std::vec::Vec::new();
    assert_eq!(
        zone.take_host_wanted(SLOT, &mut |record| taken.push(record), &passes),
        1
    );
    assert_eq!(taken, [ring_ref]);
    assert_eq!(zone.head_demand(SLOT), HeadDemand::Gate);

    // A cancelled record is the idle slot's sweep, but never preempts.
    let gated_ref = zone.record_ref(gated);
    zone.record(gated).request_cancel(gated_ref.incarnation);
    assert_eq!(zone.head_demand(SLOT), HeadDemand::Drain(gated_ref));
    assert!(!zone.head_needs_host(SLOT), "nothing live waits for a host");
    assert_eq!(zone.sweep_cancelled(SLOT, &passes), 1);
    assert_eq!(zone.head_demand(SLOT), HeadDemand::Ring);
    zone.spaces.open(space);

    // A host thread's row needs its own executor.
    let service = service_record(&zone, 5);
    assert!(zone.place_from_host(service, &passes).is_some());
    assert_eq!(
        zone.head_demand(SLOT),
        HeadDemand::Load(zone.record_ref(service))
    );
    assert!(zone.head_needs_host(SLOT));
}

/// #4258 §2.1 rule 2: a resident seat asks for one drain per head, refuses
/// a head its drain left in place, and refuses a host thread's head. Both
/// refusals are counted and end the run: never a spin on the slot.
#[test]
fn a_resident_seat_drains_a_head_once_and_refuses_what_it_cannot_run() {
    let zone = zone();
    let passes = OwedPasses::new();
    host_publish(&zone, SLOT, MM, Some(0), 0);
    zone.enter_guest(SLOT);
    let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
    assert_eq!(zone.resident_head(SLOT, None), Ok(None));

    let wanted = native_birth(&zone, 8);
    assert!(zone.requeue_preempted(SLOT, wanted, &passes).is_queued());
    assert_eq!(zone.resident_head(SLOT, None), Ok(None));
    let wanted = zone.record_ref(wanted);
    zone.record(wanted.id)
        .host_wanted
        .publish(wanted.incarnation, Handback::Signal);
    assert_eq!(zone.resident_head(SLOT, None), Ok(Some(wanted)));
    assert_eq!(
        zone.resident_head(SLOT, Some(wanted)),
        Err(ResidentHeadRefusal::Undrained(wanted))
    );
    assert_eq!(
        zone.take_host_wanted(SLOT, &mut |_| {}, &passes),
        1,
        "the drain settles it"
    );
    assert_eq!(zone.resident_head(SLOT, Some(wanted)), Ok(None));
    assert_eq!(count(&zone.counters.resident_head_refusals), 1);

    let service = service_record(&zone, 5);
    assert!(zone.place_from_host(service, &passes).is_some());
    assert_eq!(
        zone.resident_head(SLOT, None),
        Err(ResidentHeadRefusal::HostHead(zone.record_ref(service)))
    );
    assert_eq!(count(&zone.counters.resident_head_refusals), 2);

    // The same threads, stopped on the slot instead of queued there.
    assert_eq!(zone.resident_switched(wanted), Ok(()));
    let host = zone.record_ref(service);
    assert_eq!(
        zone.resident_switched(host),
        Err(ResidentHeadRefusal::HostSwitched(host))
    );
    assert_eq!(count(&zone.counters.resident_head_refusals), 3);
}

/// A ring-owned record at rest and the load that brings its thread back.
fn registered_root(zone: &ZoneTables) -> (RecordRef, RetainedLoad) {
    let id = zone.alloc_record(identity(1)).unwrap();
    assert!(zone.mark_native_owned(id));
    let identity = zone.record(id).identity();
    let load = RetainedLoad {
        tid: identity.tid,
        serial: identity.serial,
        mm: identity.mm,
        generation: identity.generation + 1,
        file_table: identity.file_table,
    };
    (zone.record_ref(id), load)
}

fn load_registered(zone: &ZoneTables, record: RecordRef, load: RetainedLoad) {
    assert_eq!(
        zone.retain_home(
            SLOT,
            HomeRetention::Registered(record),
            load,
            RetainedHomeTerminal::Clear,
        ),
        Ok(())
    );
}

/// #4258 M1: a load switches its registered home in, and the unload takes it
/// out at rest, so the next load switches the same record in again.
#[test]
fn a_registered_home_is_switched_in_by_each_load_and_rests_between_them() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, None, 0);
    let (record, mut load) = registered_root(&zone);
    for _ in 0..2 {
        load_registered(&zone, record, load);
        assert_eq!(zone.slot(SLOT).current(), Some(record.id));
        assert!(matches!(
            zone.record(record.id).claim(),
            Claim::OnCpu { slot, .. } if slot == SLOT
        ));
        assert_eq!(
            zone.record(record.id).identity().generation,
            load.generation
        );
        assert!(zone.is_resident_home(SLOT, record.id));
        assert_eq!(zone.unswitched_home(SLOT), None);
        assert_eq!(zone.rest_home(SLOT), HomeRest::Rested(record));
        assert_eq!(zone.slot(SLOT).current(), None);
        assert_eq!(zone.record(record.id).claim(), Claim::Free);
        assert_eq!(zone.record(record.id).home(), None);
        assert_eq!(zone.rest_home(SLOT), HomeRest::None, "it left already");
        load.generation += 1;
    }
    assert_eq!(
        zone.counters.retained_home_refusals.load(Ordering::Relaxed),
        0
    );
}

/// #4258 §2.1 rule 1: a resident thread's wait keeps the seat. The ring has
/// it parked, so no host zone wait may take it too, and an unload that still
/// finds the wait reports it instead of resting the record under the ring.
#[test]
fn a_resident_homes_wait_never_becomes_a_host_zone_wait() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, None, 0);
    let (record, load) = registered_root(&zone);
    load_registered(&zone, record, load);
    assert!(
        zone.requeue_preempted(SLOT, record.id, &OwedPasses::new())
            .is_queued()
    );
    assert!(zone.mint_host_zone_park(record).is_none());
    assert_eq!(zone.counters.resident_host_parks.load(Ordering::Relaxed), 1);
    let claim = zone.record(record.id).claim();
    assert_eq!(zone.rest_home(SLOT), HomeRest::Detached(record));
    assert_eq!(
        zone.record(record.id).claim(),
        claim,
        "the ring's claim stays"
    );
    assert_eq!(zone.record(record.id).home(), None);
    assert!(
        zone.mint_host_zone_park(record).is_some(),
        "a record no seat retains may wait for its host"
    );
}

/// #4258 M2: the first registration is retained only when the ring can also
/// hold the root's births. Without its thread stock the marker is withdrawn,
/// counted once, and the entry's home stays the host's.
#[test]
fn a_first_registration_without_ring_stock_is_withdrawn_and_counted() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, None, 0);
    let (record, load) = registered_root(&zone);
    let refusals = || zone.counters.retained_home_refusals.load(Ordering::Relaxed);
    zone.withdraw_first_registration(SLOT);
    assert_eq!(refusals(), 0, "a slot awaiting nothing refuses nothing");
    assert_eq!(
        zone.retain_home(
            SLOT,
            HomeRetention::FirstRegistration,
            load,
            RetainedHomeTerminal::Clear,
        ),
        Ok(())
    );
    zone.withdraw_first_registration(SLOT);
    zone.withdraw_first_registration(SLOT);
    assert_eq!(refusals(), 1);
    assert_eq!(zone.slot(SLOT).retained_home(), RetainedHome::None);
    assert_eq!(zone.seat_first_registration(SLOT, record), Ok(false));
    assert!(!zone.is_resident_home(SLOT, record.id));
    assert_eq!(zone.rest_home(SLOT), HomeRest::None);
}

/// #4258 M4, ruling C: a load switches the retained home in, so a slot whose
/// registered home is not its current thread is a broken invariant. It is
/// refused and counted, never entered or supplied.
#[test]
fn an_unswitched_registered_home_is_refused_and_counted() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, None, 0);
    let (record, load) = registered_root(&zone);
    assert_eq!(zone.unswitched_home(SLOT), None, "no home is retained");
    load_registered(&zone, record, load);
    assert!(
        zone.requeue_preempted(SLOT, record.id, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(
        zone.unswitched_home(SLOT),
        Some(RetainedHomeRefusal::Unswitched)
    );
    assert_eq!(
        zone.counters.retained_home_refusals.load(Ordering::Relaxed),
        1
    );
}

/// A resident seat's own drain is counted; a slot that retains no home runs
/// the same drain at every exit and costs no root its seat.
#[test]
fn only_a_resident_seats_drain_is_counted() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 0);
    zone.enter_guest(SLOT);
    let drains = || zone.counters.resident_head_drains.load(Ordering::Relaxed);
    let wanted = native_birth(&zone, 8);
    assert!(
        zone.requeue_preempted(SLOT, wanted, &OwedPasses::new())
            .is_queued()
    );
    let wanted = zone.record_ref(wanted);
    zone.record(wanted.id)
        .host_wanted
        .publish(wanted.incarnation, Handback::Signal);
    zone.note_resident_drain(SLOT);
    assert_eq!(drains(), 0, "no resident home");
    let (record, load) = registered_root(&zone);
    load_registered(&zone, record, load);
    zone.note_resident_drain(SLOT);
    assert_eq!(drains(), 1);
    assert_eq!(
        zone.take_host_wanted(SLOT, &mut |_| {}, &OwedPasses::new()),
        1
    );
    zone.note_resident_drain(SLOT);
    assert_eq!(drains(), 1, "nothing is left to drain");
}

/// The host's fairness driver kicks a vCPU for the threads queued behind its
/// host thread. Behind a resident thread the ring's slice clock shares the
/// vCPU, so that queue is not the host's to count (#4258).
#[test]
fn a_resident_seats_queue_is_not_the_hosts_to_share() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 0);
    zone.enter_guest(SLOT);
    let queued = native_birth(&zone, 8);
    assert!(
        zone.requeue_preempted(SLOT, queued, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(zone.queued_on_cpu(0), 1);
    let (record, load) = registered_root(&zone);
    load_registered(&zone, record, load);
    assert_eq!(zone.queued_on_cpu(0), 0);
    assert_eq!(zone.rest_home(SLOT), HomeRest::Rested(record));
    assert_eq!(zone.queued_on_cpu(0), 1);
}

/// #4258 §2.1 (a): only a host thread's fresh scheduler row carries
/// `Service`, and no owner adopts that row: a ring-owned record never makes
/// a resident seat's slot leave for a `Load`.
#[test]
fn no_native_owned_record_carries_a_host_service() {
    let zone = zone();
    let service = zone.alloc_host_runnable(identity(2)).unwrap();
    assert_eq!(zone.record(service).handback(), Some(Handback::Service));
    assert!(!zone.mark_native_owned(service));
    assert!(!zone.issue_native_birth(service));
    assert!(!zone.record(service).has_native_execution_owner());
    let born = native_birth(&zone, 8);
    assert_ne!(zone.record(born).handback(), Some(Handback::Service));
}

/// A native birth its host asked for comes back from the executor as
/// ring-routable host custody (never first-entry custody nobody owns), and
/// the ring router places it back (#1100).
#[test]
fn native_birth_taken_for_its_host_returns_to_the_ring() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 0);
    zone.enter_guest(SLOT);
    let born = native_birth(&zone, 8);
    assert!(
        zone.requeue_preempted(SLOT, born, &OwedPasses::new())
            .is_queued()
    );
    let incarnation = zone.record_ref(born).incarnation;
    zone.record(born)
        .host_wanted
        .publish(incarnation, Handback::Signal);
    assert_eq!(
        zone.head_demand(SLOT),
        HeadDemand::Drain(zone.record_ref(born))
    );
    let record = match zone.take_service_head_for_executor(SLOT, &OwedPasses::new()) {
        Some(ServiceHead::Record(record)) => record,
        Some(ServiceHead::FirstEntry(_)) => {
            panic!("a native birth must not become host first-entry custody")
        }
        None => panic!("the executor takes the head it was sent for"),
    };
    assert_eq!(record, zone.record_ref(born));
    assert!(matches!(zone.record(born).claim(), Claim::Host { .. }));
    assert!(zone.record(born).needs_native_handback());
    // The executor's ring route (`el1_zone::route_native_handback`).
    assert!(
        zone.place_native_handback(record, &OwedPasses::new())
            .is_some()
    );
    assert!(matches!(zone.record(born).claim(), Claim::Queued { .. }));
}

/// A refused requeue is returned with the claim it observed, and leaves the
/// record off every run queue: callers cannot treat it as queued (#1100).
#[test]
fn requeue_refusal_reports_the_observed_claim() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 0);
    zone.enter_guest(SLOT);
    let parked = park(&zone, 9, 0x4000);
    let claim = zone.record(parked).claim();
    assert!(matches!(claim, Claim::Parked { .. }));
    assert_eq!(
        zone.requeue_preempted(SLOT, parked, &OwedPasses::new()),
        Requeue::Refused(claim)
    );
    assert_eq!(zone.runnable_head(SLOT), None);
    assert_eq!(zone.record(parked).claim(), claim);
}

#[test]
fn requeue_checkpoint_head_clears_woken_handback_and_preserves_head_order() {
    let zone = zone();
    enter(&zone, SLOT, 0);

    // A thread wakes from futex (`Handback::Woken`, `result == 0`), runs
    // into an inline-completed service checkpoint while a peer waits, and
    // yields via `requeue_checkpoint_head`.
    let first = park(&zone, 11, 0x1000);
    assert_eq!(wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT }), [first]);
    assert_eq!(zone.record(first).handback(), Some(Handback::Woken));

    let peer = park(&zone, 12, 0x2000);
    assert_eq!(wake(&zone, 0x2000, 1, Waker::El1 { slot: SLOT }), [peer]);

    let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
    assert_eq!(switched.record(), first);
    assert_eq!(zone.commit_switch_in(SLOT, switched), Some(0));

    assert!(
        zone.requeue_checkpoint_head(SLOT, first, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(zone.record(first).handback(), Some(Handback::Resumed));
    assert_eq!(zone.runnable_head(SLOT), Some(first));

    // Next selection pops `first` ahead of `peer` with no stale wake result.
    let resumed = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
    assert_eq!(resumed.record(), first);
    assert_eq!(resumed.result(), None);
    assert_eq!(zone.runnable_head(SLOT), Some(peer));

    // `OnCpuRequested` preserves `host_wanted` across the head requeue while
    // resetting `handback` to `Handback::Resumed`.
    assert_eq!(
        zone.claim_for_host(
            zone.record_ref(first),
            None,
            Handback::Control,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::El1Held { slot: SLOT }
    );
    assert!(
        zone.requeue_checkpoint_head(SLOT, first, &OwedPasses::new())
            .is_queued()
    );
    assert_eq!(zone.record(first).handback(), Some(Handback::Resumed));
    assert_eq!(zone.runnable_head(SLOT), Some(first));
    let mut wanted = Vec::new();
    assert_eq!(
        zone.take_host_wanted(SLOT, &mut |record| wanted.push(record), &OwedPasses::new()),
        1
    );
    assert_eq!(wanted, [zone.record_ref(first)]);
    assert_eq!(zone.record(first).handback(), Some(Handback::Resumed));
}

/// An in-ring syscall's memory wait has no host dispatcher continuation.
#[test]
fn host_owned_syscall_memory_wait_requires_ring_resume() {
    use crate::object_wait::{ObjectWaitKey, OperationToken, OwnerEntry, ResumeDisposition};
    let zone = zone();
    host_publish(&zone, SLOT, MM, None, 0);
    zone.enter_guest(SLOT);
    let record = zone.alloc_record(identity(101)).unwrap();
    let record_ref = zone.record_ref(record);
    let key = ObjectWaitKey::native_service(record_ref).unwrap();
    zone.bind_object_wait(key, &HostWait, &|owned| {
        let _ = owned.into_parts();
    })
    .unwrap();
    let operation = OperationToken::new(u64::from(record.raw()), 19).unwrap();
    {
        let queue = zone
            .object_wait(key, &HostWait, &|owned| {
                let _ = owned.into_parts();
            })
            .unwrap();
        queue
            .park_owner_until(queue.snapshot(), record, operation, 0, OwnerEntry::Syscall)
            .unwrap();
    }
    assert!(!zone.record(record).is_native_owned());
    assert!(
        zone.record(record).requires_native_entry(),
        "an in-ring syscall continuation has no host dispatcher result"
    );
    assert_eq!(
        zone.record(record).resume_disposition(),
        ResumeDisposition::OwnerContinuation(OwnerEntry::Syscall)
    );
    let queue = zone
        .object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
    let mut effects = crate::WakeEffects::default();
    let report = queue.notify_object(SLOT, &mut effects).unwrap();
    assert_eq!(report.visited, 1);
    drop(queue);
    assert_eq!(zone.switch_in(SLOT, &OwedPasses::new()), Some(record));
    assert_eq!(
        zone.record(record).resume_disposition(),
        ResumeDisposition::OwnerContinuation(OwnerEntry::Syscall)
    );
    // SAFETY: switch_in gave this fixture exclusive OnCpu custody.
    unsafe {
        let completed = zone.record(record).take_object_operation().unwrap();
        assert_eq!(completed.index(), u64::from(record.raw()));
        assert_eq!(completed.generation(), 19);
        assert!(zone.record(record).take_object_operation().is_none());
    }
}

/// An admitted root still uses its host executor while its home record is
/// Free. Its published service continuation must be claimable before park.
#[test]
fn native_service_intake_authenticates_free_root_home_before_park() {
    use crate::object_wait::{ObjectWaitKey, OwnerEntry};
    let zone = zone();
    let home = zone.alloc_record(identity(101)).unwrap();
    let peer = zone.alloc_record(identity(102)).unwrap();
    let reference = zone.record_ref(home);
    let peer_reference = zone.record_ref(peer);
    let key = ObjectWaitKey::native_service(reference).unwrap();
    let peer_key = ObjectWaitKey::native_service(peer_reference).unwrap();
    zone.bind_object_wait(key, &HostWait, &|owned| {
        let _ = owned.into_parts();
    })
    .unwrap();
    zone.bind_object_wait(peer_key, &HostWait, &|owned| {
        let _ = owned.into_parts();
    })
    .unwrap();
    assert_eq!(zone.record(home).claim(), Claim::Free);
    assert!(zone.mark_native_owned(home));
    let queue = zone
        .object_wait(key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
    assert!(queue.native_service_member(reference).is_none());
    // SAFETY: this fixture owns both unpublished home records and models the
    // production owner publishing its retained request before the notice.
    unsafe {
        zone.record(home)
            .publish_owner_continuation(OwnerEntry::Syscall);
        zone.record(peer)
            .publish_owner_continuation(OwnerEntry::Syscall);
    }
    assert_eq!(
        queue.native_service_member(reference),
        Some(zone.record(home).identity())
    );
    assert!(queue.native_service_member(peer_reference).is_none());
    let peer_queue = zone
        .object_wait(peer_key, &HostWait, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
    assert!(peer_queue.native_service_member(peer_reference).is_none());
    // A recycled incarnation and a consumed continuation confer no custody.
    let stale = RecordRef {
        id: home,
        incarnation: reference.incarnation + 1,
    };
    assert!(queue.native_service_member(stale).is_none());
    unsafe {
        zone.record(home).consume_owner_continuation();
    }
    assert!(queue.native_service_member(reference).is_none());
}

/// A native scalar park has no host task, and need not have a home slot.
fn native_timer_park(zone: &ZoneTables, tid: u64, deadline: u64) -> RecordRef {
    let record = zone.alloc_record(identity(tid)).unwrap();
    publish_native_timer_park(zone, record, deadline)
}
fn publish_native_timer_park(zone: &ZoneTables, record: RecordId, deadline: u64) -> RecordRef {
    assert!(zone.mark_native_owned(record));
    let seq = zone.next_seq(record);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x4400), &HostWait)
        .unwrap();
    zone.arm_timer_result(
        SLOT,
        record,
        seq,
        carrick_guest_arch::NativeReturnWord(0xfeed),
    )
    .unwrap();
    zone.enqueue(&guard, record, seq, MM, 0x4400, u32::MAX, 0)
        .unwrap();
    zone.set_deadline(record, deadline);
    zone.publish_park(record, seq);
    zone.record_ref(record)
}

#[test]
fn native_deadline_transfer_survives_all_slots_departing_and_record_reuse() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 1);
    let exact = native_timer_park(&zone, 51, 100);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let taken = zone.take_foreign_timer(SLOT).unwrap();
    assert!(taken.native);
    assert_eq!(taken.record, exact);
    assert!(zone.reset_slot(SLOT));
    assert_eq!(zone.timer_node_count(), 1);
    assert_eq!(zone.native_timed_park().unwrap().deadline.raw(), 100);
    assert_eq!(
        zone.expire_native_timer(
            carrick_guest_arch::CounterTick::new(99),
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            }
        ),
        None
    );
    assert_eq!(
        zone.expire_native_timer(
            carrick_guest_arch::CounterTick::new(100),
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            }
        ),
        Some(exact)
    );
    assert_eq!(zone.record(exact.id).result(), 0xfeed);
    assert!(zone.record(exact.id).needs_native_handback());
    assert_eq!(zone.record(exact.id).entry_count(), 0);
    assert_eq!(zone.timer_node_count(), 0);
    zone.free_record(exact.id);
    let next = native_timer_park(&zone, 52, 200);
    assert_eq!(next.id, exact.id);
    assert_ne!(next.incarnation, exact.incarnation);
    assert!(zone.take_foreign_timer(SLOT).unwrap().native);
    // The old expiry reading cannot make the recycled record due.
    assert!(!zone.native_timer_due(CounterTick::new(100)));
    assert!(zone.native_timer_due(CounterTick::new(200)));
    let before = zone.native_timed_park();
    assert_eq!(
        zone.expire_native_timer(
            carrick_guest_arch::CounterTick::new(100),
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            }
        ),
        None
    );
    assert_eq!(zone.native_timed_park(), before);
    assert_eq!(
        zone.claim_for_host(
            next,
            None,
            Handback::Cancelled,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    zone.free_record(next.id);
    assert_eq!(zone.timer_node_count(), 0);
    assert_eq!(zone.native_timed_park(), None);
    assert!(!zone.native_timer_due(CounterTick::new(200)));
    assert_eq!(zone.live(next).map(|_| ()), None);
}

#[test]
fn native_deadline_wake_transfer_and_expiry_resolve_once() {
    for _ in 0..32 {
        let zone = zone();
        host_publish(&zone, SLOT, MM, Some(0), 1);
        let exact = native_timer_park(&zone, 51, 100);
        zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
        let (woke, expired) = std::thread::scope(|scope| {
            let waker = scope.spawn(|| {
                let guard = zone
                    .lock(ZoneTables::bucket_of(MM, 0x4400), &HostWait)
                    .unwrap();
                let mut woken = [WakeRecord::Empty];
                let count = zone.wake(&guard, MM, 0x4400, u32::MAX, 1, &mut woken);
                drop(guard);
                if count == 1 {
                    assert_eq!(
                        woken[0].take_ready(&HostWait, &|owned| {
                            let _ = owned.into_parts();
                        }),
                        Some(exact)
                    );
                }
                count
            });
            zone.take_foreign_timer(SLOT);
            let expired = zone
                .expire_native_timer(
                    carrick_guest_arch::CounterTick::new(100),
                    &HostWait,
                    &|owned| {
                        let _ = owned.into_parts();
                    },
                )
                .is_some();
            (waker.join().unwrap(), expired)
        });
        assert_eq!(woke + u32::from(expired), 1);
        assert_eq!(
            zone.record(exact.id).result(),
            if expired { 0xfeed } else { 0 }
        );
        assert_eq!(zone.timer_node_count(), 0);
        assert_eq!(zone.record(exact.id).entry_count(), 0);
        assert_eq!(
            zone.expire_native_timer(
                carrick_guest_arch::CounterTick::new(200),
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                }
            ),
            None
        );
    }
}

#[test]
fn native_deadline_contended_cleanup_keeps_owned_resolution_until_release() {
    let zone = zone();
    let exact = native_timer_park(&zone, 51, 100);
    assert!(zone.take_foreign_timer(SLOT).unwrap().native);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x4400), &HostWait)
        .unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    struct WaitForRelease(std::sync::mpsc::SyncSender<()>);
    impl LockWait for WaitForRelease {
        fn wait(&self, attempt: u32) -> bool {
            if attempt == 1 {
                self.0.send(()).unwrap();
            }
            std::thread::yield_now();
            true
        }
    }
    std::thread::scope(|scope| {
        let expiry = scope.spawn(|| {
            zone.expire_native_timer(
                carrick_guest_arch::CounterTick::new(100),
                &WaitForRelease(tx),
                &|owned| {
                    let _ = owned.into_parts();
                },
            )
        });
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert!(matches!(
            zone.record(exact.id).claim(),
            Claim::Transferring { .. }
        ));
        assert_eq!(zone.record(exact.id).entry_count(), 1);
        drop(guard);
        assert_eq!(expiry.join().unwrap(), Some(exact));
    });
    assert_eq!(zone.record(exact.id).result(), 0xfeed);
    assert_eq!(zone.record(exact.id).entry_count(), 0);
    assert_eq!(zone.timer_node_count(), 0);
}

#[test]
fn unhoming_a_native_root_cannot_cancel_carrier_deadline_custody() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 1);
    let record = zone.current_or_new(SLOT, identity(51)).unwrap();
    let exact = publish_native_timer_park(&zone, record, 100);
    zone.clear_current(SLOT);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    assert!(zone.take_foreign_timer(SLOT).unwrap().native);
    assert_eq!(zone.unhome(SLOT, record, 1), None);
    assert_eq!(zone.timer_node_count(), 1);
    assert_eq!(zone.native_timed_park().unwrap().record, exact);
    assert!(zone.reset_slot(SLOT));
    assert_eq!(
        zone.expire_native_timer(CounterTick::new(100), &HostWait, &|owned| {
            let _ = owned.into_parts();
        }),
        Some(exact)
    );
    assert_eq!(zone.timer_node_count(), 0);
}

fn publish_host_timer_park(
    zone: &ZoneTables,
    record: RecordId,
    deadline: u64,
    uaddr: u64,
) -> (RecordRef, u32) {
    let seq = zone.next_seq(record);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
        .unwrap();
    zone.arm_timer(SLOT, record, seq).unwrap();
    zone.enqueue(&guard, record, seq, MM, uaddr, u32::MAX, 0)
        .unwrap();
    zone.set_deadline(record, deadline);
    zone.publish_park(record, seq);
    (zone.record_ref(record), seq)
}

#[test]
fn m6_native_home_timer_survives_reset_and_places_on_driven_home() {
    let zone = zone();
    let passes = OwedPasses::new();
    zone.drive_and_publish(SLOT, 1, MM, Some(0), AffinitySource::UNBOUND, &passes);
    zone.set_slot_affinity(SLOT, 1);
    let record = zone.current_or_new(SLOT, identity(51)).unwrap();
    assert_eq!(zone.slot(SLOT).host_record(), Some(record));
    let exact = publish_native_timer_park(&zone, record, 100);
    zone.clear_current(SLOT);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    let foreign = zone.take_foreign_timer(SLOT).unwrap();
    assert!(foreign.native);
    assert_eq!(foreign.record, exact);
    assert_eq!(zone.timer_deadline(SLOT), None);
    assert!(zone.reset_slot(SLOT));
    assert_eq!(zone.slot(SLOT).host_record(), None);
    assert_eq!(zone.record(exact.id).home(), Some(SLOT));
    assert_eq!(
        zone.expire_native_timer(CounterTick::new(100), &HostWait, &|owned| {
            let _ = owned.into_parts();
        }),
        Some(exact)
    );
    // Still driven on SLOT: placement queues on the home slot even though
    // reset_slot cleared host_record.
    let placed = zone.place_native_handback(exact, &OwedPasses::new());
    assert_eq!(
        placed,
        Some(NativePlacement::Placed(HostPlacement {
            slot: SLOT,
            resched: false,
        }))
    );
    assert_eq!(zone.slot(SLOT).queued(), 1);
    zone.free_record(exact.id);

    // Driver departs before expiry: placement holds until a driver returns.
    let record2 = zone.current_or_new(SLOT, identity(52)).unwrap();
    let exact2 = publish_native_timer_park(&zone, record2, 200);
    zone.clear_current(SLOT);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    assert!(zone.take_foreign_timer(SLOT).unwrap().native);
    assert!(zone.reset_slot(SLOT));
    assert!(zone.leave_slot(SLOT, 1, &mut |_| {}, &mut |_| {}, &OwedPasses::new()));
    assert_eq!(
        zone.expire_native_timer(CounterTick::new(200), &HostWait, &|owned| {
            let _ = owned.into_parts();
        }),
        Some(exact2)
    );
    assert_eq!(
        zone.place_native_handback(exact2, &OwedPasses::new()),
        Some(NativePlacement::Held)
    );
    assert_eq!(zone.slot(SLOT).queued(), 0);
    zone.drive_and_publish(SLOT, 2, MM, Some(0), AffinitySource::UNBOUND, &passes);
    assert_eq!(zone.slot(SLOT).queued(), 1);
}

#[test]
fn m6_host_home_timer_blocks_reset_slot_until_unhomed() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 1);
    let home = zone.current_or_new(SLOT, identity(61)).unwrap();
    assert!(!zone.record(home).is_native_owned());
    let (_home_ref, seq) = publish_host_timer_park(&zone, home, 100, 0x4500);
    zone.clear_current(SLOT);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());
    assert_eq!(zone.take_foreign_timer(SLOT), None);
    assert_eq!(zone.timer_deadline(SLOT), Some(100));
    assert!(!zone.reset_slot(SLOT));
    assert_eq!(zone.unhome(SLOT, home, 1), Some((seq, 100)));
    assert_eq!(zone.timer_deadline(SLOT), None);
    assert!(zone.reset_slot(SLOT));
}

#[test]
fn m6_host_home_timer_shares_slot_with_native_and_foreign_timers() {
    let zone = zone();
    host_publish(&zone, SLOT, MM, Some(0), 1);
    let home = zone.current_or_new(SLOT, identity(71)).unwrap();
    let (_home_ref, home_seq) = publish_host_timer_park(&zone, home, 50, 0x4600);
    let native_child = native_timer_park(&zone, 72, 100);
    let foreign_host = zone.alloc_record(identity(73)).unwrap();
    let (foreign_ref, _foreign_seq) = publish_host_timer_park(&zone, foreign_host, 150, 0x4700);
    zone.clear_current(SLOT);
    zone.leave_guest(SLOT, &HostWait, &OwedPasses::new());

    let first = zone.take_foreign_timer(SLOT).unwrap();
    assert!(first.native);
    assert_eq!(first.record, native_child);

    let second = zone.take_foreign_timer(SLOT).unwrap();
    assert!(!second.native);
    assert_eq!(second.record, foreign_ref);

    assert_eq!(zone.take_foreign_timer(SLOT), None);
    assert_eq!(zone.timer_deadline(SLOT), Some(50));
    assert!(!zone.reset_slot(SLOT));
    assert_eq!(zone.unhome(SLOT, home, 1), Some((home_seq, 50)));
    assert_eq!(zone.timer_deadline(SLOT), None);
    assert!(zone.reset_slot(SLOT));
    assert_eq!(zone.native_timed_park().unwrap().record, native_child);
}

#[test]
fn native_owned_without_host_continuation_refuses_group_stop_and_control() {
    let zone = zone();
    let record = park(&zone, 81, 0x5100);
    // Re-create as native-owned parked record (mark_native_owned requires Free).
    zone.free_record(record);
    let id = zone.alloc_record(identity(82)).unwrap();
    assert!(zone.mark_native_owned(id));
    let seq = zone.next_seq(id);
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x5100), &HostWait)
        .unwrap();
    zone.enqueue(&guard, id, seq, MM, 0x5100, u32::MAX, 0)
        .unwrap();
    zone.publish_park(id, seq);
    drop(guard);
    let r = zone.record_ref(id);
    let rec = zone.record(id);
    assert!(rec.is_native_owned());
    assert!(!rec.has_host_continuation(r.incarnation));

    for kind in [Handback::GroupStop, Handback::Control] {
        assert_eq!(
            zone.claim_for_host(
                r,
                None,
                kind,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Deferred
        );
        assert!(!rec.host_wanted());
        assert!(matches!(rec.claim(), Claim::Parked { .. }));
    }
    assert_eq!(
        zone.counters
            .native_host_claim_refusals
            .load(Ordering::Relaxed),
        2
    );

    // Minting a HostZonePark publishes the continuation, allowing the claim.
    let proof = zone.mint_host_zone_park(r).unwrap();
    assert_eq!(proof.record(), r);
    assert!(rec.has_host_continuation(r.incarnation));
    assert_eq!(
        zone.claim_for_host(
            r,
            None,
            Handback::GroupStop,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    assert!(zone.clear_host_continuation(r));
    assert!(!rec.has_host_continuation(r.incarnation));

    // A stale wait cannot clear a recycled record's host continuation.
    zone.free_record(id);
    let next_id = zone.alloc_record(identity(83)).unwrap();
    assert_eq!(next_id, id);
    let next_seq = zone.next_seq(next_id);
    zone.publish_park(next_id, next_seq);
    let next_ref = zone.record_ref(next_id);
    assert_ne!(next_ref.incarnation, r.incarnation);
    let _next_proof = zone.mint_host_zone_park(next_ref).unwrap();
    assert!(!zone.clear_host_continuation(r));
    assert!(
        zone.record(next_id)
            .has_host_continuation(next_ref.incarnation)
    );
    assert!(zone.clear_host_continuation(next_ref));
    assert!(
        !zone
            .record(next_id)
            .has_host_continuation(next_ref.incarnation)
    );
}

#[test]
fn self_yield_succeeds_while_external_control_claim_is_refused() {
    let zone = zone();
    let passes = OwedPasses::new();
    enter(&zone, SLOT, 0);
    zone.set_slot_affinity(SLOT, 1);
    let id = zone.alloc_record(identity(84)).unwrap();
    assert!(zone.mark_native_owned(id));
    let r = zone.record_ref(id);
    let _ = zone.next_seq(id);
    assert_eq!(zone.requeue_preempted(SLOT, id, &passes), Requeue::Queued);
    assert_eq!(zone.switch_in(SLOT, &passes), Some(id));
    assert_eq!(zone.slot(SLOT).current(), Some(id));
    assert!(matches!(
        zone.record(id).claim(),
        Claim::OnCpu { slot, .. } if slot == SLOT
    ));
    assert!(!zone.record(id).has_host_continuation(r.incarnation));

    // External claim_for_host(Control) on the same OnCpu native-owned record
    // is refused without publishing host_wanted.
    assert_eq!(
        zone.claim_for_host(
            r,
            None,
            Handback::Control,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &passes
        ),
        HostClaim::Deferred
    );
    assert!(!zone.record(id).host_wanted());
    assert_eq!(
        zone.counters
            .native_host_claim_refusals
            .load(Ordering::Relaxed),
        1
    );

    // Proof rejects wrong incarnation, wrong generation, and wrong slot.
    let stale_inc = RecordRef {
        id,
        incarnation: r.incarnation + 1,
    };
    assert!(zone.self_yield_proof(SLOT, stale_inc, 1).is_none());
    assert!(zone.self_yield_proof(SLOT, r, 99).is_none());
    assert!(zone.self_yield_proof(OTHER, r, 1).is_none());

    // Self-yield with the running record's proof succeeds and preserves Drain.
    let proof = zone.self_yield_proof(SLOT, r, 1).unwrap();
    assert_eq!(
        zone.claim_self_yield(&proof),
        HostClaim::El1Held { slot: SLOT }
    );
    assert!(zone.record(id).host_wanted());
    assert!(matches!(
        zone.record(id).claim(),
        Claim::OnCpuRequested { slot, .. } if slot == SLOT
    ));
    assert!(proof.unswitch(&passes));

    // Cancelled still reaches a native-owned record without a host continuation.
    assert_eq!(
        zone.claim_for_host(
            r,
            None,
            Handback::Cancelled,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &passes
        ),
        HostClaim::Claimed
    );
}

#[test]
fn native_handback_without_an_allowed_driver_is_held() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    assert!(zone.leave_slot(
        OTHER,
        u64::from(OTHER.raw()) + 1,
        &mut |_| {},
        &mut |_| {},
        &OwedPasses::new()
    ));
    for last in [None, Some(SLOT), Some(OTHER)] {
        let (record, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
        let reference = zone.record_ref(record);
        zone.record(record).native_owned.store(1, Ordering::Release);
        zone.record(record)
            .last_slot
            .store(last.map_or(0, SlotId::plus_one), Ordering::Relaxed);
        wake_effects(&zone, 0x4000, 1, SLOT);
        zone.take_completion_handbacks(&HostWait, &mut |_| {});
        assert_eq!(
            zone.place_native_handback(reference, &OwedPasses::new()),
            Some(NativePlacement::Held),
            "no admitted native slot"
        );
        assert_eq!(zone.record(record).claim(), Claim::Held { seq });
        assert_eq!(zone.slot(SLOT).queued(), 0);
        assert_eq!(zone.slot(OTHER).queued(), 0);
        zone.free_record(record);
    }
}

#[test]
fn claim_for_el1_busy_once_then_success() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let (record, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
    let held_passes = OwedPasses::new();
    let held = zone.slot_lock(OTHER, &HostWait, &held_passes).unwrap();
    let mut effects = WakeEffects::default();
    assert!(!zone.claim_for_el1_with_wait(
        (record, Claim::Parked { seq }, 0),
        SLOT,
        &mut effects,
        || {},
        true
    ));
    assert_eq!(zone.record(record).claim(), Claim::Parked { seq });
    drop(held);
    assert!(zone.claim_for_el1_with_wait(
        (record, Claim::Parked { seq }, 0),
        SLOT,
        &mut effects,
        || {},
        true
    ));
    assert_eq!(
        zone.record(record).claim(),
        Claim::Queued { slot: OTHER, seq }
    );
}

#[test]
fn a_left_first_candidate_falls_back_to_a_driven_peer() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    enter(&zone, THIRD, 1);
    zone.leave_guest(OTHER, &HostWait, &OwedPasses::new());
    zone.leave_guest(THIRD, &HostWait, &OwedPasses::new());
    let (record, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
    zone.record(record)
        .last_slot
        .store(OTHER.plus_one(), Ordering::Relaxed);
    let held_passes = OwedPasses::new();
    let held = zone.slot_lock(OTHER, &HostWait, &held_passes).unwrap();
    let (attempted, probe) = std::sync::mpsc::sync_channel(1);
    let (woken, _) = std::thread::scope(|scope| {
        let waker = scope.spawn(|| {
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| {
                *observer = Some(Box::new(move |slot| {
                    if slot == OTHER {
                        attempted.send(()).unwrap();
                    }
                }));
            });
            let result = wake_effects(&zone, 0x4000, 1, SLOT);
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| *observer = None);
            result
        });
        probe
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        // leave_slot's locked drive change, after choice and before admission.
        zone.slot(OTHER).drive.store(0, Ordering::Release);
        drop(held);
        waker.join().unwrap()
    });
    assert_eq!(woken, [record]);
    assert_eq!(
        zone.record(record).claim(),
        Claim::Queued { slot: THIRD, seq },
        "second driven allowed candidate"
    );
}

/// #3191, the wake side's lock rule: an EL1 futex wake takes no run-queue
/// or timer-index lock while it holds the futex bucket. Two waiters on one
/// word: a timed home park on the waker's slot (its timer is cancelled and
/// it goes on the waker's own queue) and a thread pinned to a busy peer CPU
/// (it goes on that peer's queue). The probe shows the placement did take
/// those locks, and that none of them was taken under the bucket.
#[test]
fn an_el1_futex_wake_takes_no_slot_or_timer_lock_under_its_bucket() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let timed = el1_park(&zone, SLOT, 1, 0x4000, 500);
    enter(&zone, OTHER, 1);
    let (pinned, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
    assert_eq!(zone.placement(pinned, SLOT), Some(OTHER));
    let guard = zone.short_lock(ZoneTables::bucket_of(MM, 0x4000), &crate::ShortLockSpin);
    let mut effects = WakeEffects::default();
    crate::lock_order::begin();
    let woken = zone.wake_placed(guard, MM, 0x4000, u32::MAX, 2, SLOT, &mut effects);
    let taken = crate::lock_order::taken();
    assert_eq!(woken, 2);
    assert_eq!(
        zone.record(pinned).claim(),
        Claim::Queued { slot: OTHER, seq }
    );
    assert!(matches!(
        zone.record(timed).claim(),
        Claim::Queued { slot: SLOT, .. }
    ));
    assert_eq!(
        zone.timer_deadline(SLOT),
        None,
        "the woken park's timer is gone"
    );
    assert!(
        taken.slot >= 2 && taken.timer >= 1,
        "placement took both run queues and the timer index: {taken:?}"
    );
    assert_eq!(
        (taken.slot_under_bucket, taken.timer_under_bucket),
        (0, 0),
        "a lock was taken under the futex bucket: {taken:?}"
    );
}

/// The lock-order probe's verdict on a wake-side path: the path took a
/// run-queue lock (`slot`) and the timer index (`timer`) at least once each,
/// so the witness can't pass vacuously, and took neither under a bucket.
#[track_caller]
fn assert_placed_after_bucket(taken: crate::lock_order::Taken, slot: u32, timer: u32) {
    assert!(
        taken.slot >= slot && taken.timer >= timer,
        "the path took its run queue and timer locks: {taken:?}"
    );
    assert_eq!(
        (taken.slot_under_bucket, taken.timer_under_bucket),
        (0, 0),
        "a lock was taken under the futex bucket: {taken:?}"
    );
}

/// #3191, timer expiry (`expire_timer`, the EL1 and CPL0 timer entry): the
/// timed park leaves its bucket in `Transferring` custody, and the record's
/// timer and run queue are taken only after the bucket is released.
#[test]
fn an_el1_timer_expiry_takes_no_slot_or_timer_lock_under_its_bucket() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let timed = el1_park(&zone, SLOT, 1, 0x4000, 500);
    crate::lock_order::begin();
    let expired = zone.expire_timer(
        SLOT,
        500,
        0xdead_beef,
        &|owned| {
            let _ = owned.into_parts();
        },
        &OwedPasses::new(),
        &mut WakeEffects::default(),
    );
    let taken = crate::lock_order::taken();
    assert_eq!(expired, Ok(true));
    assert!(matches!(
        zone.record(timed).claim(),
        Claim::Queued { slot: SLOT, .. }
    ));
    assert_eq!(zone.record(timed).entry_count(), 0);
    assert_eq!(zone.timer_deadline(SLOT), None, "the expired timer is gone");
    assert_placed_after_bucket(taken, 1, 1);
}

/// #3191, a signal interrupting a futex park (`interrupt_parked_futex`, the
/// el1-linux signal-delivery entry): the park leaves its bucket in
/// `Transferring` custody, and its timer and run queue are taken after.
#[test]
fn a_futex_interruption_takes_no_slot_or_timer_lock_under_its_bucket() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let timed = el1_park(&zone, SLOT, 1, 0x4000, 500);
    let mut effects = WakeEffects::default();
    crate::lock_order::begin();
    let interrupted = zone.interrupt_parked_futex(
        zone.record_ref(timed),
        SLOT,
        (-4i64) as u64,
        &ShortLockSpin,
        &mut effects,
        &OwedPasses::new(),
        |_| {},
    );
    let taken = crate::lock_order::taken();
    assert!(interrupted);
    assert!(matches!(
        zone.record(timed).claim(),
        Claim::Queued { slot: SLOT, .. }
    ));
    assert_eq!(zone.record(timed).result(), (-4i64) as u64);
    assert_eq!(zone.timer_deadline(SLOT), None, "the park's timer is gone");
    assert_placed_after_bucket(taken, 1, 1);
}

/// #3191, the carrier's futex wake (`wake_host`, under the kernel's
/// `el1_zone` wake): a woken waiter is placed in the guest, and its timer
/// cancelled, only after the bucket is released.
#[test]
fn a_host_placing_wake_takes_no_slot_or_timer_lock_under_its_bucket() {
    let zone = zone();
    enter(&zone, OTHER, 1);
    let timed = el1_park(&zone, OTHER, 1, 0x4000, 500);
    crate::lock_order::begin();
    let (woken, handed, placed) = host_wake(&zone, 0x4000, 1, true);
    let taken = crate::lock_order::taken();
    assert_eq!((woken, handed.len(), placed.len()), (1, 0, 1));
    assert!(matches!(
        zone.record(timed).claim(),
        Claim::Queued { slot: OTHER, .. }
    ));
    assert_eq!(
        zone.timer_deadline(OTHER),
        None,
        "the woken park's timer is gone"
    );
    assert_placed_after_bucket(taken, 1, 1);
}

/// #3191, the carrier's futex wake of a waiter it hands to the host
/// (`wake_host` without placement, as for a `futex_waitv` waiter): the
/// timer is cancelled only after the bucket is released.
#[test]
fn a_host_handing_wake_takes_no_timer_lock_under_its_bucket() {
    let zone = zone();
    enter(&zone, OTHER, 1);
    let timed = el1_park(&zone, OTHER, 1, 0x4000, 500);
    crate::lock_order::begin();
    let (woken, handed, placed) = host_wake(&zone, 0x4000, 1, false);
    let taken = crate::lock_order::taken();
    assert_eq!(
        (woken, handed.as_slice(), placed.len()),
        (1, &[timed][..], 0)
    );
    assert!(matches!(zone.record(timed).claim(), Claim::Host { .. }));
    assert_eq!(
        zone.timer_deadline(OTHER),
        None,
        "the woken park's timer is gone"
    );
    assert_placed_after_bucket(taken, 0, 1);
}

/// #3191, the host's batch futex wake (`wake`, under the kernel's
/// `el1_zone` requeue): it takes each waiter's transfer under the bucket,
/// and the transfer's timer is cancelled only when the caller finishes it
/// after the bucket is released ([`WakeRecord::take_ready`]).
#[test]
fn a_host_batch_wake_takes_no_timer_lock_under_its_bucket() {
    let zone = zone();
    enter(&zone, OTHER, 1);
    let timed = el1_park(&zone, OTHER, 1, 0x4000, 500);
    crate::lock_order::begin();
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, 0x4000), &HostWait)
        .unwrap();
    let mut woken = [const { WakeRecord::Empty }; 1];
    assert_eq!(zone.wake(&guard, MM, 0x4000, u32::MAX, 1, &mut woken), 1);
    drop(guard);
    let ready = woken[0].take_ready(&HostWait, &|owned| {
        let _ = owned.into_parts();
    });
    let taken = crate::lock_order::taken();
    assert_eq!(ready.map(|r| r.id), Some(timed));
    assert!(matches!(zone.record(timed).claim(), Claim::Host { .. }));
    assert_eq!(
        zone.timer_deadline(OTHER),
        None,
        "the woken park's timer is gone"
    );
    assert_placed_after_bucket(taken, 0, 1);
}

/// #3191, a `futex_waitv` park's last entry: the host's batch wake (`wake`,
/// under the kernel's `el1_zone` requeue) takes the transfer with its timer
/// still armed and frees the woken entry under its own bucket; the
/// transfer's finish ([`HostTransfer::finish`], through `unlink_entries`)
/// frees the sibling under the sibling's bucket. The record's timer goes
/// only after that bucket is released.
#[test]
fn a_waitv_parks_last_entry_takes_no_timer_lock_under_its_bucket() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let addresses = [0x4000u64, 0x8000];
    assert_ne!(
        ZoneTables::bucket_of(MM, addresses[0]),
        ZoneTables::bucket_of(MM, addresses[1]),
        "the two entries sit on two buckets"
    );
    let record = zone.alloc_record(identity(1)).unwrap();
    let seq = zone.next_seq(record);
    for (index, address) in addresses.iter().enumerate() {
        let guard = zone
            .lock(ZoneTables::bucket_of(MM, *address), &HostWait)
            .unwrap();
        zone.enqueue(&guard, record, seq, MM, *address, u32::MAX, index as u32)
            .unwrap();
    }
    zone.set_deadline(record, 500);
    zone.arm_timer(SLOT, record, seq).unwrap();
    zone.publish_park(record, seq);
    assert_eq!(zone.timer_deadline(SLOT), Some(500));
    crate::lock_order::begin();
    let guard = zone
        .lock(ZoneTables::bucket_of(MM, addresses[0]), &HostWait)
        .unwrap();
    let mut woken = [const { WakeRecord::Empty }; 1];
    assert_eq!(
        zone.wake(&guard, MM, addresses[0], u32::MAX, 1, &mut woken),
        1
    );
    drop(guard);
    let ready = woken[0].take_ready(&HostWait, &|owned| {
        let _ = owned.into_parts();
    });
    let taken = crate::lock_order::taken();
    assert_eq!(ready.map(|r| r.id), Some(record));
    assert_eq!(zone.record(record).entry_count(), 0, "both entries freed");
    assert_eq!(zone.timer_deadline(SLOT), None, "the park's timer is gone");
    assert_placed_after_bucket(taken, 0, 1);
}

/// #3191, timer expiry against a host claim: once the timed park left its
/// bucket in `Transferring` custody, a host claimant (a signal) that comes
/// before the expiry places it only records its request. The expiry then
/// hands the thread to the host through the completion chain and reports
/// the host boundary it owes, never dropping the record or queueing a thread
/// the host now owns. The test holds the slot's run-queue lock to stop the
/// expiry between the bucket and the slot.
#[test]
fn a_timer_expiry_a_host_claim_overtakes_hands_the_thread_to_the_host() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let timed = el1_park(&zone, SLOT, 1, 0x4000, 500);
    let seq = zone.record(timed).claim().seq();
    let bucket = ZoneTables::bucket_of(MM, 0x4000);
    let held_passes = OwedPasses::new();
    let (attempted, probe) = std::sync::mpsc::sync_channel(1);
    let (expired, effects) = std::thread::scope(|scope| {
        // Held inside the scope, so a failed assertion releases it before
        // the scope joins the expiry thread.
        let held = zone.slot_lock(SLOT, &HostWait, &held_passes).unwrap();
        let expiry = scope.spawn(|| {
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| {
                *observer = Some(Box::new(move |slot| {
                    if slot == SLOT {
                        let _ = attempted.try_send(());
                    }
                }));
            });
            let mut effects = WakeEffects::default();
            let expired = zone.expire_timer(
                SLOT,
                500,
                0xdead_beef,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
                &mut effects,
            );
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| *observer = None);
            (expired, effects)
        });
        probe
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(
            zone.lock(bucket, &BoundedSpin(0)).is_some(),
            "the expiry waits for the run queue with the futex bucket held"
        );
        assert_eq!(
            zone.claim_for_host(
                zone.record_ref(timed),
                None,
                Handback::Signal,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            ),
            HostClaim::Deferred,
            "the expiry owns the collected park"
        );
        drop(held);
        expiry.join().unwrap()
    });
    assert_eq!(expired, Ok(true));
    assert!(
        effects.handed_to_host && effects.owes_host_boundary(),
        "the expiry reports the host boundary it owes: {effects:?}"
    );
    assert_eq!(
        zone.slot(SLOT).queued(),
        0,
        "never queued once the host claimed it"
    );
    let mut handed = Vec::new();
    zone.take_completion_handbacks(&HostWait, &mut |r| handed.push(r.id));
    assert_eq!(handed, [timed], "the host boundary hands it over once");
    assert_eq!(zone.record(timed).claim(), Claim::Host { seq });
    assert_eq!(zone.record(timed).result(), 0xdead_beef);
}

/// #3191, the delivery window: a wake collected under its bucket keeps the
/// record in `Transferring` custody, with the bucket free, until delivery
/// places it. A host claimant (a signal, a group stop, a cancel) that comes
/// in that window only records its request (`Deferred`); delivery must then
/// hand the thread to the host rather than drop it (a lost wake: the thread
/// never runs again). Runs `deliver` on its own thread, stopped at its first
/// lock of `held`'s run queue (which a delivery takes only after it released
/// the bucket), and claims `record` for the host with `kind` there.
fn overtake_delivery<R: Send>(
    zone: &ZoneTables,
    record: RecordId,
    held: SlotId,
    kind: Handback,
    deliver: impl FnOnce() -> R + Send,
) -> R {
    let bucket = ZoneTables::bucket_of(MM, 0x4000);
    let held_passes = OwedPasses::new();
    let (attempted, probe) = std::sync::mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        // Held inside the scope, so a failed assertion releases it before
        // the scope joins the delivering thread.
        let guard = zone.slot_lock(held, &HostWait, &held_passes).unwrap();
        let delivery = scope.spawn(move || {
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| {
                *observer = Some(Box::new(move |slot| {
                    if slot == held {
                        let _ = attempted.try_send(());
                    }
                }));
            });
            let delivered = deliver();
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| *observer = None);
            delivered
        });
        probe
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the delivery reaches the run queue");
        assert!(
            zone.lock(bucket, &BoundedSpin(0)).is_some(),
            "the delivery runs with the futex bucket released"
        );
        assert!(
            matches!(zone.record(record).claim(), Claim::Transferring { .. }),
            "the collected park waits in transfer custody: {:?}",
            zone.record(record).claim()
        );
        assert_eq!(
            zone.claim_for_host(
                zone.record_ref(record),
                None,
                kind,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new(),
            ),
            HostClaim::Deferred,
            "the delivery owns the collected park"
        );
        drop(guard);
        delivery.join().unwrap()
    })
}

/// What an overtaken delivery must leave: never queued in the guest; for a
/// signal (or any host request), the thread handed to the host once, host
/// owned, resuming with its wake's `result`; for a cancel, the record
/// retired by the hand-off, never handed to a continuation.
#[track_caller]
fn assert_overtaken_handed_over(
    zone: &ZoneTables,
    record: RecordId,
    seq: u32,
    kind: Handback,
    result: u64,
    handed: &[RecordId],
) {
    for slot in [SLOT, OTHER] {
        assert_eq!(
            zone.slot(slot).queued(),
            0,
            "never queued once the host claimed it"
        );
    }
    if kind == Handback::Cancelled {
        assert_eq!(handed, [], "a cancelled transfer has no continuation");
        assert_eq!(
            zone.record(record).claim(),
            Claim::Free,
            "the hand-off retires the cancelled record"
        );
        return;
    }
    assert_eq!(handed, [record], "the hand-off hands it over once");
    assert_eq!(zone.record(record).claim(), Claim::Host { seq });
    assert_eq!(zone.record(record).handback(), Some(Handback::Woken));
    assert_eq!(zone.record(record).result(), result);
}

/// An EL1 futex wake ([`ZoneTables::wake_placed`]) that a host claim of
/// `kind` overtakes between its bucket and its run-queue lock.
fn overtaken_el1_wake(kind: Handback) {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let parked = el1_park(&zone, SLOT, 1, 0x4000, 500);
    let seq = zone.record(parked).claim().seq();
    zone.record(parked).seed_result_for_test(0x5a5a);
    let (woken, effects) = overtake_delivery(&zone, parked, SLOT, kind, || {
        let guard = zone.short_lock(ZoneTables::bucket_of(MM, 0x4000), &crate::ShortLockSpin);
        let mut effects = WakeEffects::default();
        let woken = zone.wake_placed(guard, MM, 0x4000, u32::MAX, 1, SLOT, &mut effects);
        (woken, effects)
    });
    assert_eq!(woken, 1);
    assert!(
        effects.handed_to_host && effects.owes_host_boundary(),
        "the wake reports the host boundary it owes: {effects:?}"
    );
    assert_eq!(zone.timer_deadline(SLOT), None, "the park's timer is gone");
    let mut handed = Vec::new();
    zone.take_completion_handbacks(&HostWait, &mut |r| handed.push(r.id));
    assert_overtaken_handed_over(&zone, parked, seq, kind, 0, &handed);
}

/// #3191 audit P0 (`deliver_collected_owing`): a signal that claims a park
/// an EL1 wake collected, before the wake placed it, gets the woken thread
/// handed to the host (with `FUTEX_WAIT`'s 0), never dropped.
#[test]
fn an_el1_wake_a_signal_overtakes_hands_the_thread_to_the_host() {
    overtaken_el1_wake(Handback::Signal);
}

/// The same, for a cancel: the hand-off retires the record.
#[test]
fn an_el1_wake_a_cancel_overtakes_retires_the_record() {
    overtaken_el1_wake(Handback::Cancelled);
}

/// The carrier's placing futex wake ([`ZoneTables::wake_host`]) that a host
/// claim of `kind` overtakes between its bucket and its run-queue lock.
fn overtaken_host_wake(kind: Handback) {
    let zone = zone();
    enter(&zone, OTHER, 1);
    let parked = el1_park(&zone, OTHER, 1, 0x4000, 500);
    let seq = zone.record(parked).claim().seq();
    zone.record(parked).seed_result_for_test(0x5a5a);
    let (woken, handed, placed) = overtake_delivery(&zone, parked, OTHER, kind, || {
        host_wake(&zone, 0x4000, 1, true)
    });
    assert_eq!(woken, 1);
    assert_eq!(placed, [], "never placed once the host claimed it");
    assert_eq!(zone.timer_deadline(OTHER), None, "the park's timer is gone");
    assert_overtaken_handed_over(&zone, parked, seq, kind, 0, &handed);
}

/// #3191 audit P0 (`deliver_host_wake`'s `Placement::Lost`): a signal that
/// claims a park the carrier's wake collected, before the wake placed it in
/// the guest, gets the woken thread handed to the host, never dropped.
#[test]
fn a_host_wake_a_signal_overtakes_hands_the_thread_to_the_host() {
    overtaken_host_wake(Handback::Signal);
}

/// The same, for a cancel: the hand-off retires the record.
#[test]
fn a_host_wake_a_cancel_overtakes_retires_the_record() {
    overtaken_host_wake(Handback::Cancelled);
}

/// A signal's futex interruption ([`ZoneTables::interrupt_parked_futex`])
/// that a second host claim of `kind` overtakes between the park's bucket
/// and its run-queue lock.
fn overtaken_interruption(kind: Handback) {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let parked = el1_park(&zone, SLOT, 1, 0x4000, 500);
    let seq = zone.record(parked).claim().seq();
    let eintr = (-4i64) as u64;
    let (interrupted, effects) = overtake_delivery(&zone, parked, SLOT, kind, || {
        let mut effects = WakeEffects::default();
        let interrupted = zone.interrupt_parked_futex(
            zone.record_ref(parked),
            SLOT,
            eintr,
            &ShortLockSpin,
            &mut effects,
            &OwedPasses::new(),
            |_| {},
        );
        (interrupted, effects)
    });
    assert!(interrupted);
    assert!(
        effects.handed_to_host && effects.owes_host_boundary(),
        "the interruption reports the host boundary it owes: {effects:?}"
    );
    assert_eq!(zone.timer_deadline(SLOT), None, "the park's timer is gone");
    let mut handed = Vec::new();
    zone.take_completion_handbacks(&HostWait, &mut |r| handed.push(r.id));
    assert_overtaken_handed_over(&zone, parked, seq, kind, eintr, &handed);
}

/// #3191 audit P0 (`interrupt_parked_futex`): a group stop that claims a
/// park a signal's interruption collected, before it placed the thread,
/// gets the thread handed to the host with `-EINTR`, never dropped.
#[test]
fn a_futex_interruption_a_group_stop_overtakes_hands_the_thread_to_the_host() {
    overtaken_interruption(Handback::GroupStop);
}

/// The same, for a cancel: the hand-off retires the record.
#[test]
fn a_futex_interruption_a_cancel_overtakes_retires_the_record() {
    overtaken_interruption(Handback::Cancelled);
}

/// An EL1 futex wake through the production entry ([`ZoneTables::wake_placed`],
/// which ARM's `wake_word` and x86's CPL0 futex wake call), of up to `count`
/// waiters on `0x4000`, by the thread on `waker`.
fn el1_wake(zone: &ZoneTables, waker: SlotId, count: u32) -> u32 {
    let guard = zone.short_lock(ZoneTables::bucket_of(MM, 0x4000), &crate::ShortLockSpin);
    zone.wake_placed(
        guard,
        MM,
        0x4000,
        u32::MAX,
        count,
        waker,
        &mut WakeEffects::default(),
    )
}

/// The carrier's futex wake through its production entry
/// ([`ZoneTables::wake_host`], under the kernel's `el1_zone` wake), placing
/// in the guest; `waker` is unused (the host has no slot).
fn carrier_wake(zone: &ZoneTables, _waker: SlotId, count: u32) -> u32 {
    host_wake(zone, 0x4000, count, true).0
}

/// Two wakers race: the first (`wake(SLOT, first)`, on its own thread)
/// stops at its first run-queue lock, which a wake takes only after it
/// released the bucket, to place what it collected; the second
/// (`wake(OTHER, second)`) runs to completion meanwhile, and then the first
/// goes on. Returns both wakes' counts. A wake that collects its whole count
/// under one bucket hold has nothing left to take after the second; one that
/// re-takes the bucket for more has.
fn racing_wakes(
    zone: &ZoneTables,
    (first, second): (u32, u32),
    wake: fn(&ZoneTables, SlotId, u32) -> u32,
) -> (u32, u32) {
    let timeout = std::time::Duration::from_secs(5);
    let (placing, first_placing) = std::sync::mpsc::sync_channel::<()>(1);
    let (second_done, wait_second) = std::sync::mpsc::sync_channel::<()>(1);
    std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            let paused = std::cell::Cell::new(false);
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| {
                *observer = Some(Box::new(move |_| {
                    if !paused.replace(true) {
                        placing.send(()).unwrap();
                        wait_second
                            .recv_timeout(timeout)
                            .expect("the second waker finishes");
                    }
                }));
            });
            let woken = wake(zone, SLOT, first);
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| *observer = None);
            woken
        });
        first_placing
            .recv_timeout(timeout)
            .expect("the first waker places what it collected");
        let second = wake(zone, OTHER, second);
        second_done.send(()).unwrap();
        (first.join().unwrap(), second)
    })
}

/// #3191, `FUTEX_WAKE(n)` is one atomic operation (futex(2)): a racing
/// waker can't split one wake's count. Nine waiters on one word, and two
/// EL1 wakers asking for nine each, the second running while the first
/// places its wakes: in any serial order one waker wakes all nine and the
/// other none. A wake that re-takes the bucket after a batch of eight
/// answers 8 and 1, which no serial order gives.
#[test]
fn racing_el1_futex_wakes_never_split_one_wakes_count() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let waiters: Vec<_> = (0..9).map(|tid| park(&zone, 100 + tid, 0x4000)).collect();
    assert_eq!(
        racing_wakes(&zone, (9, 9), el1_wake),
        (9, 0),
        "the first wake's count was split with the second's"
    );
    for record in waiters {
        assert!(
            matches!(zone.record(record).claim(), Claim::Queued { slot, .. } if slot == SLOT),
            "the first waker woke every waiter: {:?}",
            zone.record(record).claim()
        );
    }
}

/// #3191, the same with eighteen waiters and two wakes of nine: both wakes
/// get nine either way, so the witness is which nine. Carrick's buckets wake
/// in queue order (futex(2) leaves the choice of waiters unspecified), so in
/// a serial order each waker wakes a FIFO run of nine; each queues what it
/// woke on its own slot. A wake re-taking the bucket after
/// eight leaves the first waker waiters 1 to 8 and 18.
#[test]
fn racing_el1_futex_wakes_each_wake_a_fifo_run() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let waiters: Vec<_> = (0..18).map(|tid| park(&zone, 100 + tid, 0x4000)).collect();
    assert_eq!(racing_wakes(&zone, (9, 9), el1_wake), (9, 9));
    let slots: Vec<_> = waiters
        .iter()
        .map(|&record| match zone.record(record).claim() {
            Claim::Queued { slot, .. } => slot,
            other => panic!("every waiter is woken: {other:?}"),
        })
        .collect();
    let expected: Vec<_> = (0..18).map(|n| if n < 9 { SLOT } else { OTHER }).collect();
    assert_eq!(
        slots, expected,
        "each waker woke a FIFO run of nine (SLOT first, then OTHER)"
    );
}

/// #3191, the carrier's futex wake (`wake_host`) keeps its count whole too.
#[test]
fn racing_carrier_futex_wakes_never_split_one_wakes_count() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    for tid in 0..9 {
        park(&zone, 100 + tid, 0x4000);
    }
    assert_eq!(
        racing_wakes(&zone, (9, 9), carrier_wake),
        (9, 0),
        "the first wake's count was split with the second's"
    );
}

type SlotLockObserver = Box<dyn Fn(SlotId)>;

std::thread_local! {
    static SLOT_LOCK_OBSERVER: std::cell::RefCell<Option<SlotLockObserver>> = const { std::cell::RefCell::new(None) };
    static SLOT_LOCK_PROBES: std::cell::RefCell<Option<Vec<SlotId>>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn observe_slot_lock(slot: SlotId) {
    SLOT_LOCK_OBSERVER.with_borrow(|observer| {
        if let Some(observer) = observer {
            observer(slot);
        }
    });
    SLOT_LOCK_PROBES.with_borrow_mut(|probes| {
        if let Some(probes) = probes {
            probes.push(slot);
        }
    });
}

#[test]
fn claim_for_el1_probes_a_busy_candidate_only_once() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let (record, seq) = park_pinned(&zone, 3, 0x4000, 1 << 1);
    let held_passes = OwedPasses::new();
    let held = zone.slot_lock(OTHER, &HostWait, &held_passes).unwrap();
    SLOT_LOCK_PROBES.with_borrow_mut(|probes| *probes = Some(Vec::new()));
    let result = zone.claim_for_el1_with_wait(
        (record, Claim::Parked { seq }, 0),
        SLOT,
        &mut WakeEffects::default(),
        || {},
        true,
    );
    let probes = SLOT_LOCK_PROBES.with_borrow_mut(Option::take).unwrap();
    assert!(!result);
    assert_eq!(
        probes,
        [OTHER],
        "one probe per distinct slot under the object lock"
    );
    drop(held);
    assert!(zone.claim_for_el1_with_wait(
        (record, Claim::Parked { seq }, 0),
        SLOT,
        &mut WakeEffects::default(),
        || {},
        true
    ));
}

#[test]
fn native_handback_admits_a_stepped_away_allowed_driver() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    assert!(zone.step_away(
        OTHER,
        u64::from(OTHER.raw()) + 1,
        &mut |_| {},
        &mut |_| {},
        &OwedPasses::new()
    ));
    for last in [None, Some(SLOT)] {
        let (record, _) = park_pinned(&zone, 3, 0x4000, 1 << 1);
        let reference = zone.record_ref(record);
        zone.record(record).native_owned.store(1, Ordering::Release);
        zone.record(record)
            .last_slot
            .store(last.map_or(0, SlotId::plus_one), Ordering::Relaxed);
        assert_eq!(
            zone.claim_for_host(
                reference,
                None,
                Handback::Woken,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Claimed
        );
        let NativePlacement::Placed(placement) = zone
            .place_native_handback(reference, &OwedPasses::new())
            .expect("retained completion")
        else {
            panic!("expected driven placement")
        };
        assert_eq!(placement.slot, OTHER);
        assert_eq!(zone.slot(SLOT).queued(), 0);
        assert_eq!(
            zone.claim_for_host(
                reference,
                None,
                Handback::Cancelled,
                &HostWait,
                &|owned| {
                    let _ = owned.into_parts();
                },
                &OwedPasses::new()
            ),
            HostClaim::Claimed
        );
        zone.free_record(record);
    }
}

fn held_completion(zone: &ZoneTables) -> (RecordRef, u32) {
    let (record, seq) = park_pinned(zone, 53, 0x4000, 1 << 1);
    zone.record(record).native_owned.store(1, Ordering::Release);
    let reference = zone.record_ref(record);
    assert_eq!(
        zone.claim_for_host(
            reference,
            None,
            Handback::Woken,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    assert_eq!(
        zone.place_native_handback(reference, &OwedPasses::new()),
        Some(NativePlacement::Held)
    );
    (reference, seq)
}

#[test]
fn a_published_driver_places_a_held_completion_exactly_once() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let (record, seq) = held_completion(&zone);
    zone.drive(OTHER, 8, &OwedPasses::new());
    zone.publish_slot(OTHER, MM, Some(1), 0, &OwedPasses::new());
    assert_eq!(
        zone.record(record.id).claim(),
        Claim::Queued { slot: OTHER, seq }
    );
    zone.publish_slot(OTHER, MM, Some(1), 0, &OwedPasses::new());
    assert_eq!(zone.slot(OTHER).queued(), 1);
}

#[test]
fn a_held_completion_can_be_cancelled_and_reused_before_a_trigger() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let (record, _) = held_completion(&zone);
    assert_eq!(
        zone.claim_for_host(
            record,
            None,
            Handback::Cancelled,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    zone.free_record(record.id);
    let reused = zone.alloc_record(identity(70)).unwrap();
    assert_eq!(reused, record.id);
    assert_ne!(zone.record_ref(reused).incarnation, record.incarnation);
    let before = zone.record(reused).claim();
    zone.drive(OTHER, 8, &OwedPasses::new());
    zone.publish_slot(OTHER, MM, Some(1), 0, &OwedPasses::new());
    assert_eq!(zone.record(reused).claim(), before);
    assert_eq!(zone.slot(OTHER).queued(), 0);
}

#[test]
fn an_affinity_change_places_a_held_completion() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let (record, seq) = held_completion(&zone);
    zone.record(record.id).set_affinity(1);
    let mut effects = WakeEffects::default();
    zone.probe_held(&mut effects);
    assert_eq!(
        zone.record(record.id).claim(),
        Claim::Queued { slot: SLOT, seq }
    );
    zone.probe_held(&mut effects);
    assert_eq!(zone.slot(SLOT).queued(), 1);
}

#[test]
fn a_signal_claims_held_custody_without_overwriting_the_wake_result() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let (record, seq) = held_completion(&zone);
    assert_eq!(
        zone.claim_for_host(
            record,
            Some(seq),
            Handback::Signal,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    assert_eq!(zone.record(record.id).handback(), Some(Handback::Woken));
    assert_eq!(zone.record(record.id).result(), 0);
    assert_eq!(
        zone.place_native_handback(record, &OwedPasses::new()),
        Some(NativePlacement::Held)
    );
}

#[test]
fn held_affinity_probe_busy_once_then_success() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let (record, seq) = held_completion(&zone);
    zone.record(record.id).set_affinity(1);
    let held_passes = OwedPasses::new();
    let lock = zone.slot_lock(SLOT, &HostWait, &held_passes).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        let probe = scope.spawn(|| {
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| {
                *observer = Some(Box::new(move |slot| {
                    if slot == SLOT {
                        tx.send(()).unwrap();
                    }
                }))
            });
            zone.probe_held(&mut WakeEffects::default());
            SLOT_LOCK_OBSERVER.with_borrow_mut(|observer| *observer = None);
        });
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(zone.record(record.id).claim(), Claim::Held { seq });
        drop(lock);
        probe.join().unwrap();
    });
    assert_eq!(
        zone.record(record.id).claim(),
        Claim::Queued { slot: SLOT, seq }
    );
    assert_eq!(zone.slot(SLOT).queued(), 1);
}

#[test]
fn held_affinity_placement_on_an_away_owner_kicks_live_peers() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    enter(&zone, THIRD, 1);
    assert!(zone.step_away(
        OTHER,
        u64::from(OTHER.raw()) + 1,
        &mut |_| {},
        &mut |_| {},
        &OwedPasses::new()
    ));
    host_publish(&zone, THIRD, MM + 1, Some(1), 0);
    let (id, seq) = park_pinned(&zone, 75, 0x4000, 1 << 2);
    zone.record(id).native_owned.store(1, Ordering::Release);
    let record = zone.record_ref(id);
    assert_eq!(
        zone.claim_for_host(
            record,
            None,
            Handback::Woken,
            &HostWait,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new()
        ),
        HostClaim::Claimed
    );
    assert_eq!(
        zone.place_native_handback(record, &OwedPasses::new()),
        Some(NativePlacement::Held)
    );
    zone.record(id).set_affinity(1 << 1);
    let mut effects = WakeEffects::default();
    zone.probe_held(&mut effects);
    assert_eq!(zone.record(id).claim(), Claim::Queued { slot: OTHER, seq });
    assert!(effects.sgi_slots().any(|slot| slot == THIRD));
    assert!(zone.take_resched(THIRD));
}

/// Whether `record` is linked on `slot`'s run queue.
fn linked_on(zone: &ZoneTables, slot: SlotId, record: RecordId) -> bool {
    let mut cursor = zone.slot(slot).head.load(Ordering::Acquire);
    let mut steps = 0;
    while cursor != NIL && steps < ZONE_RECORDS {
        if cursor == record.raw() {
            return true;
        }
        cursor = zone.records[cursor as usize].next.load(Ordering::Acquire);
        steps += 1;
    }
    false
}

/// #2928: two vCPUs run the x86 scheduler loop over one address space
/// (timer expiry, an idle scan that steals, futex wakes across slots, the
/// pre-resume migration, preemption and timed parks). A record whose claim
/// says `Queued { slot }` must be linked on that slot's run queue whenever
/// no scheduler step is in flight: one that is not is runnable work no vCPU
/// will ever take (go vet hung with both slots in WFI and such a record).
/// The owed-pass sink of a stress thread whose idle CPUs never sleep:
/// each spins straight into its next scan, so a pass a release owes it is
/// already served, and the sink delivers it nowhere when it drops (#3117:
/// an idle steal on a busy victim now enrols at once instead of spinning).
#[derive(Default)]
struct SpinningPasses(OwedPasses);

impl core::ops::Deref for SpinningPasses {
    type Target = OwedPasses;

    fn deref(&self) -> &OwedPasses {
        &self.0
    }
}

impl Drop for SpinningPasses {
    fn drop(&mut self) {
        core::mem::take(&mut self.0).deliver(|_| {});
    }
}

#[test]
fn two_slots_never_leave_a_queued_record_off_its_run_queue() {
    use std::sync::atomic::AtomicU64 as StdAtomicU64;
    const THREADS: u64 = 6;
    const STEPS: usize = 200_000;
    const ADDRESSES: [u64; 3] = [0x1000, 0x1004, 0x1008];
    let zone: Arc<Box<ZoneTables>> = Arc::new(zone());
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let records: Vec<RecordId> = (0..THREADS)
        .map(|t| park(&zone, t + 1, ADDRESSES[t as usize % ADDRESSES.len()]))
        .collect();
    for uaddr in ADDRESSES {
        let _ = wake(&zone, uaddr, u32::MAX, Waker::El1 { slot: SLOT });
    }
    let now = Arc::new(StdAtomicU64::new(1));
    let cpus: Vec<_> = [(SLOT, 0x9e37_79b9_u64), (OTHER, 0x85eb_ca6b_u64)]
        .into_iter()
        .map(|(slot, seed)| {
            let zone = Arc::clone(&zone);
            let now = Arc::clone(&now);
            std::thread::spawn(move || {
                let mut rng = seed;
                let mut next = move || {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    rng
                };
                let mut held: Vec<RecordId> = Vec::new();
                for _ in 0..STEPS {
                    let tick = now.fetch_add(1, Ordering::SeqCst);
                    let mut expiry = WakeEffects::default();
                    let _ = zone.expire_timer_and_rearm(
                        slot,
                        tick,
                        110,
                        1,
                        &|owned| {
                            let _ = owned.into_parts();
                        },
                        &SpinningPasses::default(),
                        &mut expiry,
                    );
                    // An expiry a host claim overtook handed its thread to
                    // the completion chain: settle the boundary it owes.
                    if expiry.handed_to_host {
                        zone.take_completion_handbacks(&HostWait, &mut |r| held.push(r.id));
                    }
                    held.retain(|record| {
                        zone.place_from_host(*record, &SpinningPasses::default())
                            .is_none()
                    });
                    if next() % 64 == 0 {
                        // An exit: the executor holds the stopped vCPU and
                        // moves its EL0-ready queue to slots in the guest.
                        zone.leave_guest(slot, &HostWait, &SpinningPasses::default());
                        zone.relocate(
                            slot,
                            None,
                            &mut |record, discard| {
                                assert!(!discard);
                                if zone
                                    .place_from_host(record.id, &SpinningPasses::default())
                                    .is_none()
                                {
                                    held.push(record.id);
                                }
                            },
                            &mut |_| {},
                            &SpinningPasses::default(),
                        );
                        zone.enter_guest(slot);
                    }
                    let Some(switched) = zone.take_idle_work(slot, &SpinningPasses::default())
                    else {
                        if zone.enter_idle(slot, true, &SpinningPasses::default()) {
                            for _ in 0..16 {
                                core::hint::spin_loop();
                            }
                        }
                        zone.leave_idle(slot);
                        continue;
                    };
                    zone.leave_idle(slot);
                    let record = switched.record();
                    let _ = zone.commit_switch_in(slot, switched);
                    let roll = next();
                    if roll % 2 == 0 {
                        let uaddr = ADDRESSES[(roll >> 8) as usize % ADDRESSES.len()];
                        let guard = zone
                            .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
                            .unwrap();
                        let mut effects = WakeEffects::default();
                        let list = zone.collect_wakes(&guard, MM, uaddr, u32::MAX, 1, slot);
                        let ids: Vec<RecordId> = list.records();
                        list.release(guard).deliver(&mut effects);
                        // A wake the host flagged between collection and
                        // delivery went to the completion chain: the waker
                        // owes the host boundary that publishes it.
                        // The chain may also hold an expiry's handoff.
                        if effects.handed_to_host {
                            zone.take_completion_handbacks(&HostWait, &mut |r| {
                                if !ids.contains(&r.id) {
                                    held.push(r.id);
                                }
                            });
                        }
                        for id in ids {
                            if matches!(zone.record(id).claim(), Claim::Host { .. })
                                && zone
                                    .place_from_host(id, &SpinningPasses::default())
                                    .is_none()
                            {
                                held.push(id);
                            }
                        }
                    }
                    // x86 migrates queued work before every resume.
                    zone.migrate_queued(slot, &mut WakeEffects::default());
                    if roll % 3 == 0 && zone.runnable_head(slot).is_some() {
                        assert!(
                            zone.requeue_preempted(slot, record, &SpinningPasses::default())
                                .is_queued()
                        );
                        continue;
                    }
                    let uaddr = ADDRESSES[(roll >> 16) as usize % ADDRESSES.len()];
                    let guard = zone
                        .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
                        .unwrap();
                    let seq = zone.next_seq(record);
                    // Every park is timed (Go's timed futex sleeps), so the
                    // population keeps running; a busy timer node keeps the
                    // thread runnable instead.
                    if zone.arm_timer(slot, record, seq).is_err() {
                        drop(guard);
                        assert!(
                            zone.requeue_preempted(slot, record, &SpinningPasses::default())
                                .is_queued()
                        );
                        continue;
                    }
                    zone.enqueue(&guard, record, seq, MM, uaddr, u32::MAX, 0)
                        .unwrap();
                    zone.set_deadline(record, tick + 1 + (roll >> 24) % 64);
                    if !zone.publish_guest_park(&guard, slot, record, seq) {
                        // A host request closed park admission: hand the
                        // running record back, as the exit path does.
                        drop(guard);
                        assert_eq!(
                            zone.handback_current(slot, record),
                            CurrentHandback::HandedBack
                        );
                        if zone
                            .place_from_host(record, &SpinningPasses::default())
                            .is_none()
                        {
                            held.push(record);
                        }
                        continue;
                    }
                    drop(guard);
                    zone.clear_current(slot);
                }
                held
            })
        })
        .collect();
    let host = {
        let zone = Arc::clone(&zone);
        let records = records.clone();
        std::thread::spawn(move || {
            let mut rng = 0xc2b2_ae35_u64;
            let mut held: Vec<RecordId> = Vec::new();
            for _ in 0..STEPS / 8 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                held.retain(|record| {
                    zone.place_from_host(*record, &SpinningPasses::default())
                        .is_none()
                });
                let record = records[rng as usize % records.len()];
                if rng.is_multiple_of(4) {
                    // A host futex wake that places in the guest.
                    let uaddr = ADDRESSES[(rng >> 8) as usize % ADDRESSES.len()];
                    let guard = zone
                        .lock(ZoneTables::bucket_of(MM, uaddr), &HostWait)
                        .unwrap();
                    let mut handed = Vec::new();
                    zone.wake_host(
                        guard,
                        MM,
                        uaddr,
                        u32::MAX,
                        1,
                        true,
                        &mut |transfer| handed.push(transfer),
                        &mut |_| {},
                        &SpinningPasses::default(),
                    );
                    for transfer in handed {
                        if let Some(ready) = transfer.finish(&HostWait, &|owned| {
                            let _ = owned.into_parts();
                        }) && zone
                            .place_from_host(ready.id, &SpinningPasses::default())
                            .is_none()
                        {
                            held.push(ready.id);
                        }
                    }
                } else if rng % 4 == 1 {
                    // A signal for a thread in the guest.
                    let reference = zone.record_ref(record);
                    if zone.claim_for_host(
                        reference,
                        None,
                        Handback::Signal,
                        &HostWait,
                        &|owned| {
                            let _ = owned.into_parts();
                        },
                        &SpinningPasses::default(),
                    ) == HostClaim::Claimed
                        && zone
                            .place_from_host(record, &SpinningPasses::default())
                            .is_none()
                    {
                        held.push(record);
                    }
                }
                std::thread::yield_now();
            }
            held
        })
    };
    let mut held: Vec<RecordId> = cpus
        .into_iter()
        .flat_map(|cpu| cpu.join().unwrap())
        .collect();
    held.extend(host.join().unwrap());
    let counters = &zone.counters;
    std::eprintln!(
        "switches={} steals={} migrations={} preemptions={} wakes={} cross={} timeouts={}",
        counters.el1_switches.load(Ordering::Relaxed),
        counters.el1_steals.load(Ordering::Relaxed),
        counters.el1_migrations.load(Ordering::Relaxed),
        counters.el1_preemptions.load(Ordering::Relaxed),
        counters.el1_wakes.load(Ordering::Relaxed),
        counters.el1_cross_wakes.load(Ordering::Relaxed),
        counters.el1_timeouts.load(Ordering::Relaxed),
    );
    for record in &records {
        match zone.record(*record).claim() {
            Claim::Queued { slot, .. } => assert!(
                linked_on(&zone, slot, *record),
                "record {record:?} is Queued on {slot:?} but on no run queue: {}",
                {
                    let mut census = std::string::String::new();
                    zone.write_census(&mut census).unwrap();
                    census
                }
            ),
            Claim::Parked { .. } => {}
            Claim::Host { .. } => assert!(held.contains(record), "{record:?}"),
            other => panic!("record {record:?}: {other:?}"),
        }
    }
}

/// #3117 pre-review P0s: a slot lock's release that owes an enrolled idle
/// scan a pass fills its caller's sink, and that sink can never be dropped
/// with the pass still owed, in any build. A release build used to forget it
/// (the check was a `debug_assert!`), so a lost claim's dropped pass was a
/// silent lost wake there.
#[test]
#[should_panic(expected = "an owed idle-scan pass was dropped undelivered")]
fn a_lock_release_owing_a_scan_pass_cannot_be_dropped_undelivered() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let queued = zone.alloc_record(identity(70)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, queued, &OwedPasses::new())
            .is_queued()
    );
    let passes = OwedPasses::new();
    let held = zone.slot_lock(SLOT, &HostWait, &passes).unwrap();
    // OTHER's idle scan finds SLOT's lock busy and enrols on its release.
    assert!(zone.take_idle_work(OTHER, &OwedPasses::new()).is_none());
    drop(held);
    assert!(passes.owes(OTHER), "the release owes the enrolled scan");
    drop(passes);
}

#[test]
fn authenticate_live_native_owner_requires_incarnation_ownership_and_full_identity() {
    let zone = zone();
    let mut id = identity(71);
    id.tid = 0x8000_0000_0000_1234;
    id.serial = 0x9000_0000_0000_5678;
    id.mm = 0xa000_0000_0000_9abc;
    id.generation = 0xb000_0000_0000_def0;
    id.control_slot = 0xffff_8000_0001_2340;
    let record_id = zone.alloc_record(id).expect("alloc record");
    let record = zone.record(record_id);
    let expected = RecordRef {
        id: record_id,
        incarnation: record.incarnation(),
    };

    // Host-owned record must not authenticate before mark_native_owned.
    assert!(
        record
            .authenticate_live_native_owner(
                expected,
                id.tid,
                id.serial,
                id.mm,
                id.generation,
                id.control_slot,
            )
            .is_none(),
        "non-native-owned record must not authenticate"
    );

    assert!(zone.mark_native_owned(record_id));
    let proof = record
        .authenticate_live_native_owner(
            expected,
            id.tid,
            id.serial,
            id.mm,
            id.generation,
            id.control_slot,
        )
        .expect("exact live native-owned record authenticates");
    assert_eq!(proof.record(), expected);
    assert_eq!(proof.tid(), id.tid);
    assert_eq!(proof.serial(), id.serial);
    assert_eq!(proof.mm(), id.mm);
    assert_eq!(proof.generation(), id.generation);
    assert_eq!(proof.control_slot(), id.control_slot);

    // Every individual mismatch must be rejected.
    let wrong_incarnation = RecordRef {
        id: record_id,
        incarnation: expected.incarnation.wrapping_add(1),
    };
    assert!(
        record
            .authenticate_live_native_owner(
                wrong_incarnation,
                id.tid,
                id.serial,
                id.mm,
                id.generation,
                id.control_slot,
            )
            .is_none()
    );
    assert!(
        record
            .authenticate_live_native_owner(
                expected,
                id.tid ^ 1,
                id.serial,
                id.mm,
                id.generation,
                id.control_slot,
            )
            .is_none()
    );
    assert!(
        record
            .authenticate_live_native_owner(
                expected,
                id.tid,
                id.serial ^ 1,
                id.mm,
                id.generation,
                id.control_slot,
            )
            .is_none()
    );
    assert!(
        record
            .authenticate_live_native_owner(
                expected,
                id.tid,
                id.serial,
                id.mm ^ 1,
                id.generation,
                id.control_slot,
            )
            .is_none()
    );
    assert!(
        record
            .authenticate_live_native_owner(
                expected,
                id.tid,
                id.serial,
                id.mm,
                id.generation ^ 1,
                id.control_slot,
            )
            .is_none()
    );
    assert!(
        record
            .authenticate_live_native_owner(
                expected,
                id.tid,
                id.serial,
                id.mm,
                id.generation,
                id.control_slot ^ 0x10,
            )
            .is_none()
    );

    // Retirement advances incarnation and revokes the old RecordRef.
    zone.free_record(record_id);
    assert!(
        record
            .authenticate_live_native_owner(
                expected,
                id.tid,
                id.serial,
                id.mm,
                id.generation,
                id.control_slot,
            )
            .is_none(),
        "retired record must not authenticate"
    );
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "switched-in wake was not settled")]
fn dropped_switch_in_with_wake_panics() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let record = park(&zone, 11, 0x1000);
    assert_eq!(wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT }), [record]);
    let switched = zone.switch_in_full(SLOT, &OwedPasses::new()).unwrap();
    core::mem::drop(switched);
}

#[test]
fn pending_switch_in_cannot_unswitch_until_the_wake_is_settled() {
    let zone = zone();
    let passes = OwedPasses::new();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let record = el1_park(&zone, SLOT, 11, 0x1000, 500);
    let result = 0xe319_5b70_8c42_d6af;
    assert_eq!(
        zone.expire_timer(
            SLOT,
            500,
            result,
            &|owned| {
                let _ = owned.into_parts();
            },
            &passes,
            &mut WakeEffects::default()
        ),
        Ok(true)
    );
    let switched = zone.switch_in_full(SLOT, &passes).unwrap();
    let local = zone.alloc_record(identity(12)).unwrap();
    let remote = zone.alloc_record(identity(13)).unwrap();
    assert!(zone.requeue_preempted(SLOT, local, &passes).is_queued());
    assert!(zone.requeue_preempted(OTHER, remote, &passes).is_queued());

    assert!(zone.switch_in_full(SLOT, &passes).is_none(), "local queue");
    assert!(zone.steal(SLOT, &passes).is_none(), "remote queue");
    assert!(zone.take_idle_work(SLOT, &passes).is_none(), "idle scan");
    assert_eq!(zone.runnable_head(SLOT), Some(local));
    assert_eq!(zone.runnable_head(OTHER), Some(remote));
    let blocked = zone.running_record(SLOT, record).is_none();
    assert_eq!(zone.handback_current(SLOT, record), CurrentHandback::Lost);
    assert_eq!(zone.slot(SLOT).current(), Some(record));
    assert!(zone.unswitch_refused(SLOT, switched, &passes));
    assert!(
        blocked,
        "a pending wake must withhold plain unswitch authority"
    );

    let switched = zone.switch_in_full(SLOT, &passes).unwrap();
    assert_eq!(zone.commit_switch_in(SLOT, switched), Some(result));
    assert!(zone.running_record(SLOT, record).unwrap().unswitch(&passes));
    let resumed = zone.switch_in_full(SLOT, &passes).unwrap();
    assert_eq!(zone.commit_switch_in(SLOT, resumed), None);
}

#[test]
fn retained_park_rerun_returns_the_selection_after_a_release() {
    use crate::object_wait::{ObjectWaitError, ObjectWaitKey};

    let zone = zone();
    let passes = OwedPasses::new();
    enter(&zone, SLOT, 0);
    let record = el1_park(&zone, SLOT, 11, 0x1000, 500);
    let result = 0xb82e_194f_a73c_c605;
    let completion = |owned: crate::object_wait::OwnedObjectWakeEffects<'_>| {
        let _ = owned.into_parts();
    };
    assert_eq!(
        zone.expire_timer(
            SLOT,
            500,
            result,
            &completion,
            &passes,
            &mut WakeEffects::default()
        ),
        Ok(true)
    );
    let switched = zone.switch_in_full(SLOT, &passes).unwrap();

    let key = ObjectWaitKey::new(1, 1).unwrap();
    zone.bind_object_wait(key, &HostWait, &completion).unwrap();
    let guard = zone.object_wait(key, &HostWait, &completion).unwrap();
    let observed = guard.snapshot();
    guard
        .notify_object(SLOT, &mut WakeEffects::default())
        .unwrap();
    let (error, switched) = guard
        .park_retained_rechecked(observed, switched, || true)
        .unwrap_err();
    drop(guard);

    assert_eq!(error, ObjectWaitError::Changed);
    assert!(zone.running_record(SLOT, record).is_none());
    assert_eq!(zone.commit_switch_in(SLOT, switched), Some(result));
    assert!(zone.running_record(SLOT, record).unwrap().unswitch(&passes));
    let resumed = zone.switch_in_full(SLOT, &passes).unwrap();
    assert_eq!(zone.commit_switch_in(SLOT, resumed), None);
}

/// #3656: a record's `deadline` is its owner's last timed-wait word and
/// outlives the park it timed, so the census names the timer lease itself.
/// A timed park shows its serving heap and live ticket; once its timer has
/// ended it, the record keeps `deadline=Some(..)` but owns no ticket and no
/// slot heap holds one, which is what an untimed park (a host crossing's
/// service wait) looks like too.
#[test]
fn census_names_each_timed_park_lease_and_no_lease_for_a_stale_deadline() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let timed = el1_park(&zone, SLOT, 1, 0x1000, 0x5_0000_0123);
    let mut census = std::string::String::new();
    zone.write_census(&mut census).unwrap();
    let raw = timed.raw();
    assert!(
        census.contains(&std::format!(
            "zone record {raw} timer: serving=SlotTimer(SlotId(3)) active=true seq=1 deadline={} live=true",
            0x5_0000_0123u64
        )),
        "{census}"
    );
    assert!(census.contains("zone slot 3 timers: len=1"), "{census}");
    assert_eq!(
        zone.expire_timer(
            SLOT,
            0x5_0000_0123,
            0xdead_beef,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default()
        ),
        Ok(true)
    );
    let mut ended = std::string::String::new();
    zone.write_census(&mut ended).unwrap();
    assert!(
        ended.contains(&std::format!("deadline=Some({})", 0x5_0000_0123u64)),
        "the record keeps its owner's deadline word: {ended}"
    );
    assert!(
        !ended.contains(&std::format!("zone record {raw} timer:")),
        "{ended}"
    );
    assert!(!ended.contains(" timers: len="), "{ended}");
}

/// A durable wake a [`ScriptedIdle`] publishes once its slot is IdleWfi,
/// between the publication and the final recheck.
#[derive(Clone, Copy)]
enum LateWake {
    Resched,
    HostWork,
    OwedKick,
    /// The venue's own reason to stay awake (ARM: an affinity that now
    /// excludes this CPU), read by [`IdleVenue::recheck_refuses`].
    VenueRefusal,
}

/// A scripted [`IdleVenue`] that records each step of an [`idle_pass`] and
/// the slot's state when it halts.
struct ScriptedIdle<'z> {
    zone: &'z ZoneTables,
    slot: SlotId,
    log: Vec<&'static str>,
    leave: bool,
    executor: bool,
    poll: bool,
    host_work: bool,
    kicks_sent: bool,
    refuses: bool,
    halted_in: Option<SlotState>,
    /// Queued on the slot by the drain: work whose vector the drain takes.
    queue_at_drain: Option<RecordId>,
    /// Queued on the slot while it gets ready to sleep: work that makes the
    /// IdleWfi publication refuse.
    queue_at_sleep: Option<RecordId>,
    /// Published at the `IdlePublished` stop, with the slot IdleWfi.
    late_wake: Option<LateWake>,
    /// The slot's state when the final recheck read the host-work word.
    host_work_read_in: core::cell::Cell<Option<SlotState>>,
}

impl<'z> ScriptedIdle<'z> {
    fn new(zone: &'z ZoneTables, slot: SlotId) -> Self {
        Self {
            zone,
            slot,
            log: Vec::new(),
            leave: false,
            executor: false,
            poll: false,
            host_work: false,
            kicks_sent: true,
            refuses: false,
            halted_in: None,
            queue_at_drain: None,
            queue_at_sleep: None,
            late_wake: None,
            host_work_read_in: core::cell::Cell::new(None),
        }
    }
}

impl IdleVenue for ScriptedIdle<'_> {
    fn drain(&mut self) {
        self.log.push("drain");
        if let Some(record) = self.queue_at_drain.take() {
            assert!(
                self.zone
                    .requeue_preempted(self.slot, record, &OwedPasses::new())
                    .is_queued()
            );
        }
    }
    fn leaves_for_host(&mut self) -> bool {
        self.log.push("leaves_for_host");
        self.leave
    }
    fn expire_timers(&mut self) {
        self.log.push("expire_timers");
    }
    fn deliver(&mut self, passes: OwedPasses) {
        // Logged, so the exact order pins the publication's passes as sent
        // before the slot sleeps (#3117).
        self.log.push("deliver");
        passes.fold_into(&mut WakeEffects::default());
    }
    fn leaves_for_executor(&self) -> bool {
        self.executor
    }
    fn keep_polling(&mut self) -> bool {
        self.log.push("keep_polling");
        self.poll
    }
    fn prepare_sleep(&mut self) {
        self.log.push("prepare_sleep");
        if let Some(record) = self.queue_at_sleep.take() {
            assert!(
                self.zone
                    .requeue_preempted(self.slot, record, &OwedPasses::new())
                    .is_queued()
            );
        }
    }
    fn sleep_published(&mut self) {
        self.log.push("sleep_published");
    }
    fn recheck_refuses(&mut self) -> bool {
        self.log.push("recheck_refuses");
        self.refuses
    }
    fn host_work_pending(&self) -> bool {
        self.host_work_read_in
            .set(Some(self.zone.slot(self.slot).state()));
        self.host_work
    }

    fn owed_kicks_sent(&mut self) -> bool {
        self.log.push("owed_kicks_sent");
        self.kicks_sent
    }
    fn halt(&mut self) {
        self.log.push("halt");
        self.halted_in = Some(self.zone.slot(self.slot).state());
    }
    fn rejoin(&mut self) {
        self.log.push("rejoin");
        self.zone.leave_idle(self.slot);
    }
    fn end_pass(&mut self) {
        self.log.push("end_pass");
    }
    fn stop(&mut self, point: IdleStop) {
        if point == IdleStop::IdlePublished
            && let Some(wake) = self.late_wake.take()
        {
            assert_eq!(self.zone.slot(self.slot).state(), SlotState::IdleWfi);
            match wake {
                LateWake::Resched => self
                    .zone
                    .slot(self.slot)
                    .resched_owed
                    .store(1, Ordering::Release),
                LateWake::HostWork => self.host_work = true,
                LateWake::OwedKick => self.kicks_sent = false,
                LateWake::VenueRefusal => self.refuses = true,
            }
        }
        self.log.push(match point {
            IdleStop::AfterDrain => "stop:after_drain",
            IdleStop::BeforeScan => "stop:before_scan",
            IdleStop::IdlePublished => "stop:idle_published",
            IdleStop::AfterFinalRecheck => "stop:after_final_recheck",
        });
    }
}

/// #3061 S2a: the neutral pass drains before it reads anything, publishes
/// IdleWfi before its final recheck, and halts only past the stop after
/// that recheck, in IdleWfi.
#[test]
fn an_idle_pass_drains_first_and_halts_only_past_its_final_recheck() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let mut venue = ScriptedIdle::new(&zone, SLOT);
    assert_eq!(idle_pass(&zone, SLOT, &mut venue), IdlePass::Again);
    assert_eq!(
        venue.log,
        [
            "drain",
            "stop:after_drain",
            "leaves_for_host",
            "expire_timers",
            "stop:before_scan",
            "deliver",
            "keep_polling",
            "prepare_sleep",
            "deliver",
            "sleep_published",
            "stop:idle_published",
            "recheck_refuses",
            "owed_kicks_sent",
            "stop:after_final_recheck",
            "halt",
            "rejoin",
            "end_pass",
        ]
    );
    assert_eq!(venue.halted_in, Some(SlotState::IdleWfi));
    assert_eq!(zone.slot(SLOT).state(), SlotState::Running);
}

/// The final recheck reads each durable wake word: an owed reschedule (and
/// consumes it), pending host work, or a kick still owed after a busy ICR
/// keeps the CPU awake for another pass.
#[test]
fn an_idle_pass_never_halts_owing_a_durable_wake() {
    // Each wake is published after the slot is IdleWfi (the venue asserts
    // it), with no vector: only the final recheck, read after the
    // publication, can see it. A read cached before the publication misses
    // it and halts.
    let zone = zone();
    enter(&zone, SLOT, 0);
    let mut venue = ScriptedIdle::new(&zone, SLOT);
    venue.late_wake = Some(LateWake::Resched);
    assert_eq!(idle_pass(&zone, SLOT, &mut venue), IdlePass::Again);
    assert!(!venue.log.contains(&"halt"), "{:?}", venue.log);
    assert!(venue.log.contains(&"rejoin"));
    assert!(!zone.take_resched(SLOT), "the recheck consumed it");

    let mut venue = ScriptedIdle::new(&zone, SLOT);
    venue.late_wake = Some(LateWake::HostWork);
    assert_eq!(idle_pass(&zone, SLOT, &mut venue), IdlePass::Again);
    assert!(!venue.log.contains(&"halt"), "{:?}", venue.log);
    assert_eq!(
        venue.host_work_read_in.get(),
        Some(SlotState::IdleWfi),
        "the host-work word is read after the publication"
    );

    let mut venue = ScriptedIdle::new(&zone, SLOT);
    venue.late_wake = Some(LateWake::OwedKick);
    assert_eq!(idle_pass(&zone, SLOT, &mut venue), IdlePass::Again);
    assert!(!venue.log.contains(&"halt"), "{:?}", venue.log);
    assert!(venue.log.contains(&"owed_kicks_sent"));

    let mut venue = ScriptedIdle::new(&zone, SLOT);
    venue.late_wake = Some(LateWake::VenueRefusal);
    assert_eq!(idle_pass(&zone, SLOT, &mut venue), IdlePass::Again);
    assert!(!venue.log.contains(&"halt"), "{:?}", venue.log);
    assert!(venue.log.contains(&"rejoin"), "{:?}", venue.log);
    assert_eq!(zone.slot(SLOT).state(), SlotState::Running);
}

/// Work queued while the slot gets ready to sleep makes its IdleWfi
/// publication refuse: the pass never sleeps, never rechecks or rejoins a
/// state it did not enter, and ends (x86 disarms the timer it armed).
#[test]
fn an_idle_pass_whose_publication_is_refused_never_halts() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let record = zone.alloc_record(identity(62)).unwrap();
    let mut venue = ScriptedIdle::new(&zone, SLOT);
    venue.queue_at_sleep = Some(record);
    assert_eq!(idle_pass(&zone, SLOT, &mut venue), IdlePass::Again);
    for step in ["sleep_published", "recheck_refuses", "halt", "rejoin"] {
        assert!(!venue.log.contains(&step), "{step}: {:?}", venue.log);
    }
    assert_eq!(venue.log.last(), Some(&"end_pass"));
    assert_eq!(zone.slot(SLOT).queued(), 1, "the work stays queued");
}

/// A run-queue head that needs the host executor ends the pass where an
/// executor can take it, and is left queued (no sleep with it queued)
/// where none can.
#[test]
fn an_idle_pass_leaves_for_a_head_that_needs_the_host() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let service = service_record(&zone, 1);
    assert_eq!(
        zone.place_from_host(service, &OwedPasses::new())
            .unwrap()
            .slot,
        SLOT
    );
    assert!(zone.head_needs_host(SLOT));
    let mut venue = ScriptedIdle::new(&zone, SLOT);
    venue.executor = true;
    assert_eq!(
        idle_pass(&zone, SLOT, &mut venue),
        IdlePass::Leave(IdleLeave::HeadNeedsHost)
    );
    assert_eq!(zone.slot(SLOT).state(), SlotState::Running);
    assert!(!venue.log.contains(&"prepare_sleep"), "{:?}", venue.log);

    enter(&zone, SLOT, 0);
    let mut venue = ScriptedIdle::new(&zone, SLOT);
    assert_eq!(idle_pass(&zone, SLOT, &mut venue), IdlePass::Again);
    assert!(!venue.log.contains(&"halt"), "{:?}", venue.log);
    assert_eq!(zone.slot(SLOT).queued(), 1);
}

/// Work queued while the vectors are drained (its vector is the one the
/// drain takes) is taken by the same pass: every condition is read after
/// the drain. A scan moved before the drain would miss it and sleep with
/// its vector consumed.
#[test]
fn an_idle_pass_takes_work_queued_as_it_drains() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let record = zone.alloc_record(identity(61)).unwrap();
    let mut venue = ScriptedIdle::new(&zone, SLOT);
    venue.queue_at_drain = Some(record);
    match idle_pass(&zone, SLOT, &mut venue) {
        IdlePass::Took(taken) => assert_eq!(taken.record(), record),
        other => panic!("the pass missed work queued at its drain: {other:?}"),
    }
    assert!(!venue.log.contains(&"halt"), "{:?}", venue.log);
}

/// A queued thread is taken before any sleep, and the slot stops idling;
/// a polling venue never sleeps; a venue's own reason to leave ends the
/// pass before it reads a timer.
#[test]
fn an_idle_pass_takes_queued_work_polls_or_leaves_before_sleeping() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    let record = zone.alloc_record(identity(60)).unwrap();
    assert!(
        zone.requeue_preempted(SLOT, record, &OwedPasses::new())
            .is_queued()
    );
    let mut venue = ScriptedIdle::new(&zone, SLOT);
    match idle_pass(&zone, SLOT, &mut venue) {
        IdlePass::Took(taken) => assert_eq!(taken.record(), record),
        other => panic!("{other:?}"),
    }
    assert!(!venue.log.contains(&"prepare_sleep"), "{:?}", venue.log);
    assert_eq!(zone.slot(SLOT).state(), SlotState::Running);

    let zone = self::zone();
    enter(&zone, SLOT, 0);
    let mut venue = ScriptedIdle::new(&zone, SLOT);
    venue.poll = true;
    assert_eq!(idle_pass(&zone, SLOT, &mut venue), IdlePass::Again);
    assert_eq!(venue.log.last(), Some(&"keep_polling"));
    assert_eq!(zone.slot(SLOT).state(), SlotState::IdleSpin);

    let mut venue = ScriptedIdle::new(&zone, SLOT);
    venue.leave = true;
    assert_eq!(
        idle_pass(&zone, SLOT, &mut venue),
        IdlePass::Leave(IdleLeave::Venue)
    );
    assert_eq!(venue.log, ["drain", "stop:after_drain", "leaves_for_host"]);
    assert_eq!(zone.slot(SLOT).state(), SlotState::Running);
}

fn expire_at(zone: &ZoneTables, slot: SlotId, now: u64) -> Result<bool, ()> {
    zone.expire_timer(
        slot,
        now,
        0xdead_beef,
        &|owned| {
            let _ = owned.into_parts();
        },
        &OwedPasses::new(),
        &mut WakeEffects::default(),
    )
}

/// #3563: when the vCPU of `SLOT` leaves the guest for its executor's host
/// wait, the timed parks its timer served move to the carrier deadline heap;
/// a peer adopts the one whose thread may run on its CPU and expires it on
/// time, while the one pinned to the departed CPU is adopted only by it.
#[test]
fn a_departed_slot_lends_its_timed_parks_to_peers_that_may_run_them() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    // Two threads of the run parked on `SLOT`'s timer, neither its home.
    let free = native_timer_park(&zone, 11, 500).id;
    let pinned = native_timer_park(&zone, 12, 400).id;
    assert_eq!(zone.slot(SLOT).host_record(), None);
    // CPU 0 only: `SLOT` is bound to CPU 0, `OTHER` to CPU 1.
    zone.record(pinned).set_affinity(1);
    assert_eq!(zone.timer_deadline(SLOT), Some(400));
    assert!(!zone.carrier_deadlines_pending());
    assert_eq!(zone.adopt_carrier_deadlines(OTHER), 0);

    assert_eq!(zone.lend_slot_timers(SLOT), 2);
    assert_eq!(zone.timer_deadline(SLOT), None);
    assert!(zone.carrier_deadlines_pending());
    assert_eq!(zone.lend_slot_timers(SLOT), 0);

    assert_eq!(zone.adopt_carrier_deadlines(OTHER), 1);
    // The peer serves the later park. The earlier, pinned one is still
    // the carrier minimum, even when the peer's own timer fires.
    assert_eq!(zone.timer_owner(OTHER).unwrap().record.id, free);
    assert!(!zone.native_timer_due(CounterTick::new(399)));
    assert!(zone.native_timer_due(CounterTick::new(400)));
    let lent = zone.native_timed_park().unwrap();
    assert_eq!(lent.record.id, pinned);
    assert_eq!(zone.timer_deadline(OTHER), Some(500));
    assert_eq!(expire_at(&zone, OTHER, 499), Ok(false));
    assert_eq!(expire_at(&zone, OTHER, 500), Ok(true));
    assert!(matches!(
        zone.record(free).claim(),
        Claim::Queued { slot: OTHER, .. }
    ));
    // The pinned park stays lent until its own CPU checks its timer.
    assert!(zone.carrier_deadlines_pending());
    assert_eq!(zone.native_timed_park(), Some(lent));
    assert_eq!(zone.adopt_carrier_deadlines(OTHER), 0);
    assert!(matches!(zone.record(pinned).claim(), Claim::Parked { .. }));

    assert_eq!(zone.adopt_carrier_deadlines(SLOT), 1);
    assert!(!zone.carrier_deadlines_pending());
    assert!(!zone.native_timer_due(CounterTick::new(400)));
    assert_eq!(zone.timer_deadline(SLOT), Some(400));
    assert_eq!(expire_at(&zone, SLOT, 400), Ok(true));
    assert!(matches!(
        zone.record(pinned).claim(),
        Claim::Queued { slot: SLOT, .. }
    ));
}

/// #3843 P0-1: a thread born with no bound affinity source (x86 CPL0, whose
/// guest-born controls are never aliased) keeps its affinity in the record's
/// own word. `sched_setaffinity` reaches placement through the one shared
/// change step, so a peer refuses to adopt a lent park pinned off its CPU.
/// A stale reference (a later incarnation of the record) changes nothing.
#[test]
fn an_affinity_change_reaches_an_unbound_records_adoption() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let pinned = native_timer_park(&zone, 12, 400);
    assert!(!zone.record(pinned.id).affinity_source().is_bound());
    assert_eq!(zone.record(pinned.id).affinity(), 0);
    let stale = RecordRef {
        incarnation: pinned.incarnation.wrapping_add(1),
        ..pinned
    };
    let mut effects = WakeEffects::default();
    zone.affinity_change_effects(stale, 0x8000_0000_0000_0002, &mut effects);
    assert_eq!(
        zone.record(pinned.id).affinity(),
        0,
        "a stale change is refused"
    );
    assert_eq!(effects, WakeEffects::default());
    // `sched_setaffinity(tid, {CPU 0})` while the thread is parked.
    zone.affinity_change_effects(pinned, 1, &mut effects);
    assert_eq!(zone.record(pinned.id).affinity(), 1);
    assert_eq!(zone.lend_slot_timers(SLOT), 1);
    assert_eq!(zone.adopt_carrier_deadlines(OTHER), 0);
    assert!(matches!(
        zone.record(pinned.id).claim(),
        Claim::Parked { .. }
    ));
    assert_eq!(zone.adopt_carrier_deadlines(SLOT), 1);
    assert_eq!(zone.timer_deadline(SLOT), Some(400));
}

/// #3843 P0-2: a park pinned to the departed CPU waits in the carrier
/// deadline heap, refused by every peer. Moving its affinity to a peer's CPU
/// prompts that peer (and only the CPUs the new mask allows) to look again,
/// so it adopts the park instead of leaving its timer stranded.
#[test]
fn an_affinity_change_rehomes_a_lent_park() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    let pinned = native_timer_park(&zone, 12, 400);
    let mut effects = WakeEffects::default();
    zone.affinity_change_effects(pinned, 1, &mut effects);
    assert_eq!(effects, WakeEffects::default(), "nothing lent yet");
    assert_eq!(zone.lend_slot_timers(SLOT), 1);
    assert_eq!(zone.adopt_carrier_deadlines(OTHER), 0);
    // Moved to CPU 1 while lent: OTHER is prompted, the departed SLOT not.
    let mut effects = WakeEffects::default();
    zone.affinity_change_effects(pinned, 2, &mut effects);
    assert_eq!(effects.sgi_slots().collect::<Vec<_>>(), [OTHER]);
    assert_eq!(zone.adopt_carrier_deadlines(SLOT), 0);
    assert_eq!(zone.adopt_carrier_deadlines(OTHER), 1);
    assert_eq!(zone.timer_deadline(OTHER), Some(400));
    assert_eq!(expire_at(&zone, OTHER, 400), Ok(true));
    assert!(matches!(
        zone.record(pinned.id).claim(),
        Claim::Queued { slot: OTHER, .. }
    ));
}

/// #3563: the slot's own host record's timed park is its host continuation's
/// wait, and stays on the slot when the slot lends its timer.
#[test]
fn a_departed_slot_keeps_its_home_records_timed_park() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    // EL1 parks the loaded thread into the slot's home record.
    let home = el1_park(&zone, SLOT, 11, 0x3000, 300);
    assert_eq!(zone.slot(SLOT).host_record(), Some(home));
    assert_eq!(zone.lend_slot_timers(SLOT), 0);
    assert_eq!(zone.timer_deadline(SLOT), Some(300));
    assert!(!zone.carrier_deadlines_pending());
}

/// #3821: a process alarm's due tick is folded into every slot's hardware
/// deadline, only ever moves earlier until claimed, and the first timer
/// expiry at or after it (on any slot) claims it exactly once and leaves it
/// pending for one drain. A slot's own timed park keeps its deadline.
#[test]
fn a_process_alarm_rides_the_hardware_deadline_and_is_claimed_once() {
    let zone = zone();
    let other = SlotId::new(1);
    enter(&zone, SLOT, 0);
    let _park = el1_park(&zone, SLOT, 1, 0x1000, 900);
    assert_eq!(zone.hardware_deadline(SLOT), Some(900));
    assert_eq!(zone.hardware_deadline(other), None);
    zone.publish_process_alarm(700);
    // A later due tick never raises the published one.
    zone.publish_process_alarm(800);
    assert_eq!(zone.hardware_deadline(SLOT), Some(700));
    assert_eq!(zone.hardware_deadline(other), Some(700));
    assert_eq!(
        zone.timer_deadline(SLOT),
        Some(900),
        "the park keeps its own"
    );
    let expire = |slot, now| {
        zone.expire_timer(
            slot,
            now,
            0xdead_beef,
            &|owned| {
                let _ = owned.into_parts();
            },
            &OwedPasses::new(),
            &mut WakeEffects::default(),
        )
    };
    // Before the due tick: nothing is claimed.
    assert_eq!(expire(other, 699), Ok(false));
    assert!(!zone.process_alarm_pending());
    // The first expiry at the due tick claims it; a second vCPU's does not.
    assert_eq!(expire(other, 700), Ok(false));
    assert!(zone.process_alarm_pending());
    assert_eq!(
        zone.hardware_deadline(other),
        None,
        "claimed: off the deadline"
    );
    assert_eq!(zone.hardware_deadline(SLOT), Some(900));
    assert_eq!(expire(SLOT, 750), Ok(false));
    assert!(zone.take_process_alarm(), "one drain takes it");
    assert!(!zone.take_process_alarm(), "exactly once");
    // The drain republishes a timer still armed; tick 0 is never a due tick.
    zone.publish_process_alarm(0);
    assert_eq!(zone.hardware_deadline(other), Some(1));
}

/// #3948 L4d: a switched exit release needs its record's on-CPU claim, at
/// the mint and again at the release. The scheduler never leaves a record
/// current without that claim, so this forges the slot word to show both
/// checks refuse it and change nothing.
#[test]
fn exit_release_refuses_a_current_record_without_its_on_cpu_claim() {
    use crate::seat::ExitReleaseRefusal;
    let zone = zone();
    let passes = OwedPasses::new();
    let a = park(&zone, 1, 0x1000);
    assert_eq!(wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT }), [a]);
    assert_eq!(zone.switch_in(SLOT, &passes), Some(a));
    let proof = zone.exit_release(SLOT).unwrap();
    assert!(!proof.vacates_home());
    assert_eq!(proof.record(), zone.record_ref(a));
    assert!(zone.requeue_preempted(SLOT, a, &passes).is_queued());
    assert_eq!(zone.slot(SLOT).current(), None);
    zone.slot(SLOT).current.store(a.raw(), Ordering::Release);
    let state = || {
        (
            zone.slot(SLOT).current(),
            zone.record(a).claim(),
            zone.record(a).incarnation(),
            zone.slot(SLOT).queued(),
        )
    };
    let before = state();
    assert!(matches!(before.1, Claim::Queued { slot, .. } if slot == SLOT));
    assert_eq!(
        zone.exit_release(SLOT).err(),
        Some(ExitReleaseRefusal::Claim)
    );
    let mut committed = false;
    assert_eq!(
        zone.release_exit_with(
            proof,
            &HostWait,
            || {
                committed = true;
                true
            },
            &passes
        ),
        None
    );
    assert!(!committed, "no terminal commit on a refused proof");
    assert_eq!(state(), before);
}

/// #3948 L4d: a switched exit release is refused once its record is no
/// longer the slot's current one (it parked), and it never takes the home
/// release instead — even when the record is also the slot's host home and
/// every home precondition holds. Nothing changes and no terminal commit runs.
#[test]
fn exit_release_refuses_a_switched_record_that_is_no_longer_current() {
    let zone = zone();
    let passes = OwedPasses::new();
    let a = park(&zone, 1, 0x1000);
    assert_eq!(wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT }), [a]);
    assert_eq!(zone.switch_in(SLOT, &passes), Some(a));
    let proof = zone.exit_release(SLOT).unwrap();
    zone.clear_current(SLOT);
    let state = || {
        (
            zone.slot(SLOT).current(),
            zone.slot(SLOT).host_record(),
            zone.record(a).claim(),
            zone.record(a).incarnation(),
        )
    };
    let before = state();
    assert_eq!(before.0, None);
    assert_eq!(before.2, Claim::OnCpu { slot: SLOT, seq: 1 });
    let mut committed = false;
    assert_eq!(
        zone.release_exit_with(
            proof,
            &HostWait,
            || {
                committed = true;
                true
            },
            &passes
        ),
        None
    );
    assert!(!committed, "no terminal commit on a refused proof");
    assert_eq!(state(), before);

    // Even when the switched record is also this slot's homed host_record
    // and its claim is back to Free (so `release_host_home_with` would
    // succeed if called), a `Switched` proof must still refuse and never
    // fall back to the home release.
    let home_zone = self::zone();
    host_publish(&home_zone, SLOT, MM, None, 0);
    let home = home_zone.current_or_new(SLOT, identity(2)).unwrap();
    assert!(home_zone.requeue_preempted(SLOT, home, &passes).is_queued());
    assert_eq!(home_zone.switch_in(SLOT, &passes), Some(home));
    let switched_proof = home_zone.exit_release(SLOT).unwrap();
    assert!(!switched_proof.vacates_home());
    home_zone.clear_current(SLOT);
    home_zone
        .record(home)
        .claim
        .store(Claim::Free.encode(), Ordering::Release);
    let home_before = (
        home_zone.slot(SLOT).current(),
        home_zone.slot(SLOT).host_record(),
        home_zone.record(home).claim(),
        home_zone.record(home).home(),
        home_zone.record(home).incarnation(),
    );
    assert_eq!(home_before.0, None);
    assert_eq!(home_before.1, Some(home));
    assert_eq!(home_before.2, Claim::Free);
    assert_eq!(home_before.3, Some(SLOT));
    let mut home_committed = false;
    assert_eq!(
        home_zone.release_exit_with(
            switched_proof,
            &HostWait,
            || {
                home_committed = true;
                true
            },
            &passes
        ),
        None
    );
    assert!(
        !home_committed,
        "switched proof must never take home commit"
    );
    assert_eq!(
        (
            home_zone.slot(SLOT).current(),
            home_zone.slot(SLOT).host_record(),
            home_zone.record(home).claim(),
            home_zone.record(home).home(),
            home_zone.record(home).incarnation(),
        ),
        home_before
    );
    // A fresh proof minted now IS a home proof and vacates the home cleanly.
    let fresh_home = home_zone.exit_release(SLOT).unwrap();
    assert!(fresh_home.vacates_home());
    assert_eq!(
        home_zone.release_exit_with(fresh_home, &HostWait, || true, &passes),
        Some(CurrentRelease::Released)
    );
    assert_eq!(home_zone.slot(SLOT).host_record(), None);
}

#[test]
fn exit_release_refuses_on_cpu_requested_at_mint_and_honors_it_at_release() {
    use crate::seat::ExitReleaseRefusal;
    let zone = zone();
    let passes = OwedPasses::new();
    let a = park(&zone, 1, 0x1000);
    assert_eq!(wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT }), [a]);
    assert_eq!(zone.switch_in(SLOT, &passes), Some(a));
    let proof = zone.exit_release(SLOT).unwrap();
    assert!(!proof.vacates_home());

    // A host claim raised before mint refuses minting a new proof (`Claim`),
    // while a proof minted before the request still enters `release_current_with`.
    let _ = zone.claim_for_host(
        zone.record_ref(a),
        None,
        Handback::Cancelled,
        &HostWait,
        &|_| {},
        &passes,
    );
    assert!(matches!(
        zone.record(a).claim(),
        Claim::OnCpuRequested { slot, .. } if slot == SLOT
    ));
    assert_eq!(
        zone.exit_release(SLOT).err(),
        Some(ExitReleaseRefusal::Claim)
    );
    let mut committed = false;
    assert_eq!(
        zone.release_exit_with(
            proof,
            &HostWait,
            || {
                committed = true;
                true
            },
            &passes
        ),
        Some(CurrentRelease::Released)
    );
    assert!(committed);
    assert_eq!(zone.slot(SLOT).current(), None);
}

#[test]
fn exit_release_refuses_another_slots_home() {
    let zone = zone();
    let record = zone.current_or_new(SLOT, identity(1)).unwrap();
    let other = SlotId::new(4);
    // A stale host index alone cannot make this free record local.
    zone.slot(other)
        .host_record
        .store(record.raw(), Ordering::Release);
    assert_eq!(
        zone.exit_release(other).err(),
        Some(crate::seat::ExitReleaseRefusal::Claim)
    );
    assert_eq!(zone.slot(other).host_record(), Some(record));
    assert_eq!(zone.record(record).claim(), Claim::Free);
    assert_eq!(zone.record(record).home(), Some(SLOT));
    assert!(zone.exit_release(SLOT).unwrap().vacates_home());
}

/// #4125: `queued_on_cpu` is the zone's own count of the threads waiting on
/// the run queues of the slots bound to one guest CPU, and only those: a
/// thread queued on another CPU's slot is not that CPU's demand, and an empty
/// queue counts nothing.
#[test]
fn queued_on_cpu_counts_only_the_slots_bound_to_that_cpu() {
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    assert_eq!(zone.queued_on_cpu(0), 0);
    assert_eq!(zone.queued_on_cpu(1), 0);
    let a = park(&zone, 1, 0x1000);
    let b = park(&zone, 2, 0x2000);
    // Both slots run a thread, so each wake queues on its waker's own slot.
    assert_eq!(wake(&zone, 0x1000, 1, Waker::El1 { slot: SLOT }), [a]);
    assert_eq!(wake(&zone, 0x2000, 1, Waker::El1 { slot: OTHER }), [b]);
    assert_eq!(zone.slot(SLOT).queued(), 1);
    assert_eq!(zone.slot(OTHER).queued(), 1);
    assert_eq!(zone.queued_on_cpu(0), 1, "CPU 0's slot holds one thread");
    assert_eq!(zone.queued_on_cpu(1), 1, "CPU 1's slot holds one thread");
    assert_eq!(zone.queued_on_cpu(2), 0, "no slot is bound to CPU 2");
}

/// #4141 (single slice owner): a host-loaded slot bound to the neutral
/// scheduler (`current == None`, `installed_space != 0`, `driver != None`,
/// `bound_cpu != None`) suppresses the ring's competing slice clock in
/// `slice_end` and turns `WakeEffects::apply`'s `queued_own` into
/// `mark_pending_host_work` instead of `arm_slice_timer`. Ring-loaded
/// (`current.is_some()`), idle (`installed_space == 0`), and unbound
/// (`bound_cpu.is_none()`) slots keep the ring's slice clock unchanged.
#[test]
fn host_loaded_scheduler_slot_consolidates_slice_clock_to_neutral_scheduler() {
    struct CountingMechanics {
        slice_armed: usize,
        host_work: usize,
    }
    impl WakeMechanics for CountingMechanics {
        fn send_resched(&mut self, _: SlotId) -> bool {
            false
        }
        fn queue_tick(&self) -> u64 {
            100
        }
        fn arm_slice_timer(&mut self) {
            self.slice_armed += 1;
        }
        fn mark_pending_host_work(&mut self) {
            self.host_work += 1;
        }
    }

    let zone = zone();
    let slot = SLOT;
    let passes = OwedPasses::new();
    let ident = |tid: u64, serial: u64| ThreadIdentity {
        tid,
        serial,
        mm: MM,
        ..ThreadIdentity::default()
    };
    let rec = zone
        .current_or_new(slot, ident(1, 1))
        .expect("queued record");
    assert!(zone.requeue_preempted(slot, rec, &passes).is_queued());
    assert_eq!(zone.slot(slot).queued(), 1);

    // Unbound slot: not host-loaded on scheduler -> slice clock stays active.
    assert!(!zone.slot_host_loaded_on_scheduler(slot));
    assert!(zone.slice_end(slot, 100, 200).is_some());

    // Host-loaded slot without an attached host fairness scheduler keeps EL1's
    // ring slice clock (e.g. standalone EL1 fork tests without a host Scheduler).
    host_publish(&zone, slot, MM, Some(0), 0);
    assert!(!zone.slot_host_loaded_on_scheduler(slot));
    assert!(zone.slice_end(slot, 100, 200).is_some());

    // Once the host scheduler registers as fairness owner: current=None,
    // installed_space!=0, driver=Some, bound_cpu=Some -> neutral scheduler owns
    // fairness and EL1 suppresses its competing slice clock.
    // SAFETY: the fixture stands for the host scheduler's running
    // preemption driver for the rest of this test.
    let _fairness = unsafe { crate::HostFairnessGrant::new_for_running_driver(&zone) }
        .expect("fixture owns the zone grant");
    assert!(zone.slot_host_loaded_on_scheduler(slot));
    assert_eq!(
        zone.slice_end(slot, 100, 200),
        None,
        "host-loaded scheduler slot must not arm competing ring slice clock"
    );

    // Owed host slice refresh bit stays independent of owe_resched/take_resched
    // and host_fairness_owner.
    zone.owe_host_slice_refresh(slot);
    zone.owe_resched(slot);
    assert!(zone.take_resched(slot));
    assert!(zone.slot_host_fairness_owner(slot));
    assert!(zone.take_host_slice_refresh(slot));
    assert!(!zone.take_host_slice_refresh(slot));
    assert!(zone.slot_host_fairness_owner(slot));
    let effects = WakeEffects {
        queued_own: true,
        ..Default::default()
    };
    let mut mech = CountingMechanics {
        slice_armed: 0,
        host_work: 0,
    };
    effects.apply(&zone, slot, WakerQueue::Unobserved, &mut mech);
    assert_eq!(mech.slice_armed, 0, "must not arm competing slice timer");
    assert_eq!(
        mech.host_work, 1,
        "must notify host boundary so neutral scheduler observes zone demand"
    );

    // Negative control 1: switched-in ring thread (`current = Some(...)`)
    // keeps the ring's slice clock. Queue a second record, then switch in the
    // head through the real `switch_in_full` path so `current == Some(...)`
    // while 1 peer remains queued.
    let rec2 = zone
        .current_or_new(slot, ident(2, 2))
        .expect("second queued record");
    assert!(zone.requeue_preempted(slot, rec2, &passes).is_queued());
    let switched = zone
        .switch_in_full(slot, &passes)
        .expect("switch in ring record");
    assert_eq!(zone.slot(slot).current(), Some(switched.record()));
    assert_eq!(zone.slot(slot).queued(), 1);
    assert!(!zone.slot_host_loaded_on_scheduler(slot));
    assert!(zone.slice_end(slot, 100, 200).is_some());
    let mut mech_ring = CountingMechanics {
        slice_armed: 0,
        host_work: 0,
    };
    effects.apply(&zone, slot, WakerQueue::Unobserved, &mut mech_ring);
    assert_eq!(mech_ring.slice_armed, 1);
    assert_eq!(mech_ring.host_work, 0);

    // Negative control 2: unbound slot (`bound_cpu = None`) keeps ring clock.
    let _ = switched;
    zone.clear_current(slot);
    zone.publish_slot(slot, MM, None, 0, &OwedPasses::new());
    assert!(!zone.slot_host_loaded_on_scheduler(slot));
    assert!(zone.slice_end(slot, 100, 200).is_some());
}

/// #4142 review P0: `WakeEffects::apply` owes the host its boundary once
/// for a wake that sent a reschedule SGI to another slot running a
/// host-loaded thread under the neutral scheduler's fairness (Running and
/// `slot_host_loaded_on_scheduler`): that slot's EL1 runs no slice clock, so
/// only the host's demand recompute can preempt its loaded thread. One
/// doorbell covers every cause in one wake (two such slots, a host-loaded
/// `queued_own`, a misplaced waiter). A reschedule owed to a slot that keeps
/// its own slice clock (switched-in ring thread, no fairness owner) owes the
/// host nothing.
#[test]
fn a_wake_resched_onto_another_host_loaded_slot_owes_the_host_one_boundary() {
    #[derive(Default)]
    struct Counting {
        sent: usize,
        slice_armed: usize,
        host_work: usize,
    }
    impl WakeMechanics for Counting {
        fn send_resched(&mut self, _: SlotId) -> bool {
            self.sent += 1;
            true
        }
        fn queue_tick(&self) -> u64 {
            100
        }
        fn arm_slice_timer(&mut self) {
            self.slice_armed += 1;
        }
        fn mark_pending_host_work(&mut self) {
            self.host_work += 1;
        }
    }
    const THIRD: SlotId = SlotId::new(6);
    let zone = zone();
    enter(&zone, SLOT, 0);
    enter(&zone, OTHER, 1);
    enter(&zone, THIRD, 2);
    let resched = |slots: &[SlotId]| {
        let mut effects = WakeEffects::default();
        for slot in slots {
            effects.request_reschedule(*slot);
        }
        effects
    };
    let apply = |effects: WakeEffects| {
        let mut mech = Counting::default();
        effects.apply(&zone, SLOT, WakerQueue::Unobserved, &mut mech);
        mech
    };

    // No fairness owner: OTHER keeps its own slice clock.
    assert!(!zone.slot_host_loaded_on_scheduler(OTHER));
    let mech = apply(resched(&[OTHER]));
    assert_eq!((mech.sent, mech.host_work, mech.slice_armed), (1, 0, 0));

    // SAFETY: the fixture stands for the host scheduler's running
    // preemption driver for the rest of this test.
    let _fairness = unsafe { crate::HostFairnessGrant::new_for_running_driver(&zone) }
        .expect("fixture owns the zone grant");
    assert!(zone.slot_host_loaded_on_scheduler(OTHER));
    assert!(zone.slot_host_loaded_on_scheduler(THIRD));
    assert!(zone.slot_host_loaded_on_scheduler(SLOT));

    // The reviewer's case: one SGI to another host-loaded slot.
    let mech = apply(resched(&[OTHER]));
    assert_eq!(mech.sent, 1, "the SGI is still sent");
    assert_eq!(
        mech.host_work, 1,
        "the host must recompute demand for OTHER's CPU"
    );
    assert_eq!(mech.slice_armed, 0);

    // Every cause in one wake rings the doorbell exactly once.
    let mut all = resched(&[OTHER, THIRD]);
    all.queued_own = true;
    all.misplaced = true;
    let mech = apply(all);
    assert_eq!((mech.sent, mech.host_work, mech.slice_armed), (2, 1, 0));

    // A reschedule of the waker's own slot alone is no foreign demand.
    let mech = apply(resched(&[SLOT]));
    assert_eq!((mech.sent, mech.host_work), (1, 0));

    // A switched-in ring thread on OTHER keeps EL1's slice clock: its SGI
    // starts that clock, and the host is owed nothing.
    let passes = OwedPasses::new();
    let ring = zone.alloc_record(identity(41)).unwrap();
    assert!(zone.requeue_preempted(OTHER, ring, &passes).is_queued());
    let switched = zone.switch_in_full(OTHER, &passes).expect("switch in");
    assert_eq!(zone.slot(OTHER).current(), Some(switched.record()));
    assert!(!zone.slot_host_loaded_on_scheduler(OTHER));
    let mech = apply(resched(&[OTHER]));
    assert_eq!((mech.sent, mech.host_work), (1, 0));
    let _ = switched;
}

/// #4275: `FutexQueueKey` domains (`Mm` private, `Mm` shared-private tag 1,
/// and `SharedObject` with `object_ino != 0` and tag 2) are strictly disjoint
/// across all 64-bit `mm` and `uaddr` values. Two processes at different `mm`s
/// and different guest VAs meet through `SharedObject { device, inode, offset }`,
/// while distinct offsets, distinct objects at the same VA, and private waits
/// stay disjoint. `requeue_for` moves an entry while rewriting all key words.
#[test]
fn futex_queue_key_domains_disjoint_and_object_wake_and_requeue_cross_mm() {
    let nz = |v| core::num::NonZeroU64::new(v).unwrap();
    let mm_zero_a = FutexQueueKey::Mm {
        mm: 0,
        uaddr: 0x1000,
    };
    let mm_zero_tag1 = FutexQueueKey::Mm {
        mm: 0,
        uaddr: 0x1001,
    };
    let mm_zero_tag2 = FutexQueueKey::Mm {
        mm: 0,
        uaddr: 0x1002,
    };
    let obj_a = FutexQueueKey::SharedObject {
        device: 7,
        inode: nz(42),
        offset: 0x1000,
    };
    let obj_a_next = FutexQueueKey::SharedObject {
        device: 7,
        inode: nz(42),
        offset: 0x1004,
    };
    let obj_b = FutexQueueKey::SharedObject {
        device: 7,
        inode: nz(43),
        offset: 0x1000,
    };
    let obj_dev = FutexQueueKey::SharedObject {
        device: 8,
        inode: nz(42),
        offset: 0x1000,
    };
    assert!(
        FutexQueueKey::SharedObject {
            device: 7,
            inode: nz(42),
            offset: 0x1002,
        }
        .into_entry_words()
        .is_none(),
        "misaligned shared object offset must be rejected"
    );
    let words: alloc::vec::Vec<_> = [
        mm_zero_a,
        mm_zero_tag1,
        mm_zero_tag2,
        obj_a,
        obj_a_next,
        obj_b,
        obj_dev,
    ]
    .into_iter()
    .map(|k| k.into_entry_words().unwrap())
    .collect();
    for i in 0..words.len() {
        for j in (i + 1)..words.len() {
            assert_ne!(words[i], words[j], "key collision at ({i}, {j})");
        }
    }

    let zone = zone();
    let rec_waiter = zone.alloc_record(identity(11)).unwrap();
    let rec_diff_off = zone.alloc_record(identity(12)).unwrap();
    let rec_diff_obj = zone.alloc_record(identity(13)).unwrap();
    let rec_priv = zone.alloc_record(identity(14)).unwrap();

    let park = |rec: RecordId, key: FutexQueueKey, va: u64| {
        let guard = zone.futex_bucket_for(key).unwrap();
        let seq = zone.next_seq(rec);
        let enrollment = FutexEnrollment {
            address: carrick_guest_arch::UserVa::new(va),
            expected: 0,
            observed: 0,
            frame: None,
        };
        zone.enqueue_observed_for(&guard, rec, seq, key, u32::MAX, 0, Some(enrollment))
            .unwrap();
        zone.publish_park(rec, seq);
    };

    // Waiter in mm=11 at VA 0x40_1000, another mm=14 private at the same VA,
    // different offset, and different object at the same VA.
    park(rec_waiter, obj_a, 0x40_1000);
    park(rec_diff_off, obj_a_next, 0x40_1004);
    park(rec_diff_obj, obj_b, 0x40_1000);
    park(
        rec_priv,
        FutexQueueKey::Mm {
            mm: 14,
            uaddr: 0x40_1000,
        },
        0x40_1000,
    );

    // Non-matching wakes must wake 0.
    let wake_count = |key: FutexQueueKey| {
        let guard = zone.futex_bucket_for(key).unwrap();
        let mut effects = WakeEffects::default();
        zone.wake_placed_for(guard, key, u32::MAX, 4, SLOT, &mut effects)
    };
    assert_eq!(wake_count(obj_dev), 0, "different st_dev must not wake");
    assert_eq!(
        wake_count(FutexQueueKey::Mm {
            mm: 11,
            uaddr: 0x40_1000
        }),
        0,
        "private key must not wake SharedObject waiter"
    );

    // Matching object wake crosses MMs and VAs (host path `wake_host_for` too).
    let mut handed = 0u32;
    let passes = OwedPasses::new();
    let guard = zone.futex_bucket_for(obj_a).unwrap();
    let woken = zone.wake_host_for(
        guard,
        obj_a,
        u32::MAX,
        4,
        false,
        &mut |_| handed += 1,
        &mut |_| {},
        &passes,
    );
    assert_eq!(
        (woken, handed),
        (1, 1),
        "exact SharedObject wake must hit waiter"
    );
    assert_eq!(
        wake_count(obj_a_next),
        1,
        "different offset waiter stayed parked"
    );
    assert_eq!(
        wake_count(obj_b),
        1,
        "different object waiter stayed parked"
    );
    assert_eq!(
        wake_count(FutexQueueKey::Mm {
            mm: 14,
            uaddr: 0x40_1000
        }),
        1,
        "private waiter stayed parked"
    );

    // Requeue moves a SharedObject entry to a distinct SharedObject key.
    let rec_move = zone.alloc_record(identity(15)).unwrap();
    park(rec_move, obj_a, 0x50_1000);
    let b1 = ZoneTables::<ThreadCtx>::bucket_of_key(obj_a).unwrap();
    let b2 = ZoneTables::<ThreadCtx>::bucket_of_key(obj_b).unwrap();
    let moved = {
        let g1 = zone.short_lock(b1.min(b2), &ShortLockSpin);
        let g2 = (b1 != b2).then(|| zone.short_lock(b1.max(b2), &ShortLockSpin));
        let (from_g, to_g) = match &g2 {
            Some(g2) if b1 <= b2 => (&g1, g2),
            Some(g2) => (g2, &g1),
            None => (&g1, &g1),
        };
        zone.requeue_for(from_g, to_g, obj_a, obj_b, 1)
    };
    assert_eq!(moved, 1);
    assert_eq!(wake_count(obj_a), 0, "requeued entry left source key");
    assert_eq!(wake_count(obj_b), 1, "requeued entry arrived at target key");
}
