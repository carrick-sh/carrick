#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

extern crate std;

use core::sync::atomic::Ordering;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, fence};
use loom::thread;

use crate::{InotifyNameCache, NameCacheAtomic};
use carrick_core_abi::{SeqAtomic, SeqLockAtomic};

#[repr(transparent)]
#[derive(Debug, Default)]
pub(crate) struct LoomNameCacheAtomic(AtomicU64);

impl SeqAtomic for LoomNameCacheAtomic {
    #[inline]
    fn load(&self, order: Ordering) -> u64 {
        self.0.load(order)
    }

    #[inline]
    fn store(&self, val: u64, order: Ordering) {
        self.0.store(val, order);
    }

    #[inline]
    fn release_fence() {
        fence(Ordering::Release);
    }

    #[inline]
    fn acquire_fence() {
        fence(Ordering::Acquire);
    }

    #[inline]
    fn spin_loop() {
        thread::yield_now();
    }
}

impl SeqLockAtomic for LoomNameCacheAtomic {
    #[inline]
    fn compare_exchange(
        &self,
        current: u64,
        new: u64,
        success: Ordering,
        failure: Ordering,
    ) -> Result<u64, u64> {
        self.0.compare_exchange(current, new, success, failure)
    }
}

impl NameCacheAtomic for LoomNameCacheAtomic {
    #[inline]
    fn fetch_add(&self, val: u64, order: Ordering) -> u64 {
        self.0.fetch_add(val, order)
    }
}

fn check_with_preemptions(preemptions: usize, f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(preemptions);
    builder.check(f);
}

#[test]
fn loom_invalidate_all_and_refill_never_returns_other_paths_handle() {
    check_with_preemptions(2, || {
        let cache = Arc::new(InotifyNameCache::<LoomNameCacheAtomic, 1, 2>::with_default_entries());
        let file_table = 42_u64;
        let cwd_gen = cache.cwd_generation();
        let forced_hash = 0xdead_beef_cafe_babe_u64;
        let path_a = *b"aaaaaaaaxxxxxxxx";
        let path_b = *b"bbbbbbbbxxxxxxxx";
        let handle_a = 11_u32;
        let handle_b = 22_u32;

        cache.insert(file_table, cwd_gen, &path_a, forced_hash, handle_a);

        let writer_cache = Arc::clone(&cache);
        let writer = thread::spawn(move || {
            writer_cache.invalidate_all();
            writer_cache.insert(file_table, cwd_gen, &path_b, forced_hash, handle_b);
        });

        let got = cache.lookup(file_table, &path_a, forced_hash);
        assert!(
            matches!(got, None | Some(11)),
            "lookup for path_a returned another path's handle across invalidate_all+insert: {got:?}"
        );

        writer.join().unwrap();
        assert_eq!(cache.lookup(file_table, &path_a, forced_hash), None);
        assert_eq!(
            cache.lookup(file_table, &path_b, forced_hash),
            Some(handle_b)
        );
    });
}

#[test]
fn loom_invalidate_file_and_refill_never_returns_other_paths_handle() {
    check_with_preemptions(2, || {
        let cache = Arc::new(InotifyNameCache::<LoomNameCacheAtomic, 1, 2>::with_default_entries());
        let file_table = 42_u64;
        let cwd_gen = cache.cwd_generation();
        let forced_hash = 0xdead_beef_cafe_babe_u64;
        let path_a = *b"aaaaaaaaxxxxxxxx";
        let path_b = *b"bbbbbbbbxxxxxxxx";
        let handle_a = 11_u32;
        let handle_b = 22_u32;

        cache.insert(file_table, cwd_gen, &path_a, forced_hash, handle_a);

        let writer_cache = Arc::clone(&cache);
        let writer = thread::spawn(move || {
            writer_cache.invalidate_file(handle_a);
            writer_cache.insert(file_table, cwd_gen, &path_b, forced_hash, handle_b);
        });

        let got = cache.lookup(file_table, &path_a, forced_hash);
        assert!(
            matches!(got, None | Some(11)),
            "lookup for path_a returned another path's handle across invalidate_file+insert: {got:?}"
        );

        writer.join().unwrap();
        assert_eq!(cache.lookup(file_table, &path_a, forced_hash), None);
        assert_eq!(
            cache.lookup(file_table, &path_b, forced_hash),
            Some(handle_b)
        );
    });
}

#[test]
fn loom_direct_eviction_overwrite_never_returns_wrong_handle() {
    check_with_preemptions(2, || {
        let cache = Arc::new(InotifyNameCache::<LoomNameCacheAtomic, 1, 2>::with_default_entries());
        let file_table = 42_u64;
        let cwd_gen = cache.cwd_generation();
        let forced_hash = 0xdead_beef_cafe_babe_u64;
        let path_a = *b"aaaaaaaaxxxxxxxx";
        let path_b = *b"bbbbbbbbxxxxxxxx";
        let handle_a = 11_u32;
        let handle_b = 22_u32;

        cache.insert(file_table, cwd_gen, &path_a, forced_hash, handle_a);

        let writer_cache = Arc::clone(&cache);
        let writer = thread::spawn(move || {
            writer_cache.insert(file_table, cwd_gen, &path_b, forced_hash, handle_b);
        });

        let got_a = cache.lookup(file_table, &path_a, forced_hash);
        assert!(
            matches!(got_a, None | Some(11)),
            "lookup for path_a returned wrong handle during eviction overwrite: {got_a:?}"
        );
        let got_b = cache.lookup(file_table, &path_b, forced_hash);
        assert!(
            matches!(got_b, None | Some(22)),
            "lookup for path_b returned wrong handle during eviction overwrite: {got_b:?}"
        );

        writer.join().unwrap();
        assert_eq!(cache.lookup(file_table, &path_a, forced_hash), None);
        assert_eq!(
            cache.lookup(file_table, &path_b, forced_hash),
            Some(handle_b)
        );
    });
}

#[test]
fn loom_concurrent_insert_and_invalidate_release_the_entry_and_stay_linearizable() {
    check_with_preemptions(2, || {
        let cache = Arc::new(InotifyNameCache::<LoomNameCacheAtomic, 1, 2>::with_default_entries());
        let file_table = 42_u64;
        let cwd_gen = cache.cwd_generation();
        let path_a = *b"aaaaaaaaxxxxxxxx";
        let hash_a = crate::hash_path(&path_a);
        let handle_a = 11_u32;

        let writer_cache = Arc::clone(&cache);
        let writer = thread::spawn(move || {
            writer_cache.insert(file_table, cwd_gen, &path_a, hash_a, handle_a);
        });

        let invalidator_cache = Arc::clone(&cache);
        let invalidator = thread::spawn(move || {
            invalidator_cache.invalidate_file(handle_a);
        });

        writer.join().unwrap();
        invalidator.join().unwrap();

        // Both writers released the entry: it is even (readable) and
        // claimable again.
        assert!(cache.entries[0].seq.read_begin().is_some());
        assert!(cache.entries[0].seq.try_write().is_some());
        let final_lookup = cache.lookup(file_table, &path_a, hash_a);
        assert!(matches!(final_lookup, None | Some(11)));
    });
}

/// #3797: the frame-grant pending-refusal summary. The production
/// [`carrick_core_abi::mark_pending`], [`carrick_core_abi::retire_pending`]
/// and [`carrick_core_abi::visit_pending`] bodies run over loom atomics; the
/// mailbox states follow the production transitions in the production order
/// (`FrameGrantSlot::publish_refusal` marks before storing RESPONSE;
/// `finish_response`/`withdraw_*` retire before storing IDLE). Two seeded
/// mutants replay the orders loom must reject.
mod frame_grant_pending {
    use super::*;
    use carrick_core_abi::{
        FRAME_GRANT_MAILBOX_GUEST_CONSUMING, FRAME_GRANT_MAILBOX_HOST_WORKING,
        FRAME_GRANT_MAILBOX_IDLE, FRAME_GRANT_MAILBOX_RESPONSE, PendingSummaryWord, mark_pending,
        retire_pending, visit_pending,
    };
    use loom::sync::atomic::{AtomicBool, AtomicU32};
    use std::vec::Vec;

    #[derive(Debug, Default)]
    struct Word(AtomicU64);

    impl PendingSummaryWord for Word {
        fn load(&self, order: Ordering) -> u64 {
            self.0.load(order)
        }
        fn fetch_or(&self, bits: u64, order: Ordering) -> u64 {
            self.0.fetch_or(bits, order)
        }
        fn fetch_and(&self, bits: u64, order: Ordering) -> u64 {
            self.0.fetch_and(bits, order)
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Protocol {
        Production,
        /// The #3803 head `aa366ad65e` scan: clear each set bit, load the
        /// state, then set the bit back. A concurrent scan sees the hole.
        ClearThenResetScan,
        /// A retirement that stores IDLE before clearing its bit, so the
        /// clear can land on the next cycle's publication.
        RetireAfterIdle,
    }

    struct Arena {
        words: [Word; 1],
        states: [AtomicU32; 2],
        /// Set once slot 1's publication has returned: a scan that starts
        /// after observing it must find slot 1 (the reviewer's scanner B).
        published: AtomicBool,
    }

    impl Arena {
        fn scan(&self, protocol: Protocol) -> Vec<usize> {
            let mut seen = Vec::new();
            let state = |slot: usize| self.states[slot].load(Ordering::Acquire);
            if protocol == Protocol::ClearThenResetScan {
                let word = &self.words[0];
                let mut bits = word.load(Ordering::Acquire);
                while bits != 0 {
                    let bit = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    word.fetch_and(!(1 << bit), Ordering::AcqRel);
                    let observed = state(bit);
                    if observed == FRAME_GRANT_MAILBOX_IDLE {
                        continue;
                    }
                    word.fetch_or(1 << bit, Ordering::AcqRel);
                    if observed == FRAME_GRANT_MAILBOX_RESPONSE {
                        seen.push(bit);
                    }
                }
                return seen;
            }
            visit_pending(&self.words, state, |slot| {
                seen.push(slot);
                None::<()>
            });
            seen
        }

        /// `FrameGrantSlot::publish_refusal` from HOST_WORKING.
        fn publish(&self, slot: usize) {
            assert!(mark_pending(&self.words, slot));
            self.states[slot].store(FRAME_GRANT_MAILBOX_RESPONSE, Ordering::Release);
        }

        /// `release_refusal`: claim RESPONSE, retire the bit, store IDLE.
        fn consume(&self, slot: usize, protocol: Protocol) {
            assert!(
                self.states[slot]
                    .compare_exchange(
                        FRAME_GRANT_MAILBOX_RESPONSE,
                        FRAME_GRANT_MAILBOX_GUEST_CONSUMING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            );
            if protocol != Protocol::RetireAfterIdle {
                assert!(retire_pending(&self.words, slot));
            }
            self.states[slot].store(FRAME_GRANT_MAILBOX_IDLE, Ordering::Release);
            if protocol == Protocol::RetireAfterIdle {
                assert!(retire_pending(&self.words, slot));
            }
        }
    }

    /// Slot 0 holds an outstanding refusal that a consumer retires while the
    /// host runs slot 0's next cycle (request, claim, refusal) as soon as it
    /// sees IDLE. Slot 1 is a fresh refusal. Scanner A scans concurrently;
    /// scanner B, once slot 1's publication has returned, must find slot 1.
    /// After every actor joins, one scan finds exactly the live refusals.
    fn model(protocol: Protocol) {
        check_with_preemptions(3, move || {
            let arena = Arc::new(Arena {
                words: [Word(AtomicU64::new(0b01))],
                states: [
                    AtomicU32::new(FRAME_GRANT_MAILBOX_RESPONSE),
                    AtomicU32::new(FRAME_GRANT_MAILBOX_HOST_WORKING),
                ],
                published: AtomicBool::new(false),
            });
            let host = {
                let arena = arena.clone();
                thread::spawn(move || {
                    arena.publish(1);
                    arena.published.store(true, Ordering::Release);
                    let next_cycle = arena.states[0]
                        .compare_exchange(
                            FRAME_GRANT_MAILBOX_IDLE,
                            FRAME_GRANT_MAILBOX_HOST_WORKING,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok();
                    if next_cycle {
                        arena.publish(0);
                    }
                    next_cycle
                })
            };
            let consumer = {
                let arena = arena.clone();
                thread::spawn(move || arena.consume(0, protocol))
            };
            let scanner_a = {
                let arena = arena.clone();
                thread::spawn(move || drop(arena.scan(protocol)))
            };
            if arena.published.load(Ordering::Acquire) {
                assert!(
                    arena.scan(protocol).contains(&1),
                    "a scan hid a published refusal from another scan"
                );
            }
            let next_cycle = host.join().unwrap();
            consumer.join().unwrap();
            scanner_a.join().unwrap();
            let live: &[usize] = if next_cycle { &[0, 1] } else { &[1] };
            assert_eq!(
                arena.scan(protocol),
                live,
                "a refusal was lost from the summary"
            );
        });
    }

    #[test]
    fn loom_frame_grant_pending_summary_loses_no_refusal() {
        model(Protocol::Production);
    }

    #[test]
    #[should_panic(expected = "a scan hid a published refusal from another scan")]
    fn loom_frame_grant_pending_mutant_clear_then_reset_scan_is_caught() {
        model(Protocol::ClearThenResetScan);
    }

    #[test]
    #[should_panic(expected = "a refusal was lost from the summary")]
    fn loom_frame_grant_pending_mutant_retire_after_idle_is_caught() {
        model(Protocol::RetireAfterIdle);
    }
}
