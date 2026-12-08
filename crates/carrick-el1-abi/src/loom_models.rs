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
/// [`carrick_core_abi::mark_pending`] and [`carrick_core_abi::visit_pending`]
/// bodies run over loom atomics; the mailbox states follow the production
/// transitions (publish HOST_WORKING -> RESPONSE, a withdraw that restores
/// RESPONSE through HOST_WORKING, and a consumer that retires a refusal).
mod frame_grant_pending {
    use super::*;
    use carrick_core_abi::{
        FRAME_GRANT_MAILBOX_GUEST_CONSUMING, FRAME_GRANT_MAILBOX_HOST_WORKING,
        FRAME_GRANT_MAILBOX_IDLE, FRAME_GRANT_MAILBOX_RESPONSE, PendingSummaryWord, mark_pending,
        visit_pending,
    };
    use loom::sync::atomic::AtomicU32;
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

    struct Arena {
        words: [Word; 1],
        states: [AtomicU32; 3],
    }

    impl Arena {
        fn scan(&self) -> Vec<usize> {
            let mut seen = Vec::new();
            visit_pending(
                &self.words,
                |slot| self.states[slot].load(Ordering::Acquire),
                |slot| {
                    seen.push(slot);
                    None::<()>
                },
            );
            seen
        }
    }

    /// Slot 0: a refusal published concurrently with two scans. Slot 1: an
    /// outstanding refusal a withdraw claims and restores during the scans.
    /// Slot 2: an outstanding refusal a consumer retires. After every actor
    /// joins, one scan must find slots 0 and 1 (no lost publication or
    /// restore) and not slot 2.
    #[test]
    fn loom_frame_grant_pending_summary_loses_no_refusal() {
        check_with_preemptions(3, || {
            let arena = Arc::new(Arena {
                words: [Word(AtomicU64::new(0b110))],
                states: [
                    AtomicU32::new(FRAME_GRANT_MAILBOX_HOST_WORKING),
                    AtomicU32::new(FRAME_GRANT_MAILBOX_RESPONSE),
                    AtomicU32::new(FRAME_GRANT_MAILBOX_RESPONSE),
                ],
            });
            let publisher = {
                let arena = arena.clone();
                thread::spawn(move || {
                    arena.states[0].store(FRAME_GRANT_MAILBOX_RESPONSE, Ordering::Release);
                    assert!(mark_pending(&arena.words, 0));
                })
            };
            let withdraw = {
                let arena = arena.clone();
                thread::spawn(move || {
                    assert!(
                        arena.states[1]
                            .compare_exchange(
                                FRAME_GRANT_MAILBOX_RESPONSE,
                                FRAME_GRANT_MAILBOX_HOST_WORKING,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                    );
                    arena.states[1].store(FRAME_GRANT_MAILBOX_RESPONSE, Ordering::Release);
                    assert!(
                        arena.states[2]
                            .compare_exchange(
                                FRAME_GRANT_MAILBOX_RESPONSE,
                                FRAME_GRANT_MAILBOX_GUEST_CONSUMING,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                    );
                    arena.states[2].store(FRAME_GRANT_MAILBOX_IDLE, Ordering::Release);
                })
            };
            let scanner = {
                let arena = arena.clone();
                thread::spawn(move || {
                    let _ = arena.scan();
                })
            };
            let _ = arena.scan();
            publisher.join().unwrap();
            withdraw.join().unwrap();
            scanner.join().unwrap();
            assert_eq!(arena.scan(), [0, 1], "a refusal was lost from the summary");
        });
    }
}
