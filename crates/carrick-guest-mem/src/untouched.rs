//! When the host may call private anonymous memory untouched (#3415).
//!
//! A backend can record that a page holds no store, which lets a fork child
//! take its own zero page instead of its parent's bytes. The guest's own
//! stores fault first, and the fault drops the record. A host store (a
//! syscall copyout) goes through the host's mapping of the frame and takes no
//! fault, and it runs while a sibling's `mmap` or `madvise` does: pausing an
//! address space stops its vCPUs, not a thread already inside a syscall.
//!
//! So the two sides meet here:
//!
//! - the mapper takes an [`UntouchedClaim`] *before* the old bytes go, and
//!   records the range untouched only by settling that claim;
//! - a host store opens its range, then drops the record from it, then
//!   copies, then closes it.
//!
//! A store open at any time during a claim spoils the claim. One that closed
//! before it had its bytes discarded, and one that opens after it settled
//! finds the record and drops it. In every order, a page recorded untouched
//! holds no store.

use parking_lot::Mutex;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

fn overlap(a: &Range<u64>, b: &Range<u64>) -> bool {
    a.start < b.end && b.start < a.end
}

fn span(address: u64, len: usize) -> Range<u64> {
    address..address.saturating_add(len as u64)
}

#[derive(Debug)]
struct Watched {
    range: Range<u64>,
    /// A host store was open on part of the range. Written and read under
    /// the [`HostStores`] lock.
    stored: AtomicBool,
}

/// Private anonymous memory whose old bytes are about to go: a mapping being
/// made, or one being discarded. Proves nothing by itself; settling it does
/// ([`HostStores::settle`]).
#[derive(Debug)]
#[must_use = "claim before the old bytes go, and hide the range with it after"]
pub struct UntouchedClaim {
    range: Range<u64>,
    len: usize,
    /// `None`: the backend records no page as untouched.
    watched: Option<Arc<Watched>>,
}

impl UntouchedClaim {
    /// The claim of a backend that keeps no such record.
    pub fn unrecorded(address: u64, len: usize) -> Self {
        Self {
            range: span(address, len),
            len,
            watched: None,
        }
    }

    pub fn address(&self) -> u64 {
        self.range.start
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[derive(Debug, Default)]
struct Ledger {
    open: Vec<Range<u64>>,
    claims: Vec<Weak<Watched>>,
}

/// The host stores in flight into one address space, and the claims they
/// can spoil.
#[derive(Debug, Default)]
pub struct HostStores {
    ledger: Mutex<Ledger>,
}

impl HostStores {
    /// Claim `[address, address+len)` before its old bytes go.
    pub fn claim(&self, address: u64, len: usize) -> UntouchedClaim {
        let range = span(address, len);
        let mut ledger = self.ledger.lock();
        let watched = Arc::new(Watched {
            stored: AtomicBool::new(ledger.open.iter().any(|open| overlap(open, &range))),
            range: range.clone(),
        });
        ledger.claims.retain(|claim| claim.strong_count() != 0);
        ledger.claims.push(Arc::downgrade(&watched));
        UntouchedClaim {
            range,
            len,
            watched: Some(watched),
        }
    }

    /// Settle `claim`: `publish` hides the range, and records it untouched
    /// exactly when told `true`. No host store opens meanwhile, so one that
    /// follows finds what `publish` recorded.
    pub fn settle<T>(&self, claim: UntouchedClaim, publish: impl FnOnce(bool) -> T) -> T {
        let _ledger = self.ledger.lock();
        let untouched = claim
            .watched
            .is_some_and(|watched| !watched.stored.load(Ordering::Relaxed));
        publish(untouched)
    }

    /// A host store into `[address, address+len)` begins. The caller drops
    /// the untouched record of its pages before it stores a byte.
    pub fn open(&self, address: u64, len: usize) {
        let range = span(address, len);
        let mut ledger = self.ledger.lock();
        for claim in ledger.claims.iter().filter_map(Weak::upgrade) {
            if overlap(&claim.range, &range) {
                claim.stored.store(true, Ordering::Relaxed);
            }
        }
        ledger.open.push(range);
    }

    /// The store [`Self::open`] began has ended.
    pub fn close(&self, address: u64, len: usize) {
        let range = span(address, len);
        let mut ledger = self.ledger.lock();
        if let Some(index) = ledger.open.iter().position(|open| *open == range) {
            ledger.open.swap_remove(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 4096;

    fn settled(stores: &HostStores, claim: UntouchedClaim) -> bool {
        stores.settle(claim, |untouched| untouched)
    }

    /// Every order of one store and one claim. The store that opens after
    /// the claim settled is the backend's to see: it drops the record.
    #[test]
    fn a_store_open_at_any_time_during_a_claim_spoils_it() {
        let stores = HostStores::default();
        // Closed before the claim: the discard takes its bytes.
        stores.open(0x1000, 8);
        stores.close(0x1000, 8);
        let claim = stores.claim(0x1000, PAGE);
        assert!(settled(&stores, claim));
        // Whole store inside the claim.
        let claim = stores.claim(0x1000, PAGE);
        stores.open(0x1ff8, 8);
        stores.close(0x1ff8, 8);
        assert!(!settled(&stores, claim));
        // Open when the claim was taken, closed before it settled.
        stores.open(0x1000, 8);
        let claim = stores.claim(0x1000, PAGE);
        stores.close(0x1000, 8);
        assert!(!settled(&stores, claim));
        // Opened during the claim, still copying when it settles.
        let claim = stores.claim(0x1000, PAGE);
        stores.open(0x0ffc, 8);
        assert!(!settled(&stores, claim));
        stores.close(0x0ffc, 8);
        // Nothing is left behind.
        let claim = stores.claim(0x1000, PAGE);
        assert!(settled(&stores, claim));
    }

    #[test]
    fn a_store_beside_the_claim_leaves_it() {
        let stores = HostStores::default();
        stores.open(0x0ff8, 8);
        let claim = stores.claim(0x1000, PAGE);
        stores.open(0x2000, 8);
        assert!(settled(&stores, claim));
        // An abandoned claim is not kept.
        drop(stores.claim(0x1000, PAGE));
        let claim = stores.claim(0x5000, PAGE);
        assert_eq!(stores.ledger.lock().claims.len(), 1);
        assert!(settled(&stores, claim));
    }

    #[test]
    fn a_backend_without_the_record_proves_nothing() {
        let stores = HostStores::default();
        assert!(!settled(&stores, UntouchedClaim::unrecorded(0x1000, PAGE)));
    }
}
