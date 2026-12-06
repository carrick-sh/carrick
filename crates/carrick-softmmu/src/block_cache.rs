//! Bounded storage for decoded blocks and their executable owners.
//! The engine supplies keys and validates the mapping and code identity on
//! entry. The cache holds no guest memory or translation authority.
//!
//! Each owner (a soft CPU) supplies a [`ResidencyBudget`]: a block count and
//! a code-byte budget. Eviction is CLOCK (second chance): a lookup that hits
//! sets the entry's reference bit, and the hand evicts the first entry it
//! finds without one, clearing bits as it passes. Code hit since the hand
//! last passed survives, so a hot loop outlives any number of cold blocks
//! that run once. An evicted value is dropped at once, so executable memory
//! it owns is released in step with eviction.
//!
//! # Successor links (direct block chaining, #3644)
//!
//! A [`BlockLink`] names the slot a lookup found, so an engine can record
//! "block A was followed by block B" on A and reach B next time without a
//! keyed lookup. A link is a hint and never authority:
//!
//! - [`BlockCache::get_linked`] compares the slot's key with the wanted key,
//!   so a link to an evicted, cleared or reused slot misses and the engine
//!   falls back to the keyed lookup;
//! - a block replanned under the same key (self-modifying code) replaces its
//!   value in place, so every link to it reaches the new value;
//! - the engine validates the mapping and code identity of a linked block on
//!   entry exactly as it does for a keyed hit.
//!
//! Nothing therefore has to find and break links when a block dies. What a
//! chain must still bound is how long it runs between checks for asynchronous
//! work (kicks, interrupts, timers): [`CHAIN_QUANTUM`] is that bound for
//! every soft CPU.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::Cell;
use core::num::NonZeroUsize;

/// The most blocks one chained launch runs before the dispatcher polls for
/// asynchronous work again (timers, and whatever a per-link check does not
/// see). Shared by the soft x86 and soft AArch64 dispatchers.
pub const CHAIN_QUANTUM: u64 = 256;

/// The chained launch bound an owner uses: [`CHAIN_QUANTUM`], or one block
/// (no chaining, and no successor links) under exactly `CARRICK_SOFT_CHAIN=0`.
#[cfg(feature = "std")]
pub fn chain_quantum_for_owner() -> u64 {
    if std::env::var_os("CARRICK_SOFT_CHAIN").as_deref() == Some(std::ffi::OsStr::new("0")) {
        1
    } else {
        CHAIN_QUANTUM
    }
}

/// The slot a lookup found: a hint for reaching the same entry again.
///
/// It carries no authority. [`BlockCache::get_linked`] re-checks the key, so
/// a stale link (its slot evicted, cleared, or reused by another key) misses.
/// Only a cache hands one out; there is no way to name a slot directly:
///
/// ```compile_fail,E0423
/// let link = carrick_softmmu::block_cache::BlockLink(0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLink(usize);

impl BlockLink {
    /// A link that reaches nothing.
    pub const NONE: Self = Self(usize::MAX);
}

impl Default for BlockLink {
    fn default() -> Self {
        Self::NONE
    }
}

/// Host bytes a resident value keeps: for emitted code, the executable
/// mapping that holds it, page rounding included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct CodeBytes(usize);

impl CodeBytes {
    pub const ZERO: Self = Self(0);
    /// No byte budget: only the block count binds.
    pub const UNBOUNDED: Self = Self(usize::MAX);

    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    pub const fn get(self) -> usize {
        self.0
    }
}

/// The host footprint of an owner's prepared code.
pub trait CodeFootprint {
    fn code_bytes(&self) -> CodeBytes;
}

/// Code with no host footprint (a dispatcher test double).
impl CodeFootprint for () {
    fn code_bytes(&self) -> CodeBytes {
        CodeBytes::ZERO
    }
}

/// The most blocks an owner keeps resident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResidentBlocks(NonZeroUsize);

impl ResidentBlocks {
    pub const fn new(blocks: NonZeroUsize) -> Self {
        Self(blocks)
    }

    pub const fn get(self) -> usize {
        self.0.get()
    }
}

/// How the hand chooses a victim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    /// Second chance: hits set a reference bit the hand clears once.
    UseAware,
    /// No reference bits: the hand evicts in insertion order (FIFO). Only
    /// [`ResidencyBudget::OPT_OUT`] selects it.
    InsertionOrder,
}

/// An owner's resident-code bound. Both limits hold after every insert,
/// except that one value larger than the byte budget is kept alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResidencyBudget {
    pub blocks: ResidentBlocks,
    pub code_bytes: CodeBytes,
    pub replacement: Replacement,
}

impl ResidencyBudget {
    /// The pre-#2717 cache, kept only behind an owner's exact `=0` opt-out:
    /// 1,024 blocks in insertion order, with no byte budget.
    pub const OPT_OUT: Self = Self {
        blocks: ResidentBlocks::new(NonZeroUsize::new(1024).unwrap()),
        code_bytes: CodeBytes::UNBOUNDED,
        replacement: Replacement::InsertionOrder,
    };

    /// Use-aware residency within `blocks` and `code_bytes`.
    pub const fn use_aware(blocks: ResidentBlocks, code_bytes: CodeBytes) -> Self {
        Self {
            blocks,
            code_bytes,
            replacement: Replacement::UseAware,
        }
    }

    /// The owner's budget, or [`Self::OPT_OUT`] under exactly
    /// `CARRICK_SOFT_CODE_RESIDENCY=0`. Every soft CPU reads it here.
    #[cfg(feature = "std")]
    pub fn for_owner(owner: Self) -> Self {
        if std::env::var_os("CARRICK_SOFT_CODE_RESIDENCY").as_deref()
            == Some(std::ffi::OsStr::new("0"))
        {
            Self::OPT_OUT
        } else {
            owner
        }
    }
}

/// What the cache holds now and the most it has held since it was created.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResidencyCensus {
    pub blocks: usize,
    pub code_bytes: CodeBytes,
    pub peak_blocks: usize,
    pub peak_code_bytes: CodeBytes,
    pub evictions: u64,
}

struct Slot<K, V> {
    key: K,
    value: V,
    bytes: CodeBytes,
    referenced: Cell<bool>,
}

pub struct BlockCache<K, V> {
    budget: ResidencyBudget,
    index: BTreeMap<K, usize>,
    slots: Vec<Option<Slot<K, V>>>,
    vacant: Vec<usize>,
    hand: usize,
    census: ResidencyCensus,
    l1: [Cell<usize>; 256],
}

impl<K, V> BlockCache<K, V> {
    pub fn new(budget: ResidencyBudget) -> Self {
        Self {
            budget,
            index: BTreeMap::new(),
            slots: Vec::new(),
            vacant: Vec::new(),
            hand: 0,
            census: ResidencyCensus::default(),
            l1: [const { Cell::new(usize::MAX) }; 256],
        }
    }

    pub fn budget(&self) -> ResidencyBudget {
        self.budget
    }

    pub fn census(&self) -> ResidencyCensus {
        self.census
    }
}

impl<K: Copy + Ord, V> BlockCache<K, V> {
    /// A hit marks the entry used.
    pub fn get(&self, key: &K) -> Option<&V> {
        let slot = self.slots[*self.index.get(key)?].as_ref()?;
        if self.budget.replacement == Replacement::UseAware {
            slot.referenced.set(true);
        }
        Some(&slot.value)
    }

    /// Like [`Self::get`], probing a 256-entry direct-mapped L1 slot index
    /// keyed by `hash` before falling back to the `BTreeMap`. Exact key
    /// equality is always checked against the slot, so evicted or replaced
    /// entries can never alias.
    #[inline]
    pub fn get_hashed(&self, key: &K, hash: usize) -> Option<&V> {
        self.get_hashed_link(key, hash).map(|(_, value)| value)
    }

    /// [`Self::get_hashed`], also returning the entry's [`BlockLink`].
    #[inline]
    pub fn get_hashed_link(&self, key: &K, hash: usize) -> Option<(BlockLink, &V)> {
        let bucket = hash & 255;
        let hint = self.l1[bucket].get();
        if let Some(Some(slot)) = self.slots.get(hint)
            && slot.key == *key
        {
            if self.budget.replacement == Replacement::UseAware {
                slot.referenced.set(true);
            }
            return Some((BlockLink(hint), &slot.value));
        }
        let &at = self.index.get(key)?;
        let slot = self.slots[at].as_ref()?;
        self.l1[bucket].set(at);
        if self.budget.replacement == Replacement::UseAware {
            slot.referenced.set(true);
        }
        Some((BlockLink(at), &slot.value))
    }

    /// The entry `link` reaches, if it is still `key`'s. A hit marks the
    /// entry used, as a keyed hit does, so a chained hot loop keeps its
    /// residency. A link whose slot was evicted, cleared or reused by another
    /// key misses: the caller falls back to a keyed lookup.
    #[inline]
    pub fn get_linked(&self, link: BlockLink, key: &K) -> Option<&V> {
        let slot = self.slots.get(link.0)?.as_ref()?;
        if slot.key != *key {
            return None;
        }
        if self.budget.replacement == Replacement::UseAware {
            slot.referenced.set(true);
        }
        Some(&slot.value)
    }

    /// Whatever entry sits in `link`'s slot now, without marking it used.
    /// The slot may have been reused since the link was made, so the caller
    /// treats what it reads from the value as hints only (a predecessor's
    /// recorded successors, each re-checked by [`Self::get_linked`]).
    #[inline]
    pub fn peek_linked(&self, link: BlockLink) -> Option<&V> {
        self.slots.get(link.0)?.as_ref().map(|slot| &slot.value)
    }

    /// Insert or replace `key`, returning the entry's [`BlockLink`].
    pub fn insert_link(&mut self, key: K, value: V, bytes: CodeBytes) -> BlockLink {
        self.insert(key, value, bytes);
        match self.index.get(&key) {
            Some(&at) => BlockLink(at),
            None => BlockLink::NONE,
        }
    }

    /// Insert or replace `key`. A replacement keeps its slot, so repeated
    /// changes to one block do not evict its peers. The new value is never
    /// the victim of its own insert.
    pub fn insert(&mut self, key: K, value: V, bytes: CodeBytes) -> &V {
        let slot = match self.index.get(&key) {
            Some(&at) => {
                let Some(old) = self.slots[at].as_mut() else {
                    unreachable!("an indexed slot is occupied");
                };
                self.census.code_bytes = CodeBytes(self.census.code_bytes.0 - old.bytes.0);
                old.value = value;
                old.bytes = bytes;
                at
            }
            None => {
                while self.index.len() >= self.budget.blocks.get() && self.evict(None) {}
                let at = self.vacant.pop().unwrap_or_else(|| {
                    self.slots.push(None);
                    self.slots.len() - 1
                });
                self.slots[at] = Some(Slot {
                    key,
                    value,
                    bytes,
                    referenced: Cell::new(false),
                });
                self.index.insert(key, at);
                at
            }
        };
        while self.census.code_bytes.0.saturating_add(bytes.0) > self.budget.code_bytes.0
            && self.evict(Some(slot))
        {}
        self.census.code_bytes = CodeBytes(self.census.code_bytes.0.saturating_add(bytes.0));
        self.census.blocks = self.index.len();
        self.census.peak_blocks = self.census.peak_blocks.max(self.census.blocks);
        self.census.peak_code_bytes = self.census.peak_code_bytes.max(self.census.code_bytes);
        let Some(slot) = self.slots[slot].as_ref() else {
            unreachable!("the inserted slot is occupied");
        };
        &slot.value
    }

    /// Evict the next unreferenced entry other than `keep`, clearing the
    /// reference bits the hand passes. False when nothing else is resident.
    fn evict(&mut self, keep: Option<usize>) -> bool {
        if self.index.len() <= usize::from(keep.is_some()) {
            return false;
        }
        loop {
            if self.hand >= self.slots.len() {
                self.hand = 0;
            }
            let at = self.hand;
            self.hand += 1;
            if Some(at) == keep {
                continue;
            }
            let Some(slot) = self.slots[at].as_ref() else {
                continue;
            };
            if slot.referenced.replace(false) {
                continue;
            }
            if let Some(victim) = self.slots[at].take() {
                self.index.remove(&victim.key);
                self.census.code_bytes = CodeBytes(self.census.code_bytes.0 - victim.bytes.0);
                self.census.evictions += 1;
            }
            self.vacant.push(at);
            return true;
        }
    }

    pub fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.vacant.clear();
        self.hand = 0;
        self.census.blocks = 0;
        self.census.code_bytes = CodeBytes::ZERO;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(blocks: usize, bytes: usize) -> ResidencyBudget {
        ResidencyBudget::use_aware(
            ResidentBlocks::new(NonZeroUsize::new(blocks).unwrap()),
            CodeBytes::new(bytes),
        )
    }

    fn resident(cache: &BlockCache<u32, u32>) -> Vec<u32> {
        (0..64).filter(|k| cache.index.contains_key(k)).collect()
    }

    #[test]
    fn a_referenced_entry_survives_a_scan_of_unreferenced_ones() {
        let mut cache = BlockCache::new(budget(4, usize::MAX));
        for key in 0..4 {
            cache.insert(key, key, CodeBytes::ZERO);
        }
        for cold in 10..40 {
            assert_eq!(cache.get(&0), Some(&0));
            cache.insert(cold, cold, CodeBytes::ZERO);
        }
        let kept = resident(&cache);
        assert!(kept.contains(&0), "hot key evicted: {kept:?}");
        assert_eq!(kept.len(), 4);
        assert_eq!(cache.census().evictions, 30);
    }

    #[test]
    fn insertion_order_without_reference_bits_is_fifo() {
        let mut cache = BlockCache::new(ResidencyBudget {
            blocks: ResidentBlocks::new(NonZeroUsize::new(3).unwrap()),
            ..ResidencyBudget::OPT_OUT
        });
        for key in 0..3 {
            cache.insert(key, key, CodeBytes::ZERO);
        }
        assert_eq!(cache.get(&0), Some(&0));
        cache.insert(3, 3, CodeBytes::ZERO);
        assert_eq!(resident(&cache), [1, 2, 3]);
        // A replacement keeps its place in the order.
        cache.insert(1, 11, CodeBytes::ZERO);
        cache.insert(4, 4, CodeBytes::ZERO);
        assert_eq!(resident(&cache), [2, 3, 4]);
        cache.insert(5, 5, CodeBytes::ZERO);
        assert_eq!(resident(&cache), [3, 4, 5]);
    }

    #[test]
    fn the_byte_budget_binds_and_evicted_values_drop_at_once() {
        use alloc::rc::Rc;
        let live = Rc::new(());
        let mut cache = BlockCache::new(budget(64, 4096 * 3));
        for key in 0..20 {
            cache.insert(key, Rc::clone(&live), CodeBytes::new(4096));
            let census = cache.census();
            assert!(census.code_bytes.get() <= 4096 * 3);
            assert_eq!(Rc::strong_count(&live), 1 + census.blocks);
        }
        assert_eq!(cache.census().blocks, 3);
        assert_eq!(cache.census().peak_code_bytes, CodeBytes::new(4096 * 3));
        // A larger replacement evicts peers, never itself.
        cache.insert(19, Rc::clone(&live), CodeBytes::new(4096 * 2));
        assert_eq!(cache.census().blocks, 2);
        assert!(cache.get(&19).is_some());
        // One value over the whole budget is kept alone.
        cache.insert(30, Rc::clone(&live), CodeBytes::new(4096 * 4));
        assert_eq!(cache.census().blocks, 1);
        assert_eq!(Rc::strong_count(&live), 2);
        cache.clear();
        assert_eq!(Rc::strong_count(&live), 1);
        assert_eq!(cache.census().code_bytes, CodeBytes::ZERO);
    }

    #[test]
    fn the_hand_bounds_a_sweep_when_every_entry_is_referenced() {
        let mut cache = BlockCache::new(budget(8, usize::MAX));
        for key in 0..8 {
            cache.insert(key, key, CodeBytes::ZERO);
            cache.get(&key);
        }
        cache.insert(8, 8, CodeBytes::ZERO);
        assert_eq!(cache.census().blocks, 8);
        assert_eq!(cache.census().evictions, 1);
    }

    /// #3644: a link reaches its entry only while the slot still holds the
    /// same key. Negative cases: the slot evicted and reused by another key,
    /// the cache cleared, a foreign key, and [`BlockLink::NONE`].
    #[test]
    fn a_link_reaches_only_the_key_it_was_made_for() {
        let mut cache = BlockCache::new(budget(2, usize::MAX));
        let a = cache.insert_link(0xffff_8000_0000_1000u64, 100u64, CodeBytes::ZERO);
        let b = cache.insert_link(0xffff_8000_0000_2000u64, 200u64, CodeBytes::ZERO);
        assert_ne!(a, b);
        assert_eq!(cache.get_linked(a, &0xffff_8000_0000_1000), Some(&100));
        assert_eq!(cache.get_linked(b, &0xffff_8000_0000_2000), Some(&200));
        assert_eq!(
            cache.get_hashed_link(&0xffff_8000_0000_1000, 7),
            Some((a, &100))
        );
        // A foreign key at a live slot, and the null link, miss.
        assert_eq!(cache.get_linked(a, &0xffff_8000_0000_2000), None);
        assert_eq!(
            cache.get_linked(BlockLink::NONE, &0xffff_8000_0000_1000),
            None
        );
        // A replacement keeps its slot: the old link reaches the new value.
        assert_eq!(
            cache.insert_link(0xffff_8000_0000_1000, 101, CodeBytes::ZERO),
            a
        );
        assert_eq!(cache.get_linked(a, &0xffff_8000_0000_1000), Some(&101));
        // Evict both and reuse their slots for other keys: both links miss,
        // though each slot is occupied again.
        cache.insert(0xffff_8000_0000_3000, 300, CodeBytes::ZERO);
        cache.insert(0xffff_8000_0000_4000, 400, CodeBytes::ZERO);
        assert!(cache.peek_linked(a).is_some() && cache.peek_linked(b).is_some());
        assert_eq!(cache.get_linked(a, &0xffff_8000_0000_1000), None);
        assert_eq!(cache.get_linked(b, &0xffff_8000_0000_2000), None);
        let c = cache
            .get_hashed_link(&0xffff_8000_0000_4000, 0)
            .map(|(link, _)| link)
            .unwrap();
        cache.clear();
        assert_eq!(cache.get_linked(c, &0xffff_8000_0000_4000), None);
        assert!(cache.peek_linked(c).is_none());
    }

    /// A linked hit is a use: the hand spares a block reached only by links.
    #[test]
    fn a_linked_hit_keeps_a_hot_block_resident() {
        let mut cache = BlockCache::new(budget(4, usize::MAX));
        let hot = cache.insert_link(0u32, 0u32, CodeBytes::ZERO);
        for key in 1..4 {
            cache.insert(key, key, CodeBytes::ZERO);
        }
        for cold in 10..40 {
            assert_eq!(cache.get_linked(hot, &0), Some(&0));
            cache.insert(cold, cold, CodeBytes::ZERO);
        }
        assert!(resident(&cache).contains(&0));
    }

    #[test]
    fn get_hashed_tracks_eviction_and_replacement_without_aliasing() {
        let mut cache = BlockCache::new(budget(2, usize::MAX));
        cache.insert(10u64, 100u64, CodeBytes::ZERO);
        cache.insert(20u64, 200u64, CodeBytes::ZERO);
        // Populate the same L1 bucket (0) with key 10, then probe colliding key 20.
        assert_eq!(cache.get_hashed(&10, 0), Some(&100));
        assert_eq!(cache.get_hashed(&20, 0), Some(&200));
        // Replace value in-place: L1 hit must observe the new value.
        cache.insert(20u64, 202u64, CodeBytes::ZERO);
        assert_eq!(cache.get_hashed(&20, 0), Some(&202));
        // Evict one entry and reuse the slot with a new key: old key must miss.
        cache.insert(30u64, 300u64, CodeBytes::ZERO);
        cache.insert(40u64, 400u64, CodeBytes::ZERO);
        assert_eq!(cache.get_hashed(&10, 0), None);
        assert_eq!(cache.get_hashed(&40, 0), Some(&400));
        cache.clear();
        assert_eq!(cache.get_hashed(&40, 0), None);
    }
}
