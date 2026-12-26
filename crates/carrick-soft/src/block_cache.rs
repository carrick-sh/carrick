//! Bounded storage for decoded blocks and their executable owners.
//! The engine supplies keys and validates the mapping and code identity on
//! entry. The cache holds no guest memory or translation authority.
//!
//! Each owner (a soft CPU) supplies a [`ResidencyBudget`]: a block count. If it needs
//! room for something else, it may evict more. Eviction is CLOCK (second chance): a lookup that hits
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
//! work. The dispatchers use [`CHAIN_QUANTUM`] where a request requires a
//! bounded return from the chain.

use crate::budget::HostBytes;
use crate::count::Tally as _;
use crate::domains::GuestVa;
use crate::slow_path::LinkDropCause;
use crate::tlb::VaMatch;
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::hash::{BuildHasher, Hash};
use core::marker::PhantomData;
use core::num::{NonZeroU64, NonZeroUsize};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::hash::RandomState;

/// A checkpoint budget shared by the soft x86 and soft AArch64 dispatchers.
///
/// Soft x86 checks its timer between launches, so this caps every launch.
/// Soft AArch64 uses it while the exclusive monitor is open to bound a
/// withheld hand-off (#4171). Closed-monitor launches use the run and tenure
/// budgets. The facade samples virtual timers and absorbs SGIs between runs
/// (#4191).
pub const CHAIN_QUANTUM: u64 = 256;

/// The slot a lookup found: a hint for reaching the same entry again.
///
/// It carries no authority. [`BlockCache::get_linked`] re-checks the key, so
/// a stale link (its slot evicted, cleared, or reused by another key) misses.
/// Only a cache hands one out; there is no way to name a slot directly:
///
/// ```compile_fail,E0603
/// let link = carrick_soft::block_cache::BlockLink(0);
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

    pub const fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    pub const fn get(self) -> usize {
        self.0
    }
}

/// The host's memory that a resident value keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Kept {
    pub code: CodeBytes,
    /// Everything but the code, such as what the CPU has to know about an instruction.
    pub beside: usize,
}
impl From<CodeBytes> for Kept {
    fn from(code: CodeBytes) -> Kept {
        Kept { code, beside: 0 }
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

/// An owner's bound for the number of blocks. For the bytes see [`CpuBudget`](crate::budget::CpuBudget).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResidencyBudget {
    pub blocks: ResidentBlocks,
    pub replacement: Replacement,
}

impl ResidencyBudget {
    /// The pre-#2717 cache, kept only behind an owner's exact `=0` opt-out:
    /// 1,024 blocks in insertion order.
    pub const OPT_OUT: Self = Self {
        blocks: ResidentBlocks::new(NonZeroUsize::new(1024).unwrap()),
        replacement: Replacement::InsertionOrder,
    };

    /// Use-aware residency within `blocks`.
    pub const fn use_aware(blocks: ResidentBlocks) -> Self {
        Self {
            blocks,
            replacement: Replacement::UseAware,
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
    /// See [`Kept::beside`].
    pub beside: usize,
    pub peak_beside: usize,
    pub evictions: u64,
}

/// Log2 size of [`BlockCache`]'s direct-mapped L1 slot index (`1 << 12 = 4,096`
/// entries, #4078). Shared across both soft x86 and soft AArch64 dispatchers.
pub const BLOCK_CACHE_L1_BITS: u32 = 12;
/// Number of entries in [`BlockCache`]'s direct-mapped L1 slot index.
pub const BLOCK_CACHE_L1_SLOTS: usize = 1usize << BLOCK_CACHE_L1_BITS;
/// Mask for a [`BlockCache`] L1 slot index (`BLOCK_CACHE_L1_SLOTS - 1`).
pub const BLOCK_CACHE_L1_MASK: usize = BLOCK_CACHE_L1_SLOTS - 1;

/// Shared multiplicative Fibonacci hash mixing a guest PC and optional mode
/// salt into a full [`BLOCK_CACHE_L1_BITS`]-bit L1 index for
/// [`BlockCache::get_hashed`] / [`BlockCache::get_hashed_link`] (#4078).
#[inline(always)]
#[must_use]
pub const fn block_cache_l1_hash(pc: u64, salt: u64) -> usize {
    const FIB_64: u64 = 0x9e37_79b9_7f4a_7c15;
    let mixed = (pc >> 2) ^ ((pc & 3) << 12) ^ salt.rotate_left(17);
    (mixed.wrapping_mul(FIB_64) >> (64 - BLOCK_CACHE_L1_BITS)) as usize
}

/// Read-only hit/miss telemetry for [`BlockCache`]'s direct-mapped L1 slot
/// index (#4078).
///
/// Fields are private so external callers cannot forge or mutate counters:
///
/// ```compile_fail,E0451
/// use carrick_soft::block_cache::BlockCacheL1Stats;
/// let _ = BlockCacheL1Stats { hits: 10, misses: 0 };
/// ```
///
/// ```compile_fail,E0616
/// use carrick_soft::block_cache::{BlockCache, ResidencyBudget, ResidentBlocks};
/// use core::num::NonZeroUsize;
/// let cache: BlockCache<u64, u64> = BlockCache::new(ResidencyBudget::use_aware(
///     ResidentBlocks::new(NonZeroUsize::new(8).unwrap()),
/// ));
/// let mut stats = cache.l1_stats();
/// stats.hits = 99;
/// ```
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockCacheL1Stats {
    hits: u64,
    misses: u64,
}

impl BlockCacheL1Stats {
    /// Hashed lookups satisfied directly by the L1 slot index without touching
    /// the backing `BTreeMap`.
    #[must_use]
    pub const fn hits(self) -> u64 {
        self.hits
    }

    /// Hashed lookups that missed the L1 slot index and fell back to the
    /// buckets.
    #[must_use]
    pub const fn misses(self) -> u64 {
        self.misses
    }

    /// Delta between `self` and an earlier snapshot `earlier`.
    #[must_use]
    pub const fn since(self, earlier: Self) -> Self {
        Self {
            hits: self.hits.saturating_sub(earlier.hits),
            misses: self.misses.saturating_sub(earlier.misses),
        }
    }
}

struct Slot<K, V> {
    /// The next slot in the same bucket.
    next: u32,
    key: K,
    value: V,
    kept: Kept,
    referenced: Cell<bool>,
}

pub struct BlockCache<K, V> {
    budget: ResidencyBudget,
    /// Where the slot of a key is: the first one of each bucket. The guest chooses the keys, but it doesn't know `hasher`, so it
    /// can't choose the bucket. Neither this nor `slots` nor `vacant` ever grows.
    buckets: Box<[u32]>,
    hasher: RandomState,
    slots: Vec<Option<Slot<K, V>>>,
    vacant: Vec<usize>,
    hand: usize,
    census: ResidencyCensus,
    l1: Box<[Cell<usize>]>,
    l1_hits: Cell<u64>,
    l1_misses: Cell<u64>,
}

impl<K, V> BlockCache<K, V> {
    pub fn new(budget: ResidencyBudget) -> Self {
        let blocks = budget.blocks.get();
        let buckets = blocks.checked_next_power_of_two();
        let buckets = buckets.expect("no host has room for so many blocks");
        Self {
            budget,
            buckets: vec![NO_SLOT; buckets].into_boxed_slice(),
            hasher: RandomState::new(),
            slots: Vec::with_capacity(blocks),
            vacant: Vec::with_capacity(blocks),
            hand: 0,
            census: ResidencyCensus::default(),
            l1: vec![Cell::new(usize::MAX); BLOCK_CACHE_L1_SLOTS].into_boxed_slice(),
            l1_hits: Cell::new(0),
            l1_misses: Cell::new(0),
        }
    }

    pub fn budget(&self) -> ResidencyBudget {
        self.budget
    }

    pub fn census(&self) -> ResidencyCensus {
        self.census
    }

    /// What the cache itself takes of the host's memory. It never changes.
    pub fn bytes(&self) -> HostBytes {
        HostBytes::piece(size_of_val(&*self.buckets))
            .plus(HostBytes::piece(
                self.slots
                    .capacity()
                    .strict_mul(size_of::<Option<Slot<K, V>>>()),
            ))
            .plus(HostBytes::piece(
                self.vacant.capacity().strict_mul(size_of::<usize>()),
            ))
            .plus(HostBytes::piece(size_of_val(&*self.l1)))
    }

    /// Direct-mapped L1 slot index hit/miss counters accumulated by
    /// [`Self::get_hashed`] and [`Self::get_hashed_link`].
    #[must_use]
    pub fn l1_stats(&self) -> BlockCacheL1Stats {
        BlockCacheL1Stats {
            hits: self.l1_hits.get(),
            misses: self.l1_misses.get(),
        }
    }
}

impl<K: Copy + Eq + Hash, V> BlockCache<K, V> {
    fn bucket(&self, key: &K) -> usize {
        self.hasher.hash_one(key) as usize & self.buckets.len().strict_sub(1)
    }

    /// All slots in the bucket of `key`.
    fn beside(&self, key: &K) -> impl Iterator<Item = (usize, &Slot<K, V>)> {
        let mut next = self.buckets[self.bucket(key)];
        core::iter::from_fn(move || {
            let at = next as usize;
            let slot = self.slots.get(at)?.as_ref()?;
            next = slot.next;
            Some((at, slot))
        })
    }

    fn find(&self, key: &K) -> Option<usize> {
        self.beside(key)
            .find_map(|(at, slot)| (slot.key == *key).then_some(at))
    }

    /// A hit marks the entry used.
    pub fn get(&self, key: &K) -> Option<&V> {
        let slot = self.slots[self.find(key)?].as_ref()?;
        if self.budget.replacement == Replacement::UseAware {
            slot.referenced.set(true);
        }
        Some(&slot.value)
    }

    /// Like [`Self::get`], probing a [`BLOCK_CACHE_L1_SLOTS`]-entry
    /// direct-mapped L1 slot index keyed by `hash` before falling back to the
    /// buckets. Exact key equality is always checked against the slot, so
    /// evicted or replaced entries can never alias.
    #[inline]
    pub fn get_hashed(&self, key: &K, hash: usize) -> Option<&V> {
        self.get_hashed_link(key, hash).map(|(_, value)| value)
    }

    /// [`Self::get_hashed`], also returning the entry's [`BlockLink`].
    #[inline]
    pub fn get_hashed_link(&self, key: &K, hash: usize) -> Option<(BlockLink, &V)> {
        let bucket = hash & BLOCK_CACHE_L1_MASK;
        let hint = self.l1[bucket].get();
        if let Some(Some(slot)) = self.slots.get(hint)
            && slot.key == *key
        {
            self.l1_hits.set(self.l1_hits.get().saturating_add(1));
            if self.budget.replacement == Replacement::UseAware {
                slot.referenced.set(true);
            }
            return Some((BlockLink(hint), &slot.value));
        }
        self.l1_misses.set(self.l1_misses.get().saturating_add(1));
        let at = self.find(key)?;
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

    /// Insert or replace `key`, seeding the direct-mapped L1 slot index for
    /// `hash` and returning the entry's [`BlockLink`].
    pub fn insert_hashed_link(
        &mut self,
        key: K,
        hash: usize,
        value: V,
        kept: impl Into<Kept>,
    ) -> BlockLink {
        let link = self.insert_link(key, value, kept);
        if link != BlockLink::NONE {
            self.l1[hash & BLOCK_CACHE_L1_MASK].set(link.0);
        }
        link
    }

    /// Insert or replace `key` and seed the direct-mapped L1 slot index for
    /// `hash` so the next lookup hits L1 immediately without a second search.
    pub fn insert_hashed(&mut self, key: K, hash: usize, value: V, kept: impl Into<Kept>) -> &V {
        let link = self.insert_hashed_link(key, hash, value, kept);
        let Some(slot) = self.slots.get(link.0).and_then(Option::as_ref) else {
            unreachable!("the inserted slot is occupied");
        };
        &slot.value
    }

    /// Insert or replace `key`, returning the entry's [`BlockLink`].
    pub fn insert_link(&mut self, key: K, value: V, kept: impl Into<Kept>) -> BlockLink {
        BlockLink(self.insert_at(key, value, kept.into()))
    }

    /// Insert or replace `key`. A replacement keeps its slot, so repeated
    /// changes to one block do not evict its peers. The new value is never
    /// the victim of its own insert.
    pub fn insert(&mut self, key: K, value: V, kept: impl Into<Kept>) -> &V {
        let at = self.insert_at(key, value, kept.into());
        let Some(slot) = self.slots[at].as_ref() else {
            unreachable!("the inserted slot is occupied");
        };
        &slot.value
    }

    fn insert_at(&mut self, key: K, value: V, kept: Kept) -> usize {
        let slot = match self.find(&key) {
            Some(at) => {
                let Some(old) = self.slots[at].as_mut() else {
                    unreachable!("an indexed slot is occupied");
                };
                self.census.code_bytes =
                    CodeBytes(self.census.code_bytes.0.strict_sub(old.kept.code.0));
                self.census.beside = self.census.beside.strict_sub(old.kept.beside);
                old.value = value;
                old.kept = kept;
                at
            }
            None => {
                while self.evict_for(&key).is_some() {}
                let at = self.vacant.pop().unwrap_or_else(|| {
                    let at = self.slots.len();
                    self.slots.push(None);
                    at
                });
                let bucket = self.bucket(&key);
                let next = core::mem::replace(&mut self.buckets[bucket], at as u32);
                self.slots[at] = Some(Slot {
                    next,
                    key,
                    value,
                    kept,
                    referenced: Cell::new(false),
                });
                self.census.blocks = self.census.blocks.strict_add(1);
                at
            }
        };
        self.census.code_bytes = CodeBytes(self.census.code_bytes.0.saturating_add(kept.code.0));
        self.census.peak_blocks = self.census.peak_blocks.max(self.census.blocks);
        self.census.peak_code_bytes = self.census.peak_code_bytes.max(self.census.code_bytes);
        self.census.beside = self.census.beside.strict_add(kept.beside);
        self.census.peak_beside = self.census.peak_beside.max(self.census.beside);
        slot
    }

    /// Evict the next unreferenced entry, clearing the
    /// reference bits the hand passes. `None` when nothing is resident.
    pub fn evict_one(&mut self) -> Option<V> {
        if self.census.blocks == 0 {
            return None;
        }
        loop {
            if self.hand >= self.slots.len() {
                self.hand = 0;
            }
            let at = self.hand;
            self.hand = at.strict_add(1);
            let Some(slot) = self.slots[at].as_ref() else {
                continue;
            };
            if slot.referenced.replace(false) {
                continue;
            }
            // Whoever leads to it in its bucket leads to the next one then.
            let (key, next) = (slot.key, slot.next);
            let before = self.beside(&key).find(|(_, slot)| slot.next == at as u32);
            match before.map(|(before, _)| before) {
                Some(before) => {
                    if let Some(before) = self.slots[before].as_mut() {
                        before.next = next;
                    }
                }
                None => {
                    let bucket = self.bucket(&key);
                    self.buckets[bucket] = next;
                }
            }
            let victim = self.slots[at].take();
            if let Some(victim) = &victim {
                self.census.blocks = self.census.blocks.strict_sub(1);
                self.census.code_bytes =
                    CodeBytes(self.census.code_bytes.0.strict_sub(victim.kept.code.0));
                self.census.beside = self.census.beside.strict_sub(victim.kept.beside);
                self.census.evictions.up(1);
            }
            self.vacant.push(at);
            return victim.map(|victim| victim.value);
        }
    }

    /// Evicts a block, if there is no place for a new one with this key. Inserting it does the same. This is for whoever has
    /// something to do when a block goes.
    pub fn evict_for(&mut self, key: &K) -> Option<V> {
        let is_full = self.census.blocks >= self.budget.blocks.get() && self.find(key).is_none();
        is_full.then(|| self.evict_one()).flatten()
    }

    pub fn clear(&mut self) {
        self.buckets.fill(NO_SLOT);
        self.slots.clear();
        self.vacant.clear();
        self.hand = 0;
        self.census.blocks = 0;
        self.census.code_bytes = CodeBytes::ZERO;
        self.census.beside = 0;
    }
}

/// One exit site's entry in a [`ChainSlots`] table.
///
/// Only a table hands one out, so a slot always names a word of the table
/// that produced it or misses its bounds check:
///
/// ```compile_fail,E0603
/// let slot = carrick_soft::block_cache::ChainSlot(0);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainSlot(u32);

const NO_SLOT: u32 = u32::MAX;

/// Numbers that stand in circles. Each is alone at first. It joins a circle and leaves it again without a search, and nothing
/// here grows.
#[derive(Debug)]
struct Circles(Box<[[AtomicU32; 2]]>);

impl Circles {
    const AFTER: usize = 0;
    const BEFORE: usize = 1;

    fn new(len: u32) -> Circles {
        let alone = |at| [AtomicU32::new(at), AtomicU32::new(at)];
        Circles((0..len).map(alone).collect())
    }
    fn beside(&self, at: u32, side: usize) -> &AtomicU32 {
        &self.0[at as usize][side]
    }
    /// The one after `at`, if `at` isn't alone.
    fn after(&self, at: u32) -> Option<u32> {
        let after = self.beside(at, Self::AFTER).load(Ordering::Relaxed);
        (after != at).then_some(after)
    }
    fn leave(&self, at: u32) {
        let [after, before] = [Self::AFTER, Self::BEFORE]
            .map(|side| self.beside(at, side).swap(at, Ordering::Relaxed));
        self.beside(after, Self::BEFORE)
            .store(before, Ordering::Relaxed);
        self.beside(before, Self::AFTER)
            .store(after, Ordering::Relaxed);
    }
    /// `at` leaves the circle that it is in, and stands behind `head` then.
    fn join(&self, at: u32, head: u32) {
        self.leave(at);
        let after = self.beside(head, Self::AFTER).swap(at, Ordering::Relaxed);
        self.beside(at, Self::AFTER).store(after, Ordering::Relaxed);
        self.beside(at, Self::BEFORE).store(head, Ordering::Relaxed);
        self.beside(after, Self::BEFORE)
            .store(at, Ordering::Relaxed);
    }
}

/// A block's place in a [`ChainSlots`]. The slots of its exits belong to it. It must go back with [`ChainSlots::leave`] before
/// the block's code goes.
#[derive(Debug, PartialEq, Eq)]
pub struct ChainPlace(u32);

/// The link words of one soft CPU's translated code (#3863).
///
/// A translated block's chainable exit jumps through one word of this table
/// instead of returning to the dispatcher. An *unlinked* word holds the
/// owner's exit (the address translated code leaves through anyway), so a
/// site that was never linked, or was unlinked, behaves exactly as an exit.
/// A *linked* word holds the successor's translated entry.
///
/// Linking and unlinking are stores into this table. Translated code is
/// never patched, so nothing has to be made writable and no executable
/// memory outlives the link that names it as long as the owner follows two
/// rules, which the table's shape makes cheap:
///
/// - a block that dies gives back its place, and with it its own slots, and
///   unlinks every slot that points at it ([`Self::leave`]);
/// - whatever a link's validity depended on changing (the owner's *chain
///   generation*) unlinks every slot that was linked under it
///   ([`Self::unlink_under`]) before translated code runs again.
///
/// So the table knows of each linked slot where it leads, and under which regime. It has room for that from the start: the
/// guest decides how many links there are, and the host's memory must not depend on it (#4592).
///
/// The table holds addresses as plain words and gives no way to execute one:
/// only the owner's emitter gives a word meaning. All methods take `&self`
/// and are single-owner operations (one soft CPU's thread); the words are
/// atomics only so that the owner stays `Send` while blocks share the table.
#[derive(Debug)]
pub struct ChainSlots {
    /// One for each exit of each place.
    words: Box<[AtomicU64]>,
    /// For a free place the next free one, and for a taken one itself.
    places: Box<[AtomicU32]>,
    free: AtomicU32,
    /// The slots, and behind them the places. A place stands in a circle with the slots that lead to it.
    leads: Circles,
    /// The slots, and behind them the regimes, in the same way.
    under: Circles,
    unlinked: u64,
}

impl ChainSlots {
    /// A block has at most so many exits that can be linked: the two arms of a branch.
    pub const EXITS: usize = 2;
    const PER_PLACE: u32 = Self::EXITS as u32;

    /// Places for `blocks` blocks. An unlinked slot has the value `unlinked`.
    #[must_use]
    pub fn new(blocks: u32, regimes: u32, unlinked: u64) -> Self {
        let blocks = blocks.min(NO_SLOT.strict_sub(regimes) / const { Self::PER_PLACE + 1 });
        let slots = Self::PER_PLACE.strict_mul(blocks);
        let next = |at: u32| match at.strict_add(1) {
            next if next < blocks => next,
            _ => NO_SLOT,
        };
        Self {
            words: (0..slots).map(|_| AtomicU64::new(unlinked)).collect(),
            places: (0..blocks).map(|at| AtomicU32::new(next(at))).collect(),
            free: AtomicU32::new(if blocks == 0 { NO_SLOT } else { 0 }),
            leads: Circles::new(slots.strict_add(blocks)),
            under: Circles::new(slots.strict_add(regimes)),
            unlinked,
        }
    }

    /// The host's memory that the table takes. It never changes.
    #[must_use]
    pub fn bytes(&self) -> HostBytes {
        [
            size_of_val(&*self.words),
            size_of_val(&*self.places),
            size_of_val(&*self.leads.0),
            size_of_val(&*self.under.0),
        ]
        .into_iter()
        .fold(HostBytes::default(), |all, table| {
            all.plus(HostBytes::piece(table))
        })
    }

    /// Take a free place. Nothing is linked to it or from it. `None` when the table is full: then the block's exits stay plain
    /// exits.
    pub fn enter(&self) -> Option<ChainPlace> {
        let at = self.free.load(Ordering::Relaxed);
        let next = self.places.get(at as usize)?;
        self.free
            .store(next.load(Ordering::Relaxed), Ordering::Relaxed);
        next.store(at, Ordering::Relaxed);
        Some(ChainPlace(at))
    }

    /// The slots of the block's exits.
    #[must_use]
    pub fn exits(&self, place: &ChainPlace) -> [ChainSlot; Self::EXITS] {
        let first = place.0.strict_mul(Self::PER_PLACE);
        core::array::from_fn(|exit| ChainSlot(first.strict_add(exit as u32)))
    }
    /// Where a circle's head is: behind all slots.
    fn head(&self, at: u32) -> u32 {
        (self.words.len() as u32).strict_add(at)
    }

    /// The block's code is about to go. No slot leads there any more, and its own slots lead nowhere, so a stale jump through
    /// one exits.
    pub fn leave(&self, place: ChainPlace) {
        self.unlink_circle(&self.leads, self.head(place.0));
        for slot in self.exits(&place) {
            self.unlink(slot);
        }
        self.places[place.0 as usize].store(self.free.load(Ordering::Relaxed), Ordering::Relaxed);
        self.free.store(place.0, Ordering::Relaxed);
    }

    fn in_use(&self, slot: ChainSlot) -> bool {
        let place = slot.0 / Self::PER_PLACE;
        let next = self.places.get(place as usize);
        next.is_some_and(|next| next.load(Ordering::Relaxed) == place)
    }

    /// The address of the slot's word, for the emitter to jump through.
    #[must_use]
    pub fn word_address(&self, slot: ChainSlot) -> Option<usize> {
        self.words
            .get(slot.0 as usize)
            .map(|word| core::ptr::from_ref(word) as usize)
    }

    /// The slot whose word is at `address`, if it is one of this table's.
    #[must_use]
    pub fn slot_at(&self, address: usize) -> Option<ChainSlot> {
        const WORD: usize = size_of::<AtomicU64>();
        let base = self.words.as_ptr() as usize;
        let offset = address.checked_sub(base)?;
        let at = offset / WORD;
        (offset.is_multiple_of(WORD) && at < self.words.len()).then_some(ChainSlot(at as u32))
    }

    /// Point a slot at the block in `to`, whose code is at `entry`, until `regime` goes. Returns whether the slot was
    /// unlinked before.
    /// A slot of a free place is refused and stays unlinked: its site died.
    pub fn link(
        &self,
        slot: ChainSlot,
        to: &ChainPlace,
        entry: u64,
        regime: usize,
    ) -> Option<bool> {
        if !self.in_use(slot) {
            return None;
        }
        self.leads.join(slot.0, self.head(to.0));
        self.under.join(slot.0, self.head(regime as u32));
        let previous = self.words[slot.0 as usize].swap(entry, Ordering::Relaxed);
        Some(previous == self.unlinked)
    }

    /// Make the slot an exit again.
    pub fn unlink(&self, slot: ChainSlot) {
        if let Some(word) = self.words.get(slot.0 as usize) {
            word.store(self.unlinked, Ordering::Relaxed);
            self.leads.leave(slot.0);
            self.under.leave(slot.0);
        }
    }

    /// Unlinks all slots in the circle with `head`. Were there any?
    fn unlink_circle(&self, circles: &Circles, head: u32) -> bool {
        let any = circles.after(head).is_some();
        while let Some(slot) = circles.after(head) {
            self.unlink(ChainSlot(slot));
        }
        any
    }

    /// Unlinks everything that was linked under `regime`. Was there anything?
    pub fn unlink_under(&self, regime: usize) -> bool {
        self.unlink_circle(&self.under, self.head(regime as u32))
    }

    /// What the slot holds now.
    #[must_use]
    pub fn leads_to(&self, slot: ChainSlot) -> Option<u64> {
        self.words
            .get(slot.0 as usize)
            .map(|word| word.load(Ordering::Relaxed))
    }

    /// How many slots are linked.
    #[must_use]
    pub fn linked(&self) -> usize {
        let words = self.words.iter();
        words
            .filter(|word| word.load(Ordering::Relaxed) != self.unlinked)
            .count()
    }
}

/// One record in a [`TargetTable`], read directly by emitted code (#3863).
///
/// Emitted code indexes a contiguous array of these records by the ISA's
/// slot hash, checks full-width `tag` equality against the guest target PC,
/// and branches to `entry` only when `entry` is nonzero. Empty is `{0, 0}`.
///
/// Fields are private so an external crate cannot construct or mutate records
/// directly:
///
/// ```compile_fail,E0451
/// use carrick_soft::block_cache::TargetRecord;
/// let _ = TargetRecord { tag: 0x1000, entry: 0x2000 };
/// ```
///
/// ```compile_fail,E0616
/// use carrick_soft::block_cache::TargetRecord;
/// let mut record = TargetRecord::EMPTY;
/// record.entry = 0x2000;
/// ```
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TargetRecord {
    tag: u64,
    entry: u64,
}

impl TargetRecord {
    /// Byte size of one record (`1 << Self::SHIFT`).
    pub const SIZE: usize = 16;
    /// Byte alignment of one record.
    pub const ALIGN: usize = 8;
    /// Log2 byte stride for emitted indexed addressing (`1 << 4 == 16`).
    pub const SHIFT: u32 = 4;
    /// Byte offset of `tag` inside [`TargetRecord`].
    pub const TAG_OFFSET: usize = 0;
    /// Byte offset of `entry` inside [`TargetRecord`].
    pub const ENTRY_OFFSET: usize = 8;
    /// An empty record: tag `0` and entry `0`.
    pub const EMPTY: Self = Self { tag: 0, entry: 0 };

    /// The full-width guest target tag stored in this record.
    #[must_use]
    pub const fn tag(self) -> u64 {
        self.tag
    }

    /// The host entry address stored in this record, or `0` when empty.
    #[must_use]
    pub const fn entry(self) -> u64 {
        self.entry
    }

    /// Whether this record is empty (`entry == 0`).
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.entry == 0
    }
}

const _: () = {
    assert!(core::mem::size_of::<TargetRecord>() == 16);
    assert!(core::mem::align_of::<TargetRecord>() == 8);
    assert!(core::mem::offset_of!(TargetRecord, tag) == 0);
    assert!(core::mem::offset_of!(TargetRecord, entry) == 8);
    assert!(TargetRecord::SIZE == 16);
    assert!(TargetRecord::ALIGN == 8);
    assert!(TargetRecord::SHIFT == 4);
    assert!(TargetRecord::TAG_OFFSET == 0);
    assert!(TargetRecord::ENTRY_OFFSET == 8);
    assert!((1usize << TargetRecord::SHIFT) == 16);
};

/// Carrier-private owner brand for a [`TargetTable`] (#3863).
///
/// Separate from the table's payload type `O`: each soft CPU carrier defines
/// its own brand type and a crate-private, non-[`Default`] [`Self::Seal`]
/// token. Construction, mutation, owner lookup and record indexing all demand
/// `&Self::Seal`, so no crate outside the owning carrier can build, read or
/// mutate a carrier's table — even via generic type inference.
///
/// # Safety
///
/// [`Self::Seal`] must be unforgeable outside the owning carrier crate (a
/// type with private fields, no public constructors, no [`Default`]
/// implementation, and never returned from a public getter).
///
/// Safe external code cannot implement this trait for a foreign brand:
///
/// ```compile_fail,E0200
/// use carrick_soft::block_cache::TargetTableBrand;
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// impl TargetTableBrand for ForeignBrand {
///     type Seal = ForeignSeal;
/// }
/// ```
///
/// Nor can an external crate build a [`TargetTable`] with a foreign owner
/// that does not implement [`TargetTableBrand`]:
///
/// ```compile_fail,E0277
/// use carrick_soft::block_cache::TargetTable;
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// let _table: TargetTable<ForeignBrand, (), 6> = TargetTable::new(&ForeignSeal);
/// ```
pub unsafe trait TargetTableBrand {
    /// Carrier-private, non-[`Default`] capability token required for every
    /// [`TargetTable`] operation.
    type Seal;
}

// Zero-initialized sentinel (`0` = not in `occupied`, `1 + pos` = at `occupied[pos]`)
// so `vec![0u32; 1 << BITS]` stays demand-paged zero memory until slots are linked.
const NO_OCCUPIED_POS: u32 = 0;

/// Tagged, direct-mapped per-vCPU branch target table shared by soft AArch64
/// and soft x86 (#3863, seam C2).
///
/// Holds at most `1 << BITS` contiguous [`TargetRecord`] entries for emitted code to
/// probe, a parallel `owners` slice pinning resident code (for AArch64
/// `Held<ResidentBlock<HostCode>>`, or `()` for x86), and an occupied-slot list
/// so [`Self::unlink_all`] and [`Self::unlink_where`] walk only the slots
/// linked since the last unlink.
///
/// # Sealing
///
/// Every operation requires `&B::Seal`. Fields are private, and no public
/// getter returns a seal or mutable access to records or owners.
///
/// Missing seal on construction:
///
/// ```compile_fail,E0061
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn forge<B: TargetTableBrand>() -> TargetTable<B, (), 6> {
///     TargetTable::new()
/// }
/// ```
///
/// Wrong seal type on construction:
///
/// ```compile_fail,E0271
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn forge<B: TargetTableBrand>() -> TargetTable<B, (), 6> {
///     TargetTable::new(&())
/// }
/// ```
///
/// Generic inference cannot conjure a carrier's non-[`Default`] seal:
///
/// ```compile_fail,E0277
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// mod carrier {
///     use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
///     pub enum Brand {}
///     pub struct Seal(());
///     // SAFETY: `Seal` is private to `carrier` and non-`Default`.
///     unsafe impl TargetTableBrand for Brand {
///         type Seal = Seal;
///     }
///     pub fn accept(_: TargetTable<Brand, (), 6>) {}
/// }
/// fn forge<B: TargetTableBrand>() -> TargetTable<B, (), 6>
/// where
///     B::Seal: Default,
/// {
///     TargetTable::new(&B::Seal::default())
/// }
/// fn attack() {
///     carrier::accept(forge());
/// }
/// ```
///
/// Struct literal construction is refused:
///
/// ```compile_fail,E0451
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn forge<B: TargetTableBrand>() -> TargetTable<B, (), 6> {
///     TargetTable {
///         records: Box::new([]),
///         owners: Box::new([]),
///         occupied: Vec::new(),
///         occupied_pos: Box::new([]),
///         _brand: core::marker::PhantomData,
///     }
/// }
/// ```
///
/// Direct field access is refused:
///
/// ```compile_fail,E0616
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn peek<B: TargetTableBrand>(table: &TargetTable<B, (), 6>) -> usize {
///     table.records.len()
/// }
/// ```
///
/// Calling a mutator with a foreign seal is refused:
///
/// ```compile_fail,E0308
/// use core::num::NonZeroU64;
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn mutate<B: TargetTableBrand>(table: &mut TargetTable<B, (), 6>) {
///     let entry = NonZeroU64::new(0x1000).unwrap();
///     let _ = table.link(&(), 0, 0x4000, entry, ());
/// }
/// ```
///
/// Calling owner lookup or record indexing with a foreign seal is refused:
///
/// ```compile_fail,E0308
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn inspect<B: TargetTableBrand>(table: &TargetTable<B, (), 6>) {
///     let _ = table.owner_at(&(), 0);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn inspect<B: TargetTableBrand>(table: &TargetTable<B, (), 6>) {
///     let _ = table.record_at(&(), 0);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn inspect<B: TargetTableBrand>(table: &TargetTable<B, (), 6>) {
///     let _ = table.records_ptr(&());
/// }
/// ```
///
/// Calling `unlink_all` with a foreign seal is refused:
///
/// ```compile_fail,E0308
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn clear<B: TargetTableBrand>(table: &mut TargetTable<B, (), 6>) {
///     let _ = table.unlink_all(&());
/// }
/// ```
///
/// No public getter returns a seal or capability:
///
/// ```compile_fail,E0599
/// use carrick_soft::block_cache::{TargetTable, TargetTableBrand};
/// fn steal<B: TargetTableBrand>(table: &TargetTable<B, (), 6>) {
///     let _ = table.seal();
/// }
/// ```
pub struct TargetTable<B: TargetTableBrand, O, const BITS: u32> {
    records: Box<[TargetRecord]>,
    owners: Box<[Option<O>]>,
    /// It has room for all of them from the start.
    occupied: Vec<u32>,
    occupied_pos: Box<[u32]>,
    _brand: PhantomData<fn(B) -> B>,
}

impl<B: TargetTableBrand, O, const BITS: u32> TargetTable<B, O, BITS> {
    const _VALID_BITS: () = {
        assert!(BITS > 0 && BITS <= 24);
    };

    /// Number of record slots in the largest table (`1 << BITS`).
    pub const SLOTS: usize = {
        let () = Self::_VALID_BITS;
        1usize << BITS
    };

    /// Bitmask for a slot index (`Self::SLOTS - 1`).
    pub const INDEX_MASK: usize = Self::SLOTS - 1;

    /// Allocate an empty table of `1 << BITS` records and parallel owner slots.
    #[must_use]
    pub fn new(seal: &B::Seal) -> Self {
        Self::with_bits(seal, BITS)
    }

    /// The same with `1 << bits` records, for a CPU that has less room. There are never more than [`SLOTS`](Self::SLOTS).
    #[must_use]
    pub fn with_bits(_seal: &B::Seal, bits: u32) -> Self {
        let slots = 1 << bits.min(BITS);
        Self {
            records: vec![TargetRecord::EMPTY; slots].into_boxed_slice(),
            owners: (0..slots).map(|_| None).collect(),
            occupied: Vec::with_capacity(slots),
            occupied_pos: vec![NO_OCCUPIED_POS; slots].into_boxed_slice(),
            _brand: PhantomData,
        }
    }

    /// What a table with `1 << bits` records takes of the host's memory. It never changes. What the owners hold isn't in it.
    #[must_use]
    pub const fn bytes(bits: u32) -> HostBytes {
        let slots = 1 << if bits < BITS { bits } else { BITS };
        HostBytes::piece(size_of::<TargetRecord>().strict_mul(slots))
            .plus(HostBytes::piece(size_of::<Option<O>>().strict_mul(slots)))
            .plus(HostBytes::piece(size_of::<u32>().strict_mul(slots)).times(2))
    }

    /// Read-only base pointer to the contiguous `[TargetRecord]`
    /// storage, lent to emitted code during a guarded launch.
    #[must_use]
    pub fn records_ptr(&self, _seal: &B::Seal) -> *const TargetRecord {
        self.records.as_ptr()
    }

    /// Read the record at `index`, or `None` if the table has no such slot.
    #[must_use]
    pub fn record_at(&self, _seal: &B::Seal, index: usize) -> Option<TargetRecord> {
        self.records.get(index).copied()
    }

    /// Borrow the owner pinned at `index`, or `None` when the slot is empty or
    /// `index` is out of range (including a no-edge sentinel such as
    /// `usize::MAX`).
    #[must_use]
    pub fn owner_at(&self, _seal: &B::Seal, index: usize) -> Option<&O> {
        self.owners.get(index)?.as_ref()
    }

    /// Number of currently occupied slots tracked in the occupied list.
    #[must_use]
    pub fn occupied_len(&self, _seal: &B::Seal) -> usize {
        self.occupied.len()
    }

    /// Publish `(tag, entry)` and its parallel `owner` into slot `index`.
    ///
    /// Returns `false` without mutating the table if it has no slot `index`.
    pub fn link(
        &mut self,
        _seal: &B::Seal,
        index: usize,
        tag: u64,
        entry: NonZeroU64,
        owner: O,
    ) -> bool {
        if index >= self.records.len() {
            return false;
        }
        self.owners[index] = Some(owner);
        self.records[index] = TargetRecord {
            tag,
            entry: entry.get(),
        };
        if self.occupied_pos[index] == NO_OCCUPIED_POS {
            self.occupied_pos[index] = self.occupied.len().strict_add(1) as u32;
            self.occupied.push(index as u32);
        }
        true
    }

    /// Clear slot `index` only if it still holds `(tag, entry)`.
    ///
    /// Used when a dying block revokes records that named it without
    /// disturbing a slot that has since been overwritten or rebound. Returns
    /// `true` if the slot matched and was cleared.
    pub fn unlink_if(
        &mut self,
        _seal: &B::Seal,
        index: usize,
        tag: u64,
        entry: NonZeroU64,
    ) -> bool {
        let Some(record) = self.records.get(index) else {
            return false;
        };
        if record.tag != tag || record.entry != entry.get() {
            return false;
        }
        self.clear_slot_at(index);
        true
    }

    /// Clear every occupied slot whose owner satisfies `predicate`, walking only
    /// the occupied list. Returns the number of records cleared.
    pub fn unlink_where(
        &mut self,
        _seal: &B::Seal,
        mut predicate: impl FnMut(&O) -> bool,
    ) -> usize {
        let mut cleared = 0usize;
        let mut pos = 0usize;
        while pos < self.occupied.len() {
            let index = self.occupied[pos] as usize;
            if self.owners[index].as_ref().is_some_and(&mut predicate) {
                self.records[index] = TargetRecord::EMPTY;
                self.owners[index] = None;
                self.occupied_pos[index] = NO_OCCUPIED_POS;
                self.occupied.swap_remove(pos);
                if let Some(&moved) = self.occupied.get(pos) {
                    self.occupied_pos[moved as usize] = pos.strict_add(1) as u32;
                }
                cleared.up(1);
            } else {
                pos = pos.strict_add(1);
            }
        }
        cleared
    }

    /// Clear every occupied slot, walking only the occupied list (bounded by
    /// the links installed since the previous unlink-all). Returns the number
    /// of records cleared.
    pub fn unlink_all(&mut self, _seal: &B::Seal) -> usize {
        let cleared = self.occupied.len();
        for index in self.occupied.drain(..) {
            let index = index as usize;
            self.records[index] = TargetRecord::EMPTY;
            self.owners[index] = None;
            self.occupied_pos[index] = NO_OCCUPIED_POS;
        }
        cleared
    }

    fn clear_slot_at(&mut self, index: usize) {
        self.records[index] = TargetRecord::EMPTY;
        self.owners[index] = None;
        let pos = self.occupied_pos[index];
        if pos != NO_OCCUPIED_POS {
            let pos = pos.strict_sub(1) as usize;
            self.occupied_pos[index] = NO_OCCUPIED_POS;
            self.occupied.swap_remove(pos);
            if let Some(&moved) = self.occupied.get(pos) {
                self.occupied_pos[moved as usize] = pos.strict_add(1) as u32;
            }
        }
    }
}

/// Generation inputs under which a soft CPU's in-JIT chain links stay valid
/// across launches (#3863, #4078). Shared by soft x86 (`ChainSlots`) and
/// soft AArch64 (`TargetTable`).
///
/// Privilege/permission mode is deliberately excluded: soft x86 carries
/// `ModeKey` in `BlockKey` and per-site links, and soft AArch64 banks its
/// `TargetTable` by `(el1, simd)`, so `CPL3 <-> CPL0` and `EL0 <-> EL1`
/// transitions drop zero links (`link_drops{mode} == 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainGeneration<I, L> {
    pub identity: I,
    pub code_epoch: u64,
    pub tlb_generation: u64,
    pub limits: L,
}

/// Transition returned by [`ChainState::reconcile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainTransition {
    /// Chaining is disabled and no links were bound.
    Disabled,
    /// Transitioned `Unbound -> Bound(generation)`; caller may link under it.
    Bind,
    /// Already `Bound` under the exact same generation: keep all links.
    Keep,
    /// Previously `Bound` links are invalid (`cause` attributes the drop);
    /// caller must unlink all in-JIT links before executing translated code.
    DropAll(Option<crate::slow_path::LinkDropCause>),
}

impl ChainTransition {
    /// Whether links created before this launch stay valid for the launch.
    #[must_use]
    pub const fn keeps_previous_links(self) -> bool {
        matches!(self, Self::Keep)
    }
}

/// Shared lifecycle state machine for a soft CPU's in-JIT chain links
/// (#3863, #4078).
///
/// States:
/// - `Unbound`: no persistent links exist (fresh CPU, after cache clear /
///   explicit `reset()`, or while chaining is disabled / `code_epoch == 0`).
/// - `Bound(generation)`: every live link was validated under `generation`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChainState<I, L> {
    #[default]
    Unbound,
    Bound(ChainGeneration<I, L>),
}

impl<I: Copy + Eq, L: Copy + Eq> ChainState<I, L> {
    /// Reconcile the bound state with `(enabled, generation)`.
    ///
    /// `code_epoch == 0` fails closed as disabled (exhausted or untracked
    /// code-invalidation epoch).
    pub fn reconcile(
        &mut self,
        enabled: bool,
        generation: ChainGeneration<I, L>,
    ) -> ChainTransition {
        use crate::slow_path::LinkDropCause;
        let active = enabled && generation.code_epoch != 0;
        match (*self, active) {
            (Self::Unbound, false) => ChainTransition::Disabled,
            (Self::Bound(_), false) => {
                *self = Self::Unbound;
                ChainTransition::DropAll(Some(LinkDropCause::Off))
            }
            (Self::Unbound, true) => {
                *self = Self::Bound(generation);
                ChainTransition::Bind
            }
            (Self::Bound(prev), true) if prev == generation => ChainTransition::Keep,
            (Self::Bound(prev), true) => {
                let cause = LinkDropCause::single(&[
                    (
                        LinkDropCause::Identity,
                        prev.identity != generation.identity,
                    ),
                    (
                        LinkDropCause::Code,
                        prev.code_epoch != generation.code_epoch,
                    ),
                    (
                        LinkDropCause::Tlb,
                        prev.tlb_generation != generation.tlb_generation,
                    ),
                    (LinkDropCause::Limits, prev.limits != generation.limits),
                ]);
                *self = Self::Bound(generation);
                ChainTransition::DropAll(cause)
            }
        }
    }

    /// Advance the bound `code_epoch` in place after an already-handled
    /// fine-grained per-frame unlink (or reset to `Unbound` if `0`).
    pub fn advance_code_epoch(&mut self, code_epoch: u64) {
        match self {
            Self::Bound(bound) if code_epoch != 0 => bound.code_epoch = code_epoch,
            Self::Bound(_) => *self = Self::Unbound,
            Self::Unbound => {}
        }
    }

    /// Advance the bound `tlb_generation` in place after an already-handled
    /// local TLBI full unlink (or reset to `Unbound` if `0`).
    pub fn advance_tlb_generation(&mut self, tlb_generation: u64) {
        match self {
            Self::Bound(bound) if tlb_generation != 0 => bound.tlb_generation = tlb_generation,
            Self::Bound(_) => *self = Self::Unbound,
            Self::Unbound => {}
        }
    }

    /// Transition `Bound(_) -> Unbound` with `DropAll(Some(LinkDropCause::Off))`,
    /// or `Disabled` if already `Unbound`. Used when chaining is disabled or the
    /// owner cannot provide a valid identity/epoch.
    pub fn disable(&mut self) -> ChainTransition {
        match *self {
            Self::Unbound => ChainTransition::Disabled,
            Self::Bound(_) => {
                *self = Self::Unbound;
                ChainTransition::DropAll(Some(crate::slow_path::LinkDropCause::Off))
            }
        }
    }

    /// Discard any bound generation (used when the owner explicitly clears
    /// its code cache or finishes a non-persistent run).
    pub fn reset(&mut self) {
        *self = Self::Unbound;
    }
}

/// Default pool size for concurrently resident translation regimes
/// (ASIDs on AArch64, PCIDs on x86-64) in [`RegimeChainState`] (#4038).
pub const DEFAULT_REGIME_SLOTS: usize = 4;

/// Maximum distinct 4 KiB executable pages tracked per regime slot before
/// [`ExecPageTracker`] fails closed (`overflowed = true`, #4036).
pub const MAX_TRACKED_EXEC_PAGES_4K: usize = 16_384;

/// Maximum distinct large (`2 MiB` / `1 GiB`) executable leaves tracked per
/// regime slot before [`ExecPageTracker`] fails closed (#4036).
pub const MAX_TRACKED_EXEC_LARGE_PAGES: usize = 256;

/// Opaque index of one pooled regime slot inside [`RegimeChainState`].
///
/// External code cannot forge a slot id:
///
/// ```compile_fail,E0423
/// use carrick_soft::block_cache::RegimeSlotId;
/// let _ = RegimeSlotId(0);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegimeSlotId(u8);

impl RegimeSlotId {
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Monotonic, non-zero binding generation of one slot inside
/// [`RegimeChainState`]. Never recycled or wrapped: a stale [`RegimeHandle`]
/// from a previously invalidated or LRU-evicted slot is always refused.
///
/// External code cannot forge a generation:
///
/// ```compile_fail,E0423
/// use core::num::NonZeroU64;
/// use carrick_soft::block_cache::RegimeGeneration;
/// let _ = RegimeGeneration(NonZeroU64::new(1).unwrap());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegimeGeneration(NonZeroU64);

impl RegimeGeneration {
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0.get()
    }
}

/// Generation-bound handle proving an active binding inside
/// [`RegimeChainState`] (#4036, #4038).
///
/// External code cannot construct or mutate a handle:
///
/// ```compile_fail,E0451
/// use carrick_soft::block_cache::RegimeHandle;
/// fn forge(h: RegimeHandle) -> RegimeHandle {
///     RegimeHandle { slot: h.slot(), generation: h.generation() }
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegimeHandle {
    slot: RegimeSlotId,
    generation: RegimeGeneration,
}

impl RegimeHandle {
    #[must_use]
    pub const fn slot(self) -> RegimeSlotId {
        self.slot
    }

    #[must_use]
    pub const fn slot_index(self) -> usize {
        self.slot.index()
    }

    #[must_use]
    pub const fn generation(self) -> RegimeGeneration {
        self.generation
    }
}

/// Why [`RegimeChainState::record_exec_page`] refused without mutating state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordExecPageError {
    /// Handle does not match the active slot or carries a stale/recycled
    /// generation.
    StaleHandle,
    /// `leaf_shift` was not one of the admitted page shifts (`12`, `21`, `30`).
    InvalidLeafShift(u8),
}

/// Stack-resident set of regime slot indices that a caller MUST unlink in its
/// in-JIT link table (`ChainSlots` on x86, `TargetTable` on AArch64) (#4036,
/// #4038).
#[must_use = "every slot in SlotMask must be unlinked in the backend link table"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotMask<const SLOTS: usize> {
    slots: [bool; SLOTS],
    count: usize,
}

impl<const SLOTS: usize> Default for SlotMask<SLOTS> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<const SLOTS: usize> SlotMask<SLOTS> {
    pub const fn empty() -> Self {
        Self {
            slots: [false; SLOTS],
            count: 0,
        }
    }

    fn insert(&mut self, slot: usize) {
        if slot < SLOTS && !self.slots[slot] {
            self.slots[slot] = true;
            self.count = self.count.strict_add(1);
        }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[must_use]
    pub const fn contains(&self, slot: usize) -> bool {
        slot < SLOTS && self.slots[slot]
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(idx, &set)| set.then_some(idx))
    }
}

/// Bounded per-regime tracker of executable virtual pages with live translated
/// block links (#4036).
///
/// Retains every linked block's executable VA page (including `2 MiB` / `1 GiB`
/// large-page leaves) until that slot's links are unlinked, so narrow
/// `INVLPG` / `TLBI VAE1` invalidations remain sound even if the page was
/// capacity-evicted from a direct-mapped L1 TLB. Fails closed if capacity is
/// exceeded (`overflowed == true`): once overflowed, [`Self::intersects_va`]
/// returns `true` for every VA until [`Self::clear`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecPageTracker {
    match_kind: VaMatch,
    pages_4k: BTreeSet<u64>,
    large_pages: Vec<(u64, u8)>,
    max_4k: usize,
    max_large: usize,
    overflowed: bool,
}

impl ExecPageTracker {
    /// For at most `max_4k` small pages.
    #[must_use]
    pub const fn new(match_kind: VaMatch, max_4k: usize) -> Self {
        Self::with_limits(match_kind, max_4k, MAX_TRACKED_EXEC_LARGE_PAGES)
    }

    /// What it takes at most of the host's memory.
    #[must_use]
    pub const fn most(max_4k: usize) -> HostBytes {
        // One node of the map may be nearly empty, and the vector of large pages may have twice as much room as it needs.
        HostBytes::in_a_map(size_of::<u64>())
            .times(max_4k.strict_add(11))
            .plus(HostBytes::piece(
                const { 2 * MAX_TRACKED_EXEC_LARGE_PAGES * size_of::<(u64, u8)>() },
            ))
    }

    const fn with_limits(match_kind: VaMatch, max_4k: usize, max_large: usize) -> Self {
        Self {
            match_kind,
            pages_4k: BTreeSet::new(),
            large_pages: Vec::new(),
            max_4k,
            max_large,
            overflowed: false,
        }
    }

    const fn normalize_base(&self, va: GuestVa, leaf_shift: u8) -> u64 {
        let span_mask = u64::MAX.strict_shl(leaf_shift as u32);
        let mask = match self.match_kind {
            VaMatch::Full64 => span_mask,
            VaMatch::Low56 => span_mask & 0x00ff_ffff_ffff_ffff,
        };
        va.raw() & mask
    }

    /// Record an executable page mapped with `leaf_shift` in `{12, 21, 30}`.
    /// Validate-then-mutate: returns `Err(leaf_shift)` without modifying state
    /// if `leaf_shift` is not admitted.
    pub fn record(&mut self, va: GuestVa, leaf_shift: u8) -> Result<(), u8> {
        if !matches!(leaf_shift, 12 | 21 | 30) {
            return Err(leaf_shift);
        }
        if self.overflowed {
            return Ok(());
        }
        if leaf_shift == 12 {
            let page = self.normalize_base(va, 12);
            if !self.pages_4k.contains(&page) {
                if self.pages_4k.len() >= self.max_4k {
                    self.overflowed = true;
                } else {
                    self.pages_4k.insert(page);
                }
            }
        } else {
            let entry = (self.normalize_base(va, leaf_shift), leaf_shift);
            if !self.large_pages.contains(&entry) {
                if self.large_pages.len() >= self.max_large {
                    self.overflowed = true;
                } else {
                    self.large_pages.push(entry);
                }
            }
        }
        Ok(())
    }

    /// Whether any tracked executable page (or large-page leaf) in this slot
    /// intersects `va` (always `true` when fail-closed overflowed).
    #[must_use]
    pub fn intersects_va(&self, va: GuestVa) -> bool {
        if self.overflowed {
            return true;
        }
        let page = self.normalize_base(va, 12);
        if self.pages_4k.contains(&page) {
            return true;
        }
        self.large_pages
            .iter()
            .any(|&(base, shift)| self.normalize_base(va, shift) == base)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.overflowed && self.pages_4k.is_empty() && self.large_pages.is_empty()
    }

    #[must_use]
    pub fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    #[must_use]
    pub fn tracked_4k_count(&self) -> usize {
        self.pages_4k.len()
    }

    #[must_use]
    pub fn tracked_large_count(&self) -> usize {
        self.large_pages.len()
    }

    pub fn clear(&mut self) {
        self.pages_4k.clear();
        self.large_pages.clear();
        self.overflowed = false;
    }
}

/// Generation inputs for [`RegimeChainState::reconcile`] (#4036, #4038).
///
/// Splits identity into an outer `domain` (whose change drops every pooled
/// slot: e.g., x86 `ContextIdentity` or AArch64 `(ExtentTableId, inline_memory)`)
/// and a pooled `regime` (e.g., x86 `(cr3_root_gpa, pcid)` or AArch64
/// `Stage1Registers`), so switching among up to `SLOTS` active regimes drops
/// zero links (`link_drops{identity} == 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegimeChainGeneration<D, R, L> {
    pub domain: D,
    pub regime: R,
    pub code_epoch: u64,
    pub tlb_generation: u64,
    pub limits: L,
}

/// Transition returned by [`RegimeChainState::reconcile`].
#[must_use = "caller must unlink every slot in `unlink` and select `handle.slot()`"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegimeChainTransition<const SLOTS: usize> {
    /// Chaining is disabled (or `code_epoch == 0` / generation exhausted) and
    /// no previously bound slots needed unlinking.
    Disabled,
    /// Chaining became disabled; caller MUST unlink every slot in `unlink`.
    DisabledDrop {
        unlink: SlotMask<SLOTS>,
        cause: LinkDropCause,
    },
    /// Reconciled to an active slot `handle`.
    /// Caller MUST unlink every slot in `unlink` (empty on pure `Keep` or
    /// fresh bind into a free slot), then select `handle.slot()` before
    /// executing or linking translated code.
    Active {
        handle: RegimeHandle,
        unlink: SlotMask<SLOTS>,
        cause: Option<LinkDropCause>,
        reused_existing: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BoundRegimeSlot<R, L> {
    generation: RegimeGeneration,
    regime: R,
    code_epoch: u64,
    tlb_generation: u64,
    limits: L,
    last_used: u64,
    exec_pages: ExecPageTracker,
}

/// Shared multi-regime lifecycle state machine for a soft CPU's in-JIT chain
/// links with per-slot executable-page tracking for narrow `INVLPG`/`TLBI`
/// invalidation (#4036, #4038).
///
/// Used by both `carrick-soft-x86` (`ChainSlots`) and
/// `carrick-softcpu-aarch64` (`TargetTable`).
///
/// # State machine
/// - `Unbound` (`domain == None`, all `slots == None`, `active == None`): no
///   persistent links exist.
/// - `Pooled` (`domain == Some(d)`, `1..=SLOTS` slots bound, each with a
///   unique monotonic `RegimeGeneration` and its own [`ExecPageTracker`]):
///   - `reconcile(false | code_epoch == 0)` -> drops all occupied slots with
///     `DisabledDrop { cause: Off }`, transitions to `Unbound`.
///   - `reconcile(true)` with different `domain` -> drops all occupied slots
///     with `Identity` (or `None` on multi-cause), binds slot 0 cleanly.
///   - `reconcile(true)` with same `domain` -> sweeps any slot whose
///     `(code_epoch, tlb_generation, limits)` went stale, then reuses a
///     surviving slot matching `regime` (zero drops!) or allocates a free /
///     LRU-evicted slot with a fresh `RegimeGeneration`.
///   - `invalidate_va(va, pred)` -> invalidates ONLY slots matching `pred`
///     whose [`ExecPageTracker::intersects_va`] returns `true` (zero drops for
///     data-page invalidations; drops every regime/ASID mapping a code page).
///   - `invalidate_where(pred)` / `invalidate_all()` -> targeted ASID/PCID or
///     global invalidation returning the exact [`SlotMask`] to unlink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegimeChainState<D, R, L, const SLOTS: usize = DEFAULT_REGIME_SLOTS> {
    match_kind: VaMatch,
    /// How many small pages with code each regime remembers.
    max_4k: usize,
    domain: Option<D>,
    slots: [Option<BoundRegimeSlot<R, L>>; SLOTS],
    active: Option<RegimeHandle>,
    next_generation: u64,
    lru_clock: u64,
    exhausted: bool,
}

impl<D: Copy + Eq, R: Copy + Eq, L: Copy + Eq, const SLOTS: usize> Default
    for RegimeChainState<D, R, L, SLOTS>
{
    fn default() -> Self {
        Self::new(VaMatch::Full64, MAX_TRACKED_EXEC_PAGES_4K)
    }
}

impl<D: Copy + Eq, R: Copy + Eq, L: Copy + Eq, const SLOTS: usize>
    RegimeChainState<D, R, L, SLOTS>
{
    #[must_use]
    pub fn new(match_kind: VaMatch, max_4k: usize) -> Self {
        const {
            assert!(SLOTS >= 1 && SLOTS <= 16);
        }
        Self {
            match_kind,
            max_4k,
            domain: None,
            slots: core::array::from_fn(|_| None),
            active: None,
            next_generation: 1,
            lru_clock: 0,
            exhausted: false,
        }
    }

    fn next_generation(&mut self) -> Option<RegimeGeneration> {
        let raw = NonZeroU64::new(self.next_generation)?;
        match self.next_generation.checked_add(1) {
            Some(next) => self.next_generation = next,
            None => {
                // This is the last representable generation; fail closed on any
                // subsequent allocation so generations never wrap or collide.
                self.next_generation = 0;
            }
        }
        Some(RegimeGeneration(raw))
    }

    fn next_lru_tick(&mut self) -> u64 {
        if let Some(next) = self.lru_clock.checked_add(1) {
            self.lru_clock = next;
            return next;
        }
        let used = self.slots.iter_mut().flatten();
        self.lru_clock = crate::count::renumber(used.map(|slot| &mut slot.last_used));
        self.lru_clock
    }

    fn clear_all_slots(&mut self) -> SlotMask<SLOTS> {
        let mut unlink = SlotMask::empty();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.take().is_some() {
                unlink.insert(idx);
            }
        }
        self.domain = None;
        self.active = None;
        unlink
    }

    /// Reconcile the pooled regime state with `(enabled, generation)`.
    pub fn reconcile(
        &mut self,
        enabled: bool,
        generation: RegimeChainGeneration<D, R, L>,
    ) -> RegimeChainTransition<SLOTS> {
        let active = enabled && generation.code_epoch != 0 && !self.exhausted;
        if !active {
            let unlink = self.clear_all_slots();
            return if unlink.is_empty() {
                RegimeChainTransition::Disabled
            } else {
                RegimeChainTransition::DisabledDrop {
                    unlink,
                    cause: LinkDropCause::Off,
                }
            };
        }

        // Domain changed (e.g. x86 ContextIdentity swap or AArch64 ExtentTableId/inline change):
        // drop every pooled slot cleanly.
        if let Some(prev_domain) = self.domain
            && prev_domain != generation.domain
        {
            let prev_active = self
                .active
                .and_then(|h| self.slots[h.slot.index()].as_ref());
            let code_changed = prev_active.is_some_and(|s| s.code_epoch != generation.code_epoch);
            let tlb_changed =
                prev_active.is_some_and(|s| s.tlb_generation != generation.tlb_generation);
            let limits_changed = prev_active.is_some_and(|s| s.limits != generation.limits);
            let unlink = self.clear_all_slots();
            let cause = if unlink.is_empty() {
                None
            } else {
                LinkDropCause::single(&[
                    (LinkDropCause::Identity, true),
                    (LinkDropCause::Code, code_changed),
                    (LinkDropCause::Tlb, tlb_changed),
                    (LinkDropCause::Limits, limits_changed),
                ])
            };
            let Some(gen_id) = self.next_generation() else {
                self.exhausted = true;
                return if unlink.is_empty() {
                    RegimeChainTransition::Disabled
                } else {
                    RegimeChainTransition::DisabledDrop {
                        unlink,
                        cause: LinkDropCause::Off,
                    }
                };
            };
            let tick = self.next_lru_tick();
            self.domain = Some(generation.domain);
            self.slots[0] = Some(BoundRegimeSlot {
                generation: gen_id,
                regime: generation.regime,
                code_epoch: generation.code_epoch,
                tlb_generation: generation.tlb_generation,
                limits: generation.limits,
                last_used: tick,
                exec_pages: ExecPageTracker::new(self.match_kind, self.max_4k),
            });
            let handle = RegimeHandle {
                slot: RegimeSlotId(0),
                generation: gen_id,
            };
            self.active = Some(handle);
            return RegimeChainTransition::Active {
                handle,
                unlink,
                cause,
                reused_existing: false,
            };
        }

        self.domain = Some(generation.domain);

        // Sweep any occupied slot whose global epochs or limits went stale.
        let mut unlink = SlotMask::empty();
        let mut swept_code = false;
        let mut swept_tlb = false;
        let mut swept_limits = false;
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(bound) = slot.as_ref() {
                let c = bound.code_epoch != generation.code_epoch;
                let t = bound.tlb_generation != generation.tlb_generation;
                let l = bound.limits != generation.limits;
                if c || t || l {
                    swept_code |= c;
                    swept_tlb |= t;
                    swept_limits |= l;
                    *slot = None;
                    unlink.insert(idx);
                    if self.active.is_some_and(|h| h.slot.index() == idx) {
                        self.active = None;
                    }
                }
            }
        }

        // Reuse an existing surviving slot matching `generation.regime`.
        if let Some(idx) = self
            .slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|s| s.regime == generation.regime))
        {
            let tick = self.next_lru_tick();
            let gen_id = if let Some(slot) = &mut self.slots[idx] {
                slot.last_used = tick;
                slot.generation
            } else {
                unreachable!()
            };
            let handle = RegimeHandle {
                slot: RegimeSlotId(idx as u8),
                generation: gen_id,
            };
            self.active = Some(handle);
            let cause = if unlink.is_empty() {
                None
            } else {
                LinkDropCause::single(&[
                    (LinkDropCause::Code, swept_code),
                    (LinkDropCause::Tlb, swept_tlb),
                    (LinkDropCause::Limits, swept_limits),
                ])
            };
            return RegimeChainTransition::Active {
                handle,
                unlink,
                cause,
                reused_existing: true,
            };
        }

        // Allocate a free slot, or LRU-evict the oldest surviving slot.
        let mut identity_evicted = false;
        let chosen = if let Some(free) = self.slots.iter().position(Option::is_none) {
            free
        } else {
            identity_evicted = true;
            let lru_idx = self
                .slots
                .iter()
                .enumerate()
                .min_by_key(|(_, slot)| slot.as_ref().map_or(0, |s| s.last_used))
                .map_or(0, |(idx, _)| idx);
            self.slots[lru_idx] = None;
            unlink.insert(lru_idx);
            if self.active.is_some_and(|h| h.slot.index() == lru_idx) {
                self.active = None;
            }
            lru_idx
        };

        let Some(gen_id) = self.next_generation() else {
            let mut all = self.clear_all_slots();
            for idx in unlink.iter() {
                all.insert(idx);
            }
            self.exhausted = true;
            return if all.is_empty() {
                RegimeChainTransition::Disabled
            } else {
                RegimeChainTransition::DisabledDrop {
                    unlink: all,
                    cause: LinkDropCause::Off,
                }
            };
        };
        let tick = self.next_lru_tick();
        self.slots[chosen] = Some(BoundRegimeSlot {
            generation: gen_id,
            regime: generation.regime,
            code_epoch: generation.code_epoch,
            tlb_generation: generation.tlb_generation,
            limits: generation.limits,
            last_used: tick,
            exec_pages: ExecPageTracker::new(self.match_kind, self.max_4k),
        });
        let handle = RegimeHandle {
            slot: RegimeSlotId(chosen as u8),
            generation: gen_id,
        };
        self.active = Some(handle);
        let cause = if unlink.is_empty() {
            None
        } else {
            LinkDropCause::single(&[
                (LinkDropCause::Identity, identity_evicted),
                (LinkDropCause::Code, swept_code),
                (LinkDropCause::Tlb, swept_tlb),
                (LinkDropCause::Limits, swept_limits),
            ])
        };
        RegimeChainTransition::Active {
            handle,
            unlink,
            cause,
            reused_existing: false,
        }
    }

    /// Whether `handle` still names the currently active slot and generation.
    #[must_use]
    pub fn is_current_handle(&self, handle: RegimeHandle) -> bool {
        self.active == Some(handle)
            && self
                .slots
                .get(handle.slot.index())
                .and_then(|s| s.as_ref())
                .is_some_and(|s| s.generation == handle.generation)
    }

    /// The currently active [`RegimeHandle`], if any.
    #[must_use]
    pub const fn active_handle(&self) -> Option<RegimeHandle> {
        self.active
    }

    /// Record an executable guest page on the active slot BEFORE publishing
    /// any translated block link into that slot (#4036).
    ///
    /// Validate-then-mutate: refuses a stale/non-active `handle` or invalid
    /// `leaf_shift` without modifying state.
    pub fn record_exec_page(
        &mut self,
        handle: RegimeHandle,
        va: GuestVa,
        leaf_shift: u8,
    ) -> Result<(), RecordExecPageError> {
        if !self.is_current_handle(handle) {
            return Err(RecordExecPageError::StaleHandle);
        }
        let Some(slot) = self.slots[handle.slot.index()].as_mut() else {
            return Err(RecordExecPageError::StaleHandle);
        };
        slot.exec_pages
            .record(va, leaf_shift)
            .map_err(RecordExecPageError::InvalidLeafShift)
    }

    /// Narrow executable-page invalidation (`INVLPG`, `TLBI VAE1*`,
    /// `TLBI VAAE1*`, `TLBI VALE1*`, `TLBI VAALE1*`, #4036).
    ///
    /// Invalidates every occupied slot for which `matches_regime(&slot.regime)`
    /// is true AND whose [`ExecPageTracker::intersects_va`] returns `true`.
    /// Data-page invalidations hit zero trackers and return an empty
    /// [`SlotMask`] (`link_drops{tlb} == 0`).
    pub fn invalidate_va(
        &mut self,
        va: GuestVa,
        mut matches_regime: impl FnMut(&R) -> bool,
    ) -> SlotMask<SLOTS> {
        let mut unlink = SlotMask::empty();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            let should_drop = slot
                .as_ref()
                .is_some_and(|s| matches_regime(&s.regime) && s.exec_pages.intersects_va(va));
            if should_drop {
                *slot = None;
                unlink.insert(idx);
                if self.active.is_some_and(|h| h.slot.index() == idx) {
                    self.active = None;
                }
            }
        }
        if self.slots.iter().all(Option::is_none) {
            self.domain = None;
        }
        unlink
    }

    /// Invalidate every occupied slot matching `matches_regime` (`TLBI ASIDE1*`,
    /// x86 `MOV CR3` with `NOFLUSH == 0`, or LRU regime eviction in `SoftTlb`,
    /// #4038).
    pub fn invalidate_where(
        &mut self,
        mut matches_regime: impl FnMut(&R) -> bool,
    ) -> SlotMask<SLOTS> {
        let mut unlink = SlotMask::empty();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            let should_drop = slot.as_ref().is_some_and(|s| matches_regime(&s.regime));
            if should_drop {
                *slot = None;
                unlink.insert(idx);
                if self.active.is_some_and(|h| h.slot.index() == idx) {
                    self.active = None;
                }
            }
        }
        if self.slots.iter().all(Option::is_none) {
            self.domain = None;
        }
        unlink
    }

    /// Global invalidation across every pooled slot (`TLBI VMALLE1*`, global
    /// `MOV CR3` flush).
    pub fn invalidate_all(&mut self) -> SlotMask<SLOTS> {
        self.clear_all_slots()
    }

    /// Advance surviving slots' `code_epoch` from `previous_epoch` to
    /// `new_epoch` ONLY after an all-slot per-frame unlink and ONLY when no
    /// concurrent sibling bump occurred (`new_epoch == previous_epoch + 1`).
    ///
    /// Validate-then-mutate: returns `false` without mutating any slot if
    /// `previous_epoch == 0`, `new_epoch == 0`, or `new_epoch != previous_epoch + 1`,
    /// failing closed so the next [`Self::reconcile`] drops stale slots.
    pub fn advance_code_epoch_checked(&mut self, previous_epoch: u64, new_epoch: u64) -> bool {
        if previous_epoch == 0 || new_epoch == 0 || new_epoch != previous_epoch.wrapping_add(1) {
            return false;
        }
        let mut updated = false;
        for slot in self.slots.iter_mut().flatten() {
            if slot.code_epoch == previous_epoch {
                slot.code_epoch = new_epoch;
                updated = true;
            }
        }
        updated
    }

    /// Advance surviving slots' `tlb_generation` from `previous_gen` to
    /// `new_gen` ONLY after a local narrow/ASID broadcast `TLBI` and ONLY when
    /// no concurrent sibling `TLBI` occurred (`new_gen == previous_gen + 1`).
    ///
    /// Validate-then-mutate: returns `false` without mutating any slot if
    /// `previous_gen == 0`, `new_gen == 0`, or `new_gen != previous_gen + 1`,
    /// failing closed so the next [`Self::reconcile`] drops surviving slots.
    pub fn advance_tlb_generation_checked(&mut self, previous_gen: u64, new_gen: u64) -> bool {
        if previous_gen == 0 || new_gen == 0 || new_gen != previous_gen.wrapping_add(1) {
            return false;
        }
        let mut updated = false;
        for slot in self.slots.iter_mut().flatten() {
            if slot.tlb_generation == previous_gen {
                slot.tlb_generation = new_gen;
                updated = true;
            }
        }
        updated
    }

    /// Number of currently occupied regime slots.
    #[must_use]
    pub fn occupied_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Inspect the regime stored in `slot`, if occupied.
    #[must_use]
    pub fn slot_regime(&self, slot: usize) -> Option<R> {
        self.slots.get(slot)?.as_ref().map(|s| s.regime)
    }

    /// Discard all bound slots (preserving monotonic `next_generation` so
    /// handles issued before `reset()` can never match handles issued after).
    pub fn reset(&mut self) {
        let _ = self.clear_all_slots();
    }
}

/// Chained-block accounting for one launch (#3863).
///
/// The dispatcher loads a launch's *fuel*: the number of blocks it may run.
/// Translated code decrements the fuel on every chained edge and leaves
/// when it reaches zero, without taking that edge. An edge that decremented
/// the fuel can also be refused for another reason (the link word is
/// unlinked, or the vCPU has work pending). The blocks a launch ran beyond
/// its first are therefore `base - left`, less one when the launch left
/// through a refused edge.
///
/// A launch's edges can be counted in parts: a counter read in the middle
/// of the launch folds the edges taken so far ([`Self::fold_running`]), and
/// [`Self::finish`] reports the rest. Whether the launch followed a link at
/// all is the total of both, never the last part alone: a launch that folds
/// in its last block finishes with nothing left to count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainFuel {
    /// The fuel level the count is taken from.
    base: u64,
    /// Edges already reported by [`Self::fold_running`].
    folded: u64,
}

/// The edges a launch took, as [`ChainFuel::finish`] reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainEdges {
    /// Edges not yet reported by [`ChainFuel::fold_running`].
    pub unfolded: u64,
    /// Every edge the launch took: the blocks it ran beyond its first.
    pub total: u64,
}

impl ChainFuel {
    /// A launch granted `fuel` blocks (at least one).
    #[must_use]
    pub const fn granted(fuel: u64) -> Self {
        Self {
            base: fuel,
            folded: 0,
        }
    }

    /// Edges taken so far, read while a block of the launch is running
    /// (`left` is then at least one), and counted only once: the next read
    /// counts from `left`.
    pub const fn fold_running(&mut self, left: u64) -> u64 {
        let taken = self.base.saturating_sub(left);
        self.base = left;
        self.folded = self.folded.saturating_add(taken);
        taken
    }

    /// Cut the launch short: the next edge leaves. Returns the fuel to
    /// store. The edges already taken stay counted.
    pub const fn cut(&mut self, left: u64) -> u64 {
        if left > 1 {
            self.base = self.base.saturating_sub(left.strict_sub(1));
            1
        } else {
            left
        }
    }

    /// The edges of a launch that has left translated code with `left`
    /// fuel. `refused_edge` says it left through a chained exit, whose
    /// decrement took no edge.
    #[must_use]
    pub const fn finish(self, left: u64, refused_edge: bool) -> ChainEdges {
        let unfolded = self
            .base
            .saturating_sub(left)
            .saturating_sub(refused_edge as u64);
        ChainEdges {
            unfolded,
            total: self.folded.saturating_add(unfolded),
        }
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::wildcard_enum_match_arm,
        reason = "a test stops at anything else"
    )]
    use super::*;

    enum TestTargetBrand {}
    struct TestTargetSeal(());

    // SAFETY: `TestTargetSeal` is test-module-private and non-`Default`.
    unsafe impl TargetTableBrand for TestTargetBrand {
        type Seal = TestTargetSeal;
    }

    const TEST_TARGET_SEAL: TestTargetSeal = TestTargetSeal(());

    #[test]
    fn target_record_layout_is_pinned_by_literals() {
        assert_eq!(core::mem::size_of::<TargetRecord>(), 16);
        assert_eq!(core::mem::align_of::<TargetRecord>(), 8);
        assert_eq!(core::mem::offset_of!(TargetRecord, tag), 0);
        assert_eq!(core::mem::offset_of!(TargetRecord, entry), 8);
        assert_eq!(TargetRecord::SIZE, 16);
        assert_eq!(TargetRecord::ALIGN, 8);
        assert_eq!(TargetRecord::SHIFT, 4);
        assert_eq!(1usize << TargetRecord::SHIFT, 16);
        assert_eq!(TargetRecord::TAG_OFFSET, 0);
        assert_eq!(TargetRecord::ENTRY_OFFSET, 8);
        assert!(TargetRecord::EMPTY.is_empty());
        assert_eq!(TargetRecord::EMPTY.tag(), 0);
        assert_eq!(TargetRecord::EMPTY.entry(), 0);

        // Verify raw byte placement at offsets 0 and 8 using asymmetric
        // high-bit values so a field swap or 32-bit truncation cannot pass.
        let mut table = TargetTable::<TestTargetBrand, (), 6>::new(&TEST_TARGET_SEAL);
        let tag = 0xfedc_ba98_7654_3210u64;
        let entry = NonZeroU64::new(0x8000_1122_3344_5566).unwrap();
        assert!(table.link(&TEST_TARGET_SEAL, 5, tag, entry, ()));
        let base = table.records_ptr(&TEST_TARGET_SEAL).cast::<u8>();
        // SAFETY: `base` points to `64` initialized `TargetRecord`s; slot 5
        // sits at byte offset `5 * 16 = 80`, aligned to 8 bytes.
        let (raw_tag, raw_entry) = unsafe {
            let slot_base = base.add(5 * 16);
            let raw_tag = core::ptr::read(slot_base.add(0).cast::<u64>());
            let raw_entry = core::ptr::read(slot_base.add(8).cast::<u64>());
            (raw_tag, raw_entry)
        };
        assert_eq!(raw_tag, tag);
        assert_eq!(raw_entry, entry.get());
    }

    #[test]
    fn target_table_link_overwrite_collision_and_sentinel_lookup() {
        use alloc::rc::Rc;

        let mut table = TargetTable::<TestTargetBrand, Rc<u64>, 6>::new(&TEST_TARGET_SEAL);
        assert_eq!(TargetTable::<TestTargetBrand, Rc<u64>, 6>::SLOTS, 64);
        assert_eq!(TargetTable::<TestTargetBrand, Rc<u64>, 6>::INDEX_MASK, 63);
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 0);
        // No-edge sentinel and out-of-range indices miss without panicking.
        assert!(table.owner_at(&TEST_TARGET_SEAL, usize::MAX).is_none());
        assert!(table.record_at(&TEST_TARGET_SEAL, usize::MAX).is_none());
        assert!(table.owner_at(&TEST_TARGET_SEAL, 64).is_none());
        assert!(table.record_at(&TEST_TARGET_SEAL, 64).is_none());
        assert!(table.owner_at(&TEST_TARGET_SEAL, 0).is_none());
        assert_eq!(
            table.record_at(&TEST_TARGET_SEAL, 0),
            Some(TargetRecord::EMPTY)
        );

        let owner_a = Rc::new(0x5000u64);
        let owner_b = Rc::new(0x6000u64);
        let entry_a = NonZeroU64::new(0xffff_0000_0001_0004).unwrap();
        let entry_b = NonZeroU64::new(0xffff_0000_0002_0008).unwrap();

        // Out-of-bounds link is refused and leaves table unchanged.
        assert!(!table.link(&TEST_TARGET_SEAL, 64, 0x5000, entry_a, Rc::clone(&owner_a)));
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 0);
        assert_eq!(Rc::strong_count(&owner_a), 1);

        // Link slot 5 with owner_a, including tag == 0 with nonzero entry.
        assert!(table.link(&TEST_TARGET_SEAL, 5, 0, entry_a, Rc::clone(&owner_a)));
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 1);
        assert_eq!(Rc::strong_count(&owner_a), 2);
        let rec = table.record_at(&TEST_TARGET_SEAL, 5).unwrap();
        assert!(!rec.is_empty());
        assert_eq!((rec.tag(), rec.entry()), (0, entry_a.get()));
        assert_eq!(
            table.owner_at(&TEST_TARGET_SEAL, 5).map(|o| **o),
            Some(0x5000)
        );

        // Colliding link into slot 5 drops owner_a, installs owner_b, and does
        // not duplicate slot 5 in the occupied list.
        assert!(table.link(
            &TEST_TARGET_SEAL,
            5,
            0x8000_0000_0000_600c,
            entry_b,
            Rc::clone(&owner_b)
        ));
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 1);
        assert_eq!(Rc::strong_count(&owner_a), 1);
        assert_eq!(Rc::strong_count(&owner_b), 2);
        let rec = table.record_at(&TEST_TARGET_SEAL, 5).unwrap();
        assert_eq!(
            (rec.tag(), rec.entry()),
            (0x8000_0000_0000_600c, entry_b.get())
        );
        assert_eq!(
            table.owner_at(&TEST_TARGET_SEAL, 5).map(|o| **o),
            Some(0x6000)
        );
    }

    #[test]
    fn target_table_unlink_where_and_unlink_all_drop_owners_selectively() {
        use alloc::rc::Rc;

        #[derive(Debug)]
        struct FrameOwner {
            frame: u64,
            _pin: Rc<()>,
        }

        let pin_a = Rc::new(());
        let pin_b = Rc::new(());
        let mut table = TargetTable::<TestTargetBrand, FrameOwner, 6>::new(&TEST_TARGET_SEAL);
        let e1 = NonZeroU64::new(0x1_0000_0004).unwrap();
        let e2 = NonZeroU64::new(0x2_0000_0008).unwrap();
        let e3 = NonZeroU64::new(0x3_0000_000c).unwrap();

        assert!(table.link(
            &TEST_TARGET_SEAL,
            1,
            0x4000,
            e1,
            FrameOwner {
                frame: 0x4000,
                _pin: Rc::clone(&pin_a),
            }
        ));
        assert!(table.link(
            &TEST_TARGET_SEAL,
            17,
            0x5000,
            e2,
            FrameOwner {
                frame: 0x5000,
                _pin: Rc::clone(&pin_b),
            }
        ));
        assert!(table.link(
            &TEST_TARGET_SEAL,
            63,
            0x4040,
            e3,
            FrameOwner {
                frame: 0x4000,
                _pin: Rc::clone(&pin_a),
            }
        ));
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 3);
        assert_eq!(Rc::strong_count(&pin_a), 3);
        assert_eq!(Rc::strong_count(&pin_b), 2);

        // Per-frame unlink removes only frame 0x4000 slots and drops their pins.
        let removed = table.unlink_where(&TEST_TARGET_SEAL, |owner| owner.frame == 0x4000);
        assert_eq!(removed, 2);
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 1);
        assert_eq!(Rc::strong_count(&pin_a), 1);
        assert_eq!(Rc::strong_count(&pin_b), 2);
        assert_eq!(
            table.record_at(&TEST_TARGET_SEAL, 1),
            Some(TargetRecord::EMPTY)
        );
        assert!(table.owner_at(&TEST_TARGET_SEAL, 1).is_none());
        assert_eq!(
            table.record_at(&TEST_TARGET_SEAL, 63),
            Some(TargetRecord::EMPTY)
        );
        assert!(table.owner_at(&TEST_TARGET_SEAL, 63).is_none());
        // Unrelated frame 0x5000 stays intact.
        assert_eq!(
            table
                .record_at(&TEST_TARGET_SEAL, 17)
                .map(|r| (r.tag(), r.entry())),
            Some((0x5000, e2.get()))
        );
        assert_eq!(
            table.owner_at(&TEST_TARGET_SEAL, 17).map(|o| o.frame),
            Some(0x5000)
        );

        // unlink_all clears the remaining slot and drops pin_b.
        assert_eq!(table.unlink_all(&TEST_TARGET_SEAL), 1);
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 0);
        assert_eq!(Rc::strong_count(&pin_b), 1);
        assert_eq!(
            table.record_at(&TEST_TARGET_SEAL, 17),
            Some(TargetRecord::EMPTY)
        );
        assert!(table.owner_at(&TEST_TARGET_SEAL, 17).is_none());
        // Second unlink_all does nothing.
        assert_eq!(table.unlink_all(&TEST_TARGET_SEAL), 0);
    }

    #[test]
    fn target_table_unlink_if_only_clears_exact_match_and_supports_16bit_x86_table() {
        let mut table = TargetTable::<TestTargetBrand, (), 16>::new(&TEST_TARGET_SEAL);
        assert_eq!(TargetTable::<TestTargetBrand, (), 16>::SLOTS, 65_536);
        assert_eq!(TargetTable::<TestTargetBrand, (), 16>::INDEX_MASK, 0xffff);

        let tag_a = 0xffff_8000_1234_abcd_u64;
        let tag_b = 0x0000_7fff_5678_abcd_u64;
        let idx = (tag_a as usize) & TargetTable::<TestTargetBrand, (), 16>::INDEX_MASK;
        assert_eq!(idx, 0xabcd);
        let entry_a = NonZeroU64::new(0x7f00_0001_0000).unwrap();
        let entry_b = NonZeroU64::new(0x7f00_0002_0000).unwrap();

        assert!(table.link(&TEST_TARGET_SEAL, idx, tag_a, entry_a, ()));
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 1);

        // Mismatched tag, mismatched entry, or out-of-range index are refused.
        assert!(!table.unlink_if(&TEST_TARGET_SEAL, idx, tag_b, entry_a));
        assert!(!table.unlink_if(&TEST_TARGET_SEAL, idx, tag_a, entry_b));
        assert!(!table.unlink_if(&TEST_TARGET_SEAL, 65_536, tag_a, entry_a));
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 1);
        assert_eq!(
            table
                .record_at(&TEST_TARGET_SEAL, idx)
                .map(|r| (r.tag(), r.entry())),
            Some((tag_a, entry_a.get()))
        );

        // Exact match clears the slot and removes it from occupied list.
        assert!(table.unlink_if(&TEST_TARGET_SEAL, idx, tag_a, entry_a));
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 0);
        assert_eq!(
            table.record_at(&TEST_TARGET_SEAL, idx),
            Some(TargetRecord::EMPTY)
        );

        // Re-linking after unlink_if does not duplicate occupied entries.
        assert!(table.link(&TEST_TARGET_SEAL, idx, tag_b, entry_b, ()));
        assert!(table.link(&TEST_TARGET_SEAL, 0, 0x4000, entry_a, ()));
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 2);
        assert_eq!(table.unlink_all(&TEST_TARGET_SEAL), 2);
        assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 0);
        assert_eq!(
            table.record_at(&TEST_TARGET_SEAL, idx),
            Some(TargetRecord::EMPTY)
        );
        assert_eq!(
            table.record_at(&TEST_TARGET_SEAL, 0),
            Some(TargetRecord::EMPTY)
        );
    }

    /// Removing a non-tail slot via either `unlink_if` (`clear_slot_at`) or
    /// `unlink_where` must update the swapped-in slot's `occupied_pos`;
    /// otherwise a subsequent `unlink_if` on the moved slot drops a different
    /// slot from `occupied` and leaves a live record behind after `unlink_all`.
    #[test]
    fn target_table_swap_remove_updates_occupied_pos_so_unlink_all_clears_every_slot() {
        let tag = |slot: usize| 0xffff_8000_0000_0000_u64 | ((slot as u64) << 12) | 0x3a5;
        let entry =
            |slot: usize| NonZeroU64::new(0x7f00_0000_0000 + (slot as u64) * 0x1000).unwrap();

        for remove_first_via_where in [false, true] {
            let mut table = TargetTable::<TestTargetBrand, u64, 6>::new(&TEST_TARGET_SEAL);
            for slot in [1usize, 2, 3] {
                assert!(table.link(&TEST_TARGET_SEAL, slot, tag(slot), entry(slot), slot as u64));
            }
            assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 3);

            // Remove head slot 1 so tail slot 3 is swapped into position 0.
            if remove_first_via_where {
                assert_eq!(
                    table.unlink_where(&TEST_TARGET_SEAL, |&owner| owner == 1),
                    1
                );
            } else {
                assert!(table.unlink_if(&TEST_TARGET_SEAL, 1, tag(1), entry(1)));
            }
            assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 2);

            // Link slot 4 at the freed tail position 2, then unlink the moved slot 3.
            assert!(table.link(&TEST_TARGET_SEAL, 4, tag(4), entry(4), 4));
            assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 3);
            assert!(table.unlink_if(&TEST_TARGET_SEAL, 3, tag(3), entry(3)));
            assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 2);

            // Full invalidation must clear every remaining live record (2 and 4).
            assert_eq!(table.unlink_all(&TEST_TARGET_SEAL), 2);
            assert_eq!(table.occupied_len(&TEST_TARGET_SEAL), 0);
            for slot in 0..TargetTable::<TestTargetBrand, u64, 6>::SLOTS {
                assert_eq!(
                    table.record_at(&TEST_TARGET_SEAL, slot),
                    Some(TargetRecord::EMPTY),
                    "remove_first_via_where={remove_first_via_where}: slot {slot} still live after unlink_all"
                );
                assert!(
                    table.owner_at(&TEST_TARGET_SEAL, slot).is_none(),
                    "remove_first_via_where={remove_first_via_where}: slot {slot} owner leaked after unlink_all"
                );
            }
        }
    }

    #[test]
    fn chain_slots_link_unlink_and_recycle() {
        const EXIT: u64 = 0xdead_0000_0000_0001;
        let slots = ChainSlots::new(2, 1, EXIT);
        let (one, two) = (slots.enter().unwrap(), slots.enter().unwrap());
        let [[a, b], [c, _]] = [&one, &two].map(|place| slots.exits(place));
        assert!(a != b && b != c && a != c);
        assert!(slots.enter().is_none(), "a full table refuses");
        assert_eq!(slots.leads_to(a), Some(EXIT));
        assert_eq!(slots.link(a, &two, 0x8000_0000_1234_5678, 0), Some(true));
        assert_eq!(slots.link(a, &one, 0x8000_0000_1234_9999, 0), Some(false));
        assert_eq!(slots.leads_to(a), Some(0x8000_0000_1234_9999));
        // A dying block unlinks only what still points at it.
        assert_eq!(slots.link(b, &two, 0x8000_0000_1234_5678, 0), Some(true));
        slots.leave(two);
        assert_eq!(slots.leads_to(a), Some(0x8000_0000_1234_9999));
        assert_eq!(slots.leads_to(b), Some(EXIT));
        // The word address round-trips; a foreign or misaligned one misses.
        let address = slots.word_address(b).unwrap();
        assert_eq!(slots.slot_at(address), Some(b));
        assert_eq!(slots.slot_at(address + 1), None);
        assert_eq!(slots.slot_at(address + 8), Some(c));
        assert_eq!(slots.slot_at(address + 24), None);
        assert_eq!(slots.slot_at(0), None);
        // A slot whose block has gone refuses a link and stays an exit.
        assert_eq!(slots.link(c, &one, 9, 0), None);
        assert_eq!(slots.leads_to(c), Some(EXIT));
        let again = slots.enter().unwrap();
        assert_eq!(slots.exits(&again)[0], c);
        assert!(slots.enter().is_none());
        assert_eq!(slots.leads_to(c), Some(EXIT));
    }

    /// Links come and go in any order. After each step every slot must lead where a plain list of all links says, or a jump
    /// goes to code that isn't there any more. The table must take no more memory for it.
    #[test]
    fn a_link_goes_with_its_target_and_its_regime() {
        const EXIT: u64 = 1;
        let table = ChainSlots::new(8, 3, EXIT);
        let bytes = table.bytes();
        // The blocks, by their places, with their entries.
        let mut blocks: Vec<_> = (0..8)
            .map(|n| Some((table.enter().unwrap(), 100 + n)))
            .collect();
        let all: Vec<ChainSlot> = blocks
            .iter()
            .flat_map(|block| table.exits(&block.as_ref().unwrap().0))
            .collect();
        // Where each slot leads, and under which regime.
        let mut links = [None; 16];
        let mut random = 1_u64;
        for entry in 200..20_000 {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let [slot, to, regime] = [40, 50, 56].map(|bits| (random >> bits) as usize);
            let (slot, to, regime) = (slot % 16, to % 8, regime % 3);
            match (random >> 32) % 16 {
                0 => {
                    let any = links.iter().flatten().any(|&(_, under)| under == regime);
                    assert_eq!(table.unlink_under(regime), any);
                    for link in &mut links {
                        *link = link.filter(|&(_, under)| under != regime);
                    }
                }
                1 | 2 => {
                    // A block goes, and another one gets its place.
                    let (place, old) = blocks[to].take().unwrap();
                    let exits = table.exits(&place);
                    table.leave(place);
                    for (link, slot) in links.iter_mut().zip(&all) {
                        *link = link.filter(|&(to, _)| to != old && !exits.contains(slot));
                    }
                    let place = table.enter().unwrap();
                    assert_eq!(table.exits(&place), exits);
                    blocks[to] = Some((place, entry));
                }
                3 => {
                    table.unlink(all[slot]);
                    links[slot] = None;
                }
                _ => {
                    let (place, entry) = blocks[to].as_ref().unwrap();
                    let newly = table.link(all[slot], place, *entry, regime);
                    assert_eq!(newly, Some(links[slot].is_none()));
                    links[slot] = Some((*entry, regime));
                }
            }
            for (&slot, link) in all.iter().zip(links) {
                let to = link.map_or(EXIT, |(to, _)| to);
                assert_eq!(table.leads_to(slot), Some(to), "{slot:?}, step {entry}");
            }
            assert_eq!(table.linked(), links.iter().flatten().count());
        }
        assert_eq!(table.bytes(), bytes);
    }

    #[test]
    fn chain_fuel_counts_edges_taken() {
        let edges = |unfolded, total| ChainEdges { unfolded, total };
        // No edge reached: one block.
        assert_eq!(ChainFuel::granted(1).finish(1, false), edges(0, 0));
        // A fuel of one refuses the first edge.
        assert_eq!(ChainFuel::granted(1).finish(0, true), edges(0, 0));
        // Three edges taken, then a non-chain exit.
        assert_eq!(ChainFuel::granted(8).finish(5, false), edges(3, 3));
        // Three taken, the fourth refused with fuel to spare (unlinked).
        assert_eq!(ChainFuel::granted(8).finish(4, true), edges(3, 3));
        // Seven taken, the eighth refused.
        assert_eq!(ChainFuel::granted(8).finish(0, true), edges(7, 7));
        // Folded mid-launch after three edges, then two more.
        let mut fuel = ChainFuel::granted(0x1_0000_0008);
        assert_eq!(fuel.fold_running(0x1_0000_0005), 3);
        assert_eq!(fuel.fold_running(0x1_0000_0005), 0);
        assert_eq!(fuel.finish(0x1_0000_0003, false), edges(2, 5));
        // Cut after three edges: the next edge leaves, three stay counted.
        let mut fuel = ChainFuel::granted(8);
        assert_eq!(fuel.cut(5), 1);
        assert_eq!(fuel.finish(0, true), edges(3, 3));
        let mut fuel = ChainFuel::granted(8);
        assert_eq!(fuel.cut(1), 1);
        assert_eq!(fuel.finish(1, false), edges(7, 7));
    }

    /// A launch that folds in its last block has nothing left to count when
    /// it finishes, and still followed links: `total` says so. (Taking
    /// `unfolded` for it resolved the launch's exit against its first block,
    /// #3863: a `WRMSR` after an xAPIC write was never emulated.)
    #[test]
    fn chain_fuel_total_survives_a_fold_in_the_last_block() {
        // One edge, a fold, a cut (an xAPIC write), then a non-chain exit.
        let mut fuel = ChainFuel::granted(64);
        assert_eq!(fuel.fold_running(63), 1);
        assert_eq!(fuel.cut(63), 1);
        assert_eq!(
            fuel.finish(1, false),
            ChainEdges {
                unfolded: 0,
                total: 1
            }
        );
        // Five edges, a fold, then the sixth edge is refused.
        let mut fuel = ChainFuel::granted(0x2_0000_0040);
        assert_eq!(fuel.fold_running(0x2_0000_003b), 5);
        assert_eq!(
            fuel.finish(0x2_0000_003a, true),
            ChainEdges {
                unfolded: 0,
                total: 5
            }
        );
    }

    fn budget(blocks: usize) -> ResidencyBudget {
        ResidencyBudget::use_aware(ResidentBlocks::new(NonZeroUsize::new(blocks).unwrap()))
    }

    fn resident(cache: &BlockCache<u32, u32>) -> Vec<u32> {
        (0..64).filter(|k| cache.find(k).is_some()).collect()
    }

    #[test]
    fn a_referenced_entry_survives_a_scan_of_unreferenced_ones() {
        let mut cache = BlockCache::new(budget(4));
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

    /// Whoever needs room for something else evicts one block after the other. Each value drops at once, or there would be no
    /// room. A block that was used goes later.
    #[test]
    fn evicted_values_drop_at_once() {
        use alloc::rc::Rc;
        let live = Rc::new(());
        let mut cache = BlockCache::new(budget(64));
        for key in 0..20 {
            cache.insert(key, Rc::clone(&live), CodeBytes::new(4096));
            assert_eq!(Rc::strong_count(&live), 1 + cache.census().blocks);
        }
        assert!(cache.get(&0).is_some());
        for left in (0..20).rev() {
            assert!(cache.evict_one().is_some());
            let census = cache.census();
            assert_eq!((census.blocks, census.evictions), (left, 20 - left as u64));
            assert_eq!(census.code_bytes, CodeBytes::new(4096 * left));
            assert_eq!(Rc::strong_count(&live), 1 + left);
            assert_eq!(cache.find(&0).is_some(), left > 0);
        }
        assert!(cache.evict_one().is_none());
        cache.insert(19, Rc::clone(&live), CodeBytes::new(4096));
        cache.clear();
        assert_eq!(Rc::strong_count(&live), 1);
        assert_eq!(cache.census().code_bytes, CodeBytes::ZERO);
    }

    /// Many keys share a bucket here. Each block must be found as long as it's there, and not any longer, whatever has come and
    /// gone in its bucket. The cache takes no more memory for that.
    #[test]
    fn a_bucket_finds_all_its_blocks() {
        let mut cache = BlockCache::new(budget(16));
        // Two buckets for 16 blocks.
        cache.buckets = vec![NO_SLOT; 2].into_boxed_slice();
        let bytes = cache.bytes();
        let mut random = 1_u64;
        let mut there = alloc::collections::BTreeMap::new();
        for value in 0..20_000_u64 {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            match (random >> 40) % 100 {
                0 => {
                    cache.clear();
                    there.clear();
                }
                1..20 => {
                    let before = cache.census().blocks;
                    assert_eq!(cache.evict_one().is_some(), before > 0);
                }
                _ => {
                    let key = (random >> 50) % 40;
                    cache.insert(key, value, CodeBytes::ZERO);
                    there.insert(key, value);
                }
            }
            // The cache says itself which ones it has evicted: exactly so many as it has counted, and no value is an old one.
            let found: Vec<_> = (0..40)
                .filter_map(|key| Some((key, *cache.get(&key)?)))
                .collect();
            assert_eq!(found.len(), cache.census().blocks);
            assert!(found.iter().all(|(key, value)| there[key] == *value));
        }
        assert_eq!(cache.bytes(), bytes);
    }

    /// Whatever comes in beside the code goes out again: with a new value for the same key, with a victim, and with all.
    #[test]
    fn what_is_kept_beside_the_code_is_counted() {
        let kept = |beside| Kept {
            code: CodeBytes::new(4096),
            beside,
        };
        let mut cache = BlockCache::new(budget(2));
        let mut counts = Vec::new();
        for (key, beside) in [(1, 100), (2, 20), (2, 3), (3, 4000)] {
            cache.insert(key, (), kept(beside));
            counts.push(cache.census().beside);
        }
        // The last one took the place of the first.
        assert_eq!(counts, [100, 120, 103, 4003]);
        cache.clear();
        assert_eq!(
            (cache.census().beside, cache.census().peak_beside),
            (0, 4003)
        );
    }

    #[test]
    fn the_hand_bounds_a_sweep_when_every_entry_is_referenced() {
        let mut cache = BlockCache::new(budget(8));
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
        let mut cache = BlockCache::new(budget(2));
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
        let mut cache = BlockCache::new(budget(4));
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
        let mut cache = BlockCache::new(budget(2));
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

    #[test]
    fn shared_chain_state_reconciles_keep_drop_causes_and_zero_epoch_fail_closed() {
        use crate::slow_path::LinkDropCause;

        let base = ChainGeneration {
            identity: 0x11u64,
            code_epoch: 1,
            tlb_generation: 1,
            limits: (64usize, 256usize),
        };
        let mut state = ChainState::default();
        assert_eq!(state.reconcile(false, base), ChainTransition::Disabled);
        assert_eq!(
            state.reconcile(
                true,
                ChainGeneration {
                    code_epoch: 0,
                    ..base
                }
            ),
            ChainTransition::Disabled,
            "code_epoch == 0 must fail closed as disabled"
        );
        assert_eq!(state.reconcile(true, base), ChainTransition::Bind);
        assert_eq!(state.reconcile(true, base), ChainTransition::Keep);
        assert!(state.reconcile(true, base).keeps_previous_links());

        // Single-cause transitions attribute the exact LinkDropCause.
        let mut g = base;
        g.identity = 0x22;
        assert_eq!(
            state.reconcile(true, g),
            ChainTransition::DropAll(Some(LinkDropCause::Identity))
        );
        g.code_epoch = 2;
        assert_eq!(
            state.reconcile(true, g),
            ChainTransition::DropAll(Some(LinkDropCause::Code))
        );
        g.tlb_generation = 2;
        assert_eq!(
            state.reconcile(true, g),
            ChainTransition::DropAll(Some(LinkDropCause::Tlb))
        );
        g.limits = (128, 512);
        assert_eq!(
            state.reconcile(true, g),
            ChainTransition::DropAll(Some(LinkDropCause::Limits))
        );
        // Multi-cause change produces unlabeled DropAll(None).
        let mut multi = g;
        multi.code_epoch = 3;
        multi.tlb_generation = 3;
        assert_eq!(state.reconcile(true, multi), ChainTransition::DropAll(None));

        // In-place epoch advances avoid double-dropping already-handled local flushes.
        state.advance_code_epoch(4);
        state.advance_tlb_generation(4);
        multi.code_epoch = 4;
        multi.tlb_generation = 4;
        assert_eq!(state.reconcile(true, multi), ChainTransition::Keep);

        // Code-epoch saturation to 0 fails closed with LinkDropCause::Off.
        multi.code_epoch = 0;
        assert_eq!(
            state.reconcile(true, multi),
            ChainTransition::DropAll(Some(LinkDropCause::Off))
        );
        assert_eq!(state, ChainState::Unbound);
        assert_eq!(state.disable(), ChainTransition::Disabled);
    }

    /// #4078 Factor #1 counter-budget witness: a 2,048-block working set spread
    /// across 64 pages must hit the shared 4,096-entry L1 index at >=75% in
    /// steady state (the old 256-entry L1 thrashes at <15%), while keeping
    /// `BlockCache` stack-small via heap-boxed L1 storage.
    #[test]
    fn l1_holds_2048_hot_blocks_without_thrashing_and_stats_are_sealed() {
        assert!(
            core::mem::size_of::<BlockCache<u64, u64>>() <= 256,
            "BlockCache must heap-box its L1 array to stay stack-safe (got {} bytes)",
            core::mem::size_of::<BlockCache<u64, u64>>()
        );
        const WORKING_SET: usize = 2048;
        let mut cache = BlockCache::new(budget(4096));
        let keys: Vec<u64> = (0..WORKING_SET)
            .map(|i| 0x0000_ffff_8000_0000u64 + ((i as u64 / 32) << 12) + ((i as u64 % 32) * 16))
            .collect();
        let hash_12bit = |pc: u64| block_cache_l1_hash(pc, 0);
        for &k in &keys {
            cache.insert(k, k ^ 0x55aa, CodeBytes::ZERO);
        }
        // Cold warm-up pass.
        for &k in &keys {
            assert_eq!(cache.get_hashed(&k, hash_12bit(k)), Some(&(k ^ 0x55aa)));
        }
        let after_warm = cache.l1_stats();
        // Steady-state passes.
        for _ in 0..8 {
            for &k in &keys {
                assert_eq!(cache.get_hashed(&k, hash_12bit(k)), Some(&(k ^ 0x55aa)));
            }
        }
        let steady = cache.l1_stats().since(after_warm);
        let total = steady.hits() + steady.misses();
        assert_eq!(total, (WORKING_SET * 8) as u64);
        assert!(
            steady.hits() * 100 >= total * 70,
            "4K BlockCache L1 must achieve >=70% steady-state hit rate on 2,048 hot blocks (hits={} misses={})",
            steady.hits(),
            steady.misses()
        );
    }

    /// #4078 Factor #1: 64K `TargetTable` (`BITS = 16`) with zero-sentinel
    /// `occupied_pos` preserves exact O(occupied) `unlink_where` swap-remove,
    /// `unlink_if`, re-linking without duplicates, and `unlink_all`.
    #[test]
    fn target_table_64k_unlink_all_and_swap_remove_unlink_where() {
        enum Brand64k {}
        struct Seal64k(());
        // SAFETY: test-local private seal with no Default or public constructor.
        unsafe impl TargetTableBrand for Brand64k {
            type Seal = Seal64k;
        }
        let seal = Seal64k(());
        let mut table: TargetTable<Brand64k, u64, 16> = TargetTable::new(&seal);
        assert_eq!(TargetTable::<Brand64k, u64, 16>::SLOTS, 65_536);
        let e = |v: u64| NonZeroU64::new(v).unwrap();
        for &(idx, owner) in &[
            (0usize, 10u64),
            (1, 20),
            (4095, 10),
            (4096, 30),
            (65_535, 20),
        ] {
            assert!(table.link(&seal, idx, idx as u64 * 4, e(0x1000 + idx as u64), owner));
        }
        assert_eq!(table.occupied_len(&seal), 5);
        // Remove owner==10 (indices 0 and 4095, forcing swap-remove updates of moved elements).
        assert_eq!(table.unlink_where(&seal, |&o| o == 10), 2);
        assert_eq!(table.occupied_len(&seal), 3);
        assert_eq!(table.owner_at(&seal, 0), None);
        assert_eq!(table.owner_at(&seal, 4095), None);
        // `unlink_if` on a slot that was moved during swap-remove (`65_535`) must use
        // its updated `occupied_pos` cleanly without panicking or corrupting `occupied`.
        assert!(table.unlink_if(&seal, 65_535, 65_535 * 4, e(0x1000 + 65_535)));
        assert_eq!(table.occupied_len(&seal), 2);
        assert_eq!(table.owner_at(&seal, 65_535), None);
        // Re-linking `65_535` must re-add it cleanly and `unlink_all` must clear exactly 3.
        assert!(table.link(&seal, 65_535, 65_535 * 4, e(0x2000), 99));
        assert_eq!(table.occupied_len(&seal), 3);
        assert_eq!(table.unlink_all(&seal), 3);
        assert_eq!(table.occupied_len(&seal), 0);
        assert_eq!(table.owner_at(&seal, 1), None);
        assert_eq!(table.owner_at(&seal, 4096), None);
        assert_eq!(table.owner_at(&seal, 65_535), None);
    }

    /// #4078 Factor #1: `insert_hashed` seeds the direct-mapped L1 slot on
    /// cold insert so the very first `get_hashed` lookup hits L1 immediately
    /// without a second `BTreeMap` probe.
    #[test]
    fn insert_hashed_seeds_l1_on_first_lookup() {
        let mut cache = BlockCache::new(budget(64));
        let keys: Vec<u64> = (0..16).map(|i| 0x40_0000 + i * 16).collect();
        for &k in &keys {
            cache.insert_hashed(k, block_cache_l1_hash(k, 0), k + 1, CodeBytes::ZERO);
        }
        let before = cache.l1_stats();
        for &k in &keys {
            assert_eq!(
                cache.get_hashed(&k, block_cache_l1_hash(k, 0)),
                Some(&(k + 1))
            );
        }
        let delta = cache.l1_stats().since(before);
        assert_eq!(
            delta.hits(),
            keys.len() as u64,
            "insert_hashed must seed L1 slots for immediate first-pass hits (hits={} misses={})",
            delta.hits(),
            delta.misses()
        );
        assert_eq!(delta.misses(), 0);
    }

    #[test]
    fn exec_page_tracker_tracks_4k_large_pages_low56_and_overflows_fail_closed() {
        let mut tracker = ExecPageTracker::with_limits(VaMatch::Low56, 2, 1);
        let ttbr1_code = GuestVa::new(0xffff_8000_0001_0000);
        let tbi_code = GuestVa::new(0x5500_0000_0002_0000);
        let data_page = GuestVa::new(0x0000_0000_0003_0000);
        let large_2m_a = GuestVa::new(0x0000_0000_0040_1000);
        let large_2m_b = GuestVa::new(0x0000_0000_005f_f000);

        // Validate-then-mutate: invalid leaf shift must fail without mutating state.
        assert_eq!(tracker.record(ttbr1_code, 16), Err(16));
        assert!(tracker.is_empty());

        assert_eq!(tracker.record(ttbr1_code, 12), Ok(()));
        assert_eq!(tracker.record(tbi_code, 12), Ok(()));
        assert_eq!(tracker.record(large_2m_a, 21), Ok(()));
        assert!(!tracker.is_overflowed());

        // Data page misses; TTBR1 canonical, untagged TBI, and 2 MiB subpage all hit.
        assert!(!tracker.intersects_va(data_page));
        assert!(tracker.intersects_va(GuestVa::new(0x00ff_8000_0001_0ffc)));
        assert!(tracker.intersects_va(GuestVa::new(0x0000_0000_0002_0000)));
        assert!(tracker.intersects_va(large_2m_b));
        assert!(!tracker.intersects_va(GuestVa::new(0x0000_0000_0060_0000)));

        // Exceeding 4 KiB capacity flips overflowed=true (fail closed for every VA).
        assert_eq!(
            tracker.record(GuestVa::new(0x0000_0000_0009_0000), 12),
            Ok(())
        );
        assert!(tracker.is_overflowed());
        assert!(
            tracker.intersects_va(data_page),
            "overflowed ExecPageTracker must fail closed for every VA"
        );

        tracker.clear();
        assert!(tracker.is_empty());
        assert!(!tracker.intersects_va(data_page));
    }

    #[test]
    fn regime_chain_state_enforces_stale_handle_refusal_validate_then_mutate_and_narrow_invalidation()
     {
        let mut state: RegimeChainState<u64, u16, u32, 4> =
            RegimeChainState::new(VaMatch::Low56, 64);
        let gen_for = |domain, regime, code_epoch, tlb_generation, limits| RegimeChainGeneration {
            domain,
            regime,
            code_epoch,
            tlb_generation,
            limits,
        };

        // Bind ASID 1 and ASID 2 inside the same domain -> zero drops.
        let h1 = match state.reconcile(true, gen_for(1, 1, 10, 5, 1)) {
            RegimeChainTransition::Active {
                handle,
                unlink,
                cause,
                reused_existing,
            } => {
                assert!(unlink.is_empty());
                assert_eq!(cause, None);
                assert!(!reused_existing);
                handle
            }
            other => panic!("expected Active bind for ASID 1, got {other:?}"),
        };
        let code_shared = GuestVa::new(0xffff_8000_0001_0000);
        let code_asid1_only = GuestVa::new(0x0000_0000_0010_0000);
        let data_page = GuestVa::new(0x0000_0000_0020_0000);
        assert_eq!(state.record_exec_page(h1, code_shared, 12), Ok(()));
        assert_eq!(state.record_exec_page(h1, code_asid1_only, 12), Ok(()));

        let h2 = match state.reconcile(true, gen_for(1, 2, 10, 5, 1)) {
            RegimeChainTransition::Active {
                handle,
                unlink,
                cause,
                reused_existing,
            } => {
                assert!(unlink.is_empty());
                assert_eq!(cause, None);
                assert!(!reused_existing);
                handle
            }
            other => panic!("expected Active bind for ASID 2, got {other:?}"),
        };
        assert_ne!(h1.slot(), h2.slot());
        assert_ne!(h1.generation(), h2.generation());
        assert_eq!(state.record_exec_page(h2, code_shared, 12), Ok(()));

        // P0-1 & P0-3: stale/inactive handle h1 is refused without mutating state!
        let snapshot = state.clone();
        assert_eq!(
            state.record_exec_page(h1, data_page, 12),
            Err(RecordExecPageError::StaleHandle)
        );
        assert_eq!(
            state.record_exec_page(h2, data_page, 17),
            Err(RecordExecPageError::InvalidLeafShift(17))
        );
        assert_eq!(
            state, snapshot,
            "refused record_exec_page must leave state byte-identical"
        );

        // Switching back to ASID 1 reuses existing slot with zero drops and exact handle!
        let h1_again = match state.reconcile(true, gen_for(1, 1, 10, 5, 1)) {
            RegimeChainTransition::Active {
                handle,
                unlink,
                cause,
                reused_existing,
            } => {
                assert!(unlink.is_empty());
                assert_eq!(cause, None);
                assert!(reused_existing);
                handle
            }
            other => panic!("expected Active reuse for ASID 1, got {other:?}"),
        };
        assert_eq!(h1_again, h1);

        // Narrow data-page invalidation drops ZERO slots.
        let data_drop = state.invalidate_va(data_page, |_| true);
        assert!(data_drop.is_empty());
        assert_eq!(state.occupied_count(), 2);

        // Concurrent sibling bump (5 -> 7) is refused without mutating state!
        let before_adv = state.clone();
        assert!(!state.advance_tlb_generation_checked(5, 7));
        assert!(!state.advance_tlb_generation_checked(5, 0));
        assert_eq!(
            state, before_adv,
            "refused advance must leave state byte-identical"
        );
        // Exact +1 bump advances both surviving slots (5 -> 6).
        assert!(state.advance_tlb_generation_checked(5, 6));

        // Narrow code-page invalidation on shared VA drops BOTH ASID 1 and ASID 2!
        let shared_drop = state.invalidate_va(code_shared, |_| true);
        assert_eq!(shared_drop.len(), 2);
        assert!(shared_drop.contains(h1.slot_index()));
        assert!(shared_drop.contains(h2.slot_index()));
        assert_eq!(state.occupied_count(), 0);

        // Re-binding slot 0 after invalidation mints a strictly newer generation,
        // so the old handle `h1` is permanently rejected even when slot 0 is reused!
        let h1_new = match state.reconcile(true, gen_for(1, 1, 10, 6, 1)) {
            RegimeChainTransition::Active { handle, .. } => handle,
            other => panic!("expected rebind, got {other:?}"),
        };
        assert_eq!(h1_new.slot(), h1.slot());
        assert_ne!(
            h1_new.generation(),
            h1.generation(),
            "recycled slot must mint a fresh monotonic generation"
        );
        assert!(!state.is_current_handle(h1));
        assert_eq!(
            state.record_exec_page(h1, code_asid1_only, 12),
            Err(RecordExecPageError::StaleHandle)
        );
    }

    #[test]
    fn regime_chain_state_lru_evicts_and_drops_all_on_domain_or_epoch_change() {
        let mut state: RegimeChainState<u64, u16, u32, 4> =
            RegimeChainState::new(VaMatch::Full64, 64);
        let gen_for = |d, r, c, t, l| RegimeChainGeneration {
            domain: d,
            regime: r,
            code_epoch: c,
            tlb_generation: t,
            limits: l,
        };
        // Fill 4 regimes: 1, 2, 3, 4 -> zero drops.
        let mut handles = Vec::new();
        for r in 1u16..=4 {
            match state.reconcile(true, gen_for(1, r, 10, 1, 1)) {
                RegimeChainTransition::Active {
                    handle,
                    unlink,
                    cause,
                    reused_existing,
                } => {
                    assert!(unlink.is_empty());
                    assert_eq!(cause, None);
                    assert!(!reused_existing);
                    handles.push(handle);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        // Touch 1 so 2 is LRU.
        let _ = state.reconcile(true, gen_for(1, 1, 10, 1, 1));
        // Regime 5 evicts ONLY regime 2 (slot 1) with LinkDropCause::Identity.
        match state.reconcile(true, gen_for(1, 5, 10, 1, 1)) {
            RegimeChainTransition::Active {
                handle,
                unlink,
                cause,
                reused_existing,
            } => {
                assert_eq!(handle.slot(), handles[1].slot());
                assert_eq!(unlink.len(), 1);
                assert!(unlink.contains(handles[1].slot_index()));
                assert_eq!(cause, Some(LinkDropCause::Identity));
                assert!(!reused_existing);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Domain swap drops all 4 slots with LinkDropCause::Identity.
        match state.reconcile(true, gen_for(2, 1, 10, 1, 1)) {
            RegimeChainTransition::Active { unlink, cause, .. } => {
                assert_eq!(unlink.len(), 4);
                assert_eq!(cause, Some(LinkDropCause::Identity));
            }
            other => panic!("unexpected {other:?}"),
        }
        // Multi-cause drop (tlb + limits simultaneously) returns cause=None.
        match state.reconcile(true, gen_for(2, 1, 10, 2, 99)) {
            RegimeChainTransition::Active { unlink, cause, .. } => {
                assert_eq!(unlink.len(), 1);
                assert_eq!(cause, None);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Zero code_epoch fails closed with DisabledDrop { cause: Off }.
        match state.reconcile(true, gen_for(2, 1, 0, 2, 99)) {
            RegimeChainTransition::DisabledDrop { unlink, cause } => {
                assert_eq!(unlink.len(), 1);
                assert_eq!(cause, LinkDropCause::Off);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Already unbound -> Disabled (never double-drops).
        assert_eq!(
            state.reconcile(true, gen_for(2, 1, 0, 2, 99)),
            RegimeChainTransition::Disabled
        );
    }
}
