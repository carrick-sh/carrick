//! Shared reservation storage and transaction authority. Both venues borrow the same
//! records; persisted links are node indices, never pointers or Rust containers.
//! Proposals reserve metadata but do not change the committed tree. T2 owns
//! descriptor/backing work; only an exact completion commits the proposal.

use super::{
    Charges, Mapping, ReservationGeometry, ReservationMetadataAllocator, ReservationPolicy,
};
use super::{
    PreparedNodeHeader as PreparedHeader, ReservationNode as Node, ReservationNodeData as NodeData,
    ReservationNodePayload as NodePayload,
};
use carrick_core_abi::*;
pub use carrick_core_abi::{
    Decision, DeferredReturn, Layout, MoveTarget, Placement, PolicyChange, Refusal,
};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[path = "root_prepared.rs"]
mod prepared;
#[path = "stock.rs"]
mod stock;
#[path = "root_storage.rs"]
mod storage;
pub use prepared::ClaimedPreparedCopy;
pub use stock::{PrivateStockPlan, STOCK_OBSERVATIONS, StockExclusions, StockPolicy};
pub use storage::{
    HostBankDecision, HostBankGrant, HostBankInstall, MetadataProvisionRefusal, NodeBankShortfall,
    NodeCapacity, ResolvedReservationNodes,
};

pub use carrick_core_abi::AnonymousHintVenue;

/// A private anonymous hint outside the allocation layout that the
/// personality placed in a free carrier aperture below this ISA's user VA
/// end. Only [`Reservations::external_anonymous_hint`] mints one, bound to
/// the minting MM, its policy generation, and its policy and geometry, so
/// [`Reservations::prepare_external_anonymous`] refuses it on any other MM,
/// generation or ISA. It is consumed by that prepare, never copied.
#[derive(::core::fmt::Debug)]
pub struct ExternalAnonymousHint<Policy, Geometry> {
    range: ReservationRange,
    mm: ReservationMm,
    generation: ReservationGeneration,
    _owner: ::core::marker::PhantomData<fn() -> (Policy, Geometry)>,
}
impl<Policy, Geometry> ExternalAnonymousHint<Policy, Geometry> {
    pub fn range(&self) -> ReservationRange {
        self.range
    }
}

/// One prepared image mapping. The caller retains every referenced backing
/// until the unpublished MM is adopted or its physical rollback settles.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct ImportedMapping {
    pub range: ReservationRange,
    pub protection: ReservationProtection,
    pub flags: ReservationNodeFlags,
    pub backing: Option<HostBackingIdentity>,
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
#[path = "root_host_shared_abi.rs"]
mod host_shared_abi;

/// Test-only census of how many activations of each tree walk are live at
/// once. A walk over an explicit work stack holds one activation however
/// deep the tree is; a recursive walk holds one per level, which is what
/// overflowed the 16 KiB EL1 stack (#705).
#[cfg(test)]
mod walk_probe {
    use std::cell::Cell;
    #[derive(Clone, Copy, Debug)]
    pub(super) enum Walk {
        Copy,
        SourceInsert,
        Build,
        Observe,
        Release,
    }
    std::thread_local! {
        static LIVE: Cell<[usize; 5]> = const { Cell::new([0; 5]) };
        static PEAK: Cell<[usize; 5]> = const { Cell::new([0; 5]) };
    }
    pub(super) struct Activation(Walk);
    pub(super) fn enter(walk: Walk) -> Activation {
        let mut live = LIVE.get();
        live[walk as usize] += 1;
        LIVE.set(live);
        let mut peak = PEAK.get();
        peak[walk as usize] = peak[walk as usize].max(live[walk as usize]);
        PEAK.set(peak);
        Activation(walk)
    }
    impl Drop for Activation {
        fn drop(&mut self) {
            let mut live = LIVE.get();
            live[self.0 as usize] -= 1;
            LIVE.set(live);
        }
    }
    /// The most activations of `walk` live at once since the last reset.
    pub(super) fn peak(walk: Walk) -> usize {
        PEAK.get()[walk as usize]
    }
    pub(super) fn reset() {
        PEAK.set([0; 5]);
    }
}

#[path = "root_absent_source.rs"]
mod absent_source;
pub use absent_source::{
    ABSENT_SOURCE_LIVE_MAPPING, ABSENT_SOURCE_ROOT, AbsentFileSourceAnswer, AbsentFileSourceRaced,
    answer_absent_file_source, verify_absent_file_source,
};
#[path = "root_notification.rs"]
mod notification;
use carrick_sched_core::spaces::notification::{
    ROOT_NOTIFICATION_REQUIRED, ResourceUnlocked, SpaceNotificationLease, SpaceWaitCause,
};
use notification::RootAuthority;
pub use notification::{RootReleaseVenue, RootReturns};
#[cfg(feature = "test-support")]
pub use notification::{inject_root_busy_once, release_injected_root_busy};

#[cfg(feature = "test-support")]
static INJECT_PREPARED_CONFLICT: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(0);

// The image arms the next proposal on any slot (its hypercall knows no MM).
#[cfg(all(feature = "test-support", target_os = "none"))]
static INJECT_METADATA_REQUIRED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
// A host test arms only the proposals of its own thread: host tests share
// one process, and a global flag is taken by whichever test proposes next.
#[cfg(all(feature = "test-support", not(target_os = "none")))]
std::thread_local! {
    static INJECT_METADATA_REQUIRED: core::cell::Cell<bool> =
        const { core::cell::Cell::new(false) };
}

/// Hold the next proposal at the shared prepared-conflict check.
#[cfg(feature = "test-support")]
pub fn inject_prepared_conflict_once() -> bool {
    INJECT_PREPARED_CONFLICT
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

#[cfg(feature = "test-support")]
fn injected_prepared_conflict() -> bool {
    match INJECT_PREPARED_CONFLICT.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) | Err(2) => true,
        Err(_) => false,
    }
}

/// Release the injected prepared conflict after the waiter is published.
#[cfg(feature = "test-support")]
pub fn release_injected_prepared_conflict() -> bool {
    INJECT_PREPARED_CONFLICT
        .compare_exchange(2, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// Make the next shared proposal request synchronous metadata provision.
#[cfg(all(feature = "test-support", target_os = "none"))]
pub fn inject_metadata_required_once() -> bool {
    INJECT_METADATA_REQUIRED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// Make this thread's next shared proposal request synchronous metadata
/// provision.
#[cfg(all(feature = "test-support", not(target_os = "none")))]
pub fn inject_metadata_required_once() -> bool {
    !INJECT_METADATA_REQUIRED.with(|armed| armed.replace(true))
}

#[cfg(all(feature = "test-support", target_os = "none"))]
fn take_injected_metadata_required() -> bool {
    INJECT_METADATA_REQUIRED.swap(false, Ordering::AcqRel)
}

#[cfg(all(feature = "test-support", not(target_os = "none")))]
fn take_injected_metadata_required() -> bool {
    INJECT_METADATA_REQUIRED.with(|armed| armed.replace(false))
}

const ROOTS: usize = carrick_sched_core::spaces::ADDRESS_SPACES;
const NODES: usize = 1024;
// The high two bits of next_free describe node custody while it is outside a
// free list. Prepared-copy phases use the same bits; every phase owns its node.
const NODE_OWNED: u64 = 1 << 63;
const NODE_CUSTODY_BITS: u64 = 3 << 62;
/// Bootstrap metadata only. Exhaustion is a capacity request, never Linux
/// ENOMEM. Existing reservations can still be observed and retired.
const VERSION: u64 = 11;
/// Nodes each root keeps for its host venue: enough for the net growth of
/// any one host syscall's mirror (at most two straddler splits per edit
/// boundary pair, demotion and placeholder included).
pub const HOST_RESERVE: u32 = 8;
/// Retired resident extents one root can hold between EL1 retirement and the
/// host's stage-2/inventory receipt. A full journal forwards the next
/// resident retirement, so the host drains before serving it.
pub const DEFERRED_RETURNS: usize = OWED_RETURNS_PER_MM;
/// Table-wide journal slots shared by every root (at most
/// [`DEFERRED_RETURNS`] each). Per-root state has no room to grow.
const DEFERRED_SLOTS: usize = 64;
/// Claimant vCPU slots the settlement single flight covers.
const SETTLEMENT_CLAIM_SLOTS: usize = 256;

/// One root's journal slot, reserved by [`Reservations::reserve_return`]
/// before a retirement's descriptor step and consumed by its commit or
/// released by its refusal.
#[must_use]
#[derive(::core::fmt::Debug)]
pub struct ReturnSlot {
    index: usize,
    /// Joins the owed extent already in the slot.
    merge: bool,
}

/// Replacement for a host FirstTouchArming-derived frame-grant plan. The host
/// service must revalidate this exact generation before publishing its receipt.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct ReservationFaultPlan {
    pub mm: ReservationMm,
    pub mapping_incarnation: ReservationIncarnation,
    pub range: ReservationRange,
    pub protection: ReservationProtection,
    pub fault_page: u64,
}

#[derive(::core::clone::Clone, ::core::marker::Copy)]
#[repr(C)]
struct Pending {
    request: ReservationRequest,
    result: u64,
    policy_value: u64,
    /// Node attributes of a created (`Prepare`/`Move`) node: plain for
    /// `mmap`/`brk`, the source's for an `mremap` extension or destination.
    flags: u32,
    /// Spare nodes: split at each edited range boundary (two for `range`,
    /// two more for a `Move` source) plus the new node.
    nodes: [u32; 5],
}

#[repr(C)]
struct State {
    version: u64,
    generation: ReservationGeneration,
    sequence: u64,
    fork_origin_node: u32,
    /// Elastic permit queue node; its payload owns the active list head.
    prepared_head: u32,
    tree: u32,
    /// Head of this root's host-venue node reserve (linked through
    /// `Node::next_free`, private to this root while reserved).
    host_reserve_head: u32,
    layout: Layout,
    pending: Option<Pending>,
    admitted: bool,
    fork_pending: bool,
    /// Nodes in the host-venue reserve.
    host_reserved: u32,
    /// Last minted [`ReservationIncarnation`].
    minted: u64,
    /// Every incarnation at or below this one has had anonymous memory
    /// retired; a new node may join (adopt) only a younger incarnation.
    retired_below: u64,
}

/// Who holds a root's guard, as its lock word spells it (0: free).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum RootHolder {
    /// A host thread (host venue, publication, final settlement).
    Host,
    /// Guest EL1 on this vCPU slot.
    El1Slot(u32),
}

impl RootHolder {
    const fn word(self) -> u64 {
        match self {
            Self::Host => 1,
            Self::El1Slot(slot) => 2 + slot as u64,
        }
    }

    /// The holder a nonzero lock word names.
    fn of_word(word: u64) -> Self {
        match (word & !ROOT_NOTIFICATION_REQUIRED).checked_sub(2) {
            Some(slot) => Self::El1Slot(slot as u32),
            None => Self::Host,
        }
    }
}

/// How an acquisition waits for a held root: shown the holder after each
/// failed attempt, it waits and answers whether to try again.
pub trait RootWait {
    fn wait(&self, attempt: u32, holder: RootHolder) -> bool;
}

/// One attempt: a held root answers `Busy` (guest EL1, which forwards).
pub struct NoRootWait;

impl RootWait for NoRootWait {
    fn wait(&self, _attempt: u32, _holder: RootHolder) -> bool {
        false
    }
}

#[repr(C)]
struct Root {
    key: AtomicU64,
    /// The holder's [`RootHolder::word`], 0 when free.
    locked: AtomicU64,
    epoch: AtomicU64,
    state: UnsafeCell<MaybeUninit<State>>,
}

/// One owed return ([`DeferredReturn`]). `mm` is the owning root's published
/// key (never reused), 0 when free. A slot is claimed, written, edited and
/// freed only under its owner's root guard; other roots read `mm` alone.
/// Once that root retires, its slots stay owed under its key, which no root
/// publishes again, until the MM's release receipt frees them
/// ([`RetiredReturns::settle_whole_mm`]). `epoch` advances each time the
/// slot is freed, so a (slot, epoch) pair names one owed extent and never
/// its successor.
#[repr(C)]
struct DeferredSlot {
    mm: AtomicU64,
    start: AtomicU64,
    end: AtomicU64,
    sequence: AtomicU64,
    epoch: AtomicU64,
    /// When the slot's current extent was first journaled, on the table's
    /// owed-return clock: a full table's drain settles holders oldest
    /// first by this, never by physical slot order, which reuse scrambles.
    admitted: AtomicU64,
}
impl DeferredSlot {
    /// Free the slot. Only a [`ReturnSettlement`] reaches here: a matched
    /// settled chunk or a retired MM's release receipt.
    fn free(&self, _settlement: ReturnSettlement) {
        self.start.store(0, Ordering::Relaxed);
        self.end.store(0, Ordering::Relaxed);
        self.sequence.store(0, Ordering::Relaxed);
        self.admitted.store(0, Ordering::Relaxed);
        self.epoch.fetch_add(1, Ordering::Relaxed);
        self.mm.store(0, Ordering::Release);
    }
    /// Give back a claimed slot whose retirement never committed: it never
    /// held an extent, so no settlement is owed and its epoch is unchanged.
    fn abandon(&self) {
        self.admitted.store(0, Ordering::Relaxed);
        self.mm.store(0, Ordering::Release);
    }
}

/// The authority that frees an owed-return slot. Settlement is the only way
/// a slot's frames and VA become reusable, so each constructor consumes
/// evidence the settlement minted: a [`SettledChunk`] whose (epoch, start)
/// matched the slot and that reaches its end, or the [`MmReleaseReceipt`]
/// of the retired MM that owes it.
struct ReturnSettlement {
    _private: (),
}
impl ReturnSettlement {
    /// `acknowledge_chunk` reached the extent's end.
    fn chunk(_settled: SettledChunk) -> Self {
        Self { _private: () }
    }
    /// Teardown's acknowledgement: the retired MM's carrier-wide release
    /// succeeded, so its frames returned with its own inventory, and no root
    /// places its VAs again ([`RetiredReturns::settle_whole_mm`]).
    fn whole_mm(_released: &MmReleaseReceipt) -> Self {
        Self { _private: () }
    }
}
// Access to state requires the root's nonblocking exclusive guard.
unsafe impl Sync for Root {}

/// Lossless: validated protections use three bits.
const fn pack_prot(prot: ReservationProtection) -> u16 {
    prot.bits() as u16
}
/// Lossless: validated node flags use eleven bits.
const fn pack_flags(flags: ReservationNodeFlags) -> u16 {
    flags.bits() as u16
}

#[derive(::core::default::Default)]
struct CopyList {
    head: u32,
    tail: u32,
    len: usize,
}

/// Nodes one table's trees can draw on: the bootstrap array plus every bank.
const TREE_CAPACITY: usize = NODES + storage::BANKS * storage::BANK_NODES;
/// The tallest AVL tree [`TREE_CAPACITY`] nodes can form. An AVL tree of
/// height `h` holds at least `N(h) = N(h-1) + N(h-2) + 1` nodes (the
/// Fibonacci tree), so this bounds every walk of either tree of a root.
const TREE_HEIGHT: usize = avl_height_bound(TREE_CAPACITY);
const fn avl_height_bound(nodes: usize) -> usize {
    let (mut shorter, mut taller, mut height) = (0usize, 1usize, 1usize);
    while taller <= nodes {
        (shorter, taller) = (taller, taller + shorter + 1);
        height += 1;
    }
    height - 1
}
// 1024 + 256 * 4096 nodes: N(28) = 832039 <= 1049600 < N(29) = 1346268.
const _: () = assert!(TREE_HEIGHT == 28);
/// A perfectly balanced build of `n` nodes nests `ceil(log2(n + 1))` levels.
const BUILD_DEPTH: usize = (usize::BITS - TREE_CAPACITY.leading_zeros()) as usize;
const _: () = assert!(BUILD_DEPTH <= TREE_HEIGHT);

/// Explicit work stack for one tree walk, bounded by the tree height a valid
/// tree can reach. Walks never recurse: the 16 KiB EL1 stack holds one small
/// frame per walk however tall the tree is (#705). Exceeding the bound means
/// the links are not a valid tree of this table and refuses the walk.
struct WalkStack<T: Copy, const N: usize> {
    entries: [MaybeUninit<T>; N],
    len: usize,
}
impl<T: Copy, const N: usize> WalkStack<T, N> {
    const fn new() -> Self {
        Self {
            entries: [const { MaybeUninit::uninit() }; N],
            len: 0,
        }
    }
    fn push(&mut self, entry: T) -> Result<(), Refusal> {
        self.entries
            .get_mut(self.len)
            .ok_or(Refusal::Invalid)?
            .write(entry);
        self.len += 1;
        Ok(())
    }
    fn pop(&mut self) -> Option<T> {
        self.len = self.len.checked_sub(1)?;
        // SAFETY: every index below the old `len` was written by `push`.
        Some(unsafe { self.entries[self.len].assume_init() })
    }
    fn top(&mut self) -> Option<&mut T> {
        let index = self.len.checked_sub(1)?;
        // SAFETY: every index below `len` was written by `push`.
        Some(unsafe { self.entries[index].assume_init_mut() })
    }
}

/// One pending level of [`Reservations::build_balanced`]: the subtree of
/// `len` list nodes rooted at `id`, whose left subtree `left` is built once
/// `id` is set.
#[derive(::core::clone::Clone, ::core::marker::Copy)]
struct BuildLevel {
    len: usize,
    left: u32,
    id: u32,
}

/// Merges adjacent nodes of one Linux mapping (same protection and
/// attributes, differing only in incarnation) into one observed [`Mapping`].
struct Runs<'v, Policy: ReservationPolicy> {
    policy: core::marker::PhantomData<Policy>,
    run: Option<NodeData>,
    generation: ReservationGeneration,
    visit: &'v mut dyn FnMut(Mapping),
}
impl<'v, Policy: ReservationPolicy> Runs<'v, Policy> {
    fn new(generation: ReservationGeneration, visit: &'v mut dyn FnMut(Mapping)) -> Self {
        Self {
            policy: core::marker::PhantomData,
            run: None,
            generation,
            visit,
        }
    }
    fn push(&mut self, node: NodeData) -> Result<(), Refusal> {
        match &mut self.run {
            Some(run) if run.end == node.start && Policy::same_mapping(run, &node) => {
                run.end = node.end
            }
            _ => {
                if let Some(done) = self.run.replace(node) {
                    (self.visit)(Policy::mapping(&done, self.generation)?);
                }
            }
        }
        Ok(())
    }
    fn finish(mut self) -> Result<(), Refusal> {
        if let Some(done) = self.run.take() {
            (self.visit)(Policy::mapping(&done, self.generation)?);
        }
        Ok(())
    }
}

/// Pre-allocated nodes for one committed edit. Every split consumes at most
/// one; the caller proves sufficiency before the first mutation.
struct RootStorageAccess<'a> {
    banks: Option<&'a dyn storage::NodeBanks>,
    identity: bool,
}
struct Spares([u32; 5]);
impl Spares {
    fn available(&self) -> usize {
        self.0.iter().filter(|id| **id != 0).count()
    }
    fn take(&mut self) -> Result<u32, Refusal> {
        let slot = self
            .0
            .iter_mut()
            .find(|id| **id != 0)
            .ok_or(Refusal::Stale)?;
        Ok(core::mem::take(slot))
    }
}

#[repr(C)]
pub struct SharedReservations<Policy = (), Geometry = ()> {
    marker: core::marker::PhantomData<(Policy, Geometry)>,
    layout_hash: AtomicU64,
    prepared_sequence: AtomicU64,
    roots: [Root; ROOTS],
    /// Lock-free mirror of each root's `State::admitted`, one bit per root:
    /// set at admission, cleared at publish and retirement. Lets the guest
    /// venue route an unadmitted MM exactly as before without the guard,
    /// whose own `admitted` stays the authority.
    admitted: [AtomicU64; ROOTS / 64],
    deferred: [DeferredSlot; DEFERRED_SLOTS],
    /// The owed-return clock: advanced once per slot a retirement claims,
    /// stamped into the slot ([`DeferredSlot::admitted`]) so holders order
    /// by age.
    owed_return_clock: AtomicU64,
    /// The owed-return settlement single flight, one word per claimant vCPU
    /// slot ([`SettlementClaim`]): a claimant rings from inside one exit, so
    /// a slot holds at most one claim, and per-root words would not fit the
    /// region. Taken under the root guard, released by compare-and-swap.
    settlement_claims: [AtomicU64; SETTLEMENT_CLAIM_SLOTS],
    allocated: AtomicU32,
    free: AtomicU64,
    nodes: [Node; NODES],
    storage: storage::Storage,
}

/// Policy- and geometry-neutral view of [`SharedReservations`] for whole-MM
/// retirement settlement and lock-free inspection.
///
/// The layout is identical to every instantiated `SharedReservations<P, G>`
/// (`PhantomData<(Policy, Geometry)>` is zero-sized with alignment 1), while
/// root admission and lock methods require `Policy: ReservationPolicy` and
/// `Geometry: ReservationGeometry` so a carrier holding only this view cannot
/// initialize or lock a root:
///
/// ```compile_fail,E0599
/// use carrick_core::mm::reservation::RetiredReservationTable;
/// fn cannot_init(table: &RetiredReservationTable) {
///     table.init();
/// }
/// ```
pub type RetiredReservationTable = SharedReservations<(), ()>;

impl<Policy, Geometry> SharedReservations<Policy, Geometry> {
    pub const LAYOUT_HASH: u64 = {
        let words = [
            VERSION,
            core::mem::size_of::<SharedReservations<Policy, Geometry>>() as u64,
            core::mem::size_of::<Root>() as u64,
            core::mem::size_of::<State>() as u64,
            core::mem::size_of::<Node>() as u64,
            core::mem::size_of::<NodePayload>() as u64,
            core::mem::offset_of!(State, prepared_head) as u64,
            core::mem::offset_of!(SharedReservations<Policy, Geometry>, prepared_sequence) as u64,
            core::mem::size_of::<Pending>() as u64,
            core::mem::offset_of!(SharedReservations<Policy, Geometry>, roots) as u64,
            core::mem::offset_of!(SharedReservations<Policy, Geometry>, admitted) as u64,
            core::mem::offset_of!(SharedReservations<Policy, Geometry>, deferred) as u64,
            core::mem::size_of::<DeferredSlot>() as u64,
            core::mem::offset_of!(SharedReservations<Policy, Geometry>, settlement_claims) as u64,
            core::mem::offset_of!(SharedReservations<Policy, Geometry>, nodes) as u64,
            core::mem::offset_of!(SharedReservations<Policy, Geometry>, storage) as u64,
            core::mem::offset_of!(Root, state) as u64,
            core::mem::offset_of!(State, pending) as u64,
            core::mem::offset_of!(State, layout) as u64,
            core::mem::offset_of!(Node, data) as u64,
        ];
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut i = 0;
        while i < words.len() {
            hash = (hash ^ words[i]).wrapping_mul(0x100_0000_01b3);
            i += 1;
        }
        hash
    };

    pub fn initialized(&self) -> bool {
        self.layout_hash.load(Ordering::Acquire) == Self::LAYOUT_HASH
    }

    /// Whether every slot of the shared owed-return table is taken: a root
    /// under its own share then still cannot journal, and a settlement
    /// doorbell drains other holders ([`Self::owed_return_holders`]).
    pub fn owed_return_table_full(&self) -> bool {
        self.deferred
            .iter()
            .all(|slot| slot.mm.load(Ordering::Acquire) != 0)
    }

    /// Whether `mm` currently has at least one unsettled entry in the shared
    /// owed-return table. Lock-free so a carrier that met root-lock or
    /// fork-loan contention during settlement can decide whether an owed
    /// return of `mm` may still vacate a backing slot.
    pub fn mm_has_owed_returns(&self, mm: ReservationMm) -> bool {
        self.deferred
            .iter()
            .any(|slot| slot.mm.load(Ordering::Acquire) == mm.raw())
    }

    /// Each MM holding a slot of the shared owed-return table, once, oldest
    /// first, except `except`: the holders a full table's drain settles one
    /// at a time. An MM's age is its oldest slot's admission on the table's
    /// owed-return clock, so a slot freed and reused by a younger MM sorts
    /// after every older holder whatever its physical index (#1482 P0-1).
    /// Retired MMs' slots are listed too; only their release receipt frees
    /// them, so a drain finds no live root for them.
    pub fn owed_return_holders(&self, except: ReservationMm, visit: &mut dyn FnMut(ReservationMm)) {
        // (age, first slot, MM) per holder: one entry per slot at most, no
        // allocation. The first slot breaks ties (a stamp not yet stored).
        let mut holders = [(0u64, 0usize, 0u64); DEFERRED_SLOTS];
        let mut count = 0;
        for (index, slot) in self.deferred.iter().enumerate() {
            let mm = slot.mm.load(Ordering::Acquire);
            if mm == 0 || mm == except.raw() {
                continue;
            }
            let admitted = slot.admitted.load(Ordering::Relaxed);
            match holders[..count].iter_mut().find(|(_, _, held)| *held == mm) {
                Some((age, _, _)) => *age = (*age).min(admitted),
                None => {
                    holders[count] = (admitted, index, mm);
                    count += 1;
                }
            }
        }
        holders[..count].sort_unstable_by_key(|&(age, index, _)| (age, index));
        for &(_, _, mm) in &holders[..count] {
            if let Some(mm) = ReservationMm::new(mm) {
                visit(mm);
            }
        }
    }

    /// Whether a settlement doorbell for root `index` is in flight: a claim
    /// held under that index. It takes no root: a claim word is taken under
    /// its root ([`Reservations::claim_return_settlement`]) and released
    /// without it ([`Self::release_return_settlement`]), and the release's
    /// caller then publishes the MM's `Reservations`. So a parked call that
    /// observed `Reservations` before this read, and reads a claim, parks on
    /// that observation with nothing taken. Reading it under the root
    /// instead would publish the very release it observed when the root
    /// drops: a self-funded reprobe until the settlement ends (#3260).
    pub fn return_settlement_claimed_at(&self, index: usize) -> bool {
        self.settlement_claims
            .iter()
            .any(|word| SettlementClaim::held_for(word.load(Ordering::Acquire), index))
    }

    /// The carrier's exit epilogue for a settlement doorbell: release the
    /// claim from the exact word it names ([`Reservations::claim_return_settlement`]).
    /// `false`: that claim is no longer held (a duplicate or stale epilogue),
    /// and nothing changed. The caller then publishes the MM's `Reservations`
    /// release, so a refuser that enrolled on the held claim reruns.
    pub fn release_return_settlement(&self, claim: SettlementClaim) -> bool {
        self.settlement_claims
            .get(claim.slot() as usize)
            .is_some_and(|word| {
                word.compare_exchange(
                    claim.word(),
                    SettlementClaim::released(claim.word()),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            })
    }
}

/// Holds one MM's metadata authority. Drop releases it; never carry this guard
/// across host service, a context switch or descriptor/backing allocation.
pub struct Reservations<
    'a,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros = carrick_sched_core::ThreadCtx,
> {
    table: &'a SharedReservations<Policy, Geometry>,
    root: &'a Root,
    mm: ReservationMm,
    incarnation: ReservationGeneration,
    pub work: usize,
    banks: Option<&'a dyn storage::NodeBanks>,
    node_capacity: u32,
    /// This guard serves the host venue: nodes it frees refill the root's
    /// host reserve before the shared pool, so a host commit that retires
    /// and re-inserts cannot lose its own nodes to another MM in between.
    host_venue: bool,
    /// The guard is a host thread's: its shared-pool pops retry a lost
    /// free-list race (another allocation completed) until they win or the
    /// pool is empty. EL1's take one attempt and forward on `Busy`.
    host_holder: bool,
    host_proposal: bool,
    release_venue: Option<RootReleaseVenue<'a, Policy, Geometry, C>>,
    notification: Option<SpaceNotificationLease<'a, C>>,
    unlocked: ResourceUnlocked,
    pending_on_entry: bool,
    retiring_notifications: bool,
    /// The closed child's own editor this root retires under (#3708); set
    /// only by [`Self::retire_closed_child`], which holds that guard until
    /// this root's retiring release has made the source `CLOSING`.
    retiring_editor: Option<carrick_sched_core::EditorHolder>,
}
impl<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> Drop for Reservations<'_, Policy, Geometry, C>
{
    fn drop(&mut self) {
        if let (Some(venue), Some(lease)) = (self.release_venue, &self.notification) {
            let pending_completed = self.pending_on_entry
                && self.state().pending.is_none()
                && !self.state().fork_pending;
            let causes = if self.retiring_notifications {
                &SpaceWaitCause::ALL[..]
            } else if pending_completed {
                &[SpaceWaitCause::Reservations, SpaceWaitCause::PendingEdit][..]
            } else {
                &[SpaceWaitCause::Reservations][..]
            };
            // SAFETY: this guard exclusively owns this exact authenticated root
            // lock; protected state is no longer used after the release.
            unsafe {
                if self.retiring_notifications {
                    lease.release_retiring_resource(
                        venue.release,
                        &self.root.locked,
                        self.unlocked,
                        self.retiring_editor,
                    );
                } else {
                    lease.release_resource(venue.release, &self.root.locked, self.unlocked, causes);
                }
            }
        } else {
            self.root
                .locked
                .store(self.unlocked.word(), Ordering::Release);
        }
    }
}

impl<Policy: ReservationPolicy, Geometry: ReservationGeometry>
    SharedReservations<Policy, Geometry>
{
    /// Allocate and initialize a zeroed shared reservations table on the heap.
    #[cfg(any(test, feature = "host-test"))]
    pub fn new() -> alloc::boxed::Box<Self> {
        let ptr = unsafe { alloc::alloc::alloc_zeroed(core::alloc::Layout::new::<Self>()) };
        assert!(!ptr.is_null());
        let this: alloc::boxed::Box<Self> = unsafe { alloc::boxed::Box::from_raw(ptr.cast()) };
        this.layout_hash.store(Self::LAYOUT_HASH, Ordering::Release);
        this
    }

    /// Install in the slot of the matching closed AddressSpaces entry. The
    /// region must initially be zeroed. A published MM key is never reused.
    pub fn publish(
        &self,
        index: usize,
        mm: ReservationMm,
        layout: impl Into<Layout>,
    ) -> Result<(), Refusal> {
        let layout = layout.into();
        match self.layout_hash.compare_exchange(
            0,
            Self::LAYOUT_HASH,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {}
            Err(found) if found == Self::LAYOUT_HASH => {}
            Err(_) => return Err(Refusal::Stale),
        }
        let root = self.roots.get(index).ok_or(Refusal::Invalid)?;
        root.locked
            .compare_exchange(
                0,
                RootHolder::Host.word(),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .map_err(|_| Refusal::Busy)?;
        let result = (|| {
            if root.key.load(Ordering::Acquire) != 0 {
                Err(Refusal::Collision)
            } else if !Policy::validates_layout(layout) {
                Err(Refusal::Invalid)
            } else if root.epoch.load(Ordering::Relaxed) == u64::MAX {
                Err(Refusal::Stale)
            } else {
                let epoch = root.epoch.load(Ordering::Relaxed);
                let generation = ReservationGeneration::new(epoch + 1).ok_or(Refusal::Stale)?;
                // Locks derive the stable incarnation as epoch+1. Advance the
                // empty slot immediately before publishing its key.
                // SAFETY: exclusive unpublished root; no state reference exists.
                unsafe {
                    (*root.state.get()).write(State {
                        version: VERSION,
                        generation,
                        sequence: 0,
                        fork_origin_node: 0,
                        prepared_head: 0,
                        tree: 0,
                        host_reserve_head: 0,
                        layout,
                        pending: None,
                        admitted: false,
                        fork_pending: false,
                        host_reserved: 0,
                        minted: 0,
                        retired_below: 0,
                    });
                }
                self.set_admitted(index, false);
                root.key.store(mm.raw(), Ordering::Release);
                Ok(())
            }
        })();
        root.locked.store(0, Ordering::Release);
        result
    }

    /// Whether `mm`'s published root at `index` has been admitted, read
    /// without the guard. A hint: `true` routes the syscall to the root
    /// (whose guard rechecks); `false` means no root owns the MM's anonymous
    /// memory yet, so the caller keeps its pre-delegation path.
    pub fn admitted(&self, index: usize, mm: ReservationMm) -> bool {
        self.layout_hash.load(Ordering::Acquire) == Self::LAYOUT_HASH
            && self.roots.get(index).is_some_and(|root| {
                self.admitted[index / 64].load(Ordering::Acquire) & (1 << (index % 64)) != 0
                    && root.key.load(Ordering::Acquire) == mm.raw()
            })
    }
    fn set_admitted(&self, index: usize, admitted: bool) {
        let bit = 1u64 << (index % 64);
        if admitted {
            self.admitted[index / 64].fetch_or(bit, Ordering::AcqRel);
        } else {
            self.admitted[index / 64].fetch_and(!bit, Ordering::AcqRel);
        }
    }

    /// EL1's acquisition on vCPU slot `slot`: one attempt. A held root
    /// answers `Busy` and the syscall or fault goes to the host, which serves
    /// it on its own venue. The lock word names the slot while it is held
    /// ([`Self::el1_slot_holding`]).
    #[cfg(any(test, feature = "host-test"))]
    pub fn lock_el1(
        &self,
        index: usize,
        mm: ReservationMm,
        slot: u32,
    ) -> Result<Reservations<'_, Policy, Geometry>, Refusal> {
        self.lock_el1_with_context(index, mm, slot)
    }

    /// The same source-free test acquisition with the caller's context ABI.
    #[cfg(any(test, feature = "host-test"))]
    pub fn lock_el1_with_context<Context: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        index: usize,
        mm: ReservationMm,
        slot: u32,
    ) -> Result<Reservations<'_, Policy, Geometry, Context>, Refusal> {
        self.lock_using(
            index,
            mm,
            RootStorageAccess {
                banks: None,
                identity: cfg!(target_os = "none"),
            },
            &NoRootWait,
            RootHolder::El1Slot(slot).word(),
            RootAuthority::SourceFree(self.source_free()),
        )
    }

    /// A host thread's single attempt (final settlement, model fixtures).
    #[cfg(any(test, feature = "host-test"))]
    pub fn lock(
        &self,
        index: usize,
        mm: ReservationMm,
    ) -> Result<Reservations<'_, Policy, Geometry>, Refusal> {
        self.lock_with_context(index, mm)
    }

    /// Source-free model acquisition retains the caller's parked context ABI.
    #[cfg(any(test, feature = "host-test"))]
    pub fn lock_with_context<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        index: usize,
        mm: ReservationMm,
    ) -> Result<Reservations<'_, Policy, Geometry, C>, Refusal> {
        self.lock_waiting_with_context(index, mm, &NoRootWait)
    }

    /// A host thread's acquisition, `wait` deciding whether to retry a held
    /// root.
    #[cfg(any(test, feature = "host-test"))]
    pub fn lock_waiting(
        &self,
        index: usize,
        mm: ReservationMm,
        wait: &dyn RootWait,
    ) -> Result<Reservations<'_, Policy, Geometry>, Refusal> {
        self.lock_waiting_with_context(index, mm, wait)
    }

    #[cfg(any(test, feature = "host-test"))]
    pub fn lock_waiting_with_context<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        index: usize,
        mm: ReservationMm,
        wait: &dyn RootWait,
    ) -> Result<Reservations<'_, Policy, Geometry, C>, Refusal> {
        self.lock_using(
            index,
            mm,
            RootStorageAccess {
                banks: None,
                identity: cfg!(target_os = "none"),
            },
            wait,
            RootHolder::Host.word(),
            RootAuthority::SourceFree(self.source_free()),
        )
    }

    /// Test images only: take `mm`'s root lock word as `holder`, as a
    /// sibling's critical section does, so the next acquisition meets a real
    /// held root. No waiter enrols on it ([`NoRootWait`] gives up at once),
    /// so [`Self::release_test_hold`] needs no release notification.
    #[cfg(feature = "test-support")]
    pub fn hold_for_test(&self, index: usize, mm: ReservationMm, holder: RootHolder) -> bool {
        let Some(root) = self.roots.get(index) else {
            return false;
        };
        if root.key.load(Ordering::Acquire) != mm.raw() {
            return false;
        }
        let required = root.locked.load(Ordering::Acquire) & ROOT_NOTIFICATION_REQUIRED;
        root.locked
            .compare_exchange(
                required,
                holder.word() | required,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Release a [`Self::hold_for_test`] hold. False when `holder` does not
    /// hold the root.
    #[cfg(feature = "test-support")]
    pub fn release_test_hold(&self, index: usize, holder: RootHolder) -> bool {
        let Some(root) = self.roots.get(index) else {
            return false;
        };
        let held = root.locked.load(Ordering::Acquire);
        held & !ROOT_NOTIFICATION_REQUIRED == holder.word()
            && root
                .locked
                .compare_exchange(
                    held,
                    held & ROOT_NOTIFICATION_REQUIRED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
    }

    /// The root EL1 on vCPU slot `slot` holds, read without any guard: the
    /// host asks at an exit that slot took from inside the EL1 image, which
    /// must never leave a root held (an EL1 critical section is resumed to
    /// completion; one that leaves its image while holding a root would make
    /// a host waiter wait on a vCPU that is not running).
    pub fn el1_slot_holding(&self, slot: u32) -> Option<usize> {
        let word = RootHolder::El1Slot(slot).word();
        self.roots.iter().position(|root| {
            root.locked.load(Ordering::Acquire) & !ROOT_NOTIFICATION_REQUIRED == word
        })
    }

    fn lock_using<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        index: usize,
        mm: ReservationMm,
        storage: RootStorageAccess<'a>,
        wait: &dyn RootWait,
        holder: u64,
        authority: RootAuthority<'a, Policy, Geometry, C>,
    ) -> Result<Reservations<'a, Policy, Geometry, C>, Refusal> {
        let RootStorageAccess { banks, identity } = storage;
        let release_venue = authority.release();
        if self.layout_hash.load(Ordering::Acquire) != Self::LAYOUT_HASH {
            return Err(Refusal::Stale);
        }
        let root = self.roots.get(index).ok_or(Refusal::Invalid)?;
        // The root lock's holders: EL1 on some vCPU (a critical section that
        // never blocks and is resumed to completion) or one host thread (the
        // host serializes its own venues per MM first). EL1 gives up at once;
        // the host waits the holder out.
        if let Some(venue) = release_venue
            && (!core::ptr::eq(venue.table, self)
                || venue
                    .release
                    .zone
                    .spaces
                    .find(mm.raw())
                    .is_none_or(|space| space.index() != index))
        {
            return Err(Refusal::Stale);
        }
        let mut attempt = 0u32;
        let mut notification = None;
        let required = loop {
            if root.key.load(Ordering::Acquire) != mm.raw() {
                return Err(Refusal::Stale);
            }
            let required = root.locked.load(Ordering::Acquire) & ROOT_NOTIFICATION_REQUIRED;
            if required != 0 && notification.is_none() {
                let venue = release_venue.ok_or(Refusal::Stale)?;
                let incarnation = core::num::NonZeroU64::new(
                    root.epoch
                        .load(Ordering::Acquire)
                        .checked_add(1)
                        .ok_or(Refusal::Stale)?,
                )
                .ok_or(Refusal::Stale)?;
                notification = Some(
                    venue
                        .release
                        .zone
                        .space_entry(core::num::NonZeroU64::new(mm.raw()).ok_or(Refusal::Stale)?)
                        .ok_or(Refusal::Stale)?
                        .notifications(incarnation)
                        .map_err(|_| Refusal::Stale)?,
                );
            }
            match root.locked.compare_exchange(
                required,
                holder | required,
                Ordering::Acquire,
                Ordering::Acquire,
            ) {
                Ok(_) => break required,
                Err(held) => {
                    if held & ROOT_NOTIFICATION_REQUIRED != 0 && release_venue.is_none() {
                        return Err(Refusal::Stale);
                    }
                    if held & !ROOT_NOTIFICATION_REQUIRED != 0
                        && !wait.wait(attempt, RootHolder::of_word(held))
                    {
                        return Err(Refusal::Busy);
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        };
        let mut guard = Reservations {
            table: self,
            root,
            mm,
            incarnation: ReservationGeneration::INITIAL,
            work: 0,
            banks,
            node_capacity: self.storage.capacity(),
            host_venue: false,
            host_holder: holder == RootHolder::Host.word(),
            host_proposal: false,
            release_venue,
            notification,
            unlocked: if required == 0 {
                ResourceUnlocked::Plain
            } else {
                ResourceUnlocked::NotificationRoot
            },
            pending_on_entry: false,
            retiring_notifications: false,
            retiring_editor: None,
        };
        if root.key.load(Ordering::Acquire) != mm.raw() {
            return Err(Refusal::Stale);
        }
        guard.pending_on_entry = guard.state().pending.is_some() || guard.state().fork_pending;
        if (banks.is_none() && !identity && self.storage.capacity() > NODES as u32)
            || banks.is_some_and(|banks| banks.count() < self.storage.bank_count())
        {
            return Err(Refusal::MetadataRequired);
        }
        if guard.state().version != VERSION {
            return Err(Refusal::Stale);
        }
        guard.incarnation = ReservationGeneration::new(
            root.epoch
                .load(Ordering::Acquire)
                .checked_add(1)
                .ok_or(Refusal::Stale)?,
        )
        .ok_or(Refusal::Stale)?;
        Ok(guard)
    }

    fn allocate(
        &self,
        banks: Option<&dyn storage::NodeBanks>,
        capacity: u32,
    ) -> Result<u32, Refusal> {
        // One attempt: a lost race returns `Busy` for the caller to retry
        // (`pool_node`); capacity unwinds to admission as MetadataRequired.

        let head = self.free.load(Ordering::Acquire);
        let index = head as u32;
        if index > capacity {
            return Err(Refusal::MetadataRequired);
        }
        #[cfg(test)]
        if index != 0 && tests::lose_pop_race() {
            return Err(Refusal::Busy);
        }
        #[cfg(test)]
        if index != 0 {
            tests::pop_head_before_link_read(self, banks, capacity);
        }
        if index != 0 {
            let node = self.node(index, banks);
            let link = node.next_free.load(Ordering::Acquire);
            if link & NODE_CUSTODY_BITS != 0 {
                // Another allocator may have popped this head after our head
                // load and marked it owned. The tag proves a changed head;
                // only an unchanged head with an owned link is corruption.
                assert_ne!(
                    self.free.load(Ordering::Acquire),
                    head,
                    "owned reservation node reached free head: {index}"
                );
                return Err(Refusal::Busy);
            }
            let next = link as u32;
            let generation = (head >> 32)
                .checked_add(1)
                .filter(|v| *v <= u32::MAX as u64)
                .ok_or(Refusal::MetadataRequired)?;
            let tag = generation << 32;
            self.free
                .compare_exchange(head, tag | next as u64, Ordering::AcqRel, Ordering::Relaxed)
                .map_err(|_| Refusal::Busy)?;
            node.next_free.store(NODE_OWNED, Ordering::Release);
            return Ok(index);
        }
        self.allocated
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |n| {
                (n < capacity).then_some(n + 1)
            })
            .map(|n| {
                let index = n + 1;
                self.node(index, banks)
                    .next_free
                    .store(NODE_OWNED, Ordering::Release);
                index
            })
            .map_err(|_| Refusal::MetadataRequired)
    }

    fn release(&self, index: u32, banks: Option<&dyn storage::NodeBanks>) {
        if index == 0 {
            return;
        }
        let node = self.node(index, banks);
        // Claim custody before publishing any link. A second return cannot
        // observe an owned phase after this CAS, even with two callers racing.
        let marker = node.next_free.load(Ordering::Acquire);
        assert!(
            marker & NODE_CUSTODY_BITS != 0
                && node
                    .next_free
                    .compare_exchange(marker, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok(),
            "reservation node returned twice: {index}"
        );
        // Return uses a lock-free stack. Failed CAS reflects another completed
        // return, not polling for a guest/host event while holding a worker.
        let mut head = self.free.load(Ordering::Acquire);
        loop {
            node.next_free.store(head as u32 as u64, Ordering::Relaxed);
            let generation = ((head >> 32) + 1).min(u32::MAX as u64);
            let next = (generation << 32) | index as u64;
            match self
                .free
                .compare_exchange_weak(head, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => head = actual,
            }
        }
    }

    fn release_reserved(&self, index: u32, banks: Option<&dyn storage::NodeBanks>) {
        self.node(index, banks)
            .next_free
            .store(NODE_OWNED, Ordering::Release);
        self.release(index, banks);
    }
}

/// The host and guest translate this same offset, never persist either venue's
/// pointer. The carrier owns the zeroed region throughout every borrowed view.
impl<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> Reservations<'_, Policy, Geometry, C>
{
    fn state(&self) -> &State {
        unsafe { (&*self.root.state.get()).assume_init_ref() }
    }
    fn state_mut(&mut self) -> &mut State {
        unsafe { (&mut *self.root.state.get()).assume_init_mut() }
    }
    // The same owner family header stores the immutable fork certificate and
    // roots of the HostBacking counter/index and retirement queue. All nodes
    // live in the retained physical metadata pool, never a private MM ledger.
    fn ensure_family_header(&mut self) -> Result<(), Refusal> {
        if self.state().fork_origin_node == 0 {
            let id = self.host_node()?;
            self.write(id, NodeData::default());
            self.state_mut().fork_origin_node = id;
        }
        Ok(())
    }
    fn source_tree(&mut self) -> u32 {
        let id = self.state().fork_origin_node;
        if id == 0 { 0 } else { self.read(id).left }
    }
    fn source_retired(&mut self) -> u32 {
        let id = self.state().fork_origin_node;
        if id == 0 { 0 } else { self.read(id).right }
    }
    fn set_source_tree(&mut self, tree: u32) {
        let id = self.state().fork_origin_node;
        if id != 0 {
            let mut header = self.read(id);
            header.left = tree;
            self.write(id, header);
        }
    }
    fn set_source_retired(&mut self, head: u32) {
        let id = self.state().fork_origin_node;
        if id != 0 {
            let mut header = self.read(id);
            header.right = head;
            self.write(id, header);
        }
    }
    /// Retained byte references, indexed by exact physical handle/generation.
    /// This secondary metadata family contains no VA or protection policy.
    pub fn source_ref_count(
        &mut self,
        handle: core::num::NonZeroU64,
        generation: core::num::NonZeroU64,
    ) -> u64 {
        let mut id = self.source_tree();
        while id != 0 {
            let node = self.read(id);
            match (handle.get(), generation.get()).cmp(&(node.start, node.end)) {
                core::cmp::Ordering::Less => id = node.left,
                core::cmp::Ordering::Greater => id = node.right,
                core::cmp::Ordering::Equal => return node.first,
            }
        }
        0
    }
    pub fn source_nodes_needed(&mut self, backing: HostBackingIdentity) -> u32 {
        u32::from(self.source_find(backing.handle().get(), backing.generation().get()) == 0)
            + u32::from(self.state().fork_origin_node == 0)
    }
    fn source_find(&mut self, handle: u64, generation: u64) -> u32 {
        let mut id = self.source_tree();
        while id != 0 {
            let node = self.read(id);
            match (handle, generation).cmp(&(node.start, node.end)) {
                core::cmp::Ordering::Less => id = node.left,
                core::cmp::Ordering::Greater => id = node.right,
                core::cmp::Ordering::Equal => return id,
            }
        }
        0
    }
    fn source_fix(&mut self, id: u32) -> u32 {
        let mut node = self.read(id);
        node.height = 1 + self
            .read(node.left)
            .height
            .max(self.read(node.right).height);
        self.write(id, node);
        id
    }
    fn source_rotate_left(&mut self, id: u32) -> u32 {
        let mut node = self.read(id);
        let top = node.right;
        let mut right = self.read(top);
        node.right = right.left;
        right.left = id;
        self.write(id, node);
        self.write(top, right);
        self.source_fix(id);
        self.source_fix(top)
    }
    fn source_rotate_right(&mut self, id: u32) -> u32 {
        let mut node = self.read(id);
        let top = node.left;
        let mut left = self.read(top);
        node.left = left.right;
        left.right = id;
        self.write(id, node);
        self.write(top, left);
        self.source_fix(id);
        self.source_fix(top)
    }
    fn source_balance(&mut self, id: u32) -> u32 {
        if id == 0 {
            return 0;
        }
        self.source_fix(id);
        let mut node = self.read(id);
        let left = self.read(node.left);
        let right = self.read(node.right);
        if left.height > right.height + 1 {
            if self.read(left.left).height < self.read(left.right).height {
                node.left = self.source_rotate_left(node.left);
                self.write(id, node);
            }
            return self.source_rotate_right(id);
        }
        if right.height > left.height + 1 {
            if self.read(right.right).height < self.read(right.left).height {
                node.right = self.source_rotate_right(node.right);
                self.write(id, node);
            }
            return self.source_rotate_left(id);
        }
        id
    }
    /// Insert `id` into the source index rooted at `root` and rebalance on
    /// the way back up, over an explicit path: one frame however tall.
    fn source_insert(&mut self, root: u32, id: u32) -> Result<u32, Refusal> {
        #[cfg(test)]
        let _probe = walk_probe::enter(walk_probe::Walk::SourceInsert);
        let inserted = self.read(id);
        let key = (inserted.start, inserted.end);
        // Each ancestor and whether the insertion descended to its left.
        let mut path = WalkStack::<(u32, bool), TREE_HEIGHT>::new();
        let mut cursor = root;
        while cursor != 0 {
            let node = self.read(cursor);
            let left = key < (node.start, node.end);
            path.push((cursor, left))?;
            cursor = if left { node.left } else { node.right };
        }
        let mut subtree = self.source_fix(id);
        while let Some((ancestor, left)) = path.pop() {
            let mut node = self.read(ancestor);
            if left {
                node.left = subtree;
            } else {
                node.right = subtree;
            }
            self.write(ancestor, node);
            subtree = self.source_balance(ancestor);
        }
        Ok(subtree)
    }
    fn source_min(&mut self, id: u32) -> (u32, u32) {
        let mut node = self.read(id);
        if node.left == 0 {
            return (node.right, id);
        }
        let (left, min) = self.source_min(node.left);
        node.left = left;
        self.write(id, node);
        (self.source_balance(id), min)
    }
    fn source_erase(&mut self, root: u32, key: (u64, u64)) -> (u32, u32) {
        let mut node = self.read(root);
        match key.cmp(&(node.start, node.end)) {
            core::cmp::Ordering::Less => {
                let (left, freed) = self.source_erase(node.left, key);
                node.left = left;
                self.write(root, node);
                (self.source_balance(root), freed)
            }
            core::cmp::Ordering::Greater => {
                let (right, freed) = self.source_erase(node.right, key);
                node.right = right;
                self.write(root, node);
                (self.source_balance(root), freed)
            }
            core::cmp::Ordering::Equal => {
                if node.left == 0 {
                    return (node.right, root);
                }
                if node.right == 0 {
                    return (node.left, root);
                }
                let (right, min) = self.source_min(node.right);
                let mut replacement = self.read(min);
                replacement.left = node.left;
                replacement.right = right;
                self.write(min, replacement);
                (self.source_balance(min), root)
            }
        }
    }
    fn source_reserve(&mut self, backing: HostBackingIdentity) -> Result<u32, Refusal> {
        let existing = self.source_find(backing.handle().get(), backing.generation().get());
        if existing != 0 {
            return Ok(existing);
        }
        self.ensure_family_header()?;
        let id = self.host_node()?;
        self.write(
            id,
            NodeData {
                start: backing.handle().get(),
                end: backing.generation().get(),
                ..NodeData::default()
            },
        );
        let source_tree = self.source_tree();
        let tree = match self.source_insert(source_tree, id) {
            Ok(tree) => tree,
            Err(reason) => {
                self.free_node(id);
                return Err(reason);
            }
        };
        self.set_source_tree(tree);
        Ok(id)
    }
    /// Backing host object identity (`st_dev`, `st_ino`) retained with
    /// `backing` in the source index, when recorded (#4275).
    pub fn source_object(
        &mut self,
        backing: HostBackingIdentity,
    ) -> Option<carrick_core_abi::HostFileObjectIdentity> {
        let id = self.source_find(backing.handle().get(), backing.generation().get());
        if id == 0 {
            return None;
        }
        let node = self.read(id);
        carrick_core_abi::HostFileObjectIdentity::from_raw(node.last, node.bytes)
    }
    /// Record the backing host object identity (`st_dev`, `st_ino`) for an
    /// already-reserved source index entry (#4275). Rejects conflicting
    /// identities for the same `(handle, generation)`.
    pub fn record_source_object(
        &mut self,
        backing: HostBackingIdentity,
        object: carrick_core_abi::HostFileObjectIdentity,
    ) -> Result<(), Refusal> {
        let id = self.source_find(backing.handle().get(), backing.generation().get());
        if id == 0 {
            return Err(Refusal::Stale);
        }
        let mut node = self.read(id);
        if node.bytes != 0 && (node.last != object.device() || node.bytes != object.inode().get()) {
            return Err(Refusal::Invalid);
        }
        node.last = object.device();
        node.bytes = object.inode().get();
        self.write(id, node);
        Ok(())
    }
    fn source_add(&mut self, backing: HostBackingIdentity, bytes: u64) -> Result<(), Refusal> {
        let id = self.source_find(backing.handle().get(), backing.generation().get());
        if id == 0 {
            return Err(Refusal::Stale);
        }
        let mut node = self.read(id);
        node.first = node.first.checked_add(bytes).ok_or(Refusal::Stale)?;
        self.write(id, node);
        Ok(())
    }
    fn source_sub(&mut self, backing: HostBackingIdentity, bytes: u64) -> Result<(), Refusal> {
        let id = self.source_find(backing.handle().get(), backing.generation().get());
        if id == 0 {
            return Err(Refusal::Stale);
        }
        let mut node = self.read(id);
        node.first = node.first.checked_sub(bytes).ok_or(Refusal::Stale)?;
        if node.first == 0 && node.data == 0 {
            node.data = 1;
            node.gap = u64::from(self.source_retired());
            self.set_source_retired(id);
        }
        self.write(id, node);
        Ok(())
    }
    /// Queue a byte source no node holds for retirement, so its custodian
    /// releases it through [`Self::take_retired_host_backing`]. A source a
    /// mapping never consumed (a refused or cancelled private file mmap)
    /// enters the same retirement stream as one whose last node unmapped.
    /// A source some node still holds, or one already queued, is unchanged.
    pub fn retire_unused_source(&mut self, backing: HostBackingIdentity) -> Result<(), Refusal> {
        let id = self.source_reserve(backing)?;
        let mut node = self.read(id);
        if node.first == 0 && node.data == 0 {
            node.data = 1;
            node.gap = u64::from(self.source_retired());
            self.set_source_retired(id);
            self.write(id, node);
        }
        Ok(())
    }
    /// Pop exact physical retirements, including those produced by the guest
    /// venue. A revived token is skipped; no reservation population is walked.
    pub fn take_retired_host_backing(
        &mut self,
    ) -> Result<Option<(core::num::NonZeroU64, core::num::NonZeroU64)>, Refusal> {
        while self.source_retired() != 0 {
            let id = self.source_retired();
            let mut node = self.read(id);
            let handle = core::num::NonZeroU64::new(node.start).ok_or(Refusal::Stale)?;
            let generation = core::num::NonZeroU64::new(node.end).ok_or(Refusal::Stale)?;
            self.set_source_retired(node.gap as u32);
            node.gap = 0;
            node.data = 0;
            if node.first != 0 {
                self.write(id, node);
                continue;
            }
            let source_tree = self.source_tree();
            let (tree, freed) = self.source_erase(source_tree, (node.start, node.end));
            self.set_source_tree(tree);
            self.free_node(freed);
            return Ok(Some((handle, generation)));
        }
        Ok(None)
    }
    pub fn mm(&self) -> ReservationMm {
        self.mm
    }
    /// Allocate a transfer identity from the admitted owner, never from a
    /// portal-local MM vector or caller-reusable counter.
    pub fn next_transfer_sequence(&mut self) -> Result<core::num::NonZeroU64, Refusal> {
        if self.state().fork_pending {
            return Err(Refusal::Busy);
        }
        let next = self.state().sequence.checked_add(1).ok_or(Refusal::Stale)?;
        self.state_mut().sequence = next;
        core::num::NonZeroU64::new(next).ok_or(Refusal::Stale)
    }
    /// Stable occupancy identity. Policy edits change `generation`, while
    /// this value changes only when a retired slot is published again.
    pub fn incarnation(&self) -> ReservationGeneration {
        self.incarnation
    }
    pub fn operation_sequence(&self) -> u64 {
        self.state().sequence
    }
    pub fn fork_write_authorized(&mut self, sequence: Option<core::num::NonZeroU64>) -> bool {
        self.state().fork_pending
            && sequence.is_some_and(|seq| {
                self.state().fork_origin_node != 0
                    && self.read(self.state().fork_origin_node).last == seq.get()
            })
    }
    pub fn next_fork_write_sequence(
        &mut self,
        sequence: core::num::NonZeroU64,
    ) -> Result<core::num::NonZeroU64, Refusal> {
        if !self.fork_write_authorized(Some(sequence)) {
            return Err(Refusal::Stale);
        }
        let next = self.state().sequence.checked_add(1).ok_or(Refusal::Stale)?;
        self.state_mut().sequence = next;
        core::num::NonZeroU64::new(next).ok_or(Refusal::Stale)
    }
    pub fn reserve_fork_certificate(
        &mut self,
        request: impl ForkRequestRecord,
    ) -> Result<(), Refusal> {
        if self.state().fork_origin_node == 0 {
            self.set_fork_origin(request)?;
        }
        let node = self.state().fork_origin_node;
        let mut data = self.read(node);
        data.last = request.operation().sequence.get();
        self.write(node, data);
        Ok(())
    }
    pub fn fork_pending(&self) -> bool {
        self.state().fork_pending
    }
    /// The descriptor owner checked generation headroom and holds both root
    /// guards and editors. No fallible metadata effect follows publication.
    pub fn publish_fork_parent(
        &mut self,
        request: impl ForkRequestRecord,
    ) -> Result<ReservationGeneration, Refusal> {
        if self.state().fork_pending || self.pending().is_some() {
            return Err(Refusal::Stale);
        }
        let generation = self.generation().checked_next().ok_or(Refusal::Stale)?;
        self.state_mut().fork_pending = true;
        self.state_mut().sequence = request.operation().sequence.get();
        self.state_mut().generation = generation;
        Ok(generation)
    }
    pub fn publish_fork_child(&mut self, request: impl ForkRequestRecord) -> Result<(), Refusal> {
        if !self.is_admitted() || self.pending().is_some() || self.state().fork_pending {
            return Err(Refusal::Stale);
        }
        self.state_mut().fork_pending = true;
        self.state_mut().sequence = request.operation().sequence.get();
        Ok(())
    }
    pub fn begin_fork_publication(
        &mut self,
        request: impl ForkRequestRecord,
    ) -> Result<(), Refusal> {
        self.reap_prepared();
        if self.has_prepared_copy()
            || self.state().fork_pending
            || self.pending().is_some()
            || self.deferred().next().is_some()
        {
            return Err(Refusal::Busy);
        }
        self.reserve_fork_certificate(request)?;
        self.state_mut().fork_pending = true;
        self.state_mut().sequence = request.operation().sequence.get();
        Ok(())
    }
    pub fn set_fork_origin(&mut self, request: impl ForkRequestRecord) -> Result<(), Refusal> {
        if self.state().fork_origin_node != 0 && self.read(self.state().fork_origin_node).prot == 1
        {
            return Err(Refusal::Stale);
        }
        self.ensure_family_header()?;
        let node = self.state().fork_origin_node;
        let old = self.read(node);
        let data = NodeData {
            left: old.left,
            right: old.right,
            prot: 1,
            bytes: request.operation().carrier.get(),
            start: request.operation().mm.raw(),
            end: request.operation().incarnation.get(),
            incarnation: request.parent_generation().raw(),
            first: request.operation().sequence.get(),
            last: request.operation().sequence.get(),
            ..NodeData::default()
        };
        self.write(node, data);
        self.state_mut().fork_origin_node = node;
        Ok(())
    }
    pub fn clear_fork_origin(&mut self) {
        let node = self.state().fork_origin_node;
        if node != 0 {
            let data = self.read(node);
            if data.left != 0 || data.right != 0 {
                self.write(
                    node,
                    NodeData {
                        left: data.left,
                        right: data.right,
                        ..NodeData::default()
                    },
                );
            } else {
                self.table.release(node, self.banks);
                self.state_mut().fork_origin_node = 0;
            }
        }
    }
    pub fn finish_fork_publication(
        &mut self,
        operation: carrick_core_abi::PortalOperation,
    ) -> Result<(), Refusal> {
        if !self.fork_write_authorized(Some(operation.sequence)) {
            return Err(Refusal::Stale);
        }
        self.state_mut().fork_pending = false;
        Ok(())
    }
    pub fn authenticate_fork_origin(&mut self, request: impl ForkRequestRecord) -> bool {
        if !self.is_admitted()
            || self.mm() != request.child_mm()
            || self.state().fork_origin_node == 0
        {
            return false;
        }
        let node = self.read(self.state().fork_origin_node);
        node.prot == 1
            && node.bytes == request.operation().carrier.get()
            && [node.start, node.end, node.incarnation, node.first]
                == [
                    request.operation().mm.raw(),
                    request.operation().incarnation.get(),
                    request.parent_generation().raw(),
                    request.operation().sequence.get(),
                ]
    }

    pub fn authenticate_fork_handle(&mut self, handle: carrick_core_abi::El1MmHandle) -> bool {
        self.is_admitted()
            && self.mm() == handle.mm()
            && self.incarnation().raw() == handle.incarnation().get()
            && self.state().fork_origin_node != 0
            && {
                let node = self.read(self.state().fork_origin_node);
                node.prot == 1 && node.bytes == handle.carrier().get()
            }
    }

    /// Advance policy visibility when fork replaces live descriptor authority.
    pub fn commit_fork_generation(&mut self) -> Result<ReservationGeneration, Refusal> {
        let next = self
            .state()
            .generation
            .checked_next()
            .ok_or(Refusal::Stale)?;
        self.state_mut().generation = next;
        Ok(self.generation())
    }
    pub fn fork_ready(&mut self) -> bool {
        self.reap_prepared();
        self.pending().is_none() && !self.state().fork_pending && !self.has_prepared_copy()
    }
    pub fn generation(&self) -> ReservationGeneration {
        self.state().generation
    }
    pub fn brk_current(&self) -> u64 {
        Policy::active_value(self.state().layout.policy)
    }
    pub fn pending(&self) -> Option<ReservationRequest> {
        self.state().pending.map(|p| p.request)
    }
    /// Only the exact pending heap contraction may scrub retired backing.
    /// A munmap at the same VA or a later reuse never substitutes for it.
    pub fn authenticates_brk_maintenance(&self, request: ReservationRequest) -> bool {
        self.is_admitted()
            && !self.state().fork_pending
            && self.state().pending.is_some_and(|pending| {
                pending.request == request
                    && Policy::authenticates_maintenance(
                        self.state().layout,
                        request,
                        pending.policy_value,
                    )
            })
    }

    fn read(&mut self, id: u32) -> NodeData {
        self.work += 1;
        if id == 0 {
            return NodeData::default();
        }
        // SAFETY: indices are private to the admitted tree and root guard.
        unsafe { (*self.table.node(id, self.banks).data.get()).mapping }
    }
    fn write(&mut self, id: u32, node: NodeData) {
        self.work += 1;
        unsafe {
            *self.table.node(id, self.banks).data.get() = NodePayload { mapping: node };
        }
    }
    fn node_at(&mut self, address: u64) -> Option<NodeData> {
        if !self.is_admitted() {
            return None;
        }
        let mut id = self.state().tree;
        while id != 0 {
            let n = self.read(id);
            if address < n.start {
                id = n.left;
            } else if address >= n.end {
                id = n.right;
            } else {
                return Some(n);
            }
        }
        None
    }
    /// The committed node holding `address`: one incarnation of one mapping
    /// (a Linux mapping may span several adjacent nodes; see
    /// [`Self::observe_range`]).
    pub fn mapping(&mut self, address: u64) -> Option<Mapping> {
        let generation = self.generation();
        self.node_at(address)
            .and_then(|n| Policy::mapping(&n, generation).ok())
    }
    /// The committed node holding `address`, with its incarnation.
    pub fn node(&mut self, address: u64) -> Option<(Mapping, ReservationIncarnation)> {
        let generation = self.generation();
        let n = self.node_at(address)?;
        Some((
            Policy::mapping(&n, generation).ok()?,
            ReservationIncarnation::new(n.incarnation)?,
        ))
    }
    /// The committed incarnation of the node covering `address`, independent of
    /// personality policy decoding. Used by neutral absent-source checks.
    pub fn node_incarnation(&mut self, address: u64) -> Option<ReservationIncarnation> {
        let n = self.node_at(address)?;
        ReservationIncarnation::new(n.incarnation)
    }
    /// Observe one committed generation in address order, one node read per
    /// node, adjacent nodes of one Linux mapping merged into one visit. The
    /// root guard excludes publication for the whole walk; a pending proposal
    /// is not part of this committed observation.
    pub fn observe_mappings(&mut self, visit: &mut dyn FnMut(Mapping)) -> Result<(), Refusal> {
        if !self.is_admitted() {
            return Err(Refusal::Stale);
        }
        let mut runs = Runs::<Policy>::new(self.generation(), visit);
        self.observe_tree(self.state().tree, &mut runs)?;
        runs.finish()?;
        Ok(())
    }

    /// In-order walk reading each node once. A node with a left subtree
    /// waits on a heap stack (at most [`TREE_HEIGHT`] nodes, allocated on
    /// first need) until that subtree is visited; nothing recurses on the
    /// EL1 stack (#705). Allocation failure is the metadata allocator's
    /// grant request, as for node banks.
    fn observe_tree(&mut self, id: u32, runs: &mut Runs<'_, Policy>) -> Result<(), Refusal> {
        #[cfg(test)]
        let _probe = walk_probe::enter(walk_probe::Walk::Observe);
        let mut waiting: alloc::vec::Vec<NodeData> = alloc::vec::Vec::new();
        let mut next = id;
        loop {
            while next != 0 {
                let node = self.read(next);
                if node.left == 0 {
                    runs.push(node)?;
                    next = node.right;
                    continue;
                }
                if waiting.len() == TREE_HEIGHT {
                    return Err(Refusal::Invalid);
                }
                if waiting.capacity() == 0 {
                    waiting
                        .try_reserve_exact(TREE_HEIGHT)
                        .map_err(|_| Refusal::MetadataRequired)?;
                }
                next = node.left;
                waiting.push(node);
            }
            let Some(node) = waiting.pop() else {
                return Ok(());
            };
            runs.push(node)?;
            next = node.right;
        }
    }
    /// The committed nodes overlapping `range`, each with its incarnation,
    /// in address order: one bounded descent per node, independent of the
    /// population outside `range`.
    pub fn observe_nodes(
        &mut self,
        range: ReservationRange,
        visit: &mut dyn FnMut(Mapping, ReservationIncarnation),
    ) -> Result<(), Refusal> {
        if !self.is_admitted() {
            return Err(Refusal::Stale);
        }
        let generation = self.generation();
        let mut cursor = range.start();
        while let Some(n) = self.next(cursor) {
            if n.start >= range.end() {
                break;
            }
            let incarnation = ReservationIncarnation::new(n.incarnation).ok_or(Refusal::Invalid)?;
            visit(Policy::mapping(&n, generation)?, incarnation);
            cursor = n.end;
        }
        Ok(())
    }
    /// Charges of every committed node: one read of the root's aggregates.
    pub fn charges(&mut self) -> Charges {
        let root = self.read(self.state().tree);
        Charges {
            bytes: root.bytes,
            data: root.data,
            locked: root.locked,
        }
    }
    /// Charges of the committed nodes' parts inside `range`: O(tree height),
    /// independent of how many nodes lie inside or outside it.
    pub fn charges_within(&mut self, range: ReservationRange) -> Charges {
        self.charges_in(self.state().tree, range.start(), range.end())
    }
    fn charges_in(&mut self, id: u32, start: u64, end: u64) -> Charges {
        if id == 0 {
            return Charges::default();
        }
        let n = self.read(id);
        if n.last <= start || n.first >= end {
            return Charges::default();
        }
        if start <= n.first && n.last <= end {
            return Charges {
                bytes: n.bytes,
                data: n.data,
                locked: n.locked,
            };
        }
        let left = self.charges_in(n.left, start, end);
        let right = self.charges_in(n.right, start, end);
        let own = Policy::charges_within(&n, start, end);
        Charges {
            bytes: left.bytes + own.bytes + right.bytes,
            data: left.data + own.data + right.data,
            locked: left.locked + own.locked + right.locked,
        }
    }
    /// The highest committed node overlapping `range`: one descent.
    pub fn last_mapping_within(&mut self, range: ReservationRange) -> Option<Mapping> {
        if !self.is_admitted() {
            return None;
        }
        let mut id = self.state().tree;
        let mut found = None;
        while id != 0 {
            let n = self.read(id);
            if n.start < range.end() {
                found = Some(n);
                id = n.right;
            } else {
                id = n.left;
            }
        }
        let generation = self.generation();
        found
            .filter(|n| n.end > range.start())
            .and_then(|n| Policy::mapping(&n, generation).ok())
    }

    pub fn fault_plan(
        &mut self,
        address: u64,
        max_len: u64,
        access: ReservationProtection,
    ) -> Result<ReservationFaultPlan, Refusal> {
        self.fault_plan_for_source(address, max_len, access, false, None)
    }
    /// Transfer materialization may consume an explicitly retained byte
    /// source. Ordinary anonymous fault planning keeps its existing boundary.
    pub fn transfer_fault_plan(
        &mut self,
        address: u64,
        max_len: u64,
        access: ReservationProtection,
    ) -> Result<ReservationFaultPlan, Refusal> {
        self.fault_plan_for_source(address, max_len, access, true, None)
    }
    pub fn fork_transfer_fault_plan(
        &mut self,
        address: u64,
        max_len: u64,
        access: ReservationProtection,
        sequence: Option<core::num::NonZeroU64>,
    ) -> Result<ReservationFaultPlan, Refusal> {
        self.fault_plan_for_source(address, max_len, access, true, sequence)
    }
    fn fault_plan_for_source(
        &mut self,
        address: u64,
        max_len: u64,
        access: ReservationProtection,
        allow_backing: bool,
        fork_sequence: Option<core::num::NonZeroU64>,
    ) -> Result<ReservationFaultPlan, Refusal> {
        if !self.is_admitted() {
            return Err(Refusal::Stale);
        }
        if self.state().fork_pending && !self.fork_write_authorized(fork_sequence) {
            return Err(Refusal::Busy);
        }
        if max_len == 0 || !max_len.is_multiple_of(4096) || access.bits() == 0 {
            return Err(Refusal::Invalid);
        }
        let page = address & !4095;
        if self.pending().is_some_and(|p| p.range.contains(page)) {
            return Err(Refusal::Busy);
        }
        let (mapping, mapping_incarnation) = self.node(page).ok_or(Refusal::Hole)?;
        if !(mapping.anonymous || allow_backing && mapping.host_backing.is_some()) {
            return Err(Refusal::ForeignMapping);
        }
        if !mapping.protection.permits(access) {
            return Err(Refusal::Limit);
        }
        let window = page - page % max_len;
        let mut end = window
            .checked_add(max_len)
            .ok_or(Refusal::Invalid)?
            .min(mapping.range.end());
        let mut start = window.max(mapping.range.start());
        // An owed return's retired leaves still name frames the carrier has
        // not taken back: a window never covers one (#3312). The page itself
        // inside one is the caller's to settle first (`owed_return_at`).
        for owed in self.deferred() {
            if owed.range.end() <= page {
                start = start.max(owed.range.end());
            } else if owed.range.start() > page {
                end = end.min(owed.range.start());
            } else {
                return Err(Refusal::Busy);
            }
        }
        let range = ReservationRange::new(start, end).ok_or(Refusal::Invalid)?;
        Ok(ReservationFaultPlan {
            mm: self.mm,
            mapping_incarnation,
            range,
            protection: mapping.protection,
            fault_page: page,
        })
    }
    pub fn authenticate_fault(&mut self, plan: ReservationFaultPlan) -> bool {
        self.authenticate_transfer_fault(plan, None)
    }
    pub fn authenticate_transfer_fault(
        &mut self,
        plan: ReservationFaultPlan,
        backing: Option<HostBackingIdentity>,
    ) -> bool {
        self.authenticate_fork_transfer_fault(plan, backing, None)
    }
    pub fn authenticate_fork_transfer_fault(
        &mut self,
        plan: ReservationFaultPlan,
        backing: Option<HostBackingIdentity>,
        sequence: Option<core::num::NonZeroU64>,
    ) -> bool {
        (!self.state().fork_pending || self.fork_write_authorized(sequence))
            && plan.mm == self.mm
            && self.pending().is_none_or(|p| {
                p.range.end() <= plan.range.start() || p.range.start() >= plan.range.end()
            })
            // A window selected before a discard owed part of it back may
            // not publish over the retired leaves (#3312): the fault reruns,
            // settles, and selects again.
            && self.deferred().all(|owed| {
                owed.range.end() <= plan.range.start() || owed.range.start() >= plan.range.end()
            })
            && self.node(plan.fault_page).is_some_and(|(m, incarnation)| {
                incarnation == plan.mapping_incarnation
                    && (if let Some(backing) = backing {
                        plan.range
                            .start()
                            .checked_sub(m.range.start())
                            .and_then(|offset| {
                                m.host_backing.and_then(|source| source.advance(offset))
                            })
                            == Some(backing)
                    } else {
                        m.anonymous && m.host_backing.is_none()
                    })
                    && m.protection == plan.protection
                    && m.range.start() <= plan.range.start()
                    && m.range.end() >= plan.range.end()
            })
    }

    fn fix(&mut self, id: u32) -> u32 {
        let n = self.read(id);
        self.fix_node(id, n)
    }
    /// [`Self::fix`] of `id` whose current contents the caller holds as `n`.
    fn fix_node(&mut self, id: u32, mut n: NodeData) -> u32 {
        let l = self.read(n.left);
        let r = self.read(n.right);
        n.height = 1 + l.height.max(r.height);
        n.first = if n.left == 0 { n.start } else { l.first };
        n.last = if n.right == 0 { n.end } else { r.last };
        n.gap = l
            .gap
            .max(r.gap)
            .max(if n.left == 0 { 0 } else { n.start - l.last })
            .max(if n.right == 0 { 0 } else { r.first - n.end });
        n.bytes = l.bytes + r.bytes + n.end - n.start;
        n.data = l.data + r.data + Policy::charged_data(&n);
        n.locked = l.locked + r.locked + Policy::charged_locked(&n);
        self.write(id, n);
        id
    }
    fn rotate_left(&mut self, id: u32) -> u32 {
        let mut n = self.read(id);
        let top = n.right;
        let mut r = self.read(top);
        n.right = r.left;
        r.left = id;
        self.write(id, n);
        self.write(top, r);
        self.fix(id);
        self.fix(top)
    }
    fn rotate_right(&mut self, id: u32) -> u32 {
        let mut n = self.read(id);
        let top = n.left;
        let mut l = self.read(top);
        n.left = l.right;
        l.right = id;
        self.write(id, n);
        self.write(top, l);
        self.fix(id);
        self.fix(top)
    }
    fn balance(&mut self, id: u32) -> u32 {
        if id == 0 {
            return 0;
        }
        self.fix(id);
        let mut n = self.read(id);
        let l = self.read(n.left);
        let r = self.read(n.right);
        if l.height > r.height + 1 {
            if self.read(l.left).height < self.read(l.right).height {
                n.left = self.rotate_left(n.left);
                self.write(id, n);
            }
            return self.rotate_right(id);
        }
        if r.height > l.height + 1 {
            if self.read(r.right).height < self.read(r.left).height {
                n.right = self.rotate_right(n.right);
                self.write(id, n);
            }
            return self.rotate_left(id);
        }
        id
    }
    fn insert(&mut self, root: u32, id: u32) -> u32 {
        if root == 0 {
            return self.fix(id);
        }
        let mut n = self.read(root);
        if self.read(id).start < n.start {
            n.left = self.insert(n.left, id);
        } else {
            n.right = self.insert(n.right, id);
        }
        self.write(root, n);
        self.balance(root)
    }
    fn erase(&mut self, root: u32, start: u64) -> (u32, u32) {
        let mut n = self.read(root);
        let freed;
        if start < n.start {
            (n.left, freed) = self.erase(n.left, start);
        } else if start > n.start {
            (n.right, freed) = self.erase(n.right, start);
        } else {
            if n.left == 0 {
                return (n.right, root);
            }
            if n.right == 0 {
                return (n.left, root);
            }
            let mut successor = self.read(n.right);
            while successor.left != 0 {
                successor = self.read(successor.left);
            }
            n.start = successor.start;
            n.end = successor.end;
            n.prot = successor.prot;
            n.flags = successor.flags;
            n.incarnation = successor.incarnation;
            n.host_backing = successor.host_backing;
            (n.right, freed) = self.erase(n.right, successor.start);
        }
        self.write(root, n);
        (self.balance(root), freed)
    }
    fn next(&mut self, address: u64) -> Option<NodeData> {
        let mut id = self.state().tree;
        let mut found = None;
        while id != 0 {
            let n = self.read(id);
            if n.end <= address {
                id = n.right;
            } else {
                found = Some(n);
                id = n.left;
            }
        }
        found
    }
    fn gap(&mut self, id: u32, cursor: &mut u64, len: u64, end: u64) -> Option<u64> {
        if id == 0 {
            return None;
        }
        let n = self.read(id);
        if n.last <= *cursor {
            return None;
        }
        if *cursor <= n.first {
            if n.first.min(end).saturating_sub(*cursor) >= len {
                return Some(*cursor);
            }
            if n.gap < len {
                *cursor = n.last;
                return None;
            }
        }
        if let Some(found) = self.gap(n.left, cursor, len, end) {
            return Some(found);
        }
        if n.start.min(end).saturating_sub(*cursor) >= len {
            return Some(*cursor);
        }
        *cursor = (*cursor).max(n.end);
        self.gap(n.right, cursor, len, end)
    }
    /// The lowest arena hole of `len` bytes that no node occupies and no
    /// owed return covers. Without `MAP_FIXED` Linux chooses the address
    /// (mmap(2)), so placement routes around an owed extent's VA (still
    /// the only record of its unreturned frames) instead of choosing it
    /// and having [`Self::proposal`] refuse `Busy`. Each owed extent moves
    /// the cursor strictly forward, so the search is bounded by the
    /// journal's [`DEFERRED_RETURNS`] extents.
    fn first_fit(&mut self, len: u64) -> Option<u64> {
        let arena = self.state().layout.arena;
        let root = self.state().tree;
        let mut from = arena.start();
        loop {
            let mut cursor = from;
            let start = self
                .gap(root, &mut cursor, len, arena.end())
                .or_else(|| (arena.end().saturating_sub(cursor) >= len).then_some(cursor))?;
            let end = start.checked_add(len)?;
            let owed_end = self
                .deferred()
                .filter(|owed| owed.range.start() < end && start < owed.range.end())
                .map(|owed| owed.range.end())
                .max();
            match owed_end {
                None => return Some(start),
                Some(owed_end) => from = owed_end,
            }
        }
    }
    fn in_layout(&self, range: ReservationRange) -> bool {
        let layout = self.state().layout;
        [layout.heap, layout.arena]
            .iter()
            .any(|r| r.start() <= range.start() && range.end() <= r.end())
    }
    /// Whether every byte is covered by root-editable nodes carrying at least
    /// one of the `allowed` outside-layout authority flags. Ordinary editable
    /// imported rows do not confer authority outside the allocation layout.
    fn outside_authority_cover(
        &mut self,
        range: ReservationRange,
        allowed: ReservationNodeFlags,
    ) -> bool {
        let mut cursor = range.start();
        while let Some(n) = self.next(cursor) {
            if n.start > cursor
                || !Policy::flags(&n).intersects(allowed)
                || !Policy::root_editable(&n)
            {
                return false;
            }
            cursor = n.end;
            if cursor >= range.end() {
                return true;
            }
        }
        false
    }
    fn image_cover(&mut self, range: ReservationRange) -> bool {
        self.outside_authority_cover(
            range,
            ReservationNodeFlags::IMAGE.union(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT),
        )
    }
    /// Whether one node straddles `address` (so an edit boundary there splits it).
    fn straddles(&mut self, address: u64) -> bool {
        self.next(address).is_some_and(|n| n.start < address)
    }
    fn splits_needed(&mut self, range: ReservationRange) -> usize {
        usize::from(self.straddles(range.start())) + usize::from(self.straddles(range.end()))
    }
    fn proposal(&mut self, proposal: ReservationProposal) -> Result<Decision, Refusal> {
        self.proposal_with_external_placement(proposal, false)
    }
    fn proposal_with_external_placement(
        &mut self,
        proposal: ReservationProposal,
        external_placement: bool,
    ) -> Result<Decision, Refusal> {
        let ReservationProposal {
            range,
            protection: prot,
            operation,
            result,
            policy_value,
            require_coverage,
            source,
            flags,
        } = proposal;
        let (result, policy_value) = (result.raw(), policy_value.raw());
        if !self.state().admitted {
            return Err(Refusal::Stale);
        }
        if self.pending().is_some() || self.state().fork_pending {
            return Err(Refusal::Busy);
        }
        #[cfg(feature = "test-support")]
        if take_injected_metadata_required() {
            return Err(Refusal::MetadataRequired);
        }
        if {
            #[cfg(feature = "test-support")]
            {
                injected_prepared_conflict()
            }
            #[cfg(not(feature = "test-support"))]
            {
                false
            }
        } || self.prepared_overlaps(range)
            || source.is_some_and(|range| self.prepared_overlaps(range))
        {
            return Err(Refusal::PreparedConflict);
        }
        if flags.contains(ReservationNodeFlags::IMAGE)
            || (flags.contains(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT) && !external_placement)
        {
            return Err(Refusal::Invalid);
        }
        // The layout bounds placement. Outside it the root edits only the
        // image its import adopted or a host-validated external placement,
        // including fixed anonymous replacement within an external placement.
        // Ordinary editable imported nodes confer no outside-layout authority,
        // and fixed replacements over imported ELF image segments forward to
        // the host's private-repoint path.
        let external_prepare = operation == ReservationOperation::Prepare
            && source.is_none()
            && flags == ReservationNodeFlags::ANONYMOUS_PRIVATE
            && self.outside_authority_cover(range, ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT);
        let image_edit = matches!(
            operation,
            ReservationOperation::Protect
                | ReservationOperation::Retire
                | ReservationOperation::Decommit
        ) && self.image_cover(range);
        // `madvise` over an anonymous mapping the root placed at a free
        // external hint: Linux discards (`MADV_DONTNEED`) or edits fork
        // inheritance (`MADV_DONTFORK`/`DOFORK`) there exactly as inside
        // the layout. The placement already proved the aperture; these edit
        // no extent, only residency or a carried attribute (#3811).
        let external_advice = matches!(
            operation,
            ReservationOperation::Discard
                | ReservationOperation::SetAttributes
                | ReservationOperation::ClearAttributes
        ) && self
            .outside_authority_cover(range, ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT);
        // A shared file window the host placed in its alias aperture lives
        // outside the allocation layout (#4275). Unmapping or re-protecting
        // it, or replacing it with another shared file window inside its own
        // span, remains a root-owned window edit; straddling outside or
        // replacing non-window mappings still forwards.
        let shared_window_edit = matches!(
            operation,
            ReservationOperation::Retire | ReservationOperation::Protect
        ) && self
            .outside_authority_cover(range, ReservationNodeFlags::SHARED_WINDOW);
        let shared_window_prepare = operation == ReservationOperation::Prepare
            && source.is_none()
            && flags.contains(ReservationNodeFlags::SHARED_WINDOW)
            && self.outside_authority_cover(range, ReservationNodeFlags::SHARED_WINDOW);
        if !external_placement
            && !image_edit
            && !external_prepare
            && !external_advice
            && !shared_window_edit
            && !shared_window_prepare
            && !self.in_layout(range)
        {
            return Err(Refusal::ForeignMapping);
        }
        // A retired resident extent's frames are unreusable until the
        // host's inventory receipt: its VA is not handed out again first.
        if matches!(
            operation,
            ReservationOperation::Prepare
                | ReservationOperation::Move
                | ReservationOperation::Protect
                | ReservationOperation::Decommit
                | ReservationOperation::Discard
        ) && self.return_owed_within(range)
        {
            return Err(Refusal::Busy);
        }
        let mut cursor = range.start();
        let mut bytes = 0;
        let mut data = 0;
        while let Some(n) = self.next(cursor) {
            if n.start >= range.end() {
                break;
            }
            // Policy owns the covered node and attribute validation.
            if !Policy::root_editable(&n) {
                return Err(Refusal::ForeignMapping);
            }
            if operation == ReservationOperation::SetAttributes
                && !Policy::validates_attributes(&n, flags)
            {
                return Err(Refusal::Invalid);
            }
            if require_coverage && n.start > cursor {
                return Err(Refusal::Hole);
            }
            let overlap = n.end.min(range.end()) - n.start.max(cursor);
            bytes += overlap;
            if Policy::charges_data(Policy::flags(&n), Policy::protection(&n)) {
                data += overlap;
            }
            cursor = n.end.min(range.end());
            if cursor == range.end() {
                break;
            }
        }
        if require_coverage && cursor != range.end() {
            return Err(Refusal::Hole);
        }
        // A move retires its whole source (one root-editable node, checked
        // by the caller) in the same proposal.
        if let Some(source) = source {
            bytes += source.len();
            if Policy::charges_data(ReservationNodeFlags::ANONYMOUS_PRIVATE, prot) {
                data += source.len();
            }
        }
        // Retirement and metadata-only changes add no address or data charge.
        let added = if matches!(
            operation,
            ReservationOperation::Retire
                | ReservationOperation::Discard
                | ReservationOperation::SetAttributes
                | ReservationOperation::ClearAttributes
        ) {
            0
        } else {
            range.len()
        };
        let added_data = if Policy::charges_data(ReservationNodeFlags::ANONYMOUS_PRIVATE, prot) {
            added
        } else {
            0
        };
        let tree = self.read(self.state().tree);
        Policy::admits_charges(
            self.state().layout.policy,
            Charges {
                bytes: tree.bytes,
                data: tree.data,
                locked: tree.locked,
            },
            Charges {
                bytes,
                data,
                locked: 0,
            },
            Charges {
                bytes: added,
                data: added_data,
                locked: 0,
            },
        )?;
        let sequence = self.state().sequence.checked_add(1).ok_or(Refusal::Stale)?;
        self.state()
            .generation
            .checked_next()
            .ok_or(Refusal::Stale)?;
        let needed = if source.is_some() {
            // Four boundaries plus the destination node; a shared straddler
            // between source and destination may need a split at each.
            5
        } else {
            match operation {
                ReservationOperation::Discard => 0,
                ReservationOperation::Retire
                | ReservationOperation::SetAttributes
                | ReservationOperation::ClearAttributes => self.splits_needed(range),
                _ => self.splits_needed(range) + 1,
            }
        };
        let nodes = self.allocate_spares(needed)?;
        let request = ReservationRequest {
            mm: self.mm,
            generation: self.generation(),
            sequence: ReservationSequence::new(sequence).ok_or(Refusal::Stale)?,
            range,
            protection: prot,
            operation,
            source,
        };
        let pending_flags = if !external_placement && !self.in_layout(range) && external_prepare {
            flags.union(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT)
        } else {
            flags
        };
        self.state_mut().sequence = sequence;
        self.state_mut().pending = Some(Pending {
            request,
            result,
            policy_value,
            flags: pending_flags.bits(),
            nodes,
        });
        Ok(Decision::Work(request))
    }
    /// One node from the shared pool. A lost free-list race means another
    /// allocation or return completed, so every holder retries it: that is
    /// lock-free progress with no wait on any event or other MM's lock. A
    /// lost race is never an answer: an MM with no host venue (a native
    /// process) cannot forward it, and turning it into a refusal made a
    /// guest-visible ENOSYS, or a killed exec, depend on which other MM
    /// allocated at the same instant (#955). Only an empty pool ends a pop
    /// (`MetadataRequired`).
    fn pool_node(&self) -> Result<u32, Refusal> {
        loop {
            match self.table.allocate(self.banks, self.node_capacity) {
                Err(Refusal::Busy) => core::hint::spin_loop(),
                result => return result,
            }
        }
    }
    /// One bounded allocation attempt per spare; failure returns every node.
    fn allocate_spares(&mut self, needed: usize) -> Result<[u32; 5], Refusal> {
        if self.host_proposal {
            return self.host_spares(needed);
        }
        let mut nodes = [0; 5];
        for slot in nodes.iter_mut().take(needed) {
            match self.pool_node() {
                Ok(node) => *slot = node,
                Err(reason) => {
                    self.release_spares(nodes);
                    return Err(reason);
                }
            }
        }
        Ok(nodes)
    }
    fn release_spares(&mut self, nodes: [u32; 5]) {
        for node in nodes {
            self.free_node(node);
        }
    }
    /// Return a node: refill this root's host reserve first, then the
    /// shared pool.
    fn free_node(&mut self, id: u32) {
        if id == 0 {
            return;
        }
        if self.host_venue && self.state().host_reserved < HOST_RESERVE {
            let head = self.state().host_reserve_head;
            let link = &self.table.node(id, self.banks).next_free;
            let marker = link.load(Ordering::Acquire);
            assert!(
                marker & NODE_CUSTODY_BITS != 0
                    && link
                        .compare_exchange(marker, 0, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok(),
                "reservation node returned twice to host reserve: {id}"
            );
            link.store(u64::from(head), Ordering::Relaxed);
            self.state_mut().host_reserve_head = id;
            self.state_mut().host_reserved += 1;
        } else {
            self.table.release(id, self.banks);
        }
    }
    /// One node for a host-venue commit: the shared pool, else this root's
    /// reserve. Pool exhaustion or contention never fails a host commit the
    /// reserve covers.
    fn host_node(&mut self) -> Result<u32, Refusal> {
        if let Ok(id) = self.pool_node() {
            return Ok(id);
        }
        let head = self.state().host_reserve_head;
        if head == 0 {
            return Err(Refusal::MetadataRequired);
        }
        let next = self
            .table
            .node(head, self.banks)
            .next_free
            .load(Ordering::Relaxed);
        self.state_mut().host_reserve_head = next as u32;
        self.state_mut().host_reserved -= 1;
        self.table
            .node(head, self.banks)
            .next_free
            .store(NODE_OWNED, Ordering::Release);
        Ok(head)
    }
    /// [`Self::allocate_spares`] for a host-venue commit ([`Self::host_node`]).
    fn host_spares(&mut self, needed: usize) -> Result<[u32; 5], Refusal> {
        let mut nodes = [0; 5];
        for slot in nodes.iter_mut().take(needed) {
            match self.host_node() {
                Ok(node) => *slot = node,
                Err(reason) => {
                    self.release_spares(nodes);
                    return Err(reason);
                }
            }
        }
        Ok(nodes)
    }
    /// Before a host syscall does any backend work: fill this root's host
    /// reserve from the shared pool as far as it goes, then require
    /// `needed` reserved nodes (the most the syscall's host commits may net
    /// consume; see [`HOST_RESERVE`]). `MetadataRequired` is the syscall's
    /// ENOMEM (a map-count exhaustion), answered before anything changed. A
    /// lost free-list race means another allocation completed, so the
    /// attempt is repeated; exhaustion ends it.
    pub fn secure_host_nodes(&mut self, needed: u32) -> Result<(), Refusal> {
        self.host_venue = true;
        while self.state().host_reserved < HOST_RESERVE {
            let Ok(id) = self.pool_node() else {
                break;
            };
            self.free_node(id);
        }
        if self.state().host_reserved < needed.min(HOST_RESERVE) {
            return Err(Refusal::MetadataRequired);
        }
        Ok(())
    }
    /// A host-forwarded proposal consumes the same nodes secured by host
    /// admission. Guest proposals must never consume that reserved capacity.
    pub fn begin_host_proposal(&mut self) -> Result<(), Refusal> {
        if !self.host_holder || self.pending().is_some() || self.state().fork_pending {
            return Err(Refusal::Invalid);
        }
        self.host_venue = true;
        self.host_proposal = true;
        Ok(())
    }
    /// Nodes a host retire of `range` needs: one per node straddling an end.
    pub fn retire_nodes_needed(&mut self, range: ReservationRange) -> u32 {
        self.splits_needed(range) as u32
    }
    /// Nodes currently in this root's host reserve.
    pub fn host_reserve(&self) -> u32 {
        self.state().host_reserved
    }
    fn drain_host_reserve(&mut self) {
        while self.state().host_reserve_head != 0 {
            let head = self.state().host_reserve_head;
            let next = self
                .table
                .node(head, self.banks)
                .next_free
                .load(Ordering::Relaxed);
            self.state_mut().host_reserve_head = next as u32;
            self.state_mut().host_reserved -= 1;
            self.table.release_reserved(head, self.banks);
        }
    }
    /// Where [`Self::mmap`] places `len` bytes, without proposing anything.
    /// The host venue places the mappings it serves itself (file, shared,
    /// attributed) here and commits them as opaque nodes, so both venues
    /// share one placement answer. `Collision` is `MAP_FIXED_NOREPLACE`'s
    /// EEXIST; `ForeignMapping` is a hint outside the layout (the host serves
    /// it); `Limit` is no fitting arena gap.
    pub fn place(&mut self, placement: Placement, len: u64) -> Result<ReservationRange, Refusal> {
        Policy::place(self, placement, GuestLen::new(len))
    }
    /// True when any unsettled prepared copy (or injected conflict) overlaps
    /// `range` (#2975 r31 P0 #2).
    pub fn has_prepared_conflict(&mut self, range: ReservationRange) -> bool {
        #[cfg(feature = "test-support")]
        if injected_prepared_conflict() {
            return true;
        }
        self.prepared_overlaps(range)
    }
    /// True when any unacknowledged host-owned return falls within `range`
    /// (#2975 r31 P0 #2).
    pub fn has_owed_return_within(&self, range: ReservationRange) -> bool {
        self.return_owed_within(range)
    }
    /// Visit the committed mappings overlapping `range` in address order:
    /// one bounded descent per mapping, independent of the population
    /// outside `range`.
    pub fn observe_range(
        &mut self,
        range: ReservationRange,
        visit: &mut dyn FnMut(Mapping),
    ) -> Result<(), Refusal> {
        if !self.is_admitted() {
            return Err(Refusal::Stale);
        }
        let mut runs = Runs::<Policy>::new(self.generation(), visit);
        let mut cursor = range.start();
        while let Some(n) = self.next(cursor) {
            if n.start >= range.end() {
                break;
            }
            runs.push(n)?;
            cursor = n.end;
        }
        runs.finish()?;
        Ok(())
    }
    /// Common [`ReservationPolicy::protection_ceiling`] across the contiguous
    /// committed nodes covering `range`, or `None` if unadmitted or a hole
    /// intersects `range`.
    pub fn protection_ceiling(&mut self, range: ReservationRange) -> Option<ReservationProtection> {
        if !self.is_admitted() {
            return None;
        }
        let mut ceiling = ReservationProtection::READ_WRITE_EXECUTE.bits();
        let mut cursor = range.start();
        while cursor < range.end() {
            let n = self.next(cursor).filter(|n| n.start <= cursor)?;
            ceiling &= Policy::protection_ceiling(&n).bits();
            cursor = n.end;
        }
        ReservationProtection::from_bits(ceiling)
    }
    /// The Linux mapping around `[start, end)`: the adjacent run of nodes of
    /// one mapping starting with the node holding `start`, extended until it
    /// covers `end`. `None` when a hole or another mapping comes first.
    fn run_covering(&mut self, start: u64, end: u64) -> Option<NodeData> {
        let mut run = self.next(start).filter(|n| n.start <= start)?;
        while run.end < end {
            let n = self
                .next(run.end)
                .filter(|n| n.start == run.end && Policy::same_mapping(n, &run))?;
            run.end = n.end;
        }
        Some(run)
    }
    /// The incarnation a node created as `node` takes: a younger adjacent
    /// incarnation of the same mapping (then the two coalesce), else a fresh
    /// one. Joining an incarnation that ever had memory retired could make a
    /// fact about the retired pages look live, so that is never allowed.
    fn incarnation_for(&mut self, node: &NodeData) -> u64 {
        let floor = self.state().retired_below;
        let joinable = |n: &NodeData| Policy::same_mapping(n, node) && n.incarnation > floor;
        if let Some(left) = node
            .start
            .checked_sub(1)
            .and_then(|va| self.next(va))
            .filter(|l| l.end == node.start && joinable(l))
        {
            return left.incarnation;
        }
        if let Some(right) = self
            .next(node.end)
            .filter(|r| r.start == node.end && joinable(r))
        {
            return right.incarnation;
        }
        let minted = self.state().minted + 1;
        self.state_mut().minted = minted;
        minted
    }
    pub fn mmap(
        &mut self,
        placement: Placement,
        len: u64,
        prot: ReservationProtection,
    ) -> Result<Decision, Refusal> {
        Policy::mmap(self, placement, GuestLen::new(len), prot)
    }
    /// A free-aperture token for a page-aligned private anonymous hint
    /// outside the allocation layout, below both `user_end` and this
    /// geometry's user VA end, in an aperture the personality leaves free
    /// for `venue`, or `None` (an in-layout or unaligned hint, or one the
    /// personality places in no free aperture for that venue).
    pub fn external_anonymous_hint(
        &self,
        placement: Placement,
        len: u64,
        user_end: u64,
        venue: AnonymousHintVenue,
    ) -> Option<ExternalAnonymousHint<Policy, Geometry>> {
        let Placement::Hint(hint) = placement else {
            return None;
        };
        if !hint.is_multiple_of(4096) {
            return None;
        }
        let len = len.checked_add(4095)? & !4095;
        let range = ReservationRange::new(hint, hint.checked_add(len)?)?;
        let layout = self.state().layout;
        (!self.in_layout(range)
            && Policy::external_anonymous_aperture(
                layout,
                range,
                user_end.min(Geometry::USER_VA_END),
                venue,
            ))
        .then_some(ExternalAnonymousHint {
            range,
            mm: self.mm(),
            generation: self.generation(),
            _owner: ::core::marker::PhantomData,
        })
    }
    /// Settle a private anonymous hint through this MM's allocation owner.
    /// A free external aperture (`external`) takes precedence over
    /// relocation, as Linux places a free hint at the address asked for.
    pub fn mmap_with_advisory_hint(
        &mut self,
        placement: Placement,
        len: u64,
        prot: ReservationProtection,
        venue: AnonymousHintVenue,
        external: Option<ExternalAnonymousHint<Policy, Geometry>>,
    ) -> Result<Decision, Refusal> {
        if let Some(external) = external {
            match self.prepare_external_anonymous(external, prot) {
                Err(Refusal::Collision | Refusal::ForeignMapping | Refusal::Hole) => {}
                result => return result,
            }
        }
        match self.mmap(placement, len, prot) {
            Err(Refusal::ForeignMapping) if matches!(placement, Placement::Hint(_)) => {
                match self.mmap(Placement::Anywhere, len, prot) {
                    // The host still has an alias-gap search outside this layout.
                    Err(Refusal::Limit) if matches!(venue, AnonymousHintVenue::Host) => {
                        Err(Refusal::ForeignMapping)
                    }
                    result => result,
                }
            }
            result => result,
        }
    }

    /// Map `len` bytes in private custody from a retained host byte source.
    pub fn mmap_private_file(
        &mut self,
        placement: Placement,
        len: u64,
        prot: ReservationProtection,
        backing: HostBackingIdentity,
        sharing: carrick_core_abi::FileMapSharing,
    ) -> Result<Decision, Refusal> {
        Policy::mmap_private_file(self, placement, GuestLen::new(len), prot, backing, sharing)
    }
    /// Prepare an anonymous range outside the allocation layout. The token
    /// proves the personality placed it in a free carrier aperture below the
    /// ISA's user VA end. This exact root still checks collisions, owed
    /// returns, limits and metadata before retaining the ordinary
    /// rollbackable proposal, from either venue.
    pub fn prepare_external_anonymous(
        &mut self,
        external: ExternalAnonymousHint<Policy, Geometry>,
        prot: ReservationProtection,
    ) -> Result<Decision, Refusal> {
        let range = external.range();
        // The token names exactly this MM at this policy generation; a
        // layout or limit edit since the mint, or another MM, voids it.
        if external.mm != self.mm()
            || external.generation != self.generation()
            || self.in_layout(range)
            || range.end() > Geometry::USER_VA_END
        {
            return Err(Refusal::Stale);
        }
        if self
            .next(range.start())
            .is_some_and(|node| node.start < range.end())
        {
            return Err(Refusal::Collision);
        }
        self.proposal_with_external_placement(
            ReservationProposal {
                range,
                protection: prot,
                operation: ReservationOperation::Prepare,
                result: UserVa::new(range.start()),
                policy_value: UserVa::new(self.brk_current()),
                require_coverage: false,
                source: None,
                flags: ReservationNodeFlags::ANONYMOUS_PRIVATE
                    .union(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT),
            },
            true,
        )
    }
    pub fn munmap(&mut self, range: ReservationRange) -> Result<Decision, Refusal> {
        self.proposal(ReservationProposal {
            range,
            protection: ReservationProtection::NONE,
            operation: ReservationOperation::Retire,
            result: UserVa::new(0),
            policy_value: UserVa::new(self.brk_current()),
            require_coverage: false,
            source: None,
            flags: ReservationNodeFlags::EMPTY,
        })
    }
    /// Change the protection of every node in `range`; each keeps its own
    /// [`ReservationNodeFlags::CARRIED`] attributes.
    pub fn mprotect(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
    ) -> Result<Decision, Refusal> {
        self.proposal(ReservationProposal {
            range,
            protection: prot,
            operation: ReservationOperation::Protect,
            result: UserVa::new(0),
            policy_value: UserVa::new(self.brk_current()),
            require_coverage: true,
            source: None,
            flags: ReservationNodeFlags::EMPTY,
        })
    }

    /// Reserve an address-space range without allocating physical backing frames.
    ///
    /// The virtual address span `range` is tracked in the reservation tree with
    /// `ReservationProtection::NONE` and zero physical backing frames.
    pub fn reserve_range(&mut self, range: ReservationRange) -> Result<Decision, Refusal> {
        self.proposal(ReservationProposal {
            range,
            protection: ReservationProtection::NONE,
            operation: ReservationOperation::Prepare,
            result: UserVa::new(range.start()),
            policy_value: UserVa::new(self.brk_current()),
            require_coverage: false,
            source: None,
            flags: ReservationNodeFlags::ANONYMOUS_PRIVATE,
        })
    }

    /// Commit a sub-range within an address-space reservation, granting access permissions.
    ///
    /// Reuses `mprotect` (`ReservationOperation::Protect`) over `range` with `prot`.
    pub fn commit_range(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
    ) -> Result<Decision, Refusal> {
        self.mprotect(range, prot)
    }

    /// Decommit a sub-range within an address-space reservation, revoking access
    /// while retaining the reservation node in the tree.
    ///
    /// The descriptor/backing owner retires backing through the same return
    /// transaction as munmap; completion preserves each node's attributes.
    pub fn decommit_range(&mut self, range: ReservationRange) -> Result<Decision, Refusal> {
        self.proposal(ReservationProposal {
            range,
            protection: ReservationProtection::NONE,
            operation: ReservationOperation::Decommit,
            result: UserVa::new(0),
            policy_value: UserVa::new(self.brk_current()),
            require_coverage: true,
            source: None,
            flags: ReservationNodeFlags::EMPTY,
        })
    }

    /// Discard the backing of a fully covered sub-range (`MADV_DONTNEED`)
    /// while keeping every node, its protection and its attributes.
    ///
    /// The descriptor/backing owner retires the range's backing through the
    /// same return transaction as munmap; completion edits no node, so the
    /// next touch faults in fresh backing (zero, or a private file's bytes).
    pub fn discard_range(&mut self, range: ReservationRange) -> Result<Decision, Refusal> {
        self.proposal(ReservationProposal {
            range,
            protection: ReservationProtection::NONE,
            operation: ReservationOperation::Discard,
            result: UserVa::new(0),
            policy_value: UserVa::new(self.brk_current()),
            require_coverage: true,
            source: None,
            flags: ReservationNodeFlags::EMPTY,
        })
    }

    /// Propose an attribute-only edit over a fully covered editable range.
    pub fn change_attributes(
        &mut self,
        range: ReservationRange,
        flags: ReservationNodeFlags,
        set: bool,
    ) -> Result<Decision, Refusal> {
        if !ReservationNodeFlags::ATTRIBUTES.contains(flags) {
            return Err(Refusal::Invalid);
        }
        self.proposal(ReservationProposal {
            range,
            protection: ReservationProtection::NONE,
            operation: if set {
                ReservationOperation::SetAttributes
            } else {
                ReservationOperation::ClearAttributes
            },
            result: UserVa::new(0),
            policy_value: UserVa::new(self.brk_current()),
            require_coverage: true,
            source: None,
            flags,
        })
    }

    /// Check whether `range` is fully covered by contiguous reservation nodes.
    pub fn is_reserved(&mut self, range: ReservationRange) -> bool {
        let mut cursor = range.start();
        while let Some(n) = self.next(cursor) {
            if n.start > cursor {
                return false;
            }
            cursor = n.end;
            if cursor >= range.end() {
                return true;
            }
        }
        false
    }

    /// Check whether `range` is fully committed with at least read access.
    pub fn is_committed(&mut self, range: ReservationRange) -> bool {
        let mut cursor = range.start();
        while let Some(n) = self.next(cursor) {
            if n.start > cursor {
                return false;
            }
            if !Policy::protection(&n).permits(ReservationProtection::READ) {
                return false;
            }
            cursor = n.end;
            if cursor >= range.end() {
                return true;
            }
        }
        false
    }
    /// `mremap(2)` of an anonymous range as one proposal. `source` must lie in
    /// one root-editable node (`Hole` otherwise: the decoder's EFAULT); a
    /// host-owned source is `ForeignMapping`. Shrink retires the tail;
    /// in-place growth prepares the extension when nothing (of any owner, or
    /// the layout's end) is in the way, else `Limit` without
    /// `MREMAP_MAYMOVE`; a relocation is one `Move` whose completion retires
    /// the source and prepares the destination atomically; `KeepSource`
    /// prepares a same-size destination and keeps the source. Every created
    /// node carries the source's protection and attributes. Growing a
    /// `LOCKED` source is subject to `RLIMIT_MEMLOCK`, which this root does
    /// not hold: the host venue admits it before proposing (the EL1 decoder
    /// forwards `mremap`).
    pub fn mremap(
        &mut self,
        source: ReservationRange,
        new_len: u64,
        target: MoveTarget,
    ) -> Result<Decision, Refusal> {
        Policy::mremap(self, source, GuestLen::new(new_len), target)
    }

    /// The policy's `brk` decision. A [`Decision::Policy`] is not
    /// committed: the caller serving the call commits it with
    /// [`Self::commit_policy`] under this guard.
    pub fn brk(&mut self, requested: u64) -> Result<Decision, Refusal> {
        Policy::brk(self, UserVa::new(requested))
    }
    /// Commit a policy-value change this root decided, and answer its
    /// result. `Stale` if the root's generation moved since the decision
    /// (another change committed in between, or this one already did), so a
    /// decision commits at most once.
    pub fn commit_policy(&mut self, change: PolicyChange) -> Result<u64, Refusal> {
        if change.generation() != self.state().generation {
            return Err(Refusal::Stale);
        }
        let generation = self
            .state()
            .generation
            .checked_next()
            .ok_or(Refusal::Stale)?;
        Policy::apply_value(&mut self.state_mut().layout.policy, change.value().raw());
        self.state_mut().generation = generation;
        Ok(change.result())
    }
    /// Split the node straddling `address`, both halves keeping its attributes.
    fn split_at(&mut self, address: u64, spares: &mut Spares) -> Result<(), Refusal> {
        let Some(n) = self.next(address).filter(|n| n.start < address) else {
            return Ok(());
        };
        let id = spares.take()?;
        let (tree, freed) = self.erase(self.state().tree, n.start);
        self.state_mut().tree = tree;
        let mut low = n;
        low.end = address;
        low.left = 0;
        low.right = 0;
        let mut high = low;
        high.start = address;
        high.end = n.end;
        high.host_backing = n
            .host_backing
            .and_then(|backing| backing.advance(address - n.start));
        self.write(freed, low);
        let tree = self.insert(self.state().tree, freed);
        self.state_mut().tree = tree;
        self.write(id, high);
        let tree = self.insert(self.state().tree, id);
        self.state_mut().tree = tree;
        Ok(())
    }
    /// Remove every node inside `range`, keeping straddlers' outside pieces.
    fn remove_range(
        &mut self,
        range: ReservationRange,
        spares: &mut Spares,
    ) -> Result<(), Refusal> {
        self.split_at(range.start(), spares)?;
        self.split_at(range.end(), spares)?;
        while let Some(n) = self.next(range.start()) {
            if n.start >= range.end() {
                break;
            }
            if Policy::flags(&n).contains(ReservationNodeFlags::ANONYMOUS) {
                // Anonymous memory is gone: no incarnation minted so far may
                // be joined again.
                self.state_mut().retired_below = self.state().minted;
            }
            let (tree, freed) = self.erase(self.state().tree, n.start);
            self.state_mut().tree = tree;
            if let Some(source) = n.host_backing {
                self.source_sub(source, n.end - n.start)?;
            }
            self.free_node(freed);
        }
        Ok(())
    }
    /// Rewrite the protection of every node inside the fully covered `range`,
    /// splitting straddlers at its bounds and keeping each node's flags.
    fn reprotect_range(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
        spares: &mut Spares,
    ) -> Result<(), Refusal> {
        self.split_at(range.start(), spares)?;
        self.split_at(range.end(), spares)?;
        let mut cursor = range.start();
        while cursor < range.end() {
            let Some(n) = self.next(cursor).filter(|n| n.start < range.end()) else {
                break;
            };
            let (tree, freed) = self.erase(self.state().tree, n.start);
            self.state_mut().tree = tree;
            let mut edited = n;
            edited.prot = pack_prot(prot);
            edited.left = 0;
            edited.right = 0;
            self.write(freed, edited);
            self.insert_coalescing(freed);
            cursor = n.end;
        }
        Ok(())
    }
    pub fn complete(&mut self, completion: ReservationCompletion) -> Result<u64, Refusal> {
        self.complete_as(completion, false)
    }
    /// Complete a pending `Prepare` whose memory the host venue ended up
    /// serving itself (a host alias install): the range is replaced exactly
    /// as the proposal said, but by one opaque, host-owned node the guest
    /// venue never edits. Uses only the proposal's own spares.
    pub fn complete_host_owned(
        &mut self,
        completion: ReservationCompletion,
    ) -> Result<u64, Refusal> {
        if self
            .pending()
            .is_none_or(|request| request.operation != ReservationOperation::Prepare)
        {
            return Err(Refusal::Invalid);
        }
        self.complete_as(completion, true)
    }
    fn complete_as(
        &mut self,
        completion: ReservationCompletion,
        host_owned: bool,
    ) -> Result<u64, Refusal> {
        let pending = self.state().pending.ok_or(Refusal::Stale)?;
        if !completion.authenticates(pending.request)
            || pending.request.mm != self.mm
            || pending.request.generation != self.generation()
        {
            return Err(Refusal::Stale);
        }
        let range = pending.request.range;
        let mut created_flags =
            ReservationNodeFlags::from_bits(pending.flags).ok_or(Refusal::Stale)?;
        if host_owned {
            created_flags = created_flags.difference(
                ReservationNodeFlags::ANONYMOUS
                    .union(ReservationNodeFlags::IMAGE)
                    .union(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT),
            );
        }
        let discard = pending.request.operation == ReservationOperation::Discard;
        let creates = !matches!(
            pending.request.operation,
            ReservationOperation::Retire
                | ReservationOperation::Discard
                | ReservationOperation::SetAttributes
                | ReservationOperation::ClearAttributes
        );
        let created_backing = if created_flags.contains(ReservationNodeFlags::FILE)
            && matches!(
                pending.request.operation,
                ReservationOperation::Prepare | ReservationOperation::Move
            ) {
            self.read(pending.nodes[0])
                .host_backing
                .ok_or(Refusal::Stale)
                .map(Some)?
        } else {
            None
        };
        let mut spares = Spares(pending.nodes);
        // The pending proposal excluded every other edit, so these are the
        // splits counted at proposal time; prove it before mutating.
        let required = if discard {
            0
        } else {
            pending.request.source.map_or(0, |s| self.splits_needed(s))
                + self.splits_needed(range)
                + usize::from(creates)
        };
        if spares.available() < required {
            return Err(Refusal::Stale);
        }
        if let Some(source) = pending.request.source {
            self.remove_range(source, &mut spares)?;
        }
        match pending.request.operation {
            // Every node stays as it was; only its backing was retired.
            ReservationOperation::Discard => {}
            ReservationOperation::SetAttributes => self.reflag_range(
                range,
                created_flags,
                ReservationNodeFlags::EMPTY,
                &mut spares,
            )?,
            ReservationOperation::ClearAttributes => self.reflag_range(
                range,
                ReservationNodeFlags::EMPTY,
                created_flags,
                &mut spares,
            )?,
            // Each covered node keeps its own carried attributes.
            ReservationOperation::Protect | ReservationOperation::Decommit => {
                self.reprotect_range(range, pending.request.protection, &mut spares)?;
            }
            _ => self.remove_range(range, &mut spares)?,
        }
        if creates
            && !matches!(
                pending.request.operation,
                ReservationOperation::Protect | ReservationOperation::Decommit
            )
        {
            let id = spares.take()?;
            let mut node = NodeData {
                start: range.start(),
                end: range.end(),
                prot: pack_prot(pending.request.protection),
                flags: pack_flags(created_flags),
                host_backing: created_backing,
                ..NodeData::default()
            };
            node.incarnation = self.incarnation_for(&node);
            self.write(id, node);
            if let Some(source) = created_backing {
                self.source_add(source, range.len())?;
            }
            self.insert_coalescing(id);
        }
        self.release_spares(spares.0);
        Policy::apply_value(&mut self.state_mut().layout.policy, pending.policy_value);
        self.state_mut().generation = self
            .state()
            .generation
            .checked_next()
            .ok_or(Refusal::Stale)?;
        self.state_mut().pending = None;
        Ok(pending.result)
    }
    fn index(&self) -> usize {
        // SAFETY-free arithmetic: `root` borrows an element of `roots`.
        (self.root as *const Root as usize - self.table.roots.as_ptr() as usize)
            / core::mem::size_of::<Root>()
    }
    fn mark_admitted(&self) {
        self.table.set_admitted(self.index(), true);
    }
    fn deferred(&self) -> impl Iterator<Item = DeferredReturn> + '_ {
        let mm = self.mm.raw();
        self.table
            .deferred
            .iter()
            .enumerate()
            .filter(move |(_, slot)| slot.mm.load(Ordering::Acquire) == mm)
            .filter_map(|(index, slot)| {
                Some(DeferredReturn {
                    range: ReservationRange::new(
                        slot.start.load(Ordering::Relaxed),
                        slot.end.load(Ordering::Relaxed),
                    )?,
                    sequence: ReservationSequence::new(slot.sequence.load(Ordering::Relaxed))?,
                    slot: OwedSlot::new(index)?,
                    epoch: OwedSlotEpoch::new(slot.epoch.load(Ordering::Relaxed)),
                })
            })
    }
    /// Whether `page` lies in one of this root's owed returns (#3312): its
    /// retired leaves still name frames the carrier has not taken back, so
    /// a supply there must wait for the settlement, never publish over them.
    pub fn owed_return_at(&self, page: u64) -> bool {
        self.deferred().any(|owed| owed.range.contains(page))
    }
    /// Whether this root owes any return: a `Busy` proposal with no pending
    /// edit or fork is then an owed overlap, which only settlement clears.
    pub fn owes_returns(&self) -> bool {
        self.deferred().next().is_some()
    }
    /// Whether a settlement doorbell for this root is in flight: a claim
    /// held under this root's index.
    pub fn return_settlement_claimed(&self) -> bool {
        self.table.return_settlement_claimed_at(self.index())
    }
    /// Claim the single flight of this root's owed-return settlement doorbell
    /// for the ring thread on vCPU `slot` (#1369 slice 3), under this guard,
    /// so two claimants of one MM serialize. `None`: a claim is in flight
    /// (enrol on `Reservations` and probe once), or `slot` is out of range.
    pub fn claim_return_settlement(&mut self, slot: u32) -> Option<SettlementClaim> {
        if self.return_settlement_claimed() {
            return None;
        }
        let word = self.table.settlement_claims.get(slot as usize)?;
        let current = word.load(Ordering::Acquire);
        let claim = SettlementClaim::claim(slot, current, self.index())?;
        word.compare_exchange(current, claim.word(), Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(claim)
    }
    fn return_owed_within(&self, range: ReservationRange) -> bool {
        self.deferred()
            .any(|owed| owed.range.start() < range.end() && range.start() < owed.range.end())
    }
    /// The slot `range` would join (abutting or overlapping an owed extent),
    /// else a free slot when this root is under its share. `None`: full.
    fn deferred_slot_for(&self, range: ReservationRange) -> Option<(usize, bool)> {
        let mm = self.mm.raw();
        let mut owned = 0;
        for (index, slot) in self.table.deferred.iter().enumerate() {
            if slot.mm.load(Ordering::Acquire) != mm {
                continue;
            }
            owned += 1;
            let (start, end) = (
                slot.start.load(Ordering::Relaxed),
                slot.end.load(Ordering::Relaxed),
            );
            if start <= range.end() && range.start() <= end {
                return Some((index, true));
            }
        }
        if owned >= DEFERRED_RETURNS {
            return None;
        }
        self.table
            .deferred
            .iter()
            .position(|slot| slot.mm.load(Ordering::Acquire) == 0)
            .map(|index| (index, false))
    }
    /// Reserve the journal slot for one resident retirement of `range`
    /// BEFORE its descriptor step, so the commit after that step cannot
    /// fail for lack of room. `Busy` when this root's share or the table is
    /// full: the retirement is then forwarded and the host drains first.
    pub fn reserve_return(&mut self, range: ReservationRange) -> Result<ReturnSlot, Refusal> {
        let mm = self.mm.raw();
        loop {
            let (index, merge) = self.deferred_slot_for(range).ok_or(Refusal::Busy)?;
            // A free slot may be claimed by another root first; rescan (each
            // lost race is another root's progress, and the table is
            // bounded). The claimed slot's empty range is not yet an extent.
            if merge
                || self.table.deferred[index]
                    .mm
                    .compare_exchange(0, mm, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                if !merge {
                    // A fresh slot joins the drain order behind every
                    // older holder's slots.
                    let admitted = self.table.owed_return_clock.fetch_add(1, Ordering::Relaxed) + 1;
                    self.table.deferred[index]
                        .admitted
                        .store(admitted, Ordering::Relaxed);
                }
                return Ok(ReturnSlot { index, merge });
            }
        }
    }
    /// Give back a reservation whose retirement was not committed.
    pub fn release_return(&mut self, slot: ReturnSlot) {
        let entry = &self.table.deferred[slot.index];
        if !slot.merge && entry.mm.load(Ordering::Acquire) == self.mm.raw() {
            entry.abandon();
        }
    }
    /// Host venue, at its next boundary for this MM: every extent whose
    /// stage-1 terminals EL1 retired and whose stage-2/inventory return is
    /// owed. The extents are disjoint.
    pub fn observe_deferred_returns(&self, visit: &mut dyn FnMut(DeferredReturn)) {
        for owed in self.deferred() {
            visit(owed);
        }
    }
    /// Settlement: the chunk `[expected_start, new_start)` of one owed
    /// extent was retired (stage-1 retired leaves, stage-2 and the frame
    /// inventory) and its batch applied, as the [`SettledChunk`] minted by
    /// the settlement proves. Only then do those frames and VAs become
    /// reusable. A compare-and-swap of the slot's `start`, the settlement
    /// cursor: effective only while the slot is this root's, still holds the
    /// chunk's epoch and starts at its `expected_start`, and its `new_start`
    /// lies in `(expected_start, end]`. `new_start == end` frees the slot
    /// and advances its epoch. Anything else is `Stale` with no effect.
    ///
    /// A bare (slot, epoch, start) is no authority:
    ///
    /// ```compile_fail,E0061
    /// fn forge(
    ///     journal: &mut dyn carrick_core_abi::ReturnJournal,
    ///     owed: &carrick_core_abi::DeferredReturn,
    /// ) {
    ///     let _ = journal.acknowledge_chunk(
    ///         owed.slot,
    ///         owed.epoch,
    ///         owed.range.start(),
    ///         owed.range.end(),
    ///     );
    /// }
    /// ```
    ///
    /// and only the settlement mints the authority:
    ///
    /// ```compile_fail,E0451
    /// let _ = carrick_core_abi::SettledChunk {
    ///     slot: carrick_core_abi::OwedSlot::new(0).unwrap(),
    ///     epoch: carrick_core_abi::OwedSlotEpoch::new(0),
    ///     expected_start: 0x1000,
    ///     new_start: 0x2000,
    /// };
    /// ```
    pub fn acknowledge_chunk(
        &mut self,
        chunk: SettledChunk,
    ) -> Result<ChunkAcknowledgement, Refusal> {
        if !self.state().admitted {
            return Err(Refusal::Stale);
        }
        let Some(entry) = self.table.deferred.get(chunk.slot().index()) else {
            return Ok(ChunkAcknowledgement::Stale);
        };
        let (expected_start, new_start) = (chunk.expected_start(), chunk.new_start());
        let end = entry.end.load(Ordering::Relaxed);
        if entry.mm.load(Ordering::Acquire) != self.mm.raw()
            || entry.epoch.load(Ordering::Relaxed) != chunk.epoch().raw()
            || entry.start.load(Ordering::Relaxed) != expected_start
            || new_start <= expected_start
            || new_start > end
            || !new_start.is_multiple_of(4096)
        {
            return Ok(ChunkAcknowledgement::Stale);
        }
        if new_start == end {
            entry.free(ReturnSettlement::chunk(chunk));
            return Ok(ChunkAcknowledgement::Freed);
        }
        entry.start.store(new_start, Ordering::Relaxed);
        Ok(ChunkAcknowledgement::Advanced)
    }
    /// Complete a pending `Retire`, `Decommit`, `Discard` (or a `Prepare` replacing resident memory)
    /// whose stage-1 terminals the guest venue retired, and journal the
    /// range as an owed return in `slot` ([`Self::reserve_return`]).
    /// `completion.backing()` returned nothing yet: the frames stay in the
    /// inventory, unreusable, until the host acknowledges this request's
    /// sequence. A refusal releases `slot`.
    pub fn complete_deferring_return(
        &mut self,
        completion: ReservationCompletion,
        slot: ReturnSlot,
    ) -> Result<u64, Refusal> {
        let request = match self.pending() {
            Some(request)
                if matches!(
                    request.operation,
                    ReservationOperation::Retire
                        | ReservationOperation::Prepare
                        | ReservationOperation::Decommit
                        | ReservationOperation::Discard
                ) && completion.backing().returned_bytes == 0 =>
            {
                request
            }
            Some(_) => {
                self.release_return(slot);
                return Err(Refusal::Invalid);
            }
            None => {
                self.release_return(slot);
                return Err(Refusal::Stale);
            }
        };
        let result = match self.complete(completion) {
            Ok(result) => result,
            Err(refusal) => {
                self.release_return(slot);
                return Err(refusal);
            }
        };
        let (range, sequence) = (request.range, request.sequence.raw());
        let entry = &self.table.deferred[slot.index];
        if slot.merge {
            // Abutting or overlapping: one extent, owed until the newer
            // sequence is acknowledged.
            entry.start.fetch_min(range.start(), Ordering::Relaxed);
            entry.end.fetch_max(range.end(), Ordering::Relaxed);
            entry.sequence.fetch_max(sequence, Ordering::Relaxed);
        } else {
            entry.start.store(range.start(), Ordering::Relaxed);
            entry.end.store(range.end(), Ordering::Relaxed);
            entry.sequence.store(sequence, Ordering::Relaxed);
        }
        Ok(result)
    }
    pub fn refuse(&mut self, request: ReservationRequest) -> Result<(), Refusal> {
        let pending = self.state().pending.ok_or(Refusal::Stale)?;
        if pending.request != request {
            return Err(Refusal::Stale);
        }
        self.release_spares(pending.nodes);
        self.state_mut().pending = None;
        Ok(())
    }
    /// Push the host's current `RLIMIT_AS`/`RLIMIT_DATA` (bytes; `u64::MAX`
    /// for infinity). Later proposals that grow past them refuse with
    /// `Limit` (ENOMEM; brk keeps the old break); shrinking stays possible.
    /// Existing mappings and fault grants are unaffected, so no new generation.
    pub fn set_limits(&mut self, address_limit: u64, data_limit: u64) {
        Policy::update_limits(
            &mut self.state_mut().layout.policy,
            address_limit,
            data_limit,
        );
    }
    /// Push the current charges of mappings this root does not model (the
    /// host-owned VMAs), so `set_limits` compares the whole mm against its
    /// limits. Like `set_limits`, no mapping changes and no new generation.
    pub fn set_external_charges(&mut self, address_bytes: u64, data_bytes: u64) {
        Policy::update_external_charges(
            &mut self.state_mut().layout.policy,
            address_bytes,
            data_bytes,
        );
    }
    /// Host admission of an existing mapping, before the guest lane is opened.
    /// The caller supplies the complete current snapshot and exact limits.
    /// This is not a second mutable VMA model: guest/host operations thereafter
    /// use proposals on this same root. Opaque entries are placement obstacles.
    pub fn import(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
        anonymous: bool,
    ) -> Result<(), Refusal> {
        self.import_with(
            range,
            prot,
            if anonymous {
                ReservationNodeFlags::ANONYMOUS_PRIVATE
            } else {
                ReservationNodeFlags::EMPTY
            },
        )
    }
    /// [`Self::import`] with exact insertion-time attributes.
    pub fn import_with(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
        flags: ReservationNodeFlags,
    ) -> Result<(), Refusal> {
        if self.state().admitted {
            return Err(Refusal::Stale);
        }
        self.insert_node(range, prot, flags)
    }
    /// Import a retained byte source before admission. Fork and node splits
    /// preserve this identity; it is never reconstructed from a host VMA.
    pub fn import_with_backing(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
        flags: ReservationNodeFlags,
        backing: carrick_core_abi::HostBackingIdentity,
    ) -> Result<(), Refusal> {
        if self.state().admitted {
            return Err(Refusal::Stale);
        }
        self.insert_backed_node(range, prot, flags, Some(backing))
    }
    fn insert_node(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
        flags: ReservationNodeFlags,
    ) -> Result<(), Refusal> {
        self.insert_backed_node(range, prot, flags, None)
    }
    fn insert_backed_node(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
        flags: ReservationNodeFlags,
        host_backing: Option<carrick_core_abi::HostBackingIdentity>,
    ) -> Result<(), Refusal> {
        if host_backing.is_some_and(|backing| backing.advance(range.len()).is_none()) {
            return Err(Refusal::Invalid);
        }
        // Image ownership is the import's alone.
        if flags.intersects(
            ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT.union(ReservationNodeFlags::IMAGE),
        ) && self.state().admitted
        {
            return Err(Refusal::Invalid);
        }
        if self.pending().is_some() || self.state().fork_pending {
            return Err(Refusal::Busy);
        }
        if self
            .next(range.start())
            .is_some_and(|n| n.start < range.end())
        {
            return Err(Refusal::Collision);
        }
        let id = self.host_node()?;
        if let Some(source) = host_backing
            && let Err(error) = self.source_reserve(source)
        {
            self.free_node(id);
            return Err(error);
        }
        let mut node = NodeData {
            start: range.start(),
            end: range.end(),
            prot: pack_prot(prot),
            flags: pack_flags(flags),
            host_backing,
            ..NodeData::default()
        };
        node.incarnation = self.incarnation_for(&node);
        self.write(id, node);
        if let Some(source) = host_backing {
            self.source_add(source, range.len())?;
        }
        self.insert_coalescing(id);
        Ok(())
    }
    fn host_edit_admitted(&mut self) -> Result<ReservationGeneration, Refusal> {
        self.host_venue = true;
        if !self.state().admitted {
            return Err(Refusal::Stale);
        }
        if self.pending().is_some() || self.state().fork_pending {
            return Err(Refusal::Busy);
        }
        self.state().generation.checked_next().ok_or(Refusal::Stale)
    }
    /// Host commit of a mapping it served itself (file, shared, stack, device,
    /// out-of-arena alias): an opaque placement obstacle that EL1 never edits.
    /// `ANONYMOUS` is stripped; `flags` carry `PRIVATE`/attributes for
    /// `RLIMIT_DATA` and fork. The range must be free: the host retires what
    /// its edit replaced first (`retire_opaque`).
    pub fn insert_opaque(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
        flags: ReservationNodeFlags,
    ) -> Result<(), Refusal> {
        self.insert_opaque_backed(range, prot, flags, None)
    }
    pub fn insert_opaque_backed(
        &mut self,
        range: ReservationRange,
        prot: ReservationProtection,
        flags: ReservationNodeFlags,
        backing: Option<HostBackingIdentity>,
    ) -> Result<(), Refusal> {
        if self.prepared_overlaps(range) {
            return Err(Refusal::PreparedConflict);
        }
        let generation = self.host_edit_admitted()?;
        self.insert_backed_node(
            range,
            prot,
            flags.difference(ReservationNodeFlags::ANONYMOUS),
            backing,
        )?;
        self.state_mut().generation = generation;
        Ok(())
    }
    /// Host commit of a retirement it served itself: removes every node in
    /// `range`, whatever its kind, keeping straddlers' outside pieces.
    pub fn retire_opaque(&mut self, range: ReservationRange) -> Result<(), Refusal> {
        if self.prepared_overlaps(range) {
            return Err(Refusal::PreparedConflict);
        }
        let generation = self.host_edit_admitted()?;
        let needed = self.splits_needed(range);
        let mut spares = Spares(self.host_spares(needed)?);
        self.remove_range(range, &mut spares)?;
        self.release_spares(spares.0);
        self.state_mut().generation = generation;
        Ok(())
    }
    /// Host commit of an attribute edit (`mlock`, `MADV_DONTFORK`,
    /// `MADV_WIPEONFORK`, `MADV_DONTDUMP` and their inverses) over a fully
    /// mapped range. Only [`ReservationNodeFlags::ATTRIBUTES`] may change.
    pub fn set_flags(
        &mut self,
        range: ReservationRange,
        set: ReservationNodeFlags,
        clear: ReservationNodeFlags,
    ) -> Result<(), Refusal> {
        let attributes = ReservationNodeFlags::ATTRIBUTES;
        if !attributes.contains(set) || !attributes.contains(clear) || set.intersects(clear) {
            return Err(Refusal::Invalid);
        }
        let generation = self.host_edit_admitted()?;
        let mut cursor = range.start();
        while let Some(n) = self.next(cursor).filter(|n| n.start < range.end()) {
            if !Policy::validates_attributes(&n, set) {
                return Err(Refusal::Invalid);
            }
            if n.start > cursor {
                return Err(Refusal::Hole);
            }
            cursor = n.end.min(range.end());
            if cursor == range.end() {
                break;
            }
        }
        if cursor != range.end() {
            return Err(Refusal::Hole);
        }
        let needed = self.splits_needed(range);
        let mut spares = Spares(self.host_spares(needed)?);
        self.reflag_range(range, set, clear, &mut spares)?;
        self.release_spares(spares.0);
        self.state_mut().generation = generation;
        Ok(())
    }

    fn reflag_range(
        &mut self,
        range: ReservationRange,
        set: ReservationNodeFlags,
        clear: ReservationNodeFlags,
        spares: &mut Spares,
    ) -> Result<(), Refusal> {
        self.split_at(range.start(), spares)?;
        self.split_at(range.end(), spares)?;
        let mut cursor = range.start();
        while cursor < range.end() {
            let Some(n) = self.next(cursor) else {
                break;
            };
            let flags = Policy::flags(&n).union(set).difference(clear);
            if flags != Policy::flags(&n) {
                let (tree, freed) = self.erase(self.state().tree, n.start);
                self.state_mut().tree = tree;
                let mut edited = n;
                edited.flags = pack_flags(flags);
                edited.left = 0;
                edited.right = 0;
                self.write(freed, edited);
                self.insert_coalescing(freed);
            }
            cursor = n.end.min(range.end());
        }
        Ok(())
    }
    /// Fork: populate the unadmitted, empty `child` root of the same table
    /// with this committed generation. `DONTFORK` nodes are skipped;
    /// `WIPEONFORK` nodes are copied with their flag so T2 installs no
    /// residency for them. Linear in parent nodes: one in-order read each,
    /// then a balanced build from the copied sequence. The child keeps its own
    /// generation; later edits of either MM never change the other.
    pub fn clone_into(
        &mut self,
        child: &mut Reservations<'_, Policy, Geometry, C>,
    ) -> Result<(), Refusal> {
        if !core::ptr::eq(self.table, child.table) || core::ptr::eq(self.root, child.root) {
            return Err(Refusal::Invalid);
        }
        if !self.state().admitted {
            return Err(Refusal::Stale);
        }
        // Pending policy/copy continuations exclude Fork. Owed physical
        // returns remain solely on the parent; they are not child mappings.
        if !self.fork_ready() {
            return Err(Refusal::Busy);
        }
        if child.state().admitted || child.state().tree != 0 || child.pending().is_some() {
            return Err(Refusal::Stale);
        }
        child
            .state()
            .generation
            .checked_next()
            .ok_or(Refusal::Stale)?;
        // Admission must not publish a child that cannot forward even one
        // host request. This reserve remains private across the copy.
        if let Err(reason) = child.secure_host_nodes(HOST_RESERVE) {
            child.drain_host_reserve();
            return Err(reason);
        }
        let mut list = CopyList::default();
        if let Err(reason) = self
            .copy_in_order(self.state().tree, &mut list, child)
            .and_then(|()| child.secure_host_nodes(HOST_RESERVE))
            .and_then(|()| child.admit_notifications())
        {
            let mut id = list.head;
            while id != 0 {
                let next = self.read(id).right;
                self.table.release(id, self.banks);
                id = next;
            }
            let source_tree = child.source_tree();
            child.release_tree(source_tree);
            child.set_source_tree(0);
            child.set_source_retired(0);
            child.clear_fork_origin();
            child.drain_host_reserve();
            return Err(reason);
        }
        let mut cursor = list.head;
        let tree = match self.build_balanced(list.len, &mut cursor) {
            Ok(tree) => tree,
            Err(reason) => {
                let mut id = list.head;
                while id != 0 {
                    let next = self.read(id).right;
                    self.table.release(id, self.banks);
                    id = next;
                }
                let source_tree = child.source_tree();
                child.release_tree(source_tree);
                child.set_source_tree(0);
                child.set_source_retired(0);
                child.clear_fork_origin();
                child.drain_host_reserve();
                return Err(reason);
            }
        };
        let layout = self.state().layout;
        let (minted, retired_below) = (self.state().minted, self.state().retired_below);
        let state = child.state_mut();
        state.tree = tree;
        state.layout = layout;
        state.minted = minted;
        state.retired_below = retired_below;
        state.admitted = true;
        state.generation = state.generation.checked_next().ok_or(Refusal::Stale)?;
        child.mark_admitted();
        Ok(())
    }
    /// Copy every inherited node of the tree at `id` onto `list` in address
    /// order, over an explicit stack of (copy, right subtree) per pending
    /// level: each parent node is read once, copied and its source counted
    /// at that read, and linked into `list` when the in-order walk reaches
    /// it. On refusal the copies still waiting on the stack are returned;
    /// the caller returns those already on `list`.
    fn copy_in_order(
        &mut self,
        id: u32,
        list: &mut CopyList,
        child: &mut Reservations<'_, Policy, Geometry, C>,
    ) -> Result<(), Refusal> {
        #[cfg(test)]
        let _probe = walk_probe::enter(walk_probe::Walk::Copy);
        let mut waiting = WalkStack::<(u32, u32), TREE_HEIGHT>::new();
        let copied = self.copy_walk(id, list, child, &mut waiting);
        if copied.is_err() {
            while let Some((copy, _)) = waiting.pop() {
                if copy != 0 {
                    self.table.release(copy, self.banks);
                }
            }
        }
        copied
    }
    fn copy_walk(
        &mut self,
        id: u32,
        list: &mut CopyList,
        child: &mut Reservations<'_, Policy, Geometry, C>,
        waiting: &mut WalkStack<(u32, u32), TREE_HEIGHT>,
    ) -> Result<(), Refusal> {
        let mut next = id;
        loop {
            while next != 0 {
                let n = self.read(next);
                if Policy::inherits(&n) {
                    let copy = self.pool_node()?;
                    let mut data = n;
                    data.left = 0;
                    data.right = 0;
                    self.write(copy, data);
                    if let Err(reason) = waiting.push((copy, n.right)) {
                        self.table.release(copy, self.banks);
                        return Err(reason);
                    }
                    if let Some(source) = n.host_backing {
                        let object = self.source_object(source);
                        child.source_reserve(source)?;
                        if let Some(object) = object {
                            child.record_source_object(source, object)?;
                        }
                        child.source_add(source, n.end - n.start)?;
                    }
                } else {
                    waiting.push((0, n.right))?;
                }
                next = n.left;
            }
            let Some((copy, right)) = waiting.pop() else {
                return Ok(());
            };
            if copy != 0 {
                if list.tail == 0 {
                    list.head = copy;
                } else {
                    let mut tail = self.read(list.tail);
                    tail.right = copy;
                    self.write(list.tail, tail);
                }
                list.tail = copy;
                list.len += 1;
            }
            next = right;
        }
    }
    /// Consume `len` nodes of a `right`-linked sorted list into a perfectly
    /// balanced subtree (a valid AVL tree), constant work per node. The
    /// left-first build runs over an explicit stack of pending levels.
    ///
    /// # Contract
    /// Refuses with `Refusal::Invalid` up front if `len` exceeds the capacity
    /// supported by `BUILD_DEPTH`. A refusal guarantees that `cursor` is
    /// unchanged and no nodes from the list have been consumed or relinked.
    fn build_balanced(&mut self, len: usize, cursor: &mut u32) -> Result<u32, Refusal> {
        #[cfg(test)]
        let _probe = walk_probe::enter(walk_probe::Walk::Build);
        if (usize::BITS.saturating_sub(len.leading_zeros())) as usize > BUILD_DEPTH {
            return Err(Refusal::Invalid);
        }
        let mut levels = WalkStack::<BuildLevel, BUILD_DEPTH>::new();
        let mut request = len;
        loop {
            // Descend: each subtree builds its left half first.
            while request != 0 {
                levels.push(BuildLevel {
                    len: request,
                    left: 0,
                    id: 0,
                })?;
                request /= 2;
            }
            let mut built = 0;
            loop {
                let Some(level) = levels.top() else {
                    return Ok(built);
                };
                if level.id == 0 {
                    // Left subtree done: take this level's node off the list
                    // and build its right half.
                    level.left = built;
                    level.id = *cursor;
                    *cursor = self.read(level.id).right;
                    request = level.len - level.len / 2 - 1;
                    break;
                }
                let Some(level) = levels.pop() else {
                    return Ok(built);
                };
                let mut n = self.read(level.id);
                n.left = level.left;
                n.right = built;
                built = self.fix_node(level.id, n);
            }
        }
    }
    fn insert_coalescing(&mut self, id: u32) {
        let mut n = self.read(id);
        if let Some(left) = n.start.checked_sub(1).and_then(|va| self.next(va))
            && left.end == n.start
            && Policy::same_mapping(&left, &n)
            && left.incarnation == n.incarnation
        {
            let (tree, freed) = self.erase(self.state().tree, left.start);
            self.state_mut().tree = tree;
            self.free_node(freed);
            n.start = left.start;
            n.host_backing = left.host_backing;
        }
        if let Some(right) = self.next(n.end)
            && right.start == n.end
            && Policy::same_mapping(&right, &n)
            && right.incarnation == n.incarnation
        {
            let (tree, freed) = self.erase(self.state().tree, right.start);
            self.state_mut().tree = tree;
            self.free_node(freed);
            n.end = right.end;
        }
        self.write(id, n);
        let tree = self.insert(self.state().tree, id);
        self.state_mut().tree = tree;
    }
    /// Import one complete prepared image into an empty, unadmitted root.
    /// This seals reservation policy only; the execution owner separately
    /// commits physical publication and grants permission to run the MM.
    /// A refused import returns all nodes and restores the initial layout.
    pub fn import_image(
        &mut self,
        layout: impl Into<Layout>,
        rows: impl IntoIterator<Item = ImportedMapping>,
        external_charges: impl FnOnce(&mut Self) -> Result<(u64, u64), Refusal>,
    ) -> Result<(), Refusal> {
        // Do not roll back a root owned by another admitted/import operation.
        if self.is_admitted() || self.state().tree != 0 {
            return Err(Refusal::Stale);
        }
        let original = self.layout();
        let result = (|| {
            self.configure_import(layout)?;
            for row in rows {
                match row.backing {
                    Some(backing) => {
                        self.import_with_backing(row.range, row.protection, row.flags, backing)?
                    }
                    None => self.import_with(row.range, row.protection, row.flags)?,
                }
            }
            let (address, data) = external_charges(self)?;
            self.set_external_charges(address, data);
            self.finish_import()
        })();
        if result.is_err() {
            self.abort_import()?;
            self.configure_import(original)?;
        }
        result
    }

    /// Seal the host's complete import before serving any decision. Imports
    /// cannot later overwrite an independently evolving guest authority.
    pub fn finish_import(&mut self) -> Result<(), Refusal> {
        if self.state().admitted {
            return Err(Refusal::Stale);
        }
        if let Err(reason) = self.secure_host_nodes(HOST_RESERVE) {
            self.drain_host_reserve();
            return Err(reason);
        }
        self.admit_notifications()?;
        self.state_mut().admitted = true;
        self.mark_admitted();
        Ok(())
    }
    pub fn is_admitted(&self) -> bool {
        self.state().admitted
    }
    pub fn layout(&self) -> Layout {
        self.state().layout
    }
    pub fn configure_import(&mut self, layout: impl Into<Layout>) -> Result<(), Refusal> {
        if self.state().admitted || self.state().tree != 0 {
            return Err(Refusal::Stale);
        }
        self.state_mut().layout = layout.into();
        Ok(())
    }
    pub fn abort_import(&mut self) -> Result<(), Refusal> {
        if self.state().admitted {
            return Err(Refusal::Stale);
        }
        self.release_tree(self.state().tree);
        let source_tree = self.source_tree();
        self.release_tree(source_tree);
        self.set_source_tree(0);
        self.set_source_retired(0);
        self.clear_fork_origin();
        self.state_mut().tree = 0;
        self.drain_host_reserve();
        Ok(())
    }
    /// Called after final-MM descriptor/backing settlement, never sibling exit.
    /// Owed returns must be reconciled first: the MM's frames are only
    /// settled once every EL1-retired extent has its inventory receipt.
    pub fn retire(self) -> Result<(), Refusal> {
        if self.deferred().next().is_some() {
            return Err(Refusal::Busy);
        }
        self.retire_final().map(|_| ())
    }
    /// Retire a never-opened fork child under the custody of its own held
    /// editor (#3708). Fork abort holds the child's editor from admission
    /// through this retirement, so no other lane can take that editor in
    /// between and turn an already-committed parent rollback into a bare
    /// `Busy`. The guard is released only after this root's retiring
    /// release made the child's source `CLOSING`, so a later admission is
    /// refused as stale rather than editing a retired child.
    pub fn retire_closed_child(
        mut self,
        editor: carrick_sched_core::spaces::ClosedChildEditor<'_, C>,
    ) -> Result<(), Refusal> {
        if editor.key() != self.mm.raw() {
            return Err(Refusal::Stale);
        }
        if let Some(venue) = self.release_venue
            && self.notification.is_some()
        {
            let identity = self.notification_identity()?;
            let entry = venue
                .release
                .zone
                .space_entry(identity.mm)
                .ok_or(Refusal::Stale)?;
            if entry.index() != editor.index() {
                return Err(Refusal::Stale);
            }
            self.retiring_editor = Some(editor.holder());
        }
        let retired = self.retire();
        drop(editor);
        retired
    }
    /// Final-MM settlement: retire the closed root even though it still owes
    /// returns. Unlike ordinary retirement (also used for fork rollback),
    /// owed returns do not make it `Busy`, because the entire MM is being
    /// destroyed: they stay owed under the retired key (no root places those
    /// VAs again), and only the MM's release receipt frees them
    /// ([`RetiredReturns::settle_whole_mm`]), once the carrier released the
    /// MM's frames. Returns how many extents stay owed for that receipt.
    /// Refusal preserves the journal, so a still-borrowed root can be retried
    /// safely.
    ///
    /// Only the venue's successful release mints the receipt:
    ///
    /// ```compile_fail,E0451
    /// let _ = carrick_core_abi::MmReleaseReceipt {
    ///     mm: carrick_core_abi::ReservationMm::new(1).unwrap(),
    /// };
    /// ```
    pub fn retire_final(mut self) -> Result<usize, Refusal> {
        self.reap_prepared();
        if self.has_prepared_copy() || self.pending().is_some() || self.state().fork_pending {
            return Err(Refusal::Busy);
        }
        self.reap_prepared();
        if let Some(venue) = self.release_venue
            && self.notification.is_some()
        {
            let identity = self.notification_identity()?;
            let entry = venue
                .release
                .zone
                .space_entry(identity.mm)
                .ok_or(Refusal::Stale)?;
            if venue.release.zone.spaces.gate(entry.index())
                & carrick_sched_core::spaces::GATE_CLOSED
                == 0
                || venue.release.zone.spaces.active_editor(entry.index()) != self.retiring_editor
            {
                // Under its own held editor (#3708) a closed child excludes
                // every other editor and gate opener: a refusal is a broken
                // invariant there, never contention.
                return Err(if self.retiring_editor.is_some() {
                    Refusal::Stale
                } else {
                    Refusal::Busy
                });
            }
            self.retiring_notifications = true;
            self.unlocked = ResourceUnlocked::Plain;
        }
        let owed = self.deferred().count();
        self.release_tree(self.state().tree);
        let source_tree = self.source_tree();
        self.release_tree(source_tree);
        self.set_source_tree(0);
        self.set_source_retired(0);
        self.clear_fork_origin();
        self.state_mut().tree = 0;
        self.drain_host_reserve();
        let prepared_queue = self.state().prepared_head;
        self.state_mut().prepared_head = 0;
        if prepared_queue != 0 {
            self.free_node(prepared_queue);
        }
        self.root
            .epoch
            .store(self.state().generation.raw(), Ordering::Relaxed);
        self.table.set_admitted(self.index(), false);
        self.root.key.store(0, Ordering::Release);
        Ok(owed)
    }
    /// Return every node of the tree at `id` to the pool without a stack:
    /// rotate each left child up over its parent until the head has no left
    /// subtree, then release the head and continue down its right link. One
    /// rotation per left edge, one release per node.
    fn release_tree(&mut self, id: u32) {
        #[cfg(test)]
        let _probe = walk_probe::enter(walk_probe::Walk::Release);
        let mut head = id;
        while head != 0 {
            let mut n = self.read(head);
            if n.left == 0 {
                self.table.release(head, self.banks);
                head = n.right;
                continue;
            }
            let top = n.left;
            let mut left = self.read(top);
            n.left = left.right;
            self.write(head, n);
            left.right = head;
            self.write(top, left);
            head = top;
        }
    }
}

impl<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> carrick_core_abi::ReservationPolicyAccess for Reservations<'_, Policy, Geometry, C>
{
    fn is_admitted(&self) -> bool {
        self.is_admitted()
    }
    fn has_pending_edit(&self) -> bool {
        self.pending().is_some()
    }
    fn fork_pending(&self) -> bool {
        self.fork_pending()
    }
    fn layout(&self) -> Layout {
        self.layout()
    }
    fn next_range(&mut self, address: UserVa) -> Option<ReservationRange> {
        self.next(address.raw())
            .and_then(|node| ReservationRange::new(node.start, node.end))
    }
    fn first_fit(&mut self, len: GuestLen) -> Option<UserVa> {
        self.first_fit(len.raw()).map(UserVa::new)
    }
    fn return_owed_within(&self, range: ReservationRange) -> bool {
        self.return_owed_within(range)
    }
    fn in_layout(&self, range: ReservationRange) -> bool {
        self.in_layout(range)
    }
    fn mapping(&mut self, address: UserVa) -> Option<Mapping> {
        self.mapping(address.raw())
    }
    fn run_covering(&mut self, range: ReservationRange) -> Option<NodeData> {
        self.run_covering(range.start(), range.end())
    }
    fn pending_result(&self) -> Option<UserVa> {
        self.state()
            .pending
            .map(|pending| UserVa::new(pending.result))
    }
    fn write_pending_backing(&mut self, backing: HostBackingIdentity) -> Result<(), Refusal> {
        let pending = self.state().pending.ok_or(Refusal::Stale)?;
        let id = pending.nodes[0];
        if id == 0 {
            return Err(Refusal::Stale);
        }
        // Completion counts the new node's bytes against its byte source, so
        // the source must be registered first: a no-op for a source a moved
        // mapping already holds, a new entry for a fresh private file map.
        self.source_reserve(backing)?;
        self.write(
            id,
            NodeData {
                host_backing: Some(backing),
                ..NodeData::default()
            },
        );
        Ok(())
    }
    fn byte_break_change(&self, requested: UserVa) -> PolicyChange {
        PolicyChange::decided(requested, requested.raw(), self.state().generation)
    }
    fn refuse(&mut self, request: ReservationRequest) -> Result<(), Refusal> {
        self.refuse(request)
    }
    fn propose(&mut self, proposal: ReservationProposal) -> Result<Decision, Refusal> {
        self.proposal(proposal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type SharedReservations = super::SharedReservations<
        carrick_personality_linux::mm::LinuxReservationPolicy,
        carrick_el1::memory::reservations::NativeReservationGeometry,
    >;
    type Reservations<'a> = super::Reservations<
        'a,
        carrick_personality_linux::mm::LinuxReservationPolicy,
        carrick_el1::memory::reservations::NativeReservationGeometry,
    >;
    use carrick_personality_linux::mm::NodeFlagsPolicy;
    use std::boxed::Box;
    use std::thread_local;
    use std::{vec, vec::Vec};
    fn table() -> Box<SharedReservations> {
        // All atomic integers/NodeData are zero-valid; State is MaybeUninit.
        let ptr =
            unsafe { std::alloc::alloc_zeroed(std::alloc::Layout::new::<SharedReservations>()) };
        assert!(!ptr.is_null());
        unsafe { Box::from_raw(ptr.cast()) }
    }
    fn layout() -> carrick_personality_linux::mm::LinuxReservationLayout {
        carrick_personality_linux::mm::LinuxReservationLayout {
            heap: ReservationRange::new(0x1000, 0x100000).unwrap(),
            arena: ReservationRange::new(0x100000, 0x1000000).unwrap(),
            brk: 0x1000,
            address_limit: u64::MAX,
            data_limit: u64::MAX,
            external_address_bytes: 0,
            external_data_bytes: 0,
        }
    }
    fn complete(guard: &mut Reservations<'_>, decision: Decision) -> u64 {
        let Decision::Work(request) = decision else {
            panic!("expected transaction")
        };
        let receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        guard.complete(receipt).unwrap()
    }
    /// `munmap` of resident memory whose stage-1 terminals the guest
    /// venue retired: the range is journalled as an owed return.
    fn retire_owed(guard: &mut Reservations<'_>, owed: ReservationRange) -> ReservationSequence {
        let Decision::Work(request) = guard.munmap(owed).unwrap() else {
            panic!("return proposal");
        };
        let slot = guard.reserve_return(request.range).unwrap();
        // SAFETY: this VM-free owner test models completed descriptor retirement.
        let receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        guard.complete_deferring_return(receipt, slot).unwrap();
        request.sequence
    }
    fn placed(decision: Result<Decision, Refusal>) -> ReservationRange {
        match decision {
            Ok(Decision::Work(request)) => request.range,
            other => panic!("expected a placement, got {other:?}"),
        }
    }
    fn disjoint(a: ReservationRange, b: ReservationRange) -> bool {
        a.end() <= b.start() || b.end() <= a.start()
    }

    /// #1478 (slice 1 of #1369): without `MAP_FIXED` the kernel chooses the
    /// address (mmap(2)), so placement routes around an owed return
    /// instead of choosing it and refusing `Busy`. The ring-owned child's
    /// `munmap` then `mmap(NULL)` (musl's stdout buffer after the
    /// first-touch fixture's unmap) had no venue for that refusal.
    #[test]
    fn anonymous_placement_skips_owed_return_of_the_exact_mm() {
        let table = table();
        let (child, peer) = (
            ReservationMm::new(1478).unwrap(),
            ReservationMm::new(1479).unwrap(),
        );
        for (slot, mm) in [(0, child), (1, peer)] {
            table.publish(slot, mm, layout()).unwrap();
            table.lock(slot, mm).unwrap().finish_import().unwrap();
        }
        let rw = ReservationProtection::READ_WRITE;
        const MIB: u64 = 0x100000;
        let mut root = table.lock(0, child).unwrap();
        let first = root.mmap(Placement::Anywhere, MIB, rw).unwrap();
        assert_eq!(complete(&mut root, first), 0x100000);
        let owed = range(0x100000, 0x100000 + MIB);
        retire_owed(&mut root, owed);
        assert!(root.mapping(0x100000).is_none());

        // mmap(NULL) of the same size lands outside the owed extent.
        let fresh = placed(root.mmap(Placement::Anywhere, MIB, rw));
        assert!(disjoint(fresh, owed), "{fresh:?} overlaps owed {owed:?}");
        assert_eq!(fresh.start(), owed.end());
        root.refuse(root.pending().unwrap()).unwrap();
        // A smaller request fits inside the owed hole yet still skips it.
        let small = placed(root.mmap(Placement::Anywhere, 4096, rw));
        assert!(disjoint(small, owed), "{small:?} overlaps owed {owed:?}");
        root.refuse(root.pending().unwrap()).unwrap();
        // A hint is a hint: an owed hint range relocates, never refuses.
        let hinted = placed(root.mmap(Placement::Hint(0x100000), MIB, rw));
        assert!(disjoint(hinted, owed), "{hinted:?} overlaps owed {owed:?}");
        root.refuse(root.pending().unwrap()).unwrap();
        // A free hint beyond the owed extent is still honoured exactly.
        let exact = placed(root.mmap(Placement::Hint(0x400000), MIB, rw));
        assert_eq!(exact, range(0x400000, 0x400000 + MIB));
        root.refuse(root.pending().unwrap()).unwrap();
        // `mremap(MREMAP_MAYMOVE)` placement shares `first_fit`.
        assert!(first_fit_avoids(&mut root, owed, MIB));
        drop(root);

        // The owed extent is this MM's alone: the peer still places there.
        let mut other = table.lock(1, peer).unwrap();
        let decision = other.mmap(Placement::Anywhere, MIB, rw).unwrap();
        assert_eq!(complete(&mut other, decision), 0x100000);
        drop(other);

        // Settled, the VA is reusable again and placement returns to it.
        let mut root = table.lock(0, child).unwrap();
        settle_all(&mut root);
        let decision = root.mmap(Placement::Anywhere, MIB, rw).unwrap();
        assert_eq!(complete(&mut root, decision), 0x100000);
    }
    fn owed_rows(root: &Reservations<'_>) -> Vec<DeferredReturn> {
        ReturnJournal::owed_returns(root)
            .unwrap()
            .iter()
            .copied()
            .collect()
    }
    fn settled(root: &Reservations<'_>) -> Vec<SettledChunk> {
        super::settled_for_test(root)
    }
    fn settle_all(root: &mut Reservations<'_>) -> Vec<ChunkAcknowledgement> {
        super::settle_all_for_test(root)
    }
    /// The venue's whole-MM release of `mm` (its address space excluded)
    /// succeeded or failed; a success spends its receipt on `table`.
    fn release(table: &SharedReservations, mm: ReservationMm, released: bool) -> Option<usize> {
        let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
        let excluded = spaces.unpublished(mm.raw()).unwrap();
        MmReleaseReceipt::released(&excluded, |named| {
            assert_eq!(named, mm);
            released
        })
        .map(|receipt| table.settle_whole_mm(receipt).unwrap())
    }

    /// #1480: a settlement names one slot lifetime. Once the slot is freed
    /// (its epoch advances) and a successor extent reuses it, a replayed
    /// settlement of the old extent acknowledges nothing: the successor
    /// stays owed, untouched.
    #[test]
    fn stale_owed_return_handle_never_acknowledges_its_successor() {
        let table = table();
        let mm = ReservationMm::new(1480).unwrap();
        table.publish(0, mm, layout()).unwrap();
        table.lock(0, mm).unwrap().finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        let mut root = table.lock(0, mm).unwrap();
        let first = root.mmap(Placement::Fixed(0x100000), 0x4000, rw).unwrap();
        complete(&mut root, first);
        retire_owed(&mut root, range(0x100000, 0x102000));
        let [old] = owed_rows(&root)[..] else {
            panic!("one owed extent");
        };
        // Two settlements observed the same extent.
        let [first] = <[SettledChunk; 1]>::try_from(settled(&root)).unwrap();
        let [replay] = <[SettledChunk; 1]>::try_from(settled(&root)).unwrap();
        assert_eq!(
            root.acknowledge_chunk(first),
            Ok(ChunkAcknowledgement::Freed)
        );
        // The successor lands in the same (now free) slot, one epoch on.
        retire_owed(&mut root, range(0x102000, 0x104000));
        let [successor] = owed_rows(&root)[..] else {
            panic!("one owed extent");
        };
        assert_eq!(successor.slot, old.slot);
        assert_ne!(successor.epoch, old.epoch);
        // The replayed settlement of the old extent: no effect.
        assert_eq!(
            root.acknowledge_chunk(replay),
            Ok(ChunkAcknowledgement::Stale)
        );
        assert_eq!(owed_rows(&root), vec![successor]);
        assert_eq!(
            root.mmap(Placement::Fixed(0x102000), 0x1000, rw),
            Err(Refusal::Busy),
            "the successor's VA stays unplaceable"
        );
    }

    /// #1480: the slot's `start` is the settlement cursor. A front merge
    /// after the walk moves `start` back over unsettled pages, so the walked
    /// chunk's acknowledgement is stale; the merged extent's own settlement
    /// frees the slot. (Partial chunks, `Advanced`, have no mint until the
    /// bounded chunks of #1369 slice 3.)
    #[test]
    fn owed_return_chunks_acknowledge_by_compare_and_swap_on_start() {
        let table = table();
        let mm = ReservationMm::new(1481).unwrap();
        table.publish(0, mm, layout()).unwrap();
        table.lock(0, mm).unwrap().finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        let mut root = table.lock(0, mm).unwrap();
        let mapped = root.mmap(Placement::Fixed(0x100000), 0x8000, rw).unwrap();
        complete(&mut root, mapped);
        retire_owed(&mut root, range(0x103000, 0x106000));
        let [walked] = owed_rows(&root)[..] else {
            panic!("one owed extent");
        };
        let [walked_chunk] = <[SettledChunk; 1]>::try_from(settled(&root)).unwrap();
        assert_eq!(
            (walked_chunk.expected_start(), walked_chunk.new_start()),
            (0x103000, 0x106000)
        );
        // A front merge after the walk: the walked chunk is stale.
        retire_owed(&mut root, range(0x101000, 0x103000));
        assert_eq!(
            root.acknowledge_chunk(walked_chunk),
            Ok(ChunkAcknowledgement::Stale)
        );
        let [merged] = owed_rows(&root)[..] else {
            panic!("one merged extent");
        };
        assert_eq!(merged.range, range(0x101000, 0x106000));
        assert_eq!(merged.slot, walked.slot);
        assert_eq!(
            merged.epoch, walked.epoch,
            "a merge keeps the slot's lifetime"
        );
        assert_eq!(settle_all(&mut root), vec![ChunkAcknowledgement::Freed]);
        assert!(owed_rows(&root).is_empty());
    }

    /// #1480: whole-MM teardown is a settlement too, through the retired
    /// MM's release receipt: it frees the retired root's slots with their
    /// epochs advanced, so a settlement observed before teardown cannot
    /// free the slot's next owner.
    #[test]
    fn whole_mm_teardown_advances_the_epoch_of_every_owed_slot() {
        let table = table();
        let (gone, next) = (
            ReservationMm::new(1482).unwrap(),
            ReservationMm::new(1483).unwrap(),
        );
        for (slot, mm) in [(0, gone), (1, next)] {
            table.publish(slot, mm, layout()).unwrap();
            table.lock(slot, mm).unwrap().finish_import().unwrap();
        }
        let rw = ReservationProtection::READ_WRITE;
        let mut root = table.lock(0, gone).unwrap();
        let mapped = root.mmap(Placement::Fixed(0x100000), 0x2000, rw).unwrap();
        complete(&mut root, mapped);
        retire_owed(&mut root, range(0x100000, 0x102000));
        let [old] = owed_rows(&root)[..] else {
            panic!("one owed extent");
        };
        let [observed] = <[SettledChunk; 1]>::try_from(settled(&root)).unwrap();
        assert_eq!(root.retire_final(), Ok(1));
        assert_eq!(release(&table, gone, true), Some(1));
        let mut successor = table.lock(1, next).unwrap();
        let mapped = successor
            .mmap(Placement::Fixed(0x100000), 0x2000, rw)
            .unwrap();
        complete(&mut successor, mapped);
        retire_owed(&mut successor, range(0x100000, 0x102000));
        let [reused] = owed_rows(&successor)[..] else {
            panic!("one owed extent");
        };
        assert_eq!(reused.slot, old.slot);
        assert_ne!(reused.epoch, old.epoch);
        assert_eq!(
            successor.acknowledge_chunk(observed),
            Ok(ChunkAcknowledgement::Stale)
        );
        assert_eq!(owed_rows(&successor), vec![reused]);
    }
    /// Two host exclusions may overlap even though guest editors cannot.
    /// Reduce the drain/retirement race to their shared settlement entry:
    /// real root journal, overlapping MM exclusions and settlement lock,
    /// a recording backing adapter. Carrier exit_group is not modeled.
    #[test]
    fn overlapping_drain_and_retirement_settle_each_owed_frame_once() {
        use carrick_hal::return_settlement::{
            CowSettled, ExclusionSettlement, ReturnJournalAccess, SettlementLock,
            settle_cow_then_returns, settle_ring_owned_returns,
        };
        use std::collections::BTreeMap;
        use std::sync::{Barrier, Mutex};

        struct Journal<'a>(&'a SharedReservations, ReservationMm);
        impl ReturnJournalAccess for Journal<'_> {
            type Error = Refusal;
            fn with_journal<R>(
                &self,
                step: impl FnOnce(&mut dyn ReturnJournal) -> Result<R, Refusal>,
            ) -> Result<R, Refusal> {
                step(&mut self.0.lock(0, self.1)?)
            }
        }
        #[derive(Default)]
        struct Counts {
            retired: BTreeMap<u64, usize>,
            applied: BTreeMap<u64, usize>,
        }
        struct Physical<'a>(&'a Mutex<Counts>);
        impl OwedReturnRetirement for Physical<'_> {
            type Prepared = Vec<u64>;
            type Error = ();
            fn prepare(&mut self, request: &ReturnSettlementRequest) -> Result<Vec<u64>, ()> {
                let mut frames = Vec::new();
                let mut counts = self.0.lock().unwrap();
                for owed in request.iter() {
                    for address in (owed.range.start()..owed.range.end()).step_by(4096) {
                        // The fixture's backing is deliberately non-identity.
                        let frame = 0x800000 + (address - 0x100000);
                        *counts.retired.entry(frame).or_default() += 1;
                        frames.push(frame);
                    }
                }
                Ok(frames)
            }
            fn apply(&mut self, frames: Vec<u64>) {
                let mut counts = self.0.lock().unwrap();
                for frame in frames {
                    *counts.applied.entry(frame).or_default() += 1;
                }
            }
        }
        struct Venue<'a> {
            journal: Journal<'a>,
            lock: &'a SettlementLock,
            both_excluded: &'a Barrier,
            physical: Physical<'a>,
        }
        impl ExclusionSettlement for Venue<'_> {
            type Error = ();
            type Returns = usize;
            fn settle_cow_completions(
                &mut self,
                _: &carrick_sched_core::ExcludedEditor<'_>,
            ) -> Result<(), ()> {
                // Neither contender can take the settlement lock before
                // both have obtained their actual MM exclusions.
                self.both_excluded.wait();
                Ok(())
            }
            fn reclaim_retired_holders(
                &mut self,
                _: &carrick_sched_core::ExcludedEditor<'_>,
            ) -> Result<(), ()> {
                Ok(()) // No retired fork holders in this schedule.
            }
            fn settle_owed_returns(
                &mut self,
                excluded: &carrick_sched_core::ExcludedEditor<'_>,
                cow: &CowSettled<'_>,
            ) -> Result<usize, ()> {
                let guard = self.lock.lock(excluded);
                let outcome = settle_ring_owned_returns(
                    excluded,
                    cow,
                    &guard,
                    false,
                    &self.journal,
                    &mut self.physical,
                )
                .unwrap();
                let SettlementOutcome::Settled(receipt) = outcome else {
                    panic!("live root without a loan must settle");
                };
                Ok(receipt.freed)
            }
        }

        let table = table();
        let mm = ReservationMm::new(1482).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let owed = range(0x100000, 0x103000);
        {
            let mut root = table.lock(0, mm).unwrap();
            root.finish_import().unwrap();
            let decision = root
                .mmap(
                    Placement::Fixed(owed.start()),
                    owed.len(),
                    ReservationProtection::READ_WRITE,
                )
                .unwrap();
            complete(&mut root, decision);
            retire_owed(&mut root, owed);
        }
        let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
        let index = spaces.publish_closed(mm.raw(), 0x7000, 0x7000).unwrap();
        let gate = spaces.gate(index);
        let lock = SettlementLock::new();
        let both_excluded = Barrier::new(2);
        let counts = Mutex::new(Counts::default());
        let run = || {
            let excluded = spaces.raise_and_wait_for_editor(index, || panic!("no guest editor"));
            let result = settle_cow_then_returns(
                &mut Venue {
                    journal: Journal(&table, mm),
                    lock: &lock,
                    both_excluded: &both_excluded,
                    physical: Physical(&counts),
                },
                &excluded,
            )
            .unwrap();
            spaces.lower(index);
            result
        };
        let freed = std::thread::scope(|scope| {
            let drain = scope.spawn(run);
            let retirement = scope.spawn(run);
            drain.join().unwrap() + retirement.join().unwrap()
        });
        assert_eq!(freed, 1, "the actual journal slot is acknowledged once");
        assert!(owed_rows(&table.lock(0, mm).unwrap()).is_empty());
        assert_eq!(
            spaces.gate(index),
            gate,
            "both exclusions lower exactly once"
        );
        let counts = counts.lock().unwrap();
        let expected = (owed.start()..owed.end())
            .step_by(4096)
            .map(|address| (0x800000 + (address - 0x100000), 1))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(counts.retired, expected);
        assert_eq!(counts.applied, expected);
    }

    /// #1482: the settlement doorbell is single flight per root. One claim
    /// at a time per root, taken under its guard; only the exact held word
    /// releases it, and every claim and release advances its epoch, so a
    /// stale epilogue never releases a newer claim; a second root's claim is
    /// independent.
    #[test]
    fn settlement_claim_is_single_flight_and_released_only_by_its_epoch() {
        let table = table();
        let (a, b) = (
            ReservationMm::new(1482).unwrap(),
            ReservationMm::new(1483).unwrap(),
        );
        for (slot, mm) in [(0, a), (1, b)] {
            table.publish(slot, mm, layout()).unwrap();
            table.lock(slot, mm).unwrap().finish_import().unwrap();
        }
        let first = table
            .lock(0, a)
            .unwrap()
            .claim_return_settlement(3)
            .unwrap();
        assert!(table.lock(0, a).unwrap().return_settlement_claimed());
        assert_eq!(
            table.lock(0, a).unwrap().claim_return_settlement(4),
            None,
            "one claim per root"
        );
        let other = table
            .lock(1, b)
            .unwrap()
            .claim_return_settlement(4)
            .unwrap();
        assert!(table.release_return_settlement(first));
        assert!(!table.lock(0, a).unwrap().return_settlement_claimed());
        assert!(
            !table.release_return_settlement(first),
            "a duplicate epilogue releases nothing"
        );
        let second = table
            .lock(0, a)
            .unwrap()
            .claim_return_settlement(3)
            .unwrap();
        assert_ne!(second, first);
        assert!(
            !table.release_return_settlement(first),
            "a stale epilogue never releases the newer claim"
        );
        assert!(table.lock(0, a).unwrap().return_settlement_claimed());
        assert!(table.release_return_settlement(second));
        assert!(table.release_return_settlement(other));
    }
    /// #1482: a full table's drain finds every other holder once, in table
    /// order, and never the caller; the table is full only when no slot is
    /// free.
    #[test]
    fn owed_return_holders_name_each_other_holder_once() {
        let table = table();
        let mms = [1490, 1491, 1492].map(|mm| ReservationMm::new(mm).unwrap());
        for (slot, mm) in mms.into_iter().enumerate() {
            table.publish(slot, mm, layout()).unwrap();
            table.lock(slot, mm).unwrap().finish_import().unwrap();
        }
        let rw = ReservationProtection::READ_WRITE;
        for (slot, mm) in mms.into_iter().enumerate().take(2) {
            let mut root = table.lock(slot, mm).unwrap();
            let mapped = root.mmap(Placement::Fixed(0x100000), 0x8000, rw).unwrap();
            complete(&mut root, mapped);
            // Two disjoint extents: two slots for this MM.
            retire_owed(&mut root, range(0x100000, 0x101000));
            retire_owed(&mut root, range(0x104000, 0x105000));
        }
        let mut holders = Vec::new();
        table.owed_return_holders(mms[2], &mut |mm| holders.push(mm));
        assert_eq!(holders, vec![mms[0], mms[1]]);
        holders.clear();
        table.owed_return_holders(mms[0], &mut |mm| holders.push(mm));
        assert_eq!(holders, vec![mms[1]]);
        assert!(!table.owed_return_table_full());
    }

    #[test]
    fn mm_has_owed_returns_tracks_only_live_mm_entries() {
        let table = table();
        let mms = [1590, 1591].map(|mm| ReservationMm::new(mm).unwrap());
        for (slot, mm) in mms.into_iter().enumerate() {
            table.publish(slot, mm, layout()).unwrap();
            table.lock(slot, mm).unwrap().finish_import().unwrap();
            assert!(!table.mm_has_owed_returns(mm));
        }
        let rw = ReservationProtection::READ_WRITE;
        let mut root = table.lock(0, mms[0]).unwrap();
        let mapped = root.mmap(Placement::Fixed(0x100000), 0x4000, rw).unwrap();
        complete(&mut root, mapped);
        retire_owed(&mut root, range(0x100000, 0x102000));
        assert!(table.mm_has_owed_returns(mms[0]));
        assert!(
            !table.mm_has_owed_returns(mms[1]),
            "another MM's owed return must not match mms[1]"
        );
        for chunk in settled(&root) {
            assert_eq!(
                root.acknowledge_chunk(chunk).unwrap(),
                ChunkAcknowledgement::Freed
            );
        }
        assert!(!table.mm_has_owed_returns(mms[0]));
    }
    /// #1482 P0-1: a full table's drain settles its oldest holder first. The
    /// oldest MM's slot 0 is freed and a younger MM's retirement reuses it,
    /// physically first: the holders still come oldest first (by the slots'
    /// admission on the table's owed-return clock), not in slot order.
    #[test]
    fn owed_return_holders_come_oldest_first_after_slot_reuse() {
        let table = table();
        let mms = [1493, 1494, 1495, 1496].map(|mm| ReservationMm::new(mm).unwrap());
        for (slot, mm) in mms.into_iter().enumerate() {
            table.publish(slot, mm, layout()).unwrap();
            table.lock(slot, mm).unwrap().finish_import().unwrap();
        }
        let rw = ReservationProtection::READ_WRITE;
        // Admission order 0, 1, 2: each takes the lowest free slot.
        for (slot, mm) in mms.into_iter().enumerate().take(3) {
            let mut root = table.lock(slot, mm).unwrap();
            let mapped = root.mmap(Placement::Fixed(0x100000), 0x8000, rw).unwrap();
            complete(&mut root, mapped);
            retire_owed(&mut root, range(0x100000, 0x101000));
        }
        // The oldest settles: slot 0 is free and the youngest reuses it.
        settle_all(&mut table.lock(0, mms[0]).unwrap());
        let mut youngest = table.lock(3, mms[3]).unwrap();
        let mapped = youngest
            .mmap(Placement::Fixed(0x100000), 0x8000, rw)
            .unwrap();
        complete(&mut youngest, mapped);
        retire_owed(&mut youngest, range(0x100000, 0x101000));
        drop(youngest);
        assert_eq!(
            table.deferred[0].mm.load(Ordering::Acquire),
            mms[3].raw(),
            "the youngest holder took physical slot 0"
        );
        let mut holders = Vec::new();
        table.owed_return_holders(mms[0], &mut |mm| holders.push(mm));
        assert_eq!(holders, vec![mms[1], mms[2], mms[3]], "oldest first");
        // A holder's age is its oldest slot: a newer second slot of the
        // oldest live holder does not make it younger.
        let mut second = table.lock(1, mms[1]).unwrap();
        retire_owed(&mut second, range(0x104000, 0x105000));
        drop(second);
        holders.clear();
        table.owed_return_holders(mms[0], &mut |mm| holders.push(mm));
        assert_eq!(holders, vec![mms[1], mms[2], mms[3]]);
    }
    /// #1480 P0-2: final retirement is no settlement. A retired MM's owed
    /// slots stay owed under its key until its release receipt, so another
    /// MM's retirement never lands in them meanwhile. A failed release mints
    /// no receipt and frees nothing; the venue's retry does.
    #[test]
    fn retire_final_leaves_the_retired_mm_returns_owed() {
        let table = table();
        let (gone, next) = (
            ReservationMm::new(1484).unwrap(),
            ReservationMm::new(1485).unwrap(),
        );
        for (slot, mm) in [(0, gone), (1, next)] {
            table.publish(slot, mm, layout()).unwrap();
            table.lock(slot, mm).unwrap().finish_import().unwrap();
        }
        let rw = ReservationProtection::READ_WRITE;
        let mut root = table.lock(0, gone).unwrap();
        let mapped = root.mmap(Placement::Fixed(0x100000), 0x2000, rw).unwrap();
        complete(&mut root, mapped);
        retire_owed(&mut root, range(0x100000, 0x102000));
        let [old] = owed_rows(&root)[..] else {
            panic!("one owed extent");
        };
        assert_eq!(root.retire_final(), Ok(1));
        let mut successor = table.lock(1, next).unwrap();
        let mapped = successor
            .mmap(Placement::Fixed(0x100000), 0x4000, rw)
            .unwrap();
        complete(&mut successor, mapped);
        retire_owed(&mut successor, range(0x100000, 0x102000));
        let [placed] = owed_rows(&successor)[..] else {
            panic!("one owed extent");
        };
        assert_ne!(
            placed.slot, old.slot,
            "the retired MM's slot stays owed until its release receipt"
        );
        drop(successor);
        // The release fails: no receipt, the retired MM's slot stays owed.
        assert_eq!(release(&table, gone, false), None);
        let mut successor = table.lock(1, next).unwrap();
        retire_owed(&mut successor, range(0x103000, 0x104000));
        assert!(
            owed_rows(&successor)
                .iter()
                .all(|owed| owed.slot != old.slot),
            "still owed after a failed release"
        );
        drop(successor);
        // The retry succeeds: its receipt frees exactly that slot.
        assert_eq!(release(&table, gone, true), Some(1));
        assert_eq!(release(&table, gone, true), Some(0), "nothing owed twice");
        let mut successor = table.lock(1, next).unwrap();
        settle_all(&mut successor);
        retire_owed(&mut successor, range(0x100000, 0x101000));
        let [reused] = owed_rows(&successor)[..] else {
            panic!("one owed extent");
        };
        assert_eq!(reused.slot, old.slot);
        assert_ne!(reused.epoch, old.epoch);
    }
    /// #1480 P0-2: a receipt for an MM whose root has not retired frees
    /// nothing while that root owes returns: they are still its own.
    #[test]
    fn a_release_receipt_never_frees_a_live_root_returns() {
        let table = table();
        let live = ReservationMm::new(1486).unwrap();
        table.publish(0, live, layout()).unwrap();
        table.lock(0, live).unwrap().finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        let mut root = table.lock(0, live).unwrap();
        let mapped = root.mmap(Placement::Fixed(0x100000), 0x2000, rw).unwrap();
        complete(&mut root, mapped);
        drop(root);
        // A rolled-back fork's root that owes nothing: nothing to settle.
        assert_eq!(release(&table, live, true), Some(0));
        let mut root = table.lock(0, live).unwrap();
        retire_owed(&mut root, range(0x100000, 0x102000));
        let owed = owed_rows(&root);
        drop(root);
        let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
        let excluded = spaces.unpublished(live.raw()).unwrap();
        let receipt = MmReleaseReceipt::released(&excluded, |_| true).unwrap();
        assert_eq!(table.settle_whole_mm(receipt), Err(Refusal::Busy));
        assert_eq!(owed_rows(&table.lock(0, live).unwrap()), owed);
    }
    /// #1480 P0-2: a reused slot's successor is never freed by the old MM's
    /// teardown. The old MM settled one extent (its slot went to another
    /// MM) and retired owing another: its receipt frees only its own.
    #[test]
    fn old_mm_release_never_frees_a_reused_slot_successor() {
        let table = table();
        let (gone, next) = (
            ReservationMm::new(1487).unwrap(),
            ReservationMm::new(1488).unwrap(),
        );
        for (slot, mm) in [(0, gone), (1, next)] {
            table.publish(slot, mm, layout()).unwrap();
            table.lock(slot, mm).unwrap().finish_import().unwrap();
        }
        let rw = ReservationProtection::READ_WRITE;
        let mut root = table.lock(0, gone).unwrap();
        let mapped = root.mmap(Placement::Fixed(0x100000), 0x8000, rw).unwrap();
        complete(&mut root, mapped);
        retire_owed(&mut root, range(0x100000, 0x102000));
        let [settled_slot] = owed_rows(&root)[..] else {
            panic!("one owed extent");
        };
        assert_eq!(settle_all(&mut root), vec![ChunkAcknowledgement::Freed]);
        drop(root);
        // The successor MM takes the freed slot.
        let mut successor = table.lock(1, next).unwrap();
        let mapped = successor
            .mmap(Placement::Fixed(0x100000), 0x2000, rw)
            .unwrap();
        complete(&mut successor, mapped);
        retire_owed(&mut successor, range(0x100000, 0x102000));
        let successor_owed = owed_rows(&successor);
        assert_eq!(successor_owed[0].slot, settled_slot.slot);
        drop(successor);
        // The old MM retires owing another extent, in another slot.
        let mut root = table.lock(0, gone).unwrap();
        retire_owed(&mut root, range(0x104000, 0x106000));
        let [own] = owed_rows(&root)[..] else {
            panic!("one owed extent");
        };
        assert_ne!(own.slot, settled_slot.slot);
        assert_eq!(root.retire_final(), Ok(1));
        assert_eq!(release(&table, gone, true), Some(1));
        assert_eq!(
            owed_rows(&table.lock(1, next).unwrap()),
            successor_owed,
            "the successor stays owed"
        );
    }
    fn first_fit_avoids(root: &mut Reservations<'_>, owed: ReservationRange, len: u64) -> bool {
        let start = root.first_fit(len).unwrap();
        disjoint(range(start, start + len), owed)
    }

    /// `MAP_FIXED` and `MAP_FIXED_NOREPLACE` name the address: over an owed
    /// return they keep `Busy` (the host venue settles first);
    /// settling for a ring-owned MM is #1369's later slices.
    #[test]
    fn fixed_placement_over_owed_return_keeps_busy() {
        let table = table();
        let mm = ReservationMm::new(1480).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut root = table.lock(0, mm).unwrap();
        root.finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        let decision = root.mmap(Placement::Fixed(0x200000), 0x4000, rw).unwrap();
        complete(&mut root, decision);
        let owed = range(0x200000, 0x204000);
        retire_owed(&mut root, owed);
        assert_eq!(
            root.mmap(Placement::Fixed(0x200000), 0x4000, rw),
            Err(Refusal::Busy)
        );
        assert_eq!(
            root.mmap(Placement::Fixed(0x203000), 0x2000, rw),
            Err(Refusal::Busy)
        );
        assert_eq!(
            root.mmap(Placement::NoReplace(0x201000), 0x1000, rw),
            Err(Refusal::Busy)
        );
        assert!(root.pending().is_none());
        // Adjacent to, not over, the owed extent: fixed placement proceeds.
        let decision = root.mmap(Placement::Fixed(0x204000), 0x1000, rw).unwrap();
        assert_eq!(complete(&mut root, decision), 0x204000);
    }

    /// Adversarial row: owed extents fragment the arena below its free
    /// tail. Placement passes each at most once (bounded by the journal's
    /// `DEFERRED_RETURNS` extents) and lands in the first unowed hole.
    #[test]
    fn anonymous_placement_skips_a_fragmented_owed_journal() {
        let table = table();
        let mm = ReservationMm::new(1481).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut root = table.lock(0, mm).unwrap();
        root.finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        // Live page, owed page, alternating: every hole below the tail is owed.
        let mut owed = Vec::new();
        for index in 0..DEFERRED_RETURNS as u64 {
            let base = 0x100000 + index * 0x2000;
            let decision = root.mmap(Placement::Fixed(base), 0x2000, rw).unwrap();
            complete(&mut root, decision);
            let page = range(base, base + 0x1000);
            retire_owed(&mut root, page);
            owed.push(page);
        }
        let tail = 0x100000 + DEFERRED_RETURNS as u64 * 0x2000;
        for len in [0x1000, 0x2000, 0x10000] {
            let fresh = placed(root.mmap(Placement::Anywhere, len, rw));
            assert!(owed.iter().all(|page| disjoint(fresh, *page)));
            assert_eq!(fresh.start(), tail);
            root.refuse(root.pending().unwrap()).unwrap();
        }
        // The journal is full: a ninth disjoint retirement still refuses
        // `Busy` (unchanged; journal-full settlement is a later slice).
        let decision = root.mmap(Placement::Fixed(tail), 0x2000, rw).unwrap();
        complete(&mut root, decision);
        let Decision::Work(request) = root.munmap(range(tail, tail + 0x1000)).unwrap() else {
            panic!("return proposal");
        };
        assert!(matches!(
            root.reserve_return(request.range),
            Err(Refusal::Busy)
        ));
        root.refuse(request).unwrap();
    }

    /// #3312: a discard's owed return is never supplied over. A first-touch
    /// window stops at the owed range on either side, and a fault on an owed
    /// page is the settlement's (`select_fault_window` answers `OwedReturn`)
    /// until the return settles; then the whole mapping is supplied again.
    #[test]
    fn fault_supply_never_covers_an_owed_return() {
        use crate::mm::fault::{FaultWindowRefusal, select_fault_window};
        let table = table();
        let mm = ReservationMm::new(901).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut root = table.lock(0, mm).unwrap();
        root.finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        let decision = root.mmap(Placement::Fixed(0x200000), 0x10000, rw).unwrap();
        complete(&mut root, decision);
        // A window selected before the discard: it authenticates now.
        let early = root.transfer_fault_plan(0x201000, 0x10000, rw).unwrap();
        assert_eq!(early.range, range(0x200000, 0x210000));
        assert!(root.authenticate_fault(early));
        // MADV_DONTNEED of the middle: the node stays, the range is owed.
        let Decision::Work(request) = root.discard_range(range(0x204000, 0x208000)).unwrap() else {
            panic!("discard proposal");
        };
        let slot = root.reserve_return(request.range).unwrap();
        // SAFETY: this VM-free owner test models completed descriptor retirement.
        let receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete_deferring_return(receipt, slot).unwrap();
        assert!(!root.owed_return_at(0x203000));
        assert!(root.owed_return_at(0x204000));
        assert!(root.owed_return_at(0x207000));
        assert!(!root.owed_return_at(0x208000));
        // The early window may no longer publish over the owed leaves: its
        // grant is refused at publication and the fault reselects.
        assert!(!root.authenticate_fault(early));
        let carrier = core::num::NonZeroU64::new(7).unwrap();
        let window = |root: &mut Reservations<'_>, va: u64| {
            select_fault_window(root, carrier, UserVa::new(va), GuestLen::new(0x10000), rw)
                .map(|window| window.range)
        };
        // Below the owed range the window ends at it; above, it starts after.
        assert_eq!(window(&mut root, 0x201000), Ok(range(0x200000, 0x204000)));
        assert_eq!(window(&mut root, 0x20a000), Ok(range(0x208000, 0x210000)));
        // On it: the settlement first, never a supply.
        for va in [0x204000, 0x205000, 0x207000] {
            assert_eq!(window(&mut root, va), Err(FaultWindowRefusal::OwedReturn));
            assert_eq!(
                root.transfer_fault_plan(va, 0x10000, rw),
                Err(Refusal::Busy)
            );
        }
        settle_all(&mut root);
        assert!(!root.owed_return_at(0x205000));
        assert!(
            root.authenticate_fault(early),
            "settled: the window is whole again"
        );
        assert_eq!(window(&mut root, 0x205000), Ok(range(0x200000, 0x210000)));
    }

    #[test]
    fn private_stock_plan_future_holes_are_exact_mm_and_revalidated() {
        let table = table();
        let (first, peer) = (
            ReservationMm::new(898).unwrap(),
            ReservationMm::new(899).unwrap(),
        );
        for (slot, mm) in [(0, first), (1, peer)] {
            table.publish(slot, mm, layout()).unwrap();
            let mut root = table.lock(slot, mm).unwrap();
            root.import(
                range(0x202000, 0x203000),
                ReservationProtection::READ_WRITE,
                true,
            )
            .unwrap();
            root.finish_import().unwrap();
        }
        // Both roots remain live at identical VAs throughout peer validation
        // and the first root's intervening replacement and pending edit.
        let mut root = table.lock(0, first).unwrap();
        let mut other = table.lock(1, peer).unwrap();
        let empty = StockExclusions::new(StockPolicy::NativeBounded);
        let plan = root
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &empty,
            )
            .unwrap();
        assert_eq!(
            plan.range(),
            range(0x200000, 0x300000),
            "small nodes must select future arena holes"
        );
        root.revalidate_private_stock_plan(&plan, &empty).unwrap();
        assert_eq!(
            other.revalidate_private_stock_plan(&plan, &empty),
            Err(Refusal::Stale)
        );
        let peer_plan = other
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &empty,
            )
            .unwrap();
        // A hole cannot fault merely because it was included in stock policy.
        assert_eq!(
            root.private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x204000),
                GuestLen::new(0x200000),
                &empty
            ),
            Err(Refusal::Hole)
        );
        // Mapping-bound authentication stays exact and cannot borrow holes.
        let ordinary = root
            .transfer_fault_plan(0x202000, 0x200000, ReservationProtection::WRITE)
            .unwrap();
        assert_eq!(ordinary.range, range(0x202000, 0x203000));
        assert!(root.authenticate_fault(ordinary));
        assert!(!root.authenticate_fault(ReservationFaultPlan {
            range: plan.range(),
            ..ordinary
        }));
        assert!(!other.authenticate_fault(ordinary));
        // Replacing an intervening hole with a same-protection node changes
        // the owned facts even though the fault node itself is unchanged.
        let decision = root
            .mmap(
                Placement::Fixed(0x208000),
                4096,
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
        complete(&mut root, decision);
        let before = root.generation();
        assert_eq!(
            root.revalidate_private_stock_plan(&plan, &empty),
            Err(Refusal::Stale)
        );
        assert_eq!(root.generation(), before, "refusal cannot mutate the root");
        other
            .revalidate_private_stock_plan(&peer_plan, &empty)
            .unwrap();
        let plan = root
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &empty,
            )
            .unwrap();
        let previous_neighbor = root.node(0x208000).unwrap().1;
        let replacement = root
            .mmap(
                Placement::Fixed(0x208000),
                4096,
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
        complete(&mut root, replacement);
        assert_ne!(root.node(0x208000).unwrap().1, previous_neighbor);
        assert_eq!(root.node(0x202000).unwrap().1, ordinary.mapping_incarnation);
        assert_eq!(
            root.revalidate_private_stock_plan(&plan, &empty),
            Err(Refusal::Stale)
        );
        let plan = root
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &empty,
            )
            .unwrap();
        let Decision::Work(request) = root
            .mmap(
                Placement::Fixed(0x206000),
                4096,
                ReservationProtection::READ_WRITE,
            )
            .unwrap()
        else {
            panic!("pending proposal");
        };
        assert_eq!(
            root.revalidate_private_stock_plan(&plan, &empty),
            Err(Refusal::Stale)
        );
        let clipped = root
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &empty,
            )
            .unwrap();
        assert_eq!(clipped.range().end(), 0x206000);
        root.refuse(request).unwrap();
        assert_eq!(
            root.revalidate_private_stock_plan(&clipped, &empty),
            Err(Refusal::Stale)
        );
        // An outstanding return is an owner exclusion, even when no node
        // remains there. Completing its retirement cannot authorize old stock.
        let plan = root
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &empty,
            )
            .unwrap();
        let Decision::Work(request) = root.munmap(range(0x208000, 0x209000)).unwrap() else {
            panic!("return proposal");
        };
        let slot = root.reserve_return(request.range).unwrap();
        // SAFETY: this VM-free owner test models completed descriptor retirement.
        let receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete_deferring_return(receipt, slot).unwrap();
        assert_eq!(
            root.revalidate_private_stock_plan(&plan, &empty),
            Err(Refusal::Stale)
        );
        let owed_plan = root
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &empty,
            )
            .unwrap();
        assert_eq!(owed_plan.range().end(), 0x208000);
        settle_all(&mut root);
        assert_eq!(
            root.revalidate_private_stock_plan(&owed_plan, &empty),
            Err(Refusal::Stale)
        );
        other
            .revalidate_private_stock_plan(&peer_plan, &empty)
            .unwrap();
        // Reusing the same numeric MM and root slot cannot revive a plan.
        root.retire().unwrap();
        table.publish(0, first, layout()).unwrap();
        let mut successor = table.lock(0, first).unwrap();
        successor
            .import(
                range(0x202000, 0x203000),
                ReservationProtection::READ_WRITE,
                true,
            )
            .unwrap();
        successor.finish_import().unwrap();
        assert_eq!(
            successor.revalidate_private_stock_plan(&plan, &empty),
            Err(Refusal::Stale)
        );
        other
            .revalidate_private_stock_plan(&peer_plan, &empty)
            .unwrap();
    }

    #[test]
    fn private_stock_plan_excludes_occupancy_and_bounds_fragmented_inputs() {
        let table = table();
        let mm = ReservationMm::new(900).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut root = table.lock(0, mm).unwrap();
        root.import(
            range(0x202000, 0x204000),
            ReservationProtection::READ_WRITE,
            true,
        )
        .unwrap();
        root.import(range(0x208000, 0x209000), ReservationProtection::READ, true)
            .unwrap();
        root.finish_import().unwrap();
        let mut exclusions = StockExclusions::new(StockPolicy::NativeBounded);
        exclusions
            .exclude_host_only(range(0x200000, 0x201000))
            .unwrap();
        exclusions
            .exclude_occupied(range(0x203000, 0x204000))
            .unwrap();
        let plan = root
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &exclusions,
            )
            .unwrap();
        assert_eq!(plan.range(), range(0x201000, 0x203000));
        root.revalidate_private_stock_plan(&plan, &exclusions)
            .unwrap();
        exclusions
            .exclude_occupied(range(0x202000, 0x203000))
            .unwrap();
        assert_eq!(
            root.revalidate_private_stock_plan(&plan, &exclusions),
            Err(Refusal::Busy)
        );
        // Incompatible nodes split the run, independent of host assertions.
        let plan = root
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &StockExclusions::new(StockPolicy::NativeBounded),
            )
            .unwrap();
        assert_eq!(plan.range().end(), 0x208000);
        let mut fragmented = StockExclusions::new(StockPolicy::NativeBounded);
        for index in 0..STOCK_OBSERVATIONS {
            let start = 0x210000 + index as u64 * 8192;
            fragmented
                .exclude_occupied(range(start, start + 4096))
                .unwrap();
        }
        assert_eq!(
            fragmented.exclude_host_only(range(0x201000, 0x202000)),
            Err(Refusal::MetadataRequired)
        );
        let plan = root
            .private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &fragmented,
            )
            .unwrap();
        root.revalidate_private_stock_plan(&plan, &fragmented)
            .unwrap();
        // Root fragmentation is bounded independently of backend input size.
        for index in 0..STOCK_OBSERVATIONS {
            let decision = root
                .mmap(
                    Placement::Fixed(0x210000 + index as u64 * 4096),
                    4096,
                    if index % 2 == 0 {
                        ReservationProtection::READ_WRITE
                    } else {
                        ReservationProtection::READ
                    },
                )
                .unwrap();
            complete(&mut root, decision);
        }
        assert_eq!(
            root.private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &StockExclusions::new(StockPolicy::NativeBounded)
            ),
            Err(Refusal::MetadataRequired)
        );
    }

    #[test]
    fn private_stock_plan_rejects_nonprivate_file_heap_and_inaccessible_nodes() {
        assert_eq!(STOCK_OBSERVATIONS, 256);
        let table = table();
        let mm = ReservationMm::new(901).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut root = table.lock(0, mm).unwrap();
        let rw = ReservationProtection::READ_WRITE;
        root.import_with(
            range(0x202000, 0x203000),
            rw,
            ReservationNodeFlags::ANONYMOUS,
        )
        .unwrap();
        root.import(range(0x204000, 0x205000), rw, false).unwrap();
        root.import(range(0x2000, 0x3000), rw, true).unwrap();
        root.import(range(0x206000, 0x207000), ReservationProtection::NONE, true)
            .unwrap();
        root.finish_import().unwrap();
        for page in [0x202000, 0x204000, 0x2000] {
            assert_eq!(
                root.private_stock_plan(
                    StockPolicy::NativeBounded,
                    UserVa::new(page),
                    GuestLen::new(0x200000),
                    &StockExclusions::new(StockPolicy::NativeBounded)
                ),
                Err(Refusal::ForeignMapping)
            );
        }
        assert_eq!(
            root.private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x206000),
                GuestLen::new(0x200000),
                &StockExclusions::new(StockPolicy::NativeBounded)
            ),
            Err(Refusal::Limit)
        );
    }

    #[test]
    fn stock_policy_host_preserves_pending_fork_and_eligibility_rules() {
        let table = table();
        let mm = ReservationMm::new(902).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut root = table.lock(0, mm).unwrap();
        let rw = ReservationProtection::READ_WRITE;
        // Both were eligible for host grants before extraction: no PRIVATE
        // flag, and a node crossing the heap boundary rather than inside it.
        root.import_with(
            range(0x202000, 0x203000),
            rw,
            ReservationNodeFlags::ANONYMOUS,
        )
        .unwrap();
        root.import(range(0xff000, 0x101000), rw, true).unwrap();
        root.import(range(0x208000, 0x209000), rw, true).unwrap();
        root.finish_import().unwrap();
        let host = StockPolicy::HostUnbounded;
        let native = StockPolicy::NativeBounded;
        let host_exclusions = StockExclusions::new(host);
        let native_exclusions = StockExclusions::new(native);
        for page in [0x202000, 0x100000] {
            assert!(
                root.private_stock_plan(
                    host,
                    UserVa::new(page),
                    GuestLen::new(0x200000),
                    &host_exclusions
                )
                .is_ok()
            );
            assert_eq!(
                root.private_stock_plan(
                    native,
                    UserVa::new(page),
                    GuestLen::new(0x200000),
                    &native_exclusions
                ),
                Err(Refusal::ForeignMapping)
            );
        }
        let fault = UserVa::new(0x208000);
        let before = root
            .private_stock_plan(host, fault, GuestLen::new(0x200000), &host_exclusions)
            .unwrap()
            .range();
        let Decision::Work(request) = root
            .mprotect(range(0x208000, 0x209000), ReservationProtection::READ)
            .unwrap()
        else {
            panic!("pending permission request");
        };
        assert_eq!(
            root.private_stock_plan(host, fault, GuestLen::new(0x200000), &host_exclusions)
                .unwrap()
                .range(),
            before
        );
        assert_eq!(
            root.private_stock_plan(native, fault, GuestLen::new(0x200000), &native_exclusions),
            Err(Refusal::Busy)
        );
        root.refuse(request).unwrap();
        root.state_mut().fork_pending = true;
        assert_eq!(
            root.private_stock_plan(host, fault, GuestLen::new(0x200000), &host_exclusions)
                .unwrap()
                .range(),
            before
        );
        assert_eq!(
            root.private_stock_plan(native, fault, GuestLen::new(0x200000), &native_exclusions),
            Err(Refusal::Busy)
        );
        root.state_mut().fork_pending = false;
    }

    #[test]
    fn stock_policy_host_observations_are_uncapped_and_native_remains_bounded() {
        let table = table();
        let mm = ReservationMm::new(903).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut root = table.lock(0, mm).unwrap();
        root.import(
            range(0x202000, 0x203000),
            ReservationProtection::READ_WRITE,
            true,
        )
        .unwrap();
        root.finish_import().unwrap();
        let mut host = StockExclusions::new(StockPolicy::HostUnbounded);
        let mut native = StockExclusions::new(StockPolicy::NativeBounded);
        for index in 0..600 {
            let span = range(0x300000 + index * 4096, 0x301000 + index * 4096);
            host.exclude_occupied(span).unwrap();
            assert_eq!(
                native.exclude_occupied(span),
                if index < STOCK_OBSERVATIONS as u64 {
                    Ok(())
                } else {
                    Err(Refusal::MetadataRequired)
                }
            );
        }
        assert!(
            root.private_stock_plan(
                StockPolicy::HostUnbounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &host
            )
            .is_ok()
        );
        // Selecting the native rules cannot accidentally consume host-only
        // unbounded input. The input and planner must name the same policy.
        assert_eq!(
            root.private_stock_plan(
                StockPolicy::NativeBounded,
                UserVa::new(0x202000),
                GuestLen::new(0x200000),
                &host
            ),
            Err(Refusal::Invalid)
        );
    }

    #[test]
    fn reused_root_slot_advances_its_ring_owned_incarnation() {
        let table = table();
        let first = ReservationMm::new(71).unwrap();
        table.publish(0, first, layout()).unwrap();
        let root = table.lock(0, first).unwrap();
        let first_generation = root.incarnation();
        root.retire().unwrap();

        let second = ReservationMm::new(72).unwrap();
        table.publish(0, second, layout()).unwrap();
        let root = table.lock(0, second).unwrap();
        assert!(root.incarnation().raw() > first_generation.raw());
    }
    #[test]
    fn prepared_copy_owner_layout_receipt_preserves_metadata_node_stride() {
        assert_eq!(core::mem::size_of::<Node>(), 120);
        assert_eq!(core::mem::offset_of!(Node, data), 8);
        std::println!(
            "owner layout: node={} root={} state={} reservations={} zone={} portal_slot={} owner_hash={:#x} scheduler_hash={:#x}",
            core::mem::size_of::<Node>(),
            core::mem::size_of::<Root>(),
            core::mem::size_of::<State>(),
            core::mem::size_of::<SharedReservations>(),
            core::mem::size_of::<carrick_sched_core::ZoneTables>(),
            core::mem::size_of::<carrick_core_abi::PortalTransferSlot>(),
            SharedReservations::LAYOUT_HASH,
            carrick_sched_core::object_wait::OBJECT_WAIT_LAYOUT_HASH
        );
    }
    #[test]
    fn reservation_observer_walk_is_linear_and_generation_exact_for_two_mms() {
        let table = table();
        for index in 0..2 {
            let mm = ReservationMm::new(index as u64 + 91).unwrap();
            table.publish(index, mm, layout()).unwrap();
            let mut model = table.lock(index, mm).unwrap();
            for page in 0..128 {
                let start = 0x100000 + page * 8192;
                model
                    .import(
                        ReservationRange::new(start, start + 4096).unwrap(),
                        if index == 0 {
                            ReservationProtection::READ_WRITE
                        } else {
                            ReservationProtection::NONE
                        },
                        true,
                    )
                    .unwrap();
            }
            let mut visits = 0;
            assert_eq!(
                model.observe_mappings(&mut |_| visits += 1),
                Err(Refusal::Stale)
            );
            assert_eq!(visits, 0);
            model.finish_import().unwrap();
            let generation = model.generation();
            let before = model.work;
            let mut previous_end = 0;
            model
                .observe_mappings(&mut |mapping| {
                    assert!(mapping.range.start() >= previous_end);
                    previous_end = mapping.range.end();
                    assert_eq!(mapping.generation, generation);
                    assert_eq!(
                        mapping.protection,
                        if index == 0 {
                            ReservationProtection::READ_WRITE
                        } else {
                            ReservationProtection::NONE
                        }
                    );
                    visits += 1;
                })
                .unwrap();
            assert_eq!(visits, 128);
            assert_eq!(model.work - before, 128, "one node read per output mapping");
        }
    }

    /// A lost free-list race (another allocation won the CAS) is not an
    /// answer any holder gives: host and EL1 guards both retry the pop
    /// (#955: an EL1 refusal became a native process's ENOSYS).
    #[test]
    fn every_pool_pop_retries_a_lost_race() {
        let table = table();
        let mm = ReservationMm::new(61).unwrap();
        table.publish(0, mm, layout()).unwrap();
        table.lock(0, mm).unwrap().finish_import().unwrap();
        // Put two nodes on the shared free list.
        {
            let model = table.lock(0, mm).unwrap();
            let (a, b) = (model.pool_node().unwrap(), model.pool_node().unwrap());
            model.table.release(a, model.banks);
            model.table.release(b, model.banks);
        }
        LOSE_POPS.with(|lose| lose.set(2));
        let host = table.lock(0, mm).unwrap();
        assert!(host.pool_node().is_ok(), "the host retries past lost races");
        drop(host);
        LOSE_POPS.with(|lose| lose.set(1));
        let guest = table.lock_el1(0, mm, 4).unwrap();
        assert!(guest.pool_node().is_ok(), "EL1 retries past a lost race");
        LOSE_POPS.with(|lose| lose.set(0));
    }

    #[test]
    fn repeated_node_return_must_not_allocate_one_id_to_two_roots() {
        let table = table();
        let first_mm = ReservationMm::new(62).unwrap();
        let second_mm = ReservationMm::new(63).unwrap();
        table.publish(0, first_mm, layout()).unwrap();
        table.publish(1, second_mm, layout()).unwrap();
        let mut first = table.lock(0, first_mm).unwrap();
        let second = table.lock(1, second_mm).unwrap();
        let id = first.pool_node().unwrap();
        first.free_node(id);
        let duplicate = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            first.free_node(id);
        }));
        assert!(duplicate.is_err(), "the second return must lose custody");
        let first_owner = first.pool_node().unwrap();
        let second_owner = second.pool_node().unwrap();
        assert_ne!(first_owner, second_owner, "two roots acquired node {id}");
    }

    #[test]
    fn simultaneous_returns_claim_exactly_one_node() {
        let table = table();
        let mm = ReservationMm::new(64).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let id = table.lock(0, mm).unwrap().pool_node().unwrap();
        let barrier = std::sync::Barrier::new(3);
        let successes = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                barrier.wait();
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    table.release(id, None);
                }))
                .is_ok()
            });
            let second = scope.spawn(|| {
                barrier.wait();
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    table.release(id, None);
                }))
                .is_ok()
            });
            barrier.wait();
            u32::from(first.join().unwrap()) + u32::from(second.join().unwrap())
        });
        assert_eq!(successes, 1, "only one return may claim the node");
    }

    #[test]
    fn a_stale_free_head_read_must_not_panic_after_peer_pop() {
        let table = table();
        let mm = ReservationMm::new(65).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let model = table.lock(0, mm).unwrap();
        let id = model.pool_node().unwrap();
        model.table.release(id, model.banks);
        LOSE_POPS.with(|race| race.set(u32::MAX));
        assert_eq!(table.allocate(None, NODES as u32), Err(Refusal::Busy));
        assert_eq!(
            table.node(id, None).next_free.load(Ordering::Acquire),
            NODE_OWNED
        );
    }

    thread_local! {
        static LOSE_POPS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn pop_head_before_link_read<
        Policy: ReservationPolicy,
        Geometry: ReservationGeometry,
    >(
        table: &super::SharedReservations<Policy, Geometry>,
        banks: Option<&dyn storage::NodeBanks>,
        capacity: u32,
    ) {
        if LOSE_POPS.with(|race| {
            if race.get() == u32::MAX {
                race.set(0);
                true
            } else {
                false
            }
        }) {
            table.allocate(banks, capacity).unwrap();
        }
    }

    /// Test hook: the next pops of this thread lose their free-list race.
    pub(super) fn lose_pop_race() -> bool {
        LOSE_POPS.with(|lose| {
            let left = lose.get();
            if left == u32::MAX {
                false
            } else {
                lose.set(left.saturating_sub(1));
                left != 0
            }
        })
    }

    /// The root's lock word names its holder: the host asks, at an exit a
    /// vCPU took from inside the EL1 image, whether EL1 on that slot still
    /// holds a root, and only that slot's EL1 guard answers yes.
    #[test]
    fn an_el1_root_guard_is_named_by_its_slot_until_released() {
        let table = table();
        let a = ReservationMm::new(41).unwrap();
        let b = ReservationMm::new(42).unwrap();
        table.publish(3, a, layout()).unwrap();
        table.publish(4, b, layout()).unwrap();
        assert_eq!(
            table.el1_slot_holding(5),
            None,
            "nothing held after publish"
        );
        {
            let _guest = table.lock_el1(3, a, 5).unwrap();
            assert_eq!(table.el1_slot_holding(5), Some(3));
            assert_eq!(
                table.el1_slot_holding(6),
                None,
                "another slot holds nothing"
            );
            assert!(
                matches!(table.lock_el1(3, a, 6), Err(Refusal::Busy)),
                "EL1 gives up on a held root at once"
            );
            let _host = table.lock(4, b).unwrap();
            assert_eq!(
                table.el1_slot_holding(5),
                Some(3),
                "a host guard is never an EL1 slot's"
            );
        }
        assert_eq!(table.el1_slot_holding(5), None, "released with the guard");
    }

    /// #4275: `record_source_object` stores `(st_dev, st_ino)` in the source
    /// tree node's unused fields, rejects conflicting identities, survives
    /// `split_at`, and propagates to the child across `copy_walk` (fork).
    #[test]
    fn source_object_survives_split_and_fork_and_rejects_conflict() {
        let nz = |v| core::num::NonZeroU64::new(v).unwrap();
        let table = table();
        let parent_mm = ReservationMm::new(91).unwrap();
        let child_mm = ReservationMm::new(92).unwrap();
        table.publish(0, parent_mm, layout()).unwrap();
        table.publish(1, child_mm, layout()).unwrap();
        let backing = HostBackingIdentity::new(nz(55), nz(1), 0x1000);
        let obj = carrick_core_abi::HostFileObjectIdentity::new(12, nz(3456));
        let conflict = carrick_core_abi::HostFileObjectIdentity::new(12, nz(9999));
        let base = 0x50_0000u64;
        let two_pages = ReservationRange::new(base, base + 0x2000).unwrap();
        let win_flags = ReservationNodeFlags::FILE.union(ReservationNodeFlags::SHARED_WINDOW);
        let mut parent = table.lock(0, parent_mm).unwrap();
        parent.finish_import().unwrap();
        parent
            .insert_opaque_backed(
                two_pages,
                ReservationProtection::READ_WRITE,
                win_flags,
                Some(backing),
            )
            .unwrap();
        parent.record_source_object(backing, obj).unwrap();
        assert_eq!(parent.source_object(backing), Some(obj));
        assert_eq!(parent.record_source_object(backing, obj), Ok(()));
        assert!(parent.record_source_object(backing, conflict).is_err());

        // Split the mapping by retiring the second page; the first half keeps
        // the exact source object identity.
        parent
            .retire_opaque(ReservationRange::new(base + 0x1000, base + 0x2000).unwrap())
            .unwrap();
        let half = parent.mapping(base).unwrap();
        assert_eq!(parent.source_object(half.host_backing.unwrap()), Some(obj));

        let mut child = table.lock(1, child_mm).unwrap();
        parent.clone_into(&mut child).unwrap();
        let child_map = child.mapping(base).unwrap();
        assert_eq!(
            child.source_object(child_map.host_backing.unwrap()),
            Some(obj),
            "fork copy_walk must propagate source_object into child source tree"
        );
    }

    #[test]
    fn reservation_metadata_required_does_not_become_linux_enomem() {
        let table = table();
        let mm = ReservationMm::new(71).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut model = table.lock(0, mm).unwrap();
        model.finish_import().unwrap();
        assert_eq!(model.host_reserve(), HOST_RESERVE);
        for page in 0..NODES - HOST_RESERVE as usize {
            let decision = model
                .mmap(
                    Placement::Fixed(0x100000 + page as u64 * 8192),
                    4096,
                    ReservationProtection::READ_WRITE,
                )
                .unwrap();
            complete(&mut model, decision);
        }
        assert_eq!(
            model.mmap(Placement::Anywhere, 4096, ReservationProtection::READ_WRITE),
            Err(Refusal::MetadataRequired)
        );
        assert!(model.pending().is_none());
        let mut backing = vec![0u8; 2 * 1024 * 1024];
        let allocator = carrick_el1::alloc::MetadataStorage::new();
        allocator
            .admit_bootstrap_region(backing.as_mut_ptr() as u64, backing.len())
            .unwrap();
        model.provision_metadata(&allocator).unwrap();
        let mut model = table.lock_identity_for_test(0, mm).unwrap();
        let decision = model
            .mmap(Placement::Anywhere, 4096, ReservationProtection::READ_WRITE)
            .unwrap();
        let request = match decision {
            Decision::Work(request) => request,
            _ => panic!(),
        };
        assert!(model.mapping(request.range.start()).is_none());
        complete(&mut model, decision);
        assert!(model.mapping(request.range.start()).is_some());
    }

    #[test]
    fn reservation_two_mm_shared_observers_and_refusal() {
        let table = table();
        let a = ReservationMm::new(17).unwrap();
        let b = ReservationMm::new(18).unwrap();
        table.publish(17, a, layout()).unwrap();
        table.publish(18, b, layout()).unwrap();
        let mut guest = table.lock(17, a).unwrap();
        guest.finish_import().unwrap();
        let decision = guest
            .mmap(Placement::Anywhere, 4096, ReservationProtection::READ_WRITE)
            .unwrap();
        let Decision::Work(request) = decision else {
            panic!()
        };
        assert!(guest.mapping(0x100000).is_none());
        guest.refuse(request).unwrap();
        assert!(guest.mapping(0x100000).is_none());
        let decision = guest
            .mmap(Placement::Anywhere, 4096, ReservationProtection::READ_WRITE)
            .unwrap();
        assert_eq!(complete(&mut guest, decision), 0x100000);
        let generation = guest.mapping(0x100000).unwrap().generation;
        drop(guest);
        let mut host = table.lock(17, a).unwrap();
        assert_eq!(host.mapping(0x100000).unwrap().generation, generation);
        let mut peer = table.lock(18, b).unwrap();
        peer.finish_import().unwrap();
        assert!(peer.mapping(0x100000).is_none());
        let decision = peer
            .mmap(Placement::Anywhere, 4096, ReservationProtection::NONE)
            .unwrap();
        assert_eq!(complete(&mut peer, decision), 0x100000);
        assert_eq!(
            host.mapping(0x100000).unwrap().protection,
            ReservationProtection::READ_WRITE
        );
        assert_eq!(
            peer.mapping(0x100000).unwrap().protection,
            ReservationProtection::NONE
        );
    }
    #[test]
    fn reservation_fixed_refusal_stale_receipt_and_fault_generation() {
        let table = table();
        let mm = ReservationMm::new(31).unwrap();
        table.publish(31, mm, layout()).unwrap();
        let mut g = table.lock(31, mm).unwrap();
        g.finish_import().unwrap();
        let d = g
            .mmap(
                Placement::Anywhere,
                0x3000,
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
        complete(&mut g, d);
        let plan = g
            .fault_plan(0x101234, 0x200000, ReservationProtection::READ_WRITE)
            .unwrap();
        assert_eq!(
            plan.range,
            ReservationRange::new(0x100000, 0x103000).unwrap()
        );
        assert!(g.authenticate_fault(plan));
        assert_eq!(
            g.mmap(
                Placement::NoReplace(0x101000),
                0x1000,
                ReservationProtection::NONE
            ),
            Err(Refusal::Collision)
        );
        let Decision::Work(request) = g
            .mmap(
                Placement::Fixed(0x101000),
                0x1000,
                ReservationProtection::NONE,
            )
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            g.mapping(0x101000).unwrap().protection,
            ReservationProtection::READ_WRITE
        );
        assert!(!g.authenticate_fault(plan));
        assert_eq!(
            g.fault_plan(0x101000, 4096, ReservationProtection::READ_WRITE),
            Err(Refusal::Busy)
        );
        g.refuse(request).unwrap();
        assert!(g.authenticate_fault(plan));
        let d = g
            .mmap(
                Placement::Fixed(0x101000),
                0x1000,
                ReservationProtection::NONE,
            )
            .unwrap();
        let stale = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: 1,
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        assert_eq!(g.complete(stale), Err(Refusal::Stale));
        complete(&mut g, d);
        assert!(!g.authenticate_fault(plan));
        assert_eq!(
            g.mapping(0x100000).unwrap().protection,
            ReservationProtection::READ_WRITE
        );
        assert_eq!(
            g.mapping(0x101000).unwrap().protection,
            ReservationProtection::NONE
        );
        assert_eq!(
            g.mapping(0x102000).unwrap().protection,
            ReservationProtection::READ_WRITE
        );
        assert_eq!(
            g.fault_plan(0x101000, 4096, ReservationProtection::READ_WRITE),
            Err(Refusal::Limit)
        );
    }

    #[test]
    fn unrelated_mapping_revision_keeps_exact_fault_plan_authentic() {
        let table = table();
        let mm = ReservationMm::new(32).unwrap();
        table.publish(32, mm, layout()).unwrap();
        let mut root = table.lock(32, mm).unwrap();
        root.finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        let decision = root.mmap(Placement::Fixed(0x100000), 0x10_000, rw).unwrap();
        complete(&mut root, decision);
        let plan = root
            .fault_plan(0x101000, 0x10_000, rw)
            .expect("bulk first touch is selected");

        let decision = root
            .mmap(
                Placement::Fixed(0x200000),
                4096,
                ReservationProtection::NONE,
            )
            .unwrap();
        complete(&mut root, decision);
        assert!(
            root.authenticate_fault(plan),
            "an unrelated root revision cannot stale the unchanged exact mapping"
        );
    }

    #[test]
    fn reservation_holes_limits_byte_break_and_prepared_protection() {
        let table = table();
        let mm = ReservationMm::new(1).unwrap();
        let mut config = layout();
        config.data_limit = 0x5000;
        table.publish(1, mm, config).unwrap();
        let mut g = table.lock(1, mm).unwrap();
        g.finish_import().unwrap();
        let d = g.brk(0x2001).unwrap();
        assert_eq!(g.brk_current(), 0x1000);
        complete(&mut g, d);
        assert_eq!(g.brk_current(), 0x2001);
        // A same-page change is decided, not committed (#3225): the break
        // moves only when the decision is committed, and only once.
        let Ok(Decision::Policy(change)) = g.brk(0x2002) else {
            panic!("a same-page brk is a policy change")
        };
        assert_eq!(g.brk_current(), 0x2001, "deciding commits nothing");
        assert_eq!(g.commit_policy(change), Ok(0x2002));
        assert_eq!(g.brk_current(), 0x2002);
        assert_eq!(
            g.commit_policy(change),
            Err(Refusal::Stale),
            "a decision commits at most once"
        );
        assert_eq!(g.brk(0x7000), Ok(Decision::Complete(0x2002)));
        let d = g.brk(0x1001).unwrap();
        let Decision::Work(request) = d else { panic!() };
        assert_eq!(request.operation, ReservationOperation::Retire);
        assert_eq!(
            request.range,
            ReservationRange::new(0x2000, 0x3000).unwrap()
        );
        complete(&mut g, d);
        let d = g.brk(0x2001).unwrap();
        let Decision::Work(request) = d else { panic!() };
        assert_eq!(
            request.operation,
            ReservationOperation::Prepare,
            "T2 owes fresh-zero backing, not resurrection"
        );
        complete(&mut g, d);
        let d = g
            .mmap(Placement::Anywhere, 0x3000, ReservationProtection::NONE)
            .unwrap();
        complete(&mut g, d);
        let middle = ReservationRange::new(0x101000, 0x102000).unwrap();
        let d = g
            .mprotect(middle, ReservationProtection::READ_WRITE)
            .unwrap();
        complete(&mut g, d);
        let d = g.munmap(middle).unwrap();
        complete(&mut g, d);
        assert!(g.mapping(middle.start()).is_none());
        assert_eq!(
            g.mprotect(
                ReservationRange::new(0x100000, 0x103000).unwrap(),
                ReservationProtection::READ_WRITE
            ),
            Err(Refusal::Hole)
        );
        let d = g
            .mmap(Placement::Anywhere, 4096, ReservationProtection::READ_WRITE)
            .unwrap();
        assert_eq!(complete(&mut g, d), middle.start());
        let d = g
            .munmap(ReservationRange::new(0x100000, 0x104000).unwrap())
            .unwrap();
        complete(&mut g, d);
        assert!(g.mapping(0x100000).is_none());
    }
    #[test]
    fn reservation_lookup_and_placement_are_logarithmic_at_three_scales() {
        for count in [8, 64, 512] {
            let table = table();
            let mm = ReservationMm::new(1).unwrap();
            table.publish(1, mm, layout()).unwrap();
            let mut g = table.lock(1, mm).unwrap();
            for i in 0..count {
                let start = 0x100000 + i * 0x2000;
                g.import(
                    ReservationRange::new(start, start + 4096).unwrap(),
                    ReservationProtection::READ_WRITE,
                    true,
                )
                .unwrap();
            }
            g.finish_import().unwrap();
            let height = g.read(g.state().tree).height as usize;
            assert!(height <= 2 * (count.ilog2() as usize + 1));
            g.work = 0;
            assert!(g.mapping(0x100000 + (count - 1) * 0x2000).is_some());
            assert!(g.work <= height);
            g.work = 0;
            // No 8KiB internal gap: augmented gap maxima skip the entire
            // populated subtree instead of visiting each unrelated mapping.
            let d = g
                .mmap(Placement::Anywhere, 8192, ReservationProtection::NONE)
                .unwrap();
            assert!(
                g.work <= 12 * (height + 1),
                "{} visits at {} mappings",
                g.work,
                count
            );
            assert_eq!(complete(&mut g, d), 0x100000 + (count - 1) * 0x2000 + 4096);
            g.retire().unwrap();
            assert!(matches!(table.lock(1, mm), Err(Refusal::Stale)));
            table
                .publish(1, ReservationMm::new(2).unwrap(), layout())
                .unwrap();
        }
    }
    #[test]
    fn reservation_churn_coalesces_and_returns_metadata() {
        let table = table();
        let mm = ReservationMm::new(1).unwrap();
        table.publish(1, mm, layout()).unwrap();
        let mut g = table.lock(1, mm).unwrap();
        g.finish_import().unwrap();
        for i in 0..512 {
            let d = g
                .mmap(Placement::Anywhere, 4096, ReservationProtection::READ_WRITE)
                .unwrap();
            assert_eq!(complete(&mut g, d), 0x100000 + i * 4096);
        }
        assert_eq!(g.read(g.state().tree).height, 1);
        // Admission's private forwarding reserve is not tree churn.
        assert!(table.allocated.load(Ordering::Relaxed) - g.host_reserve() <= 4);
        let d = g
            .munmap(ReservationRange::new(0x100000, 0x300000).unwrap())
            .unwrap();
        complete(&mut g, d);
        assert_eq!(g.state().tree, 0);
        assert_eq!(
            g.import(
                ReservationRange::new(0x100000, 0x101000).unwrap(),
                ReservationProtection::READ_WRITE,
                true
            ),
            Err(Refusal::Stale)
        );
    }

    #[test]
    fn reservation_fragmented_edits_match_page_reference_and_reused_mm_is_stale() {
        let table = table();
        let mm = ReservationMm::new(91).unwrap();
        table.publish(4, mm, layout()).unwrap();
        let mut model = table.lock(4, mm).unwrap();
        model.finish_import().unwrap();
        let mut pages = [None; 64];
        let mut random = 17u64;
        for step in 0..1024 {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let first = (random >> 32) as usize % pages.len();
            let count = 1 + ((random >> 24) as usize % (pages.len() - first));
            let range = ReservationRange::new(
                0x100000 + first as u64 * 4096,
                0x100000 + (first + count) as u64 * 4096,
            )
            .unwrap();
            let prot = ReservationProtection::from_bits((random >> 16) & 7).unwrap();
            let operation = step % 3;
            let decision = match operation {
                0 => model.mmap(Placement::Fixed(range.start()), range.len(), prot),
                1 => model.munmap(range),
                _ => model.mprotect(range, prot),
            };
            if operation == 2 && pages[first..first + count].contains(&None) {
                assert_eq!(decision, Err(Refusal::Hole));
            } else {
                complete(&mut model, decision.unwrap());
                pages[first..first + count].fill(if operation == 1 { None } else { Some(prot) });
            }
            for (page, expected) in pages.iter().enumerate() {
                assert_eq!(
                    model
                        .mapping(0x100000 + page as u64 * 4096)
                        .map(|m| m.protection),
                    *expected
                );
            }
        }
        let decision = model
            .mmap(
                Placement::Fixed(0x100000),
                4096,
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
        complete(&mut model, decision);
        let old = model
            .fault_plan(0x100000, 4096, ReservationProtection::READ_WRITE)
            .unwrap();
        model.retire().unwrap();
        table.publish(4, mm, layout()).unwrap();
        let mut model = table.lock(4, mm).unwrap();
        model.finish_import().unwrap();
        let decision = model
            .mmap(
                Placement::Fixed(0x100000),
                4096,
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
        complete(&mut model, decision);
        assert!(
            !model.authenticate_fault(old),
            "reused MM key and slot cannot revive a grant"
        );
    }

    fn admitted(table: &SharedReservations, index: usize, raw: u64) -> Reservations<'_> {
        let mm = ReservationMm::new(raw).unwrap();
        table.publish(index, mm, layout()).unwrap();
        let mut g = table.lock(index, mm).unwrap();
        g.finish_import().unwrap();
        g
    }
    fn range(start: u64, end: u64) -> ReservationRange {
        ReservationRange::new(start, end).unwrap()
    }

    /// mmap ignores protection bits outside its vocabulary: the committed
    /// memflagmatrix oracle records mmap_invalid_prot_result=success. Keep
    /// that route separate from mprotect unknown-bit validation and the
    /// existing anonymous-offset validation.

    #[test]
    fn reservation_place_answers_like_mmap_without_proposing_and_ranges_are_bounded() {
        let table = table();
        let mm = ReservationMm::new(7).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut g = table.lock(0, mm).unwrap();
        assert_eq!(g.place(Placement::Anywhere, 0x1000), Err(Refusal::Stale));
        g.finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        let generation = g.generation();
        let placed = g.place(Placement::Anywhere, 0x1800).unwrap();
        assert_eq!(placed.len(), 0x2000, "page-rounded like mmap");
        assert!(g.pending().is_none(), "placement proposes nothing");
        assert_eq!(g.generation(), generation);
        // The host commits its own mapping there as an opaque node; the next
        // placement (either venue) goes around it.
        g.insert_opaque(placed, rw, ReservationNodeFlags::PRIVATE)
            .unwrap();
        let d = g.mmap(Placement::Anywhere, 0x1000, rw).unwrap();
        let Decision::Work(request) = d else {
            panic!("expected work")
        };
        assert_eq!(request.range.start(), placed.end());
        complete(&mut g, d);
        assert_eq!(
            g.place(Placement::NoReplace(placed.start()), 0x1000),
            Err(Refusal::Collision)
        );
        let mut seen = Vec::new();
        g.observe_range(
            range(placed.start() + 0x1000, placed.end() + 0x1000),
            &mut |mapping| seen.push((mapping.range, mapping.anonymous)),
        )
        .unwrap();
        assert_eq!(
            seen,
            [
                (placed, false),
                (range(placed.end(), placed.end() + 0x1000), true)
            ]
        );
    }

    #[test]
    fn reservation_external_charges_count_against_pushed_limits() {
        let table = table();
        let mm = ReservationMm::new(6).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut g = table.lock(0, mm).unwrap();
        g.finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        let generation = g.generation();
        g.set_limits(u64::MAX, 0x4000);
        // Host-owned data the root does not model consumes the budget.
        g.set_external_charges(0x3000, 0x3000);
        assert_eq!(g.generation(), generation, "no mapping changed");
        assert_eq!(g.mmap(Placement::Anywhere, 0x2000, rw), Err(Refusal::Limit));
        let d = g.mmap(Placement::Anywhere, 0x1000, rw).unwrap();
        complete(&mut g, d);
        g.set_external_charges(0x3000, 0);
        let d = g.mmap(Placement::Anywhere, 0x2000, rw).unwrap();
        complete(&mut g, d);
        g.set_limits(0x4000, u64::MAX);
        assert_eq!(g.mmap(Placement::Anywhere, 0x1000, rw), Err(Refusal::Limit));
    }

    #[test]
    fn reservation_data_limit_charges_only_private_writable_non_stack_nodes() {
        let table = table();
        let mm = ReservationMm::new(5).unwrap();
        let mut config = layout();
        config.data_limit = 0x4000;
        table.publish(0, mm, config).unwrap();
        let mut g = table.lock(0, mm).unwrap();
        let rw = ReservationProtection::READ_WRITE;
        // Shared writable opaque, anonymous stack and read-only private: none
        // is RLIMIT_DATA, so none consumes the 16 KiB budget.
        g.import_with(range(0x100000, 0x110000), rw, ReservationNodeFlags::EMPTY)
            .unwrap();
        g.import_with(
            range(0x110000, 0x120000),
            rw,
            ReservationNodeFlags::ANONYMOUS_PRIVATE.union(ReservationNodeFlags::GROWSDOWN),
        )
        .unwrap();
        g.import_with(
            range(0x120000, 0x130000),
            ReservationProtection::from_bits(1).unwrap(),
            ReservationNodeFlags::PRIVATE,
        )
        .unwrap();
        g.finish_import().unwrap();
        let d = g.mmap(Placement::Anywhere, 0x4000, rw).unwrap();
        assert_eq!(complete(&mut g, d), 0x130000);
        assert_eq!(g.mmap(Placement::Anywhere, 0x1000, rw), Err(Refusal::Limit));
        // Read-only anonymous growth is not data either.
        let d = g
            .mmap(Placement::Anywhere, 0x1000, ReservationProtection::NONE)
            .unwrap();
        complete(&mut g, d);
        // A host-placed private writable file mapping IS charged.
        let d = g.munmap(range(0x130000, 0x134000)).unwrap();
        complete(&mut g, d);
        g.insert_opaque(range(0x200000, 0x204000), rw, ReservationNodeFlags::PRIVATE)
            .unwrap();
        assert_eq!(g.mmap(Placement::Anywhere, 0x1000, rw), Err(Refusal::Limit));
        g.retire_opaque(range(0x200000, 0x204000)).unwrap();
        let d = g.mmap(Placement::Anywhere, 0x1000, rw).unwrap();
        complete(&mut g, d);
    }

    #[test]
    fn reservation_mremap_is_one_proposal_per_shape() {
        let table = table();
        let mut g = admitted(&table, 0, 8);
        let rw = ReservationProtection::READ_WRITE;
        let d = g.mmap(Placement::Fixed(0x100000), 0x4000, rw).unwrap();
        complete(&mut g, d);
        // Same size: no transaction.
        assert_eq!(
            g.mremap(range(0x100000, 0x104000), 0x4000, MoveTarget::InPlace),
            Ok(Decision::Complete(0x100000))
        );
        // Shrink: retire the tail.
        let d = g
            .mremap(range(0x100000, 0x104000), 0x2000, MoveTarget::InPlace)
            .unwrap();
        let Decision::Work(request) = d else { panic!() };
        assert_eq!(request.operation, ReservationOperation::Retire);
        assert_eq!(request.range, range(0x102000, 0x104000));
        assert_eq!(complete(&mut g, d), 0x100000);
        // Grow in place into free space: prepare the extension. The shrink
        // retired memory, so the extension is its own incarnation (its node
        // stays apart) but one Linux mapping with the source.
        let d = g
            .mremap(range(0x100000, 0x102000), 0x6000, MoveTarget::InPlace)
            .unwrap();
        assert_eq!(complete(&mut g, d), 0x100000);
        assert_eq!(
            g.mapping(0x105000).unwrap().range,
            range(0x102000, 0x106000)
        );
        let mut grown = std::vec::Vec::new();
        g.observe_range(range(0x100000, 0x106000), &mut |m| grown.push(m.range))
            .unwrap();
        assert_eq!(grown, [range(0x100000, 0x106000)]);
        // Blocked growth: InPlace is ENOMEM, MayMove relocates as one Move.
        let d = g
            .mmap(
                Placement::Fixed(0x106000),
                0x1000,
                ReservationProtection::NONE,
            )
            .unwrap();
        complete(&mut g, d);
        assert_eq!(
            g.mremap(range(0x100000, 0x106000), 0x8000, MoveTarget::InPlace),
            Err(Refusal::Limit)
        );
        let d = g
            .mremap(range(0x100000, 0x106000), 0x8000, MoveTarget::MayMove)
            .unwrap();
        let Decision::Work(request) = d else { panic!() };
        assert_eq!(request.operation, ReservationOperation::Move);
        assert_eq!(request.source, Some(range(0x100000, 0x106000)));
        assert_eq!(request.range, range(0x107000, 0x10f000));
        assert!(
            g.mapping(0x100000).is_some(),
            "uncommitted until completion"
        );
        assert_eq!(complete(&mut g, d), 0x107000);
        assert!(g.mapping(0x100000).is_none());
        assert_eq!(g.mapping(0x107000).unwrap().protection, rw);
        // Fixed move of the middle of a node over part of another node.
        let d = g
            .mremap(
                range(0x109000, 0x10b000),
                0x3000,
                MoveTarget::Fixed(0x105000),
            )
            .unwrap();
        assert_eq!(complete(&mut g, d), 0x105000);
        let mut seen = std::vec::Vec::new();
        g.observe_mappings(&mut |m| seen.push((m.range.start(), m.range.end(), m.protection)))
            .unwrap();
        // The destination coalesces with the source node's surviving piece.
        assert_eq!(seen, [(0x105000, 0x109000, rw), (0x10b000, 0x10f000, rw)]);
        // An overlapping fixed target, a growing cross-node source and an
        // unmapped `old_address` are refused. (A shrink needs only a mapping
        // at `old_address`, as Linux shrinks, #3171.)
        assert_eq!(
            g.mremap(
                range(0x105000, 0x106000),
                0x1000,
                MoveTarget::Fixed(0x105000)
            ),
            Err(Refusal::Invalid)
        );
        assert_eq!(
            g.mremap(range(0x108000, 0x10c000), 0x5000, MoveTarget::MayMove),
            Err(Refusal::Hole)
        );
        assert_eq!(
            g.mremap(range(0x109000, 0x10c000), 0x1000, MoveTarget::MayMove),
            Err(Refusal::Hole)
        );
        let generation = g.generation();
        assert!(g.pending().is_none());
        assert_eq!(g.generation(), generation);
    }

    /// Every attribute set on one node, in address order.
    fn nodes(g: &mut Reservations<'_>) -> std::vec::Vec<(u64, u64, u64, u32)> {
        let mut seen = std::vec::Vec::new();
        g.observe_mappings(&mut |m| {
            seen.push((
                m.range.start(),
                m.range.end(),
                m.protection.bits(),
                m.flags.bits(),
            ))
        })
        .unwrap();
        seen
    }

    #[test]
    fn reservation_mremap_carries_source_attributes() {
        let table = table();
        let mut g = admitted(&table, 0, 10);
        let rw = ReservationProtection::READ_WRITE;
        let carried = ReservationNodeFlags::LOCKED.union(ReservationNodeFlags::DONTDUMP);
        let flagged = ReservationNodeFlags::ANONYMOUS_PRIVATE
            .union(carried)
            .bits();
        let d = g.mmap(Placement::Fixed(0x100000), 0x2000, rw).unwrap();
        complete(&mut g, d);
        g.set_flags(
            range(0x100000, 0x102000),
            carried,
            ReservationNodeFlags::EMPTY,
        )
        .unwrap();
        // In-place growth extends the same VMA, attributes included.
        let d = g
            .mremap(range(0x100000, 0x102000), 0x3000, MoveTarget::InPlace)
            .unwrap();
        assert_eq!(complete(&mut g, d), 0x100000);
        assert_eq!(nodes(&mut g), [(0x100000, 0x103000, 3, flagged)]);
        // A move carries them to the destination.
        let d = g
            .mremap(
                range(0x100000, 0x103000),
                0x3000,
                MoveTarget::Fixed(0x200000),
            )
            .unwrap();
        assert_eq!(complete(&mut g, d), 0x200000);
        assert_eq!(nodes(&mut g), [(0x200000, 0x203000, 3, flagged)]);
        // MREMAP_DONTUNMAP: the source VMA stays mapped and the
        // destination is a second VMA with the source's attributes.
        let d = g
            .mremap(
                range(0x200000, 0x203000),
                0x3000,
                MoveTarget::KeepSource(Some(0x300000)),
            )
            .unwrap();
        let Decision::Work(request) = d else { panic!() };
        assert_eq!(request.operation, ReservationOperation::Prepare);
        assert_eq!(request.source, None);
        assert_eq!(complete(&mut g, d), 0x300000);
        assert_eq!(
            nodes(&mut g),
            [
                (0x200000, 0x203000, 3, flagged),
                (0x300000, 0x303000, 3, flagged)
            ]
        );
        let d = g
            .mremap(
                range(0x300000, 0x303000),
                0x3000,
                MoveTarget::KeepSource(None),
            )
            .unwrap();
        let placed = complete(&mut g, d);
        assert!(placed != 0x300000 && g.mapping(placed).is_some());
        // DONTUNMAP needs old_size == new_size and a disjoint destination.
        assert_eq!(
            g.mremap(
                range(0x200000, 0x203000),
                0x4000,
                MoveTarget::KeepSource(None)
            ),
            Err(Refusal::Invalid)
        );
        assert_eq!(
            g.mremap(
                range(0x200000, 0x203000),
                0x3000,
                MoveTarget::KeepSource(Some(0x201000))
            ),
            Err(Refusal::Invalid)
        );
        // A grow-down stack stays host-owned.
        g.set_flags(
            range(0x200000, 0x201000),
            ReservationNodeFlags::GROWSDOWN,
            ReservationNodeFlags::EMPTY,
        )
        .unwrap();
        assert_eq!(
            g.mremap(range(0x200000, 0x201000), 0x1000, MoveTarget::MayMove),
            Err(Refusal::ForeignMapping)
        );
        assert!(g.pending().is_none());
    }

    #[test]
    fn reservation_mremap_growth_stops_at_the_next_mapping_of_any_owner() {
        // mremap(2): an in-place expansion fails "because other mappings
        // are in the way"; any owner's node is in the way, and a hole that
        // exactly fits is not.
        let table = table();
        let mut g = admitted(&table, 0, 11);
        let rw = ReservationProtection::READ_WRITE;
        let d = g.mmap(Placement::Fixed(0x100000), 0x1000, rw).unwrap();
        complete(&mut g, d);
        g.insert_opaque(
            range(0x102000, 0x103000),
            ReservationProtection::from_bits(1).unwrap(),
            ReservationNodeFlags::PRIVATE,
        )
        .unwrap();
        assert_eq!(
            g.mremap(range(0x100000, 0x101000), 0x3000, MoveTarget::InPlace),
            Err(Refusal::Limit)
        );
        let d = g
            .mremap(range(0x100000, 0x101000), 0x3000, MoveTarget::MayMove)
            .unwrap();
        let Decision::Work(request) = d else { panic!() };
        assert_eq!(request.operation, ReservationOperation::Move);
        assert!(request.range.start() >= 0x103000);
        g.refuse(request).unwrap();
        // The one-page hole fits exactly: grow in place up to the obstacle.
        let d = g
            .mremap(range(0x100000, 0x101000), 0x2000, MoveTarget::InPlace)
            .unwrap();
        assert_eq!(complete(&mut g, d), 0x100000);
        assert_eq!(
            g.mapping(0x101000).unwrap().range,
            range(0x100000, 0x102000)
        );
        assert!(!g.mapping(0x102000).unwrap().anonymous);
        // Growth past the end of the layout is blocked in place too: no
        // ForeignMapping forward for an anonymous source.
        let d = g.mmap(Placement::Fixed(0xfff000), 0x1000, rw).unwrap();
        complete(&mut g, d);
        assert_eq!(
            g.mremap(range(0xfff000, 0x1000000), 0x2000, MoveTarget::InPlace),
            Err(Refusal::Limit)
        );
        let d = g
            .mremap(range(0xfff000, 0x1000000), 0x2000, MoveTarget::MayMove)
            .unwrap();
        let Decision::Work(request) = d else { panic!() };
        assert_eq!(request.operation, ReservationOperation::Move);
        g.refuse(request).unwrap();
    }

    #[test]
    fn owner_source_reference_index_tracks_fork_split_move_and_retirement() {
        use core::num::NonZeroU64;
        let table = table();
        let parent_mm = ReservationMm::new(40).unwrap();
        let child_mm = ReservationMm::new(41).unwrap();
        table.publish(0, parent_mm, layout()).unwrap();
        table.publish(1, child_mm, layout()).unwrap();
        let source = HostBackingIdentity::new(
            NonZeroU64::new(17).unwrap(),
            NonZeroU64::new(3).unwrap(),
            0x8000,
        );
        let mut parent = table.lock(0, parent_mm).unwrap();
        parent
            .import_with_backing(
                range(0x100000, 0x104000),
                ReservationProtection::READ_WRITE,
                ReservationNodeFlags::PRIVATE.union(ReservationNodeFlags::FILE),
                source,
            )
            .unwrap();
        parent.finish_import().unwrap();
        assert_eq!(
            parent.source_ref_count(source.handle(), source.generation()),
            0x4000
        );
        assert_eq!(
            parent.source_ref_count(source.handle(), NonZeroU64::new(4).unwrap()),
            0
        );
        let mut child = table.lock(1, child_mm).unwrap();
        parent.clone_into(&mut child).unwrap();
        let protection = child
            .mprotect(
                range(0x101000, 0x102000),
                ReservationProtection::from_bits(1).unwrap(),
            )
            .unwrap();
        complete(&mut child, protection);
        assert_eq!(
            child.source_ref_count(source.handle(), source.generation()),
            0x4000
        );
        let retirement = child.munmap(range(0x102000, 0x103000)).unwrap();
        complete(&mut child, retirement);
        assert_eq!(
            child.source_ref_count(source.handle(), source.generation()),
            0x3000
        );
        let moved = child
            .mremap(
                range(0x103000, 0x104000),
                0x2000,
                MoveTarget::Fixed(0x110000),
            )
            .unwrap();
        complete(&mut child, moved);
        assert_eq!(
            child.source_ref_count(source.handle(), source.generation()),
            0x4000
        );
        let retirement = child.munmap(range(0x100000, 0x130000)).unwrap();
        complete(&mut child, retirement);
        assert_eq!(
            child.source_ref_count(source.handle(), source.generation()),
            0
        );
        assert_eq!(
            parent.source_ref_count(source.handle(), source.generation()),
            0x4000
        );
        assert_eq!(
            child.take_retired_host_backing().unwrap(),
            Some((source.handle(), source.generation()))
        );
        assert_eq!(child.take_retired_host_backing().unwrap(), None);
        assert_eq!(parent.take_retired_host_backing().unwrap(), None);
    }

    /// A source no node consumed (a refused or cancelled private file mmap)
    /// and one whose last node unmapped leave through the same retirement
    /// stream, and a thousand such cycles keep the source index empty.
    #[test]
    fn unconsumed_and_unmapped_sources_retire_and_keep_the_index_steady() {
        use core::num::NonZeroU64;
        let table = table();
        let mm = ReservationMm::new(43).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut root = table.lock(0, mm).unwrap();
        let source = |token: u64| {
            HostBackingIdentity::new(NonZeroU64::new(token).unwrap(), NonZeroU64::MIN, 0)
        };
        for cycle in 0..1000u64 {
            let unconsumed = source(2 * cycle + 1);
            let unmapped = source(2 * cycle + 2);
            root.retire_unused_source(unconsumed).unwrap();
            root.source_reserve(unmapped).unwrap();
            root.source_add(unmapped, 4096).unwrap();
            // A held source is never queued.
            root.retire_unused_source(unmapped).unwrap();
            root.source_sub(unmapped, 4096).unwrap();
            let mut retired = alloc::vec::Vec::new();
            while let Some(identity) = root.take_retired_host_backing().unwrap() {
                retired.push(identity);
            }
            retired.sort();
            assert_eq!(
                retired,
                [
                    (unconsumed.handle(), unconsumed.generation()),
                    (unmapped.handle(), unmapped.generation()),
                ]
            );
            assert_eq!(root.source_tree(), 0, "every retired source left the index");
        }
    }

    #[test]
    fn owner_source_index_avl_deletion_preserves_exact_generation_and_revival() {
        use core::num::NonZeroU64;
        let table = table();
        let mm = ReservationMm::new(42).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut root = table.lock(0, mm).unwrap();
        for token in 1..=128 {
            let source = HostBackingIdentity::new(
                NonZeroU64::new(token).unwrap(),
                NonZeroU64::new(1).unwrap(),
                0,
            );
            root.source_reserve(source).unwrap();
            root.source_add(source, 4096).unwrap();
        }
        for token in 1..=128 {
            let before = root.work;
            assert_eq!(
                root.source_ref_count(NonZeroU64::new(token).unwrap(), NonZeroU64::new(1).unwrap()),
                4096
            );
            assert!(root.work - before <= 9, "source lookup must be logarithmic");
        }
        let before = root.work;
        assert_eq!(root.take_retired_host_backing().unwrap(), None);
        assert!(
            root.work - before <= 1,
            "empty retirement queue must not scan sources"
        );
        for token in (1..=128).rev() {
            let source = HostBackingIdentity::new(
                NonZeroU64::new(token).unwrap(),
                NonZeroU64::new(1).unwrap(),
                0,
            );
            root.source_sub(source, 4096).unwrap();
        }
        let revived =
            HostBackingIdentity::new(NonZeroU64::new(64).unwrap(), NonZeroU64::new(1).unwrap(), 0);
        root.source_add(revived, 4096).unwrap();
        let mut retired = 0;
        while let Some((handle, generation)) = root.take_retired_host_backing().unwrap() {
            assert_ne!(handle.get(), 64);
            assert_eq!(generation.get(), 1);
            assert_eq!(root.source_ref_count(handle, generation), 0);
            retired += 1;
        }
        assert_eq!(retired, 127);
        assert_eq!(
            root.source_ref_count(revived.handle(), revived.generation()),
            4096
        );
        root.source_sub(revived, 4096).unwrap();
        assert_eq!(
            root.take_retired_host_backing().unwrap(),
            Some((revived.handle(), revived.generation()))
        );
        assert_eq!(root.take_retired_host_backing().unwrap(), None);
    }

    #[test]
    fn owner_file_child_protect_and_unmap_preserve_retained_source() {
        use core::num::NonZeroU64;
        let table = table();
        let parent_mm = ReservationMm::new(40).unwrap();
        let child_mm = ReservationMm::new(41).unwrap();
        table.publish(0, parent_mm, layout()).unwrap();
        table.publish(1, child_mm, layout()).unwrap();
        let source = HostBackingIdentity::new(
            NonZeroU64::new(17).unwrap(),
            NonZeroU64::new(3).unwrap(),
            0x8000,
        );
        let mut parent = table.lock(0, parent_mm).unwrap();
        parent
            .import_with_backing(
                range(0x100000, 0x104000),
                ReservationProtection::READ_WRITE,
                ReservationNodeFlags::PRIVATE.union(ReservationNodeFlags::FILE),
                source,
            )
            .unwrap();
        parent.finish_import().unwrap();
        let mut child = table.lock(1, child_mm).unwrap();
        parent.clone_into(&mut child).unwrap();
        let protection = child
            .mprotect(
                range(0x101000, 0x102000),
                ReservationProtection::from_bits(1).unwrap(),
            )
            .unwrap();
        complete(&mut child, protection);
        assert_eq!(
            child.mapping(0x101000).unwrap().host_backing,
            source.advance(0x1000)
        );
        let retirement = child.munmap(range(0x102000, 0x103000)).unwrap();
        complete(&mut child, retirement);
        assert!(child.mapping(0x102000).is_none());
        assert_eq!(
            child.mapping(0x103000).unwrap().host_backing,
            source.advance(0x3000)
        );
        let moved = child
            .mremap(
                range(0x103000, 0x104000),
                0x2000,
                MoveTarget::Fixed(0x110000),
            )
            .unwrap();
        complete(&mut child, moved);
        assert!(child.mapping(0x103000).is_none());
        assert_eq!(
            child.mapping(0x110000).unwrap().host_backing,
            source.advance(0x3000)
        );
        let copied = child
            .mremap(
                range(0x110000, 0x112000),
                0x2000,
                MoveTarget::KeepSource(Some(0x120000)),
            )
            .unwrap();
        complete(&mut child, copied);
        assert_eq!(
            child.mapping(0x120000).unwrap().host_backing,
            source.advance(0x3000)
        );
        let grown = child
            .mremap(range(0x110000, 0x112000), 0x3000, MoveTarget::InPlace)
            .unwrap();
        complete(&mut child, grown);
        let grown = child.mapping(0x112000).unwrap();
        assert_eq!(
            grown
                .host_backing
                .and_then(|backing| backing.advance(0x112000 - grown.range.start())),
            source.advance(0x5000)
        );
        assert_eq!(
            child.set_flags(
                range(0x110000, 0x113000),
                ReservationNodeFlags::WIPEONFORK,
                ReservationNodeFlags::EMPTY
            ),
            Err(Refusal::Invalid)
        );
        assert_eq!(
            parent.mapping(0x101000).unwrap().protection,
            ReservationProtection::READ_WRITE
        );
        assert!(parent.mapping(0x102000).is_some());
    }

    #[test]
    fn owner_fork_keeps_file_identity_and_split_offsets() {
        use carrick_core_abi::HostBackingIdentity;
        use core::num::NonZeroU64;
        let table = table();
        let a = ReservationMm::new(40).unwrap();
        let b = ReservationMm::new(41).unwrap();
        table.publish(0, a, layout()).unwrap();
        table.publish(1, b, layout()).unwrap();
        let source = HostBackingIdentity::new(
            NonZeroU64::new(17).unwrap(),
            NonZeroU64::new(3).unwrap(),
            0x8000,
        );
        let mut parent = table.lock(0, a).unwrap();
        parent
            .import_with_backing(
                range(0x100000, 0x104000),
                ReservationProtection::READ_WRITE,
                ReservationNodeFlags::PRIVATE,
                source,
            )
            .unwrap();
        parent.finish_import().unwrap();
        parent
            .set_flags(
                range(0x101000, 0x103000),
                ReservationNodeFlags::DONTFORK,
                ReservationNodeFlags::EMPTY,
            )
            .unwrap();
        assert_eq!(
            parent.mapping(0x101000).unwrap().host_backing,
            source.advance(0x1000)
        );
        assert_eq!(
            parent.mapping(0x103000).unwrap().host_backing,
            source.advance(0x3000)
        );
        let mut child = table.lock(1, b).unwrap();
        parent.clone_into(&mut child).unwrap();
        assert_eq!(child.mapping(0x100000).unwrap().host_backing, Some(source));
        assert!(child.mapping(0x101000).is_none());
        assert_eq!(
            child.mapping(0x103000).unwrap().host_backing,
            source.advance(0x3000)
        );
        assert_eq!(
            parent.mapping(0x101000).unwrap().host_backing,
            source.advance(0x1000)
        );
    }

    #[test]
    fn reservation_clone_is_linear_skips_dontfork_and_keeps_generations_independent() {
        #[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
        enum Row {
            Plain,
            AllDontfork,
            AlternatingDontforkWipeonfork,
            OpaqueMix,
        }
        let rw = ReservationProtection::READ_WRITE;
        for count in [1u64, 64, 1024] {
            for row in [
                Row::Plain,
                Row::AllDontfork,
                Row::AlternatingDontforkWipeonfork,
                Row::OpaqueMix,
            ] {
                let table = table();
                let a = ReservationMm::new(40).unwrap();
                let b = ReservationMm::new(41).unwrap();
                table.publish(0, a, layout()).unwrap();
                table.publish(1, b, layout()).unwrap();
                // Parent + child exceed the bootstrap pool at 1024 nodes.
                let mut backing = vec![0u8; 2 * 1024 * 1024];
                let allocator = carrick_el1::alloc::MetadataStorage::new();
                allocator
                    .admit_bootstrap_region(backing.as_mut_ptr() as u64, backing.len())
                    .unwrap();
                table
                    .lock(0, a)
                    .unwrap()
                    .provision_metadata(&allocator)
                    .unwrap();
                let mut parent = table.lock_identity_for_test(0, a).unwrap();
                let flags_for = |i: u64| match row {
                    Row::Plain => ReservationNodeFlags::ANONYMOUS_PRIVATE,
                    Row::AllDontfork => ReservationNodeFlags::ANONYMOUS_PRIVATE
                        .union(ReservationNodeFlags::DONTFORK),
                    Row::AlternatingDontforkWipeonfork => ReservationNodeFlags::ANONYMOUS_PRIVATE
                        .union(if i.is_multiple_of(2) {
                            ReservationNodeFlags::DONTFORK
                        } else {
                            ReservationNodeFlags::WIPEONFORK
                        }),
                    Row::OpaqueMix if i.is_multiple_of(3) => ReservationNodeFlags::EMPTY,
                    Row::OpaqueMix => ReservationNodeFlags::ANONYMOUS_PRIVATE,
                };
                for i in 0..count {
                    let start = 0x100000 + i * 0x2000;
                    parent
                        .import_with(range(start, start + 0x1000), rw, flags_for(i))
                        .unwrap();
                }
                parent.finish_import().unwrap();
                let parent_generation = parent.generation();
                let mut child = table.lock_identity_for_test(1, b).unwrap();
                let child_generation = child.generation();
                parent.work = 0;
                parent.clone_into(&mut child).unwrap();
                let work = parent.work;
                assert!(
                    work <= 12 * count as usize + 4,
                    "{row:?}: {work} visits for {count} parent nodes"
                );
                assert_eq!(parent.generation(), parent_generation);
                assert!(child.is_admitted());
                let kept: std::vec::Vec<u64> = (0..count)
                    .filter(|i| !flags_for(*i).contains(ReservationNodeFlags::DONTFORK))
                    .collect();
                let mut seen = std::vec::Vec::new();
                child
                    .observe_mappings(&mut |m| seen.push((m.range.start(), m.flags)))
                    .unwrap();
                assert_eq!(
                    seen,
                    kept.iter()
                        .map(|i| (0x100000 + i * 0x2000, flags_for(*i)))
                        .collect::<std::vec::Vec<_>>(),
                    "{row:?}"
                );
                let root = child.read(child.state().tree);
                assert!(root.height as u64 <= (kept.len() as u64 + 1).ilog2() as u64 + 1);
                assert_eq!(root.bytes, kept.len() as u64 * 0x1000);
                let child_generation = {
                    assert_ne!(child.generation(), child_generation);
                    child.generation()
                };
                // Independent generations: a parent edit is invisible to the
                // child and vice versa.
                parent
                    .retire_opaque(range(0x100000, 0x100000 + count * 0x2000))
                    .unwrap();
                assert!(parent.mapping(0x100000).is_none());
                assert_eq!(child.generation(), child_generation);
                if let Some(first) = kept.first() {
                    let va = 0x100000 + first * 0x2000;
                    assert!(child.mapping(va).is_some());
                    child.retire_opaque(range(va, va + 0x1000)).unwrap();
                    assert!(child.mapping(va).is_none());
                }
                assert!(parent.observe_mappings(&mut |_| panic!()).is_ok());
            }
        }
    }

    /// Nodes in the smallest AVL tree of `height`: N(h) = N(h-1) + N(h-2) + 1.
    fn minimal_avl_nodes(height: u32) -> usize {
        let (mut shorter, mut taller) = (0usize, 1usize);
        if height == 0 {
            return 0;
        }
        for _ in 1..height {
            (shorter, taller) = (taller, taller + shorter + 1);
        }
        taller
    }
    fn in_order_ids(g: &mut Reservations<'_>, id: u32, out: &mut Vec<u32>) {
        if id == 0 {
            return;
        }
        let n = g.read(id);
        in_order_ids(g, n.left, out);
        out.push(id);
        in_order_ids(g, n.right, out);
    }
    /// Relink `ids` (already in address order) into the minimal AVL tree of
    /// `height`, a Fibonacci tree: each left subtree one level taller than
    /// its right sibling. A valid AVL tree, as tall as `ids.len()` nodes allow.
    fn fibonacci_shape(g: &mut Reservations<'_>, ids: &[u32], height: u32) -> u32 {
        assert_eq!(ids.len(), minimal_avl_nodes(height));
        if height == 0 {
            return 0;
        }
        let left_len = minimal_avl_nodes(height - 1);
        let left = fibonacci_shape(g, &ids[..left_len], height - 1);
        let right = fibonacci_shape(g, &ids[left_len + 1..], height.saturating_sub(2));
        let id = ids[left_len];
        let mut n = g.read(id);
        n.left = left;
        n.right = right;
        g.write(id, n);
        g.fix(id)
    }
    /// Check AVL balance, stored heights and strictly increasing
    /// `(start, end)` keys in order; return the height.
    fn checked_avl_height(g: &mut Reservations<'_>, tree: u32) -> u32 {
        fn balanced(g: &mut Reservations<'_>, id: u32) -> u32 {
            if id == 0 {
                return 0;
            }
            let n = g.read(id);
            let left = balanced(g, n.left);
            let right = balanced(g, n.right);
            assert!(
                left.abs_diff(right) <= 1,
                "node {id} unbalanced: {left} vs {right}"
            );
            assert_eq!(n.height, 1 + left.max(right), "node {id} stale height");
            n.height
        }
        let mut ids = Vec::new();
        in_order_ids(g, tree, &mut ids);
        let keys: Vec<(u64, u64)> = ids
            .iter()
            .map(|id| {
                let n = g.read(*id);
                (n.start, n.end)
            })
            .collect();
        assert!(
            keys.windows(2).all(|pair| pair[0] < pair[1]),
            "keys out of order"
        );
        balanced(g, tree)
    }

    /// #705: a fork of an MM whose reservation tree is AVL height 20 (the
    /// Fibonacci tree of 17710 mappings, each with its own retained host
    /// source) copies the exact mapping sequence and source references into
    /// an independent, balanced child. Every walk runs over an explicit work
    /// stack: one activation of each is ever live, however tall the tree, so
    /// no fork, observation or retirement recurses on the 16 KiB EL1 stack.
    #[test]
    fn reservation_fork_of_a_height_twenty_tree_is_exact_and_never_recurses() {
        use core::num::NonZeroU64;
        use walk_probe::Walk;
        const HEIGHT: u32 = 20;
        let count = minimal_avl_nodes(HEIGHT);
        assert_eq!(count, 17710);
        let rw = ReservationProtection::READ_WRITE;
        let flags = ReservationNodeFlags::PRIVATE.union(ReservationNodeFlags::FILE);
        let source = |i: usize| {
            HostBackingIdentity::new(
                NonZeroU64::new(i as u64 + 1).unwrap(),
                NonZeroU64::new(7).unwrap(),
                0,
            )
        };
        let start = |i: usize| 0x100000 + i as u64 * 0x2000;
        let table = table();
        let parent_mm = ReservationMm::new(60).unwrap();
        let child_mm = ReservationMm::new(61).unwrap();
        table.publish(0, parent_mm, layout()).unwrap();
        table.publish(1, child_mm, layout()).unwrap();
        // Parent mappings and sources, child copies and sources.
        let banks = (4 * count).div_ceil(storage::BANK_NODES);
        let bank_bytes = storage::BANK_NODES * core::mem::size_of::<Node>();
        let mut backing = vec![0u8; (banks + 1) * (bank_bytes + 4096)];
        let allocator = carrick_el1::alloc::MetadataStorage::new();
        allocator
            .admit_bootstrap_region(backing.as_mut_ptr() as u64, backing.len())
            .unwrap();
        for bank in 0..banks {
            let provisioned = table
                .lock_identity_for_test(0, parent_mm)
                .unwrap()
                .provision_metadata(&allocator);
            assert_eq!(
                provisioned,
                Ok(()),
                "bank {bank} of {banks}, {bank_bytes} bytes each"
            );
        }
        let mut parent = table.lock_identity_for_test(0, parent_mm).unwrap();
        for i in 0..count {
            parent
                .import_with_backing(range(start(i), start(i) + 0x1000), rw, flags, source(i))
                .unwrap();
        }
        let mut ids = Vec::new();
        let tree = parent.state().tree;
        in_order_ids(&mut parent, tree, &mut ids);
        assert_eq!(ids.len(), count);
        let tree = fibonacci_shape(&mut parent, &ids, HEIGHT);
        parent.state_mut().tree = tree;
        assert_eq!(checked_avl_height(&mut parent, tree), HEIGHT);
        parent.finish_import().unwrap();

        walk_probe::reset();
        let mut parent_rows = Vec::new();
        parent
            .observe_mappings(&mut |m| parent_rows.push((m.range, m.protection, m.flags)))
            .unwrap();
        assert_eq!(
            parent_rows,
            (0..count)
                .map(|i| (range(start(i), start(i) + 0x1000), rw, flags))
                .collect::<Vec<_>>()
        );
        assert_eq!(walk_probe::peak(Walk::Observe), 1, "observation recursed");

        let mut child = table.lock_identity_for_test(1, child_mm).unwrap();
        walk_probe::reset();
        parent.clone_into(&mut child).unwrap();
        for walk in [Walk::Copy, Walk::SourceInsert, Walk::Build] {
            assert_eq!(walk_probe::peak(walk), 1, "fork {walk:?} recursed");
        }
        assert!(child.is_admitted());
        let mut child_rows = Vec::new();
        child
            .observe_mappings(&mut |m| child_rows.push((m.range, m.protection, m.flags)))
            .unwrap();
        assert_eq!(child_rows, parent_rows);
        let child_tree = child.state().tree;
        let child_height = checked_avl_height(&mut child, child_tree);
        assert!(
            child_height <= (count as u32 + 1).next_power_of_two().ilog2(),
            "child tree height {child_height} is not balanced"
        );
        let source_tree = child.source_tree();
        let source_height = checked_avl_height(&mut child, source_tree);
        assert!(
            source_height < HEIGHT,
            "child source index height {source_height}"
        );
        for i in 0..count {
            let s = source(i);
            assert_eq!(child.source_ref_count(s.handle(), s.generation()), 0x1000);
            assert_eq!(parent.source_ref_count(s.handle(), s.generation()), 0x1000);
        }
        // Independent generations: the child's unmap leaves the parent whole.
        let last = count - 1;
        child
            .retire_opaque(range(start(last), start(last) + 0x1000))
            .unwrap();
        assert!(child.mapping(start(last)).is_none());
        assert!(parent.mapping(start(last)).is_some());

        walk_probe::reset();
        child.retire().unwrap();
        parent.retire().unwrap();
        assert_eq!(walk_probe::peak(Walk::Release), 1, "retirement recursed");
    }

    #[test]
    fn reservation_clone_refuses_busy_parent_or_populated_child() {
        let table = table();
        let mut parent = admitted(&table, 0, 50);
        let mut child = admitted(&table, 1, 51);
        assert_eq!(parent.clone_into(&mut child), Err(Refusal::Stale));
        drop(child);
        let mm = ReservationMm::new(52).unwrap();
        table.publish(2, mm, layout()).unwrap();
        let mut child = table.lock(2, mm).unwrap();
        let d = parent
            .mmap(
                Placement::Anywhere,
                0x1000,
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
        assert_eq!(parent.clone_into(&mut child), Err(Refusal::Busy));
        complete(&mut parent, d);
        parent.clone_into(&mut child).unwrap();
        assert!(child.mapping(0x100000).is_some());
    }

    #[test]
    fn build_balanced_refuses_on_stack_overflow() {
        let table = table();
        let mut g = admitted(&table, 0, 15);
        let mut cursor = 42;
        let len = 1usize << (super::BUILD_DEPTH + 1);
        assert_eq!(g.build_balanced(len, &mut cursor), Err(Refusal::Invalid));
        assert_eq!(cursor, 42);
    }

    #[test]
    fn reservation_clone_into_partial_failure_restores_pool_and_source_tree() {
        let table = table();
        let parent_mm = ReservationMm::new(60).unwrap();
        let child_mm = ReservationMm::new(61).unwrap();
        table.publish(0, parent_mm, layout()).unwrap();
        table.publish(1, child_mm, layout()).unwrap();
        let mut parent = table.lock(0, parent_mm).unwrap();

        // Populate parent with multiple mappings that have host backing.
        let mappings = 8;
        for i in 0..mappings {
            let source = HostBackingIdentity::new(
                core::num::NonZeroU64::new(100 + i).unwrap(),
                core::num::NonZeroU64::new(1).unwrap(),
                0x1000,
            );
            parent
                .import_with_backing(
                    range(0x100000 + i * 0x2000, 0x100000 + i * 0x2000 + 0x1000),
                    ReservationProtection::READ_WRITE,
                    ReservationNodeFlags::PRIVATE.union(ReservationNodeFlags::FILE),
                    source,
                )
                .unwrap();
        }
        parent.finish_import().unwrap();

        let count_free = |g: &Reservations<'_>| -> usize {
            let mut nodes = Vec::new();
            while let Ok(node) = g.pool_node() {
                nodes.push(node);
            }
            let count = nodes.len();
            for node in nodes {
                table.release(node, g.banks);
            }
            count
        };

        let initial_free = count_free(&parent);

        // Exhaust the pool until only enough nodes remain for:
        // - HOST_RESERVE (8)
        // - 1 copied mapping node + 1 source tree node
        // So the subsequent mapping copy will exhaust the pool.
        let mut held = Vec::new();
        let budget = (HOST_RESERVE as usize) + 2;
        while count_free(&parent) > budget {
            held.push(parent.pool_node().unwrap());
        }

        let free_before = count_free(&parent);
        assert_eq!(free_before, budget);

        let mut child = table.lock(1, child_mm).unwrap();
        assert_eq!(
            parent.clone_into(&mut child),
            Err(Refusal::MetadataRequired)
        );

        // Assert child source tree is left empty and child is not admitted
        assert_eq!(child.source_tree(), 0);
        assert!(!child.is_admitted());

        // Assert the pool free count is restored to what it was before clone_into
        let free_after = count_free(&parent);
        assert_eq!(
            free_after, free_before,
            "pool free count was not restored after failed clone_into"
        );

        // Release all held nodes and verify pool returned to full capacity
        for node in held {
            table.release(node, parent.banks);
        }
        assert_eq!(count_free(&parent), initial_free);
    }

    /// An exec successor's image lies outside heap and arena (a PIE at
    /// 0x88_0000_0000). The root owns it only where its import marked the
    /// nodes `IMAGE`: a private file row outside the layout without that
    /// mark stays the host's, however editable its flags look.
    #[test]
    fn only_imported_image_nodes_outside_the_layout_are_root_edited() {
        use core::num::NonZeroU64;
        let table = table();
        let mm = ReservationMm::new(5).unwrap();
        table.publish(1, mm, layout()).unwrap();
        let mut g = table.lock(1, mm).unwrap();
        let file = ReservationNodeFlags::PRIVATE.union(ReservationNodeFlags::FILE);
        let source =
            |token| HostBackingIdentity::new(NonZeroU64::new(token).unwrap(), NonZeroU64::MIN, 0);
        let image = range(0x2000_0000, 0x2000_4000);
        g.import_with_backing(
            image,
            ReservationProtection::READ_WRITE,
            file.union(ReservationNodeFlags::IMAGE),
            source(3),
        )
        .unwrap();
        // Same flags and source shape, outside the layout, not an image.
        let foreign = range(0x3000_0000, 0x3000_1000);
        g.import_with_backing(foreign, ReservationProtection::READ_WRITE, file, source(4))
            .unwrap();
        g.finish_import().unwrap();
        assert_eq!(
            g.mprotect(foreign, ReservationProtection::READ),
            Err(Refusal::ForeignMapping),
            "an unmarked row outside the layout is the host's"
        );
        let relro = range(0x2000_1000, 0x2000_2000);
        let decision = g.mprotect(relro, ReservationProtection::READ).unwrap();
        assert!(
            matches!(decision, Decision::Work(_)),
            "the successor's RELRO is its root's edit"
        );
        complete(&mut g, decision);
        assert_eq!(
            g.mapping(0x2000_1000).map(|m| m.protection),
            Some(ReservationProtection::READ)
        );
        assert_eq!(
            g.mprotect(range(0x2000_3000, 0x2000_5000), ReservationProtection::READ),
            Err(Refusal::ForeignMapping),
            "a range running past the image"
        );
        // No admitted edit can mint image ownership.
        assert_eq!(
            g.import_with(
                range(0x4000_0000, 0x4000_1000),
                ReservationProtection::READ,
                file.union(ReservationNodeFlags::IMAGE)
            ),
            Err(Refusal::Stale)
        );
        let decision = g.munmap(range(0x2000_0000, 0x2000_1000)).unwrap();
        assert!(
            matches!(decision, Decision::Work(_)),
            "unmap is the root's edit"
        );
    }

    #[test]
    fn reservation_out_of_layout_hint_forwards_instead_of_relocating() {
        let table = table();
        let mm = ReservationMm::new(1).unwrap();
        table.publish(1, mm, layout()).unwrap();
        let mut g = table.lock(1, mm).unwrap();
        g.finish_import().unwrap();
        // Go's arena probe: the host honours free hints outside Carrick's
        // arenas with alias VAs, so the root must not pick a first-fit VA.
        for hint in [0xc0_0000_0000u64, 0x0fff_f000, !4095u64] {
            assert_eq!(
                g.mmap(
                    Placement::Hint(hint),
                    0x4000,
                    ReservationProtection::READ_WRITE
                ),
                Err(Refusal::ForeignMapping),
                "hint {hint:#x}"
            );
            assert!(g.pending().is_none());
        }
        // A free in-layout hint is still honoured exactly.
        let d = g
            .mmap(
                Placement::Hint(0x200000),
                0x4000,
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
        assert_eq!(complete(&mut g, d), 0x200000);
    }

    #[test]
    fn reservation_metadata_pressure_preserves_old_mapping_and_retirement_progress() {
        let table = table();
        let mm = ReservationMm::new(1).unwrap();
        table.publish(1, mm, layout()).unwrap();
        let mut model = table.lock(1, mm).unwrap();
        model
            .import(
                ReservationRange::new(0x100000, 0x103000).unwrap(),
                ReservationProtection::READ_WRITE,
                true,
            )
            .unwrap();
        model.finish_import().unwrap();
        // Represent an exhausted metadata grant: no semantic allocation limit
        // changes, and the pending operation must never become Linux ENOMEM.
        table.allocated.store(NODES as u32, Ordering::Relaxed);
        let generation = model.generation();
        assert_eq!(
            model.munmap(ReservationRange::new(0x101000, 0x102000).unwrap()),
            Err(Refusal::MetadataRequired)
        );
        assert_eq!(model.generation(), generation);
        assert!(model.pending().is_none());
        assert!(model.mapping(0x101000).is_some());
        let d = model
            .munmap(ReservationRange::new(0x100000, 0x103000).unwrap())
            .unwrap();
        complete(&mut model, d);
        let d = model
            .mmap(Placement::Anywhere, 4096, ReservationProtection::READ_WRITE)
            .unwrap();
        assert_eq!(complete(&mut model, d), 0x100000);
    }

    #[test]
    fn reservation_incarnations_never_join_retired_memory() {
        let table = table();
        let mut g = admitted(&table, 0, 12);
        let rw = ReservationProtection::READ_WRITE;
        let inc = |g: &mut Reservations<'_>, va: u64| g.node(va).unwrap().1;
        let d = g.mmap(Placement::Fixed(0x100000), 0x2000, rw).unwrap();
        complete(&mut g, d);
        // Nothing retired yet: an adjacent mapping joins the incarnation
        // and the two coalesce into one node.
        let d = g.mmap(Placement::Fixed(0x102000), 0x1000, rw).unwrap();
        complete(&mut g, d);
        let first = inc(&mut g, 0x100000);
        assert_eq!(inc(&mut g, 0x102000), first);
        assert_eq!(
            g.mapping(0x102000).unwrap().range,
            range(0x100000, 0x103000)
        );
        // A retire anywhere taints every incarnation minted so far.
        let d = g.mmap(Placement::Fixed(0x110000), 0x1000, rw).unwrap();
        complete(&mut g, d);
        let d = g.munmap(range(0x110000, 0x111000)).unwrap();
        complete(&mut g, d);
        let d = g.mmap(Placement::Fixed(0x103000), 0x1000, rw).unwrap();
        complete(&mut g, d);
        let fresh = inc(&mut g, 0x103000);
        assert_ne!(fresh, first);
        // One Linux mapping, two incarnations.
        let mut seen = std::vec::Vec::new();
        g.observe_mappings(&mut |m| seen.push(m.range)).unwrap();
        assert_eq!(seen, [range(0x100000, 0x104000)]);
        let mut nodes = std::vec::Vec::new();
        g.observe_nodes(range(0x100000, 0x104000), &mut |m, i| {
            nodes.push((m.range, i))
        })
        .unwrap();
        assert_eq!(
            nodes,
            [
                (range(0x100000, 0x103000), first),
                (range(0x103000, 0x104000), fresh)
            ]
        );
        // mprotect splits and rejoins keep the incarnation.
        let d = g
            .mprotect(range(0x101000, 0x102000), ReservationProtection::NONE)
            .unwrap();
        complete(&mut g, d);
        assert_eq!(inc(&mut g, 0x101000), first);
        assert_eq!(inc(&mut g, 0x102000), first);
        let d = g.mprotect(range(0x101000, 0x102000), rw).unwrap();
        complete(&mut g, d);
        assert_eq!(
            g.mapping(0x101000).unwrap().range,
            range(0x100000, 0x103000)
        );
        // A retired page recreated between live pages is a new incarnation.
        let d = g.munmap(range(0x101000, 0x102000)).unwrap();
        complete(&mut g, d);
        let d = g.mmap(Placement::Fixed(0x101000), 0x1000, rw).unwrap();
        complete(&mut g, d);
        let recreated = inc(&mut g, 0x101000);
        assert_ne!(recreated, first);
        assert_ne!(recreated, fresh);
        assert_eq!(inc(&mut g, 0x100000), first);
        assert_eq!(inc(&mut g, 0x102000), first);
        // mremap sees the Linux mapping, not the incarnations.
        let d = g
            .mremap(range(0x100000, 0x104000), 0x5000, MoveTarget::MayMove)
            .unwrap();
        assert_eq!(complete(&mut g, d), 0x100000);
        assert_eq!(g.mapping(0x104000).unwrap().protection, rw);
    }

    #[test]
    fn reservation_range_charges_and_high_water_are_logarithmic() {
        for count in [16u64, 512] {
            let table = table();
            let mm = ReservationMm::new(1).unwrap();
            table.publish(1, mm, layout()).unwrap();
            let mut g = table.lock(1, mm).unwrap();
            for i in 0..count {
                let start = 0x100000 + i * 0x2000;
                let prot = if i % 3 == 0 {
                    ReservationProtection::NONE
                } else {
                    ReservationProtection::READ_WRITE
                };
                let flags = if i % 5 == 0 {
                    ReservationNodeFlags::ANONYMOUS_PRIVATE.union(ReservationNodeFlags::LOCKED)
                } else {
                    ReservationNodeFlags::ANONYMOUS_PRIVATE
                };
                g.import_with(range(start, start + 0x1000), prot, flags)
                    .unwrap();
            }
            g.finish_import().unwrap();
            let height = g.read(g.state().tree).height as usize;
            // Brute force over every node, then the one-descent answers.
            let query = range(0x100000 + 0x7000, 0x100000 + 0x13000);
            let mut expected = Charges::default();
            g.observe_nodes(range(0x100000, 0x1000000), &mut |m, _| {
                let bytes = m
                    .range
                    .end()
                    .min(query.end())
                    .saturating_sub(m.range.start().max(query.start()));
                expected.bytes += bytes;
                if m.flags.charges_data(m.protection) {
                    expected.data += bytes;
                }
                if m.flags.contains(ReservationNodeFlags::LOCKED) {
                    expected.locked += bytes;
                }
            })
            .unwrap();
            g.work = 0;
            assert_eq!(g.charges_within(query), expected);
            assert!(g.work <= 4 * (height + 1), "{} reads at {count}", g.work);
            g.work = 0;
            let last = g.last_mapping_within(range(0x100000, 0x1000000)).unwrap();
            assert_eq!(last.range.start(), 0x100000 + (count - 1) * 0x2000);
            assert!(g.work <= height + 1);
            g.work = 0;
            assert_eq!(g.charges().bytes, count * 0x1000);
            assert_eq!(g.work, 1);
        }
    }

    #[test]
    fn reservation_admission_secures_one_forwarding_request() {
        let table = table();
        let mut g = admitted(&table, 0, 13);
        assert_eq!(g.host_reserve(), HOST_RESERVE);
        let child_mm = ReservationMm::new(14).unwrap();
        table.publish(1, child_mm, layout()).unwrap();
        let mut child = table.lock(1, child_mm).unwrap();
        g.clone_into(&mut child).unwrap();
        assert_eq!(child.host_reserve(), HOST_RESERVE);
        g.retire().unwrap();
        child.retire().unwrap();
        let _reused_parent = admitted(&table, 0, 15);
        let _reused_child = admitted(&table, 1, 16);
        assert_eq!(table.allocated.load(Ordering::Relaxed), 2 * HOST_RESERVE);
    }

    #[test]
    fn image_import_rolls_back_only_the_unpublished_successor() {
        let table = table();
        let mut old = admitted(&table, 0, 13);
        old.insert_opaque(
            range(0x200000, 0x204000),
            ReservationProtection::READ_WRITE,
            ReservationNodeFlags::PRIVATE,
        )
        .unwrap();
        let old_charges = old.charges();
        let successor = ReservationMm::new(14).unwrap();
        table.publish(1, successor, layout()).unwrap();
        let mut new = table.lock(1, successor).unwrap();
        let before = table.allocated.load(Ordering::Relaxed);
        let row = ImportedMapping {
            range: range(0x300000, 0x304000),
            protection: ReservationProtection::READ_WRITE,
            flags: ReservationNodeFlags::ANONYMOUS_PRIVATE,
            backing: None,
        };
        let source = HostBackingIdentity::new(
            core::num::NonZeroU64::new(17).unwrap(),
            core::num::NonZeroU64::new(3).unwrap(),
            0,
        );
        let file = ImportedMapping {
            range: range(0x400000, 0x404000),
            flags: ReservationNodeFlags::PRIVATE.union(ReservationNodeFlags::FILE),
            backing: Some(source),
            ..row
        };
        assert_eq!(
            new.import_image(layout(), [row, file], |_| Err(Refusal::Invalid)),
            Err(Refusal::Invalid)
        );
        assert!(!new.is_admitted());
        assert_eq!(new.charges().bytes, 0);
        assert_eq!(
            new.source_ref_count(source.handle(), source.generation()),
            0
        );
        // `allocated` is the pool high-water mark, not its live population.
        // Exhaust the free pool to prove the refused import returned its node.
        let nodes: Vec<_> = (before as usize..NODES)
            .map(|_| new.pool_node().expect("rollback returned every image node"))
            .collect();
        assert_eq!(new.pool_node(), Err(Refusal::MetadataRequired));
        for node in nodes {
            table.release(node, new.banks);
        }
        assert!(old.is_admitted());
        assert_eq!(old.charges(), old_charges);
        new.import_image(layout(), [row, file], |_| Ok((0, 0)))
            .unwrap();
        assert!(new.is_admitted());
        assert_eq!(new.charges().bytes, 0x8000);
        assert_eq!(
            new.source_ref_count(source.handle(), source.generation()),
            0x4000
        );
        assert_eq!(
            new.import_image(layout(), [], |_| panic!(
                "admitted roots cannot be reimported"
            )),
            Err(Refusal::Stale)
        );
        assert_eq!(new.charges().bytes, 0x8000);
        assert_eq!(
            new.source_ref_count(source.handle(), source.generation()),
            0x4000
        );
        assert_eq!(old.charges(), old_charges);
    }

    #[test]
    fn reservation_failed_admission_returns_import_and_reserve_nodes() {
        let table = table();
        let mm = ReservationMm::new(13).unwrap();
        table.publish(0, mm, layout()).unwrap();
        let mut g = table.lock(0, mm).unwrap();
        for page in 0..NODES {
            g.import_with(
                range(0x100000 + page as u64 * 8192, 0x101000 + page as u64 * 8192),
                ReservationProtection::READ_WRITE,
                ReservationNodeFlags::ANONYMOUS_PRIVATE,
            )
            .unwrap();
        }
        assert_eq!(g.finish_import(), Err(Refusal::MetadataRequired));
        assert!(!g.is_admitted());
        assert_eq!(g.host_reserve(), 0);
        g.abort_import().unwrap();
        let nodes: Vec<_> = (0..NODES)
            .map(|_| g.pool_node().expect("every imported node returned"))
            .collect();
        assert_eq!(g.pool_node(), Err(Refusal::MetadataRequired));
        for node in nodes {
            table.release(node, g.banks);
        }
    }

    #[test]
    fn reservation_host_reserve_covers_host_commits_at_exhaustion() {
        let table = table();
        let mut g = admitted(&table, 0, 13);
        g.secure_host_nodes(HOST_RESERVE).unwrap();
        assert_eq!(g.host_reserve(), HOST_RESERVE);
        let rw = ReservationProtection::READ_WRITE;
        let r = ReservationProtection::from_bits(1).unwrap();
        g.insert_opaque(range(0x200000, 0x204000), r, ReservationNodeFlags::PRIVATE)
            .unwrap();
        // Exhaust the shared pool with guest-venue mappings.
        let mut page = 0;
        loop {
            let prot = if page % 2 == 0 { rw } else { r };
            match g.mmap(Placement::Fixed(0x300000 + page * 0x2000), 0x1000, prot) {
                Ok(d) => {
                    complete(&mut g, d);
                    page += 1;
                }
                Err(Refusal::MetadataRequired) => break,
                Err(other) => panic!("{other:?}"),
            }
        }
        // Guest-venue frees never refill the host reserve.
        assert_eq!(g.host_reserve(), HOST_RESERVE);
        // A host commit that splits needs nodes the pool no longer has.
        g.retire_opaque(range(0x201000, 0x202000)).unwrap();
        assert_eq!(g.host_reserve(), HOST_RESERVE - 1);
        g.insert_opaque(range(0x201000, 0x202000), rw, ReservationNodeFlags::PRIVATE)
            .unwrap();
        assert_eq!(g.host_reserve(), HOST_RESERVE - 2);
        // Admission refuses what the reserve cannot cover, before any edit.
        assert_eq!(
            g.secure_host_nodes(HOST_RESERVE),
            Err(Refusal::MetadataRequired)
        );
        g.secure_host_nodes(0).unwrap();
        // The host's proposal can consume its admitted reserve even when
        // the guest shared pool has no node left.
        g.begin_host_proposal().unwrap();
        let decision = g.mmap(Placement::Fixed(0xe00000), 4096, rw).unwrap();
        complete(&mut g, decision);
        assert!(g.mapping(0xe00000).is_some());
        // Host retires refill the reserve first.
        g.retire_opaque(range(0x200000, 0x204000)).unwrap();
        assert_eq!(g.host_reserve(), HOST_RESERVE);
        g.secure_host_nodes(HOST_RESERVE).unwrap();
    }

    #[test]
    fn reserve_commit_decommit_range_lifecycle() {
        let table = table();
        let mm = ReservationMm::new(88).unwrap();
        let mut layout = layout();
        layout.arena = range(0x100000, 0x8000000);
        table.publish(0, mm, layout).unwrap();
        let mut g = table.lock(0, mm).unwrap();
        g.finish_import().unwrap();

        let reserve_span = range(0x200000, 0x4200000);
        let decision = g.reserve_range(reserve_span).unwrap();
        complete(&mut g, decision);

        assert!(g.is_reserved(reserve_span));
        assert!(!g.is_committed(reserve_span));

        let commit_span = range(0x200000, 0x201000);
        let decision = g
            .commit_range(commit_span, ReservationProtection::READ_WRITE)
            .unwrap();
        complete(&mut g, decision);

        assert!(g.is_reserved(reserve_span));
        assert!(g.is_committed(commit_span));
        assert!(!g.is_committed(reserve_span));

        let Decision::Work(request) = g.decommit_range(commit_span).unwrap() else {
            panic!("expected decommit transaction");
        };
        let slot = g.reserve_return(commit_span).unwrap();
        // SAFETY: this root fixture models a completed descriptor retirement;
        // inventory return remains owed until the host acknowledgement below.
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        g.complete_deferring_return(completion, slot).unwrap();
        let mut owed = Vec::new();
        g.observe_deferred_returns(&mut |extent| owed.push(extent));
        assert_eq!(owed.len(), 1);
        assert!(g.is_reserved(reserve_span));
        assert!(!g.is_committed(commit_span));
        // Physical return is still owed; this is not lock contention.
        assert_eq!(
            g.commit_range(commit_span, ReservationProtection::READ_WRITE),
            Err(Refusal::Busy)
        );
        assert_eq!(settle_all(&mut g), vec![ChunkAcknowledgement::Freed]);
        assert!(g.is_reserved(reserve_span));
        let decision = g
            .commit_range(commit_span, ReservationProtection::READ_WRITE)
            .unwrap();
        complete(&mut g, decision);
        assert!(g.is_committed(commit_span));
        let decision = g.decommit_range(commit_span).unwrap();
        complete(&mut g, decision);

        assert!(g.is_reserved(reserve_span));
        assert!(!g.is_committed(commit_span));
    }

    /// `MADV_DONTNEED` (#1846): a discard returns backing through the same
    /// owed return as a decommit, but every node keeps its protection, its
    /// bounds and its incarnation, and the proposal takes no spare node.
    #[test]
    fn discard_range_keeps_every_node_and_its_protection() {
        let table = table();
        let mm = ReservationMm::new(90).unwrap();
        let mut layout = layout();
        layout.arena = range(0x100000, 0x8000000);
        table.publish(0, mm, layout).unwrap();
        let mut g = table.lock(0, mm).unwrap();
        g.finish_import().unwrap();
        let chunk = range(0x200000, 0x240000);
        let guard = range(0x201000, 0x202000);
        let decision = g.reserve_range(chunk).unwrap();
        complete(&mut g, decision);
        let decision = g
            .commit_range(chunk, ReservationProtection::READ_WRITE)
            .unwrap();
        complete(&mut g, decision);
        let decision = g.commit_range(guard, ReservationProtection::NONE).unwrap();
        complete(&mut g, decision);
        let nodes = |g: &mut Reservations<'_>| {
            let mut nodes = Vec::new();
            g.observe_range(chunk, &mut |mapping| {
                nodes.push((mapping.range, mapping.protection, mapping.flags))
            })
            .unwrap();
            nodes
        };
        let before = nodes(&mut g);
        assert_eq!(before.len(), 3);
        let incarnation = g.node(chunk.start()).unwrap().1;

        let Decision::Work(request) = g.discard_range(range(0x200000, 0x203000)).unwrap() else {
            panic!("expected a discard transaction");
        };
        assert_eq!(request.operation, ReservationOperation::Discard);
        assert_eq!(
            g.state().pending.as_ref().unwrap().nodes,
            [0; 5],
            "no spare node"
        );
        let slot = g.reserve_return(request.range).unwrap();
        // SAFETY: this root fixture models a completed descriptor retirement;
        // inventory return remains owed until the host acknowledgement below.
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        assert_eq!(g.complete_deferring_return(completion, slot), Ok(0));
        assert_eq!(nodes(&mut g), before, "nodes and protections unchanged");
        assert_eq!(g.node(chunk.start()).unwrap().1, incarnation);
        // The owed range refuses a second discard until it settles.
        assert_eq!(g.discard_range(guard), Err(Refusal::Busy));
        assert_eq!(settle_all(&mut g), vec![ChunkAcknowledgement::Freed]);
        let decision = g.discard_range(guard).unwrap();
        complete(&mut g, decision);
        assert_eq!(nodes(&mut g), before);
        // A hole is refused before any proposal.
        assert_eq!(
            g.discard_range(range(0x23f000, 0x241000)),
            Err(Refusal::Hole)
        );
    }

    /// A free-aperture token names the MM that minted it: another MM
    /// refuses it (`Stale`) and keeps no proposal (#2950 review).
    #[test]
    fn external_hint_token_is_refused_on_another_mm() {
        let table = table();
        let hint = 0x2517_7424_0000;
        let token = {
            let minting = admitted(&table, 1, 90);
            minting
                .external_anonymous_hint(
                    Placement::Hint(hint),
                    0x1000,
                    u64::MAX,
                    AnonymousHintVenue::Ring,
                )
                .expect("a free high hint")
        };
        let mut other = admitted(&table, 0, 89);
        assert_eq!(
            other.prepare_external_anonymous(token, ReservationProtection::READ_WRITE),
            Err(Refusal::Stale)
        );
        assert!(other.pending().is_none());
        let own = other
            .external_anonymous_hint(
                Placement::Hint(hint),
                0x1000,
                u64::MAX,
                AnonymousHintVenue::Ring,
            )
            .expect("a free high hint");
        assert!(
            other
                .prepare_external_anonymous(own, ReservationProtection::READ_WRITE)
                .is_ok()
        );
    }

    /// `madvise` over an anonymous mapping placed at a free external hint
    /// (V8's wasm code space, #3811): the root discards it and edits its
    /// fork inheritance as inside the layout. A range that leaves the
    /// external mapping still refuses (`ForeignMapping`) with no proposal
    /// and the node unchanged.
    #[test]
    fn external_hint_mapping_takes_discard_and_fork_attribute_edits() {
        let table = table();
        let mut g = admitted(&table, 0, 89);
        let hint = 0x2a6f_f65d_d000;
        let mapped = range(hint, hint + 0x8000);
        let token = g
            .external_anonymous_hint(
                Placement::Hint(hint),
                mapped.len(),
                u64::MAX,
                AnonymousHintVenue::Ring,
            )
            .expect("a free high hint");
        let prepare = g
            .prepare_external_anonymous(token, ReservationProtection::NONE)
            .unwrap();
        complete(&mut g, prepare);
        let protect = g
            .mprotect(mapped, ReservationProtection::READ_WRITE_EXECUTE)
            .unwrap();
        complete(&mut g, protect);
        // The external mapping is one node; a refused or discarding edit
        // leaves its range, protection and attributes as they were.
        let snapshot = |g: &mut Reservations<'_>| {
            let m = g.mapping(hint).unwrap();
            assert!(g.mapping(hint + 0x8000).is_none());
            (m.range, m.protection.bits(), m.flags.bits())
        };

        let straddle = range(hint + 0x7000, hint + 0x9000);
        let before = snapshot(&mut g);
        assert_eq!(g.discard_range(straddle), Err(Refusal::ForeignMapping));
        assert_eq!(
            g.change_attributes(straddle, ReservationNodeFlags::DONTFORK, true),
            Err(Refusal::ForeignMapping)
        );
        assert!(g.pending().is_none());
        assert_eq!(snapshot(&mut g), before);

        let dontfork = g
            .change_attributes(mapped, ReservationNodeFlags::DONTFORK, true)
            .unwrap();
        complete(&mut g, dontfork);
        let node = g.mapping(hint).unwrap();
        assert!(node.flags.contains(ReservationNodeFlags::DONTFORK));
        assert!(
            node.flags
                .contains(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT)
        );
        let dofork = g
            .change_attributes(mapped, ReservationNodeFlags::DONTFORK, false)
            .unwrap();
        complete(&mut g, dofork);
        assert!(
            !g.mapping(hint)
                .unwrap()
                .flags
                .contains(ReservationNodeFlags::DONTFORK)
        );
        let before = snapshot(&mut g);
        let discard = g.discard_range(mapped).unwrap();
        complete(&mut g, discard);
        assert_eq!(snapshot(&mut g), before, "a discard keeps every node");
    }

    #[test]
    fn outside_layout_shared_window_allows_retire_protect_and_window_replace() {
        let nz = |v| core::num::NonZeroU64::new(v).unwrap();
        let table = table();
        let mut g = admitted(&table, 0, 93);
        let win_base = 0x100_0000_0000u64;
        let win_span = range(win_base, win_base + 0x2000);
        let first_page = range(win_base, win_base + 0x1000);
        let second_page = range(win_base + 0x1000, win_base + 0x2000);
        let win_flags = ReservationNodeFlags::FILE.union(ReservationNodeFlags::SHARED_WINDOW);
        let backing_a = HostBackingIdentity::new(nz(41), nz(1), 0x1000);
        let obj_a = carrick_core_abi::HostFileObjectIdentity::new(7, nz(1001));
        let backing_b = HostBackingIdentity::new(nz(42), nz(1), 0);
        let obj_b = carrick_core_abi::HostFileObjectIdentity::new(7, nz(2002));

        g.insert_opaque_backed(
            win_span,
            ReservationProtection::READ_WRITE,
            win_flags,
            Some(backing_a),
        )
        .unwrap();
        g.record_source_object(backing_a, obj_a).unwrap();

        // Straddling beyond the window or replacing with an anonymous mapping
        // outside layout stays ForeignMapping.
        assert_eq!(
            g.munmap(range(win_base + 0x1000, win_base + 0x3000)),
            Err(Refusal::ForeignMapping)
        );
        assert_eq!(
            g.mmap(
                Placement::Fixed(win_base),
                0x1000,
                ReservationProtection::READ_WRITE,
            ),
            Err(Refusal::ForeignMapping)
        );
        let Decision::Work(req) = g
            .mmap_private_file(
                Placement::Fixed(win_base),
                0x2000,
                ReservationProtection::READ_WRITE,
                backing_b,
                FileMapSharing::Shared,
            )
            .unwrap()
        else {
            panic!("expected Work proposal for outside-layout shared window replacement");
        };
        g.refuse(req).unwrap();
        assert_eq!(
            g.mmap_private_file(
                Placement::Fixed(win_base + 0x1000),
                0x2000,
                ReservationProtection::READ_WRITE,
                backing_b,
                FileMapSharing::Shared,
            ),
            Err(Refusal::ForeignMapping)
        );

        // mprotect inside the outside-layout shared window succeeds.
        let protect = g.mprotect(first_page, ReservationProtection::READ).unwrap();
        complete(&mut g, protect);
        assert_eq!(
            g.mapping(win_base).unwrap().protection,
            ReservationProtection::READ
        );

        // MAP_FIXED replacement with another shared file window keeps
        // SHARED_WINDOW and binds the replacement object identity.
        let replace = g
            .mmap_private_file(
                Placement::Fixed(win_base),
                0x1000,
                ReservationProtection::READ_WRITE,
                backing_b,
                FileMapSharing::Shared,
            )
            .unwrap();
        g.record_source_object(backing_b, obj_b).unwrap();
        complete(&mut g, replace);
        let replaced = g.mapping(win_base).unwrap();
        assert!(replaced.flags.contains(ReservationNodeFlags::SHARED_WINDOW));
        assert_eq!(replaced.host_backing, Some(backing_b));
        assert_eq!(g.source_object(backing_b), Some(obj_b));

        // munmap on both the replaced and original window pages succeeds.
        let retire_first = g.munmap(first_page).unwrap();
        complete(&mut g, retire_first);
        assert!(g.mapping(win_base).is_none());
        let retire_second = g.munmap(second_page).unwrap();
        complete(&mut g, retire_second);
        assert!(g.mapping(win_base + 0x1000).is_none());
    }

    #[test]
    fn outside_layout_fixed_prepare_retains_owner_provenance_and_admitted_opaque_rejects_it() {
        let table = table();
        let mut g = admitted(&table, 0, 89);

        // Admitted opaque inserts still refuse outside-layout root provenance.
        for bad_flag in [
            ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT,
            ReservationNodeFlags::IMAGE,
        ] {
            assert_eq!(
                g.insert_opaque(
                    range(0x7000_0000, 0x7000_1000),
                    ReservationProtection::READ,
                    ReservationNodeFlags::PRIVATE.union(bad_flag),
                ),
                Err(Refusal::Invalid)
            );
        }

        // Go `sysReserveOS` outside layout, then `sysMapOS` `MAP_FIXED` within it.
        let arena = range(0xc0_0000_0000, 0xc0_0400_0000);
        // No host proposal: the aperture token is the whole authority.
        // Below 1 TiB only the host venue, which checks its own VMA rows and
        // carrier windows, is offered the alias window.
        assert!(
            g.external_anonymous_hint(
                Placement::Hint(arena.start()),
                arena.len(),
                u64::MAX,
                AnonymousHintVenue::Ring,
            )
            .is_none()
        );
        let external = g
            .external_anonymous_hint(
                Placement::Hint(arena.start()),
                arena.len(),
                u64::MAX,
                AnonymousHintVenue::Host,
            )
            .expect("a free alias-window hint");
        assert_eq!(external.range(), arena);
        let reserve = g
            .prepare_external_anonymous(external, ReservationProtection::NONE)
            .unwrap();
        complete(&mut g, reserve);

        let sub = range(0xc0_0001_0000, 0xc0_0003_0000);
        let commit = g
            .mmap(
                Placement::Fixed(sub.start()),
                sub.len(),
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
        complete(&mut g, commit);
        let mapped = g.mapping(sub.start()).unwrap();
        assert!(mapped.anonymous);
        assert_eq!(mapped.protection, ReservationProtection::READ_WRITE);
        assert!(
            mapped
                .flags
                .contains(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT)
        );

        // Straddling past the owned reservation still forwards (`ForeignMapping`).
        assert_eq!(
            g.mmap(
                Placement::Fixed(arena.end() - 0x1000),
                0x2000,
                ReservationProtection::READ_WRITE,
            ),
            Err(Refusal::ForeignMapping)
        );

        // Cross-boundary protection and decommit still recognize the whole span.
        let protect = g
            .mprotect(
                range(0xc0_0000_f000, 0xc0_0003_1000),
                ReservationProtection::READ,
            )
            .unwrap();
        complete(&mut g, protect);
        let decommit = g.decommit_range(sub).unwrap();
        complete(&mut g, decommit);

        // A host-owned completion on an outside-layout prepare strips root-only flags.
        let host_sub = range(0xc0_0010_0000, 0xc0_0010_2000);
        let Decision::Work(request) = g
            .mmap(
                Placement::Fixed(host_sub.start()),
                host_sub.len(),
                ReservationProtection::READ_WRITE,
            )
            .unwrap()
        else {
            panic!("expected work");
        };
        // SAFETY: test fixture models completed host-alias descriptor installation.
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        g.complete_host_owned(completion).unwrap();
        let opaque = g.mapping(host_sub.start()).unwrap();
        assert!(!opaque.anonymous);
        assert!(!opaque.flags.intersects(
            ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT.union(ReservationNodeFlags::IMAGE)
        ));

        // Fixed anonymous replacements over an imported ELF `IMAGE` span still
        // forward (`ForeignMapping`) rather than masquerading as external hints.
        let mm2 = ReservationMm::new(90).unwrap();
        table.publish(1, mm2, layout()).unwrap();
        let mut g2 = table.lock(1, mm2).unwrap();
        let image = range(0x2000_0000, 0x2000_2000);
        g2.import_with(
            image,
            ReservationProtection::READ_WRITE,
            ReservationNodeFlags::ANONYMOUS_PRIVATE.union(ReservationNodeFlags::IMAGE),
        )
        .unwrap();
        g2.finish_import().unwrap();
        assert_eq!(
            g2.mmap(
                Placement::Fixed(image.start()),
                0x1000,
                ReservationProtection::READ_WRITE,
            ),
            Err(Refusal::ForeignMapping)
        );
    }
}

/// The neutral settlement routine's view of this root's journal
/// (`carrick_hal::return_settlement`).
impl<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
> ReturnJournal for Reservations<'_, Policy, Geometry, C>
{
    fn owed_returns(&self) -> Result<ReturnSettlementRequest, Refusal> {
        if !self.state().admitted {
            return Err(Refusal::Stale);
        }
        let mut request = ReturnSettlementRequest::new(self.mm);
        for owed in self.deferred() {
            request.push(owed)?;
        }
        Ok(request)
    }
    fn acknowledge_chunk(&mut self, chunk: SettledChunk) -> Result<ChunkAcknowledgement, Refusal> {
        Reservations::acknowledge_chunk(self, chunk)
    }
}

/// Whole-MM settlement of a retired root's owed returns, at table level: no
/// root guard exists for a retired MM, and nothing else touches its slots
/// (claims take only free slots, and no root publishes its key again).
impl<Policy, Geometry> RetiredReturns for SharedReservations<Policy, Geometry> {
    fn settle_whole_mm(&self, receipt: MmReleaseReceipt) -> Result<usize, Refusal> {
        let mm = receipt.mm().raw();
        let owed = || {
            self.deferred
                .iter()
                .filter(move |slot| slot.mm.load(Ordering::Acquire) == mm)
        };
        if self
            .roots
            .iter()
            .any(|root| root.key.load(Ordering::Acquire) == mm)
        {
            // The root has not retired: its returns are still its own to
            // settle, and they stay owed until the venue reruns its release
            // after that root retires. A root that owes nothing (a fork
            // rolled back before its child ran) needs no settlement.
            return match owed().next() {
                Some(_) => Err(Refusal::Busy),
                None => Ok(0),
            };
        }
        let mut freed = 0;
        for slot in owed() {
            slot.free(ReturnSettlement::whole_mm(&receipt));
            freed += 1;
        }
        Ok(freed)
    }
}

/// The settlement venue of VM-free tests: nothing to retire or apply.
#[cfg(test)]
struct NoBackingForTest;
#[cfg(test)]
impl OwedReturnRetirement for NoBackingForTest {
    type Prepared = ();
    type Error = core::convert::Infallible;
    fn prepare(&mut self, _: &ReturnSettlementRequest) -> Result<(), Self::Error> {
        Ok(())
    }
    fn apply(&mut self, (): ()) {}
}
/// Every extent `root` owes now, settled through the one mint of
/// acknowledgement authority (`retire_and_apply`), not yet acknowledged.
#[cfg(test)]
pub(crate) fn settled_for_test<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    root: &Reservations<'_, Policy, Geometry, C>,
) -> alloc::vec::Vec<SettledChunk> {
    let spaces = alloc::boxed::Box::new(carrick_sched_core::AddressSpaces::new());
    let request = ReturnJournal::owed_returns(root).unwrap();
    let excluded = spaces.unpublished(request.mm().raw()).unwrap();
    match request.retire_and_apply(
        &excluded,
        carrick_core_abi::SettlementBound::WholeRequest,
        &mut NoBackingForTest,
    ) {
        Ok(settled) => settled.expect("the exclusion names the request's MM"),
        Err(never) => match never {},
    }
    .into_chunks()
    .collect()
}
/// Settle and acknowledge every extent `root` owes now.
#[cfg(test)]
pub(crate) fn settle_all_for_test<
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
>(
    root: &mut Reservations<'_, Policy, Geometry, C>,
) -> alloc::vec::Vec<ChunkAcknowledgement> {
    settled_for_test(root)
        .into_iter()
        .map(|chunk| root.acknowledge_chunk(chunk).unwrap())
        .collect()
}

#[cfg(test)]
#[path = "root_notification_tests.rs"]
mod notification_tests;
