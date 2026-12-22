//! Stage-1 page-table walker binding over [`HardwareWalker`] (a [`Stage1Walker`]), [`LiveDescriptorWords`],
//! [`LinearPlacement`], [`ExtentTable`], and [`SoftTlb`].

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};

use carrick_mmu_core::stage1::{Stage1Leaf, Stage1Walker, WalkError};
use carrick_mmu_core::x86::descriptor_txn::{
    DEFAULT_MAX_PHY_ADDR, DescriptorRefusal, HardwareFaultClass, HardwareWalkConfig,
    HardwareWalkContext, HardwareWalker, LiveDescriptorWords, MAX_MAX_PHY_ADDR, MIN_MAX_PHY_ADDR,
};

use crate::domains::{
    Access, AuthenticatedGpa, CpuAccessMode, FrameGpa, GuestVa, OwnerGeneration, PAGE_BASE_MASK_4K,
    PAGE_OFFSET_MASK_4K, PAGE_SIZE_4K, PageFaultClass, PageFaultInfo, RootGpa, SoftCpuException,
    SoftTranslationError, Stage1Gpa, TranslatedLeaf, X86Page4K,
};
use crate::placement::{HostVa, LinearPlacement, PlacementError, X86HostPage4K};
use crate::retirement::{
    CommitRefused, PendingRetirement, SoftDomainHandle, SoftRequester, SoftSeatError, SoftVcpu,
    SoftVcpuSeat, commit_domain,
};
use crate::tlb::SoftTlb;
use carrick_core::mm::retirement::invalidation::{
    DomainCompletion, GenerationExhausted, InvalidationKind, ReclaimQueue, ReclaimTag,
};

/// Committed physical extent record used to authenticate `(Stage1Gpa, len, OwnerGeneration) -> AuthenticatedGpa`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentRecord {
    /// Starting 4 KiB-aligned frame GPA of the extent.
    pub base: FrameGpa,
    /// Byte length of the extent (multiple of 4 KiB).
    pub len_bytes: u64,
    /// Active owner generation for this extent.
    pub generation: OwnerGeneration,
}

impl ExtentRecord {
    /// Construct a new 4 KiB-aligned extent record.
    pub const fn new(base: FrameGpa, len_bytes: u64, generation: OwnerGeneration) -> Self {
        Self {
            base,
            len_bytes,
            generation,
        }
    }

    /// Exclusive end GPA of the extent.
    pub const fn end_gpa(self) -> u64 {
        self.base.raw().saturating_add(self.len_bytes)
    }

    /// Return `true` if `[gpa, gpa + len_bytes)` lies wholly inside this extent.
    pub const fn contains_span(self, gpa: u64, len_bytes: u64) -> bool {
        let Some(span_end) = gpa.checked_add(len_bytes) else {
            return false;
        };
        gpa >= self.base.raw() && span_end <= self.end_gpa()
    }
}

/// One identity a retirement took out of use. It stays refused for reuse
/// until the retirement's [`DomainCompletion`] releases it through
/// [`ExtentTable::reclaim`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetiredIdentity {
    /// A retired extent: no install may overlap its span or reuse its
    /// generation until completion, so none of its frames is re-owned while
    /// a peer can still translate to it.
    Extent(ExtentRecord),
    Root(RootGpa),
    RootGeneration(OwnerGeneration),
}

/// A new owner a replacement publishes only once the retirement it waits
/// on completes. Its span (or root) is reserved meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Deferred {
    Extent(ExtentRecord),
    RootGeneration(RootGpa, OwnerGeneration),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReclaimItem {
    Retired(RetiredIdentity),
    Publish(Deferred),
}

/// Why an [`ExtentTable`] edit was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentEditError {
    /// Nothing changed: the record is malformed or overlaps a live extent,
    /// a pending retirement or a deferred publication.
    Refused,
    /// Nothing changed: the requester is a member of another inventory.
    ForeignRequester,
    /// The edit is in place but its invalidation could not be requested: the
    /// domain's generation counter is exhausted. The table is now terminal:
    /// every seated CPU refuses to translate and every later edit returns
    /// [`Self::Terminal`].
    Exhausted,
    /// Nothing changed: the table went terminal on an earlier exhaustion.
    Terminal,
    /// Nothing changed: the owner to remove is a replacement not yet
    /// published (its predecessor's retirement is pending). Reclaim first.
    PublicationPending,
}

/// A retired value and the invalidation every soft vCPU owes for it.
#[derive(Debug)]
pub struct Retirement<T> {
    pub retired: T,
    pub pending: PendingRetirement,
}

/// What [`ExtentTable::reclaim`] released.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reclaimed {
    /// Retired identities that became reusable.
    pub identities: usize,
    /// Deferred replacements that became live.
    pub published: usize,
}

/// Identity of the inventory that authorizes physical frame generations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentTableId(core::num::NonZeroU64);

/// Monotonic layout and invalidation epochs of one [`ExtentTable`], bound to
/// its [`ExtentTableId`].
///
/// External code cannot forge or mutate an epoch snapshot:
///
/// ```compile_fail,E0451
/// use carrick_softmmu::{ExtentEpoch, ExtentTable};
/// let table = ExtentTable::new().unwrap();
/// let _ = ExtentEpoch {
///     table: table.identity(),
///     placement: 1,
///     retirement: 0,
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentEpoch {
    table: ExtentTableId,
    placement: u64,
    retirement: u64,
}

impl ExtentEpoch {
    /// Inventory identity that minted this epoch snapshot.
    #[must_use]
    pub const fn table_id(self) -> ExtentTableId {
        self.table
    }

    /// Monotonic count of extent additions, removals, and replacements.
    #[must_use]
    pub const fn placement_epoch(self) -> u64 {
        self.placement
    }

    /// Monotonic count of removals and replacements that may invalidate
    /// previously cached translations.
    #[must_use]
    pub const fn retirement_epoch(self) -> u64 {
        self.retirement
    }
}

/// Outcome of advancing an [`ExtentViewCursor`] to a newer [`ExtentEpoch`].
///
/// External code cannot forge a refresh verdict:
///
/// ```compile_fail,E0451
/// use carrick_softmmu::ExtentRefresh;
/// let _ = ExtentRefresh {
///     placement_changed: true,
///     invalidated_existing: false,
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentRefresh {
    placement_changed: bool,
    invalidated_existing: bool,
}

impl ExtentRefresh {
    /// Whether any extent addition, removal, or replacement occurred since the
    /// cursor's previous observation.
    #[must_use]
    pub const fn placement_changed(self) -> bool {
        self.placement_changed
    }

    /// Whether any removal or replacement occurred since the cursor's previous
    /// observation that could invalidate previously cached translations.
    #[must_use]
    pub const fn invalidated_existing(self) -> bool {
        self.invalidated_existing
    }
}

/// Why [`ExtentViewCursor::observe`] refused an [`ExtentEpoch`] without
/// modifying the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentCursorError {
    /// The observed epoch was minted by a different [`ExtentTable`].
    ForeignTable {
        expected: ExtentTableId,
        observed: ExtentTableId,
    },
    /// The observed epoch is older than what this cursor already saw.
    StaleEpoch,
}

/// Per-vCPU cursor over an [`ExtentTable`]'s [`ExtentEpoch`].
///
/// Each vCPU view owns its own non-`Copy`, non-`Clone` cursor so one vCPU
/// observing an extent publication can never consume or hide additions or
/// retirements from a sibling vCPU (#4117).
///
/// External code cannot forge a cursor:
///
/// ```compile_fail,E0451
/// use carrick_softmmu::{ExtentTable, ExtentViewCursor};
/// let table = ExtentTable::new().unwrap();
/// let _ = ExtentViewCursor { seen: table.epoch() };
/// ```
///
/// Cursors are non-`Copy` so two views cannot accidentally alias one cursor:
///
/// ```compile_fail,E0382
/// use carrick_softmmu::ExtentTable;
/// let table = ExtentTable::new().unwrap();
/// let cursor = table.view_cursor();
/// let _pair = (cursor, cursor);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ExtentViewCursor {
    seen: ExtentEpoch,
}

impl ExtentViewCursor {
    /// Initialize a per-view cursor at a snapshot returned by
    /// [`ExtentTable::epoch`].
    #[must_use]
    pub const fn at(epoch: ExtentEpoch) -> Self {
        Self { seen: epoch }
    }

    /// The last [`ExtentEpoch`] observed by this cursor.
    #[must_use]
    pub const fn seen(&self) -> ExtentEpoch {
        self.seen
    }

    /// Advance this cursor to `current`, reporting whether placement changed
    /// and whether any existing extent or root generation was retired since
    /// this cursor's last observation.
    ///
    /// Refuses epochs from a different [`ExtentTable`] or older than
    /// [`Self::seen`] without modifying cursor state.
    pub fn observe(&mut self, current: ExtentEpoch) -> Result<ExtentRefresh, ExtentCursorError> {
        if current.table != self.seen.table {
            return Err(ExtentCursorError::ForeignTable {
                expected: self.seen.table,
                observed: current.table,
            });
        }
        if current.placement < self.seen.placement || current.retirement < self.seen.retirement {
            return Err(ExtentCursorError::StaleEpoch);
        }
        let refresh = ExtentRefresh {
            placement_changed: current.placement > self.seen.placement,
            invalidated_existing: current.retirement > self.seen.retirement,
        };
        self.seen = current;
        Ok(refresh)
    }

    /// Observe `table`'s current [`ExtentEpoch`].
    pub fn sync_with(&mut self, table: &ExtentTable) -> Result<ExtentRefresh, ExtentCursorError> {
        self.observe(table.epoch())
    }
}

/// SPIKE #4397: the proposed engine fixes that are switched on, one bit each,
/// so one binary shows a row failing without a fix and passing with it.
pub static SPIKE_FIXES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// A block never holds bytes from two versions of one page.
pub const FIX_MIXED_BLOCK: u32 = 1;
/// Every CPU that finds a page newly marked as code waits, not only the first.
pub const FIX_ACTIVATION: u32 = 2;
/// A store to a code page revokes its translations before it is visible.
pub const FIX_CODE_WRITE: u32 = 4;
/// `XCHG` with memory is a locked access without a `LOCK` prefix.
pub const FIX_XCHG: u32 = 8;
/// A page-crossing locked access runs while every other CPU is stopped.
pub const FIX_SPLIT_STOP: u32 = 16;
/// Helper stores write each element once, at its own width.
pub const FIX_SINGLE_STORE: u32 = 32;
/// A cached block's version is checked after the page walk that vouches for its
/// frame: the walk can see a mapping newer than the code epoch read before it.
pub const FIX_EPOCH_AFTER_WALK: u32 = 64;
/// Not a correctness fix: a helper's memory access does not lock the shared
/// inventory to learn that its own running CPU is admitted.
pub const FIX_LOCK_FREE_ADMIT: u32 = 128;
/// A kick that is pending when the CPU is entered ends the run at once.
pub const FIX_KICK_FIRST: u32 = 256;
#[inline]
pub fn spike_fix(bit: u32) -> bool {
    SPIKE_FIXES.load(Ordering::Relaxed) & bit != 0
}

#[derive(Clone, Copy, Debug, Default)]
struct CodePageState {
    active: bool,
    generation: u64,
    /// Every CPU has dropped the writable translations it held before this
    /// page became code.
    revoked: bool,
    /// Guest stores to this page that have revoked it and are not yet done.
    writers: u32,
}

/// Physical extent inventory and frame-keyed code-page tracker
/// authenticating `(Stage1Gpa, len, OwnerGeneration) -> AuthenticatedGpa`.
///
/// It owns the invalidation domain of every soft vCPU translating through
/// it: extent and root-generation retirement is a domain-wide request
/// (`crate::retirement`), and the retired identities and deferred
/// replacements wait in a [`ReclaimQueue`] until the request completes.
#[derive(Debug)]
pub struct ExtentTable {
    by_base: BTreeMap<u64, ExtentRecord>,
    root_generations: BTreeMap<u64, OwnerGeneration>,
    code_pages: BTreeMap<u64, CodePageState>,
    extents_visited: AtomicU64,
    domain: SoftDomainHandle,
    reclaim: ReclaimQueue<ReclaimItem>,
    placement_epoch: u64,
    retirement_epoch: u64,
    terminal: bool,
}

/// Why [`ExtentTable::try_clone`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentCloneError {
    /// A retirement is still pending: a copy would forget which identities
    /// must stay refused until its completion.
    Pending,
    /// The table is terminal.
    Terminal,
    /// No fresh invalidation domain could be issued.
    Exhausted,
}

const fn spans_overlap(a: ExtentRecord, b: ExtentRecord) -> bool {
    a.base.raw() < b.end_gpa() && b.base.raw() < a.end_gpa()
}

fn retired_conflicts_with_extent(retired: RetiredIdentity, record: ExtentRecord) -> bool {
    match retired {
        RetiredIdentity::Extent(retired) => {
            spans_overlap(retired, record) || retired.generation == record.generation
        }
        RetiredIdentity::Root(root) => record.contains_span(root.address().raw(), PAGE_SIZE_4K),
        RetiredIdentity::RootGeneration(generation) => generation == record.generation,
    }
}

fn retired_conflicts_with_root(
    retired: RetiredIdentity,
    root: RootGpa,
    generation: OwnerGeneration,
) -> bool {
    match retired {
        RetiredIdentity::Extent(retired) => {
            retired.contains_span(root.address().raw(), PAGE_SIZE_4K)
                || retired.generation == generation
        }
        RetiredIdentity::Root(retired) => retired == root,
        RetiredIdentity::RootGeneration(retired) => retired == generation,
    }
}

impl ExtentTable {
    /// Create an empty extent table with no registered roots and a fresh
    /// invalidation domain.
    ///
    /// Code epochs cannot be forged or set to arbitrary values from outside
    /// this crate, even with `test-support` enabled:
    /// ```compile_fail,E0599
    /// use carrick_softmmu::ExtentTable;
    /// let _ = ExtentTable::with_initial_code_epoch(0);
    /// ```
    #[cfg_attr(
        not(feature = "test-support"),
        doc = "\nWithout `test-support`, the boundary saturation constructor is absent:\n```compile_fail,E0599\nuse carrick_softmmu::ExtentTable;\nlet _ = ExtentTable::new_near_code_epoch_saturation();\n```"
    )]
    pub fn new() -> Result<Self, GenerationExhausted> {
        Ok(Self {
            by_base: BTreeMap::new(),
            root_generations: BTreeMap::new(),
            code_pages: BTreeMap::new(),
            extents_visited: AtomicU64::new(0),
            domain: SoftDomainHandle::new()?,
            reclaim: ReclaimQueue::new(),
            placement_epoch: 0,
            retirement_epoch: 0,
            terminal: false,
        })
    }

    /// Create an empty extent table whose invalidation domain starts at
    /// `u64::MAX - 1`, two real code-epoch bumps below saturation (`0`).
    ///
    /// Sealed to `test-support` and fixed to the two-writes-before-saturation
    /// boundary (no arbitrary epoch argument or live setter) so witnesses still
    /// drive real guest code writes through production paths to reach `0`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_near_code_epoch_saturation() -> Result<Self, GenerationExhausted> {
        Ok(Self {
            by_base: BTreeMap::new(),
            root_generations: BTreeMap::new(),
            code_pages: BTreeMap::new(),
            extents_visited: AtomicU64::new(0),
            domain: SoftDomainHandle::with_initial_code_epoch(u64::MAX - 1)?,
            reclaim: ReclaimQueue::new(),
            placement_epoch: 0,
            retirement_epoch: 0,
            terminal: false,
        })
    }

    /// Stable across edits and unique across inventories and their clones.
    pub fn identity(&self) -> ExtentTableId {
        ExtentTableId(self.domain.nonce())
    }

    /// Current code-invalidation epoch of this inventory's domain (`0` when
    /// terminal or exhausted, failing closed for persistent in-JIT chaining).
    pub fn code_epoch(&self) -> u64 {
        if self.terminal {
            0
        } else {
            self.domain.code_epoch()
        }
    }

    /// Snapshot this inventory's current monotonic placement and retirement
    /// epochs, bound to [`Self::identity`].
    #[must_use]
    pub fn epoch(&self) -> ExtentEpoch {
        ExtentEpoch {
            table: self.identity(),
            placement: self.placement_epoch,
            retirement: self.retirement_epoch,
        }
    }

    /// Create a per-vCPU cursor initialized to this inventory's current
    /// [`ExtentEpoch`].
    #[must_use]
    pub fn view_cursor(&self) -> ExtentViewCursor {
        ExtentViewCursor::at(self.epoch())
    }

    fn bump_placement_epoch(&mut self) -> bool {
        let Some(next) = self.placement_epoch.checked_add(1) else {
            self.make_terminal();
            return false;
        };
        self.placement_epoch = next;
        true
    }

    fn bump_retirement_epoch(&mut self) -> bool {
        let (Some(next_placement), Some(next_retirement)) = (
            self.placement_epoch.checked_add(1),
            self.retirement_epoch.checked_add(1),
        ) else {
            self.make_terminal();
            return false;
        };
        self.placement_epoch = next_placement;
        self.retirement_epoch = next_retirement;
        true
    }

    /// An independent copy of the records in a fresh invalidation domain
    /// with no members. There is no `Clone`: a copy that shared this
    /// domain but not its reclaim queue could reuse an identity whose
    /// retirement is still in flight. Refused while any retirement is
    /// pending; soft vCPUs seated here are not members of the copy, so
    /// they refuse to translate through it.
    pub fn try_clone(&self) -> Result<Self, ExtentCloneError> {
        if self.terminal {
            return Err(ExtentCloneError::Terminal);
        }
        if !self.reclaim.is_empty() {
            return Err(ExtentCloneError::Pending);
        }
        Ok(Self {
            by_base: self.by_base.clone(),
            root_generations: self.root_generations.clone(),
            code_pages: self.code_pages.clone(),
            extents_visited: AtomicU64::new(self.extents_visited.load(Ordering::Relaxed)),
            domain: SoftDomainHandle::new()
                .map_err(|GenerationExhausted| ExtentCloneError::Exhausted)?,
            reclaim: ReclaimQueue::new(),
            placement_epoch: 0,
            retirement_epoch: 0,
            terminal: false,
        })
    }

    /// Seat a soft vCPU whose translation cache is `tlb` in this
    /// inventory's domain, returning a [`SoftVcpu`] that owns the seat and
    /// `tlb` together. The claim flushes `tlb` before adopting the member,
    /// and the CPU starts parked.
    pub fn register_vcpu(&self, tlb: SoftTlb) -> Result<SoftVcpu, SoftSeatError> {
        SoftVcpu::claim(&self.domain, tlb)
    }

    /// Split-field primitive for [`register_vcpu`](Self::register_vcpu) when a
    /// `#[repr(C)]` context stores `tlb` and [`SoftVcpuSeat`] in separate
    /// private fields.
    ///
    /// # Safety
    /// The caller must enforce a permanent 1:1 pairing between the returned
    /// [`SoftVcpuSeat`] and `tlb` and pass only `tlb` to that seat's
    /// `*_unguarded` methods.
    pub unsafe fn register_vcpu_unguarded(
        &self,
        tlb: &mut SoftTlb,
    ) -> Result<SoftVcpuSeat, SoftSeatError> {
        // SAFETY: the caller guarantees the 1:1 pairing between `tlb` and the
        // returned seat.
        unsafe { SoftVcpuSeat::claim_unguarded(&self.domain, tlb) }
    }

    /// Whether `seat` is a member of this inventory's domain.
    pub fn is_member(&self, seat: &SoftVcpuSeat) -> bool {
        seat.belongs_to(&self.domain)
    }

    /// Opaque handle to this inventory's invalidation domain for lock-free
    /// membership checks (`SoftDomainHandle::is_member`).
    pub fn domain_handle(&self) -> SoftDomainHandle {
        self.domain.clone()
    }

    /// Kicks issued by this domain's retirements so far.
    pub fn retirement_kicks(&self) -> u64 {
        self.domain.kicks()
    }

    /// Whether an exhausted retirement made this inventory terminal.
    pub fn is_terminal(&self) -> bool {
        self.terminal
    }

    /// Retired identities and deferred replacements still waiting.
    pub fn pending_identities(&self) -> usize {
        self.reclaim.len()
    }

    /// Release what a completed retirement held back: its retired
    /// identities become reusable and its deferred replacements go live,
    /// unless a later still-pending retirement holds the deferred target's
    /// generation or span retired (in which case publication waits on that
    /// later retirement). A completion also covers every earlier retirement
    /// of this inventory (they are all domain-wide), including one whose
    /// pending request was dropped.
    ///
    /// A terminal inventory publishes nothing: its CPUs are stopped and no
    /// owner may go live through it.
    pub fn reclaim(&mut self, completion: &DomainCompletion) -> Reclaimed {
        let mut reclaimed = Reclaimed::default();
        for item in self.reclaim.drain_ready(completion) {
            match item {
                ReclaimItem::Retired(_) => reclaimed.identities += 1,
                ReclaimItem::Publish(_) if self.terminal => {}
                ReclaimItem::Publish(deferred) => {
                    if let Some(blocking) = self.deferred_blocked_by(deferred) {
                        self.reclaim.push(blocking, ReclaimItem::Publish(deferred));
                        continue;
                    }
                    match deferred {
                        Deferred::Extent(record) => {
                            // Its span stayed reserved, so nothing can overlap it.
                            if !self.bump_placement_epoch() {
                                continue;
                            }
                            self.by_base.insert(record.base.raw(), record);
                            reclaimed.published += 1;
                        }
                        Deferred::RootGeneration(root, generation) => {
                            self.root_generations
                                .insert(root.address().raw(), generation);
                            reclaimed.published += 1;
                        }
                    }
                }
            }
        }
        reclaimed
    }

    fn deferred_blocked_by(&self, deferred: Deferred) -> Option<ReclaimTag> {
        let mut blocker = None;
        for (tag, item) in self.reclaim.iter_tagged() {
            let ReclaimItem::Retired(retired) = *item else {
                continue;
            };
            let conflicts = match deferred {
                Deferred::Extent(record) => retired_conflicts_with_extent(retired, record),
                Deferred::RootGeneration(root, generation) => {
                    retired_conflicts_with_root(retired, root, generation)
                }
            };
            if conflicts {
                blocker = Some(tag);
            }
        }
        blocker
    }

    /// Recover from a dropped [`PendingRetirement`]: publish an empty
    /// domain-wide invalidation whose completion releases every earlier
    /// retirement's identities and deferred replacements.
    pub fn retire_abandoned(
        &mut self,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<PendingRetirement, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        self.publish(&[], requester)
    }

    fn extent_reserved(&self, record: ExtentRecord) -> bool {
        self.reclaim.iter().any(|item| match *item {
            ReclaimItem::Retired(retired) => retired_conflicts_with_extent(retired, record),
            ReclaimItem::Publish(Deferred::Extent(deferred)) => spans_overlap(deferred, record),
            ReclaimItem::Publish(Deferred::RootGeneration(deferred, _)) => {
                record.contains_span(deferred.address().raw(), PAGE_SIZE_4K)
            }
        })
    }

    /// Whether a deferred replacement at exactly this base awaits its
    /// predecessor's completion.
    fn extent_publication_pending(&self, base: FrameGpa) -> bool {
        self.reclaim.iter().any(|item| {
            matches!(item, ReclaimItem::Publish(Deferred::Extent(deferred)) if deferred.base == base)
        })
    }

    fn root_publication_pending(&self, root: RootGpa) -> bool {
        self.reclaim.iter().any(|item| {
            matches!(item, ReclaimItem::Publish(Deferred::RootGeneration(deferred, _)) if *deferred == root)
        })
    }

    fn root_reserved(&self, root: RootGpa, generation: OwnerGeneration) -> bool {
        self.reclaim.iter().any(|item| match *item {
            ReclaimItem::Retired(retired) => retired_conflicts_with_root(retired, root, generation),
            ReclaimItem::Publish(Deferred::RootGeneration(deferred, _)) => deferred == root,
            ReclaimItem::Publish(Deferred::Extent(deferred)) => {
                deferred.contains_span(root.address().raw(), PAGE_SIZE_4K)
            }
        })
    }

    fn admit_edit(&self, requester: Option<&SoftRequester<'_>>) -> Result<(), ExtentEditError> {
        if self.terminal {
            return Err(ExtentEditError::Terminal);
        }
        if requester.is_some_and(|requester| !requester.seat.belongs_to(&self.domain)) {
            return Err(ExtentEditError::ForeignRequester);
        }
        Ok(())
    }

    /// Publish the domain-wide invalidation for an edit already in place and
    /// queue what it holds back.
    fn publish(
        &mut self,
        items: &[ReclaimItem],
        requester: Option<SoftRequester<'_>>,
    ) -> Result<PendingRetirement, ExtentEditError> {
        match commit_domain(&self.domain, InvalidationKind::Unmap, requester) {
            Ok(pending) => {
                for item in items {
                    self.reclaim.push(pending.reclaim_tag(), *item);
                }
                Ok(pending)
            }
            // The edit is in place and cannot be invalidated: stop every
            // CPU and refuse every later edit.
            Err(CommitRefused::Exhausted | CommitRefused::ForeignRequester) => {
                self.make_terminal();
                Err(ExtentEditError::Exhausted)
            }
        }
    }

    fn make_terminal(&mut self) {
        self.terminal = true;
        self.domain.make_terminal();
    }

    #[cfg(test)]
    pub(crate) fn exhaust_for_test(&mut self) {
        self.make_terminal();
    }

    #[cfg(test)]
    pub(crate) fn set_epochs_for_test(&mut self, placement: u64, retirement: u64) {
        self.placement_epoch = placement;
        self.retirement_epoch = retirement;
    }

    /// Register the expected [`OwnerGeneration`] for walks under an
    /// unregistered `root` (`false` if already registered, terminal, or if
    /// the root or generation is still held by a pending retirement).
    pub fn set_root_generation(&mut self, root: RootGpa, generation: OwnerGeneration) -> bool {
        if self.terminal
            || self.root_generations.contains_key(&root.address().raw())
            || self.root_reserved(root, generation)
        {
            return false;
        }
        self.root_generations
            .insert(root.address().raw(), generation);
        true
    }
    /// Replace (or set) `root`'s [`OwnerGeneration`]. Replacing a live
    /// generation retires it and defers the new one: walks under `root` find
    /// no generation until the retirement completes and
    /// [`Self::reclaim`] publishes it, so the new owner never coexists with a
    /// peer's translation of the old one.
    pub fn replace_root_generation(
        &mut self,
        root: RootGpa,
        generation: OwnerGeneration,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<Option<Retirement<OwnerGeneration>>, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        if self.root_reserved(root, generation) {
            return Err(ExtentEditError::Refused);
        }
        let Some(previous) = self.root_generations.remove(&root.address().raw()) else {
            self.root_generations
                .insert(root.address().raw(), generation);
            return Ok(None);
        };
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[
                ReclaimItem::Retired(RetiredIdentity::Root(root)),
                ReclaimItem::Retired(RetiredIdentity::RootGeneration(previous)),
                ReclaimItem::Publish(Deferred::RootGeneration(root, generation)),
            ],
            requester,
        )?;
        Ok(Some(Retirement {
            retired: previous,
            pending,
        }))
    }
    /// Remove `root`'s generation registration, retiring it.
    pub fn remove_root_generation(
        &mut self,
        root: RootGpa,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<Option<Retirement<OwnerGeneration>>, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        // Refuse rather than withdraw: the deferred generation was never
        // live, so there is nothing to retire, and withdrawing it would make
        // a removal silently cancel a replacement whose predecessor is still
        // in flight. The caller reclaims first and then removes a live owner.
        if self.root_publication_pending(root) {
            return Err(ExtentEditError::PublicationPending);
        }
        let Some(removed) = self.root_generations.remove(&root.address().raw()) else {
            return Ok(None);
        };
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[
                ReclaimItem::Retired(RetiredIdentity::Root(root)),
                ReclaimItem::Retired(RetiredIdentity::RootGeneration(removed)),
            ],
            requester,
        )?;
        Ok(Some(Retirement {
            retired: removed,
            pending,
        }))
    }
    /// Return the registered [`OwnerGeneration`] for `root` (`None` if `root` is unregistered).
    pub fn expected_generation(&self, root: RootGpa) -> Option<OwnerGeneration> {
        self.root_generations.get(&root.address().raw()).copied()
    }
    pub fn extents_visited(&self) -> u64 {
        self.extents_visited.load(Ordering::Relaxed)
    }
    pub fn reset_extents_visited(&self) {
        self.extents_visited.store(0, Ordering::Relaxed);
    }

    fn validate_non_overlapping(&self, record: ExtentRecord, allow_replace_base: bool) -> bool {
        let base = record.base.raw();
        if record.len_bytes == 0
            || (base & PAGE_OFFSET_MASK_4K) != 0
            || (record.len_bytes & PAGE_OFFSET_MASK_4K) != 0
        {
            return false;
        }
        let Some(end) = base.checked_add(record.len_bytes) else {
            return false;
        };
        if let Some((_, prev)) = self.by_base.range(..=base).next_back() {
            if prev.base.raw() == base {
                if !allow_replace_base {
                    return false;
                }
            } else if prev.end_gpa() > base {
                return false;
            }
        }
        if let Some((&next_base, _)) = self.by_base.range(base..).find(|&(&k, _)| k != base)
            && next_base < end
        {
            return false;
        }
        true
    }

    fn clear_code_pages_in_span(&mut self, base: u64, end: u64) {
        let keys: alloc::vec::Vec<u64> =
            self.code_pages.range(base..end).map(|(&k, _)| k).collect();
        let mut cleared_any = false;
        for k in keys {
            if let Some(entry) = self.code_pages.get_mut(&k)
                && entry.active
            {
                entry.active = false;
                cleared_any = true;
            }
        }
        if cleared_any {
            self.domain.bump_code_epoch();
        }
    }

    /// Install a new, non-overlapping extent (`false` if unaligned, empty,
    /// terminal, overlapping any live extent, overlapping the span or reusing
    /// the generation of an extent whose retirement is pending, or
    /// overlapping a deferred replacement).
    pub fn install(&mut self, record: ExtentRecord) -> bool {
        if self.terminal
            || !self.validate_non_overlapping(record, false)
            || self.extent_reserved(record)
        {
            return false;
        }
        if !self.bump_placement_epoch() {
            return false;
        }
        self.by_base.insert(record.base.raw(), record);
        true
    }
    /// Replace (or install) an extent at `record.base`. Replacing a live
    /// extent retires it and defers `record`: the frames have no owner until
    /// the retirement completes and [`Self::reclaim`] publishes `record`, so
    /// the new owner never coexists with a peer's translation of the old one
    /// (a walk in the window faults as unauthenticated, as hardware faults
    /// between unmap-plus-shootdown and remap).
    pub fn replace(
        &mut self,
        record: ExtentRecord,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<Option<Retirement<ExtentRecord>>, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        if !self.validate_non_overlapping(record, true) || self.extent_reserved(record) {
            return Err(ExtentEditError::Refused);
        }
        let Some(old) = self.by_base.remove(&record.base.raw()) else {
            if !self.bump_placement_epoch() {
                return Err(ExtentEditError::Exhausted);
            }
            self.by_base.insert(record.base.raw(), record);
            return Ok(None);
        };
        self.clear_code_pages_in_span(old.base.raw(), old.end_gpa());
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[
                ReclaimItem::Retired(RetiredIdentity::Extent(old)),
                ReclaimItem::Publish(Deferred::Extent(record)),
            ],
            requester,
        )?;
        Ok(Some(Retirement {
            retired: old,
            pending,
        }))
    }
    /// Retire the extent starting at `base`: every soft vCPU owes the
    /// returned invalidation before any frame of its span or its generation
    /// is reusable.
    pub fn remove(
        &mut self,
        base: FrameGpa,
        requester: Option<SoftRequester<'_>>,
    ) -> Result<Option<Retirement<ExtentRecord>>, ExtentEditError> {
        self.admit_edit(requester.as_ref())?;
        // Refuse rather than withdraw (see `remove_root_generation`).
        if self.extent_publication_pending(base) {
            return Err(ExtentEditError::PublicationPending);
        }
        let Some(old) = self.by_base.remove(&base.raw()) else {
            return Ok(None);
        };
        self.clear_code_pages_in_span(old.base.raw(), old.end_gpa());
        if !self.bump_retirement_epoch() {
            return Err(ExtentEditError::Exhausted);
        }
        let pending = self.publish(
            &[ReclaimItem::Retired(RetiredIdentity::Extent(old))],
            requester,
        )?;
        Ok(Some(Retirement {
            retired: old,
            pending,
        }))
    }
    /// Look up the single predecessor extent covering `[gpa, gpa + len_bytes)`.
    pub fn lookup_span(&self, gpa: u64, len_bytes: u64) -> Option<ExtentRecord> {
        self.extents_visited.fetch_add(1, Ordering::Relaxed);
        let (_, record) = self.by_base.range(..=gpa).next_back()?;
        record.contains_span(gpa, len_bytes).then_some(*record)
    }

    pub(crate) fn authenticate(
        &self,
        stage1_gpa: Stage1Gpa,
        len_bytes: u64,
        expected_generation: OwnerGeneration,
    ) -> Option<AuthenticatedGpa> {
        let page_gpa = stage1_gpa.raw() & PAGE_BASE_MASK_4K;
        let record = self.lookup_span(page_gpa, len_bytes)?;
        (record.generation == expected_generation)
            .then_some(AuthenticatedGpa::from_authenticated_raw(page_gpa))
    }

    /// Authenticate a whole physical frame from the memory owner's inventory.
    pub fn authenticate_frame(
        &self,
        frame: FrameGpa,
        expected_generation: OwnerGeneration,
    ) -> Option<AuthenticatedGpa> {
        if self.is_terminal() || !frame.raw().is_multiple_of(PAGE_SIZE_4K) {
            return None;
        }
        self.authenticate(
            Stage1Gpa::new(frame.raw()),
            PAGE_SIZE_4K,
            expected_generation,
        )
    }

    pub(crate) fn authenticate_table_frame(
        &self,
        table: Stage1Gpa,
        expected_generation: OwnerGeneration,
    ) -> Option<AuthenticatedGpa> {
        self.authenticate(table, PAGE_SIZE_4K, expected_generation)
    }

    pub(crate) fn authenticate_leaf<L: Stage1Leaf>(
        &self,
        root: RootGpa,
        leaf: &L,
    ) -> Result<AuthenticatedGpa, Option<OwnerGeneration>> {
        let expected = self.expected_generation(root).ok_or(None)?;
        let span = leaf.span();
        let record = self
            .lookup_span(span.base().raw(), span.bytes())
            .ok_or(Some(expected))?;
        if record.generation != expected {
            return Err(Some(expected));
        }
        Ok(AuthenticatedGpa::from_authenticated_raw(
            leaf.output().raw() & PAGE_BASE_MASK_4K,
        ))
    }

    /// Copy host-owned bytes into authenticated physical memory, invalidating
    /// any code translations before publishing the bytes. The inventory borrow
    /// excludes edits; the caller retains exclusive access to its backing.
    /// Preflight every page so a range/owner/exhaustion refusal copies no bytes.
    ///
    /// # Safety
    /// `placement` must belong to this inventory and retain live writable
    /// backing throughout the call. The caller must exclude CPU/host accesses
    /// to the destination until this copy completes, including through aliases.
    pub unsafe fn write_host_bytes(
        &mut self,
        placement: &LinearPlacement,
        start: FrameGpa,
        owner: OwnerGeneration,
        bytes: &[u8],
    ) -> Result<(), HostWriteError> {
        if self.is_terminal() {
            return Err(HostWriteError::Terminal);
        }
        let end = start
            .raw()
            .checked_add(bytes.len() as u64)
            .ok_or(HostWriteError::Range)?;
        let mut pieces = alloc::vec::Vec::new();
        let mut current = start.raw();
        while current < end {
            let frame = self
                .authenticate(Stage1Gpa::new(current), PAGE_SIZE_4K, owner)
                .ok_or(HostWriteError::Owner)?;
            let offset = current & PAGE_OFFSET_MASK_4K;
            let len = (end - current).min(PAGE_SIZE_4K - offset) as usize;
            let host = placement
                .host_range(frame, offset as usize + len)
                .map_err(|_| HostWriteError::Range)?;
            if self.is_code_page(frame) && self.code_generation(frame) == u64::MAX {
                return Err(HostWriteError::GenerationExhausted);
            }
            pieces.push((frame, host.raw() + offset as usize, len));
            current += len as u64;
        }
        let mut copied = 0;
        for (frame, host, len) in pieces {
            if self.is_code_page(frame) {
                self.on_code_page_write(frame, &mut [])
                    .ok_or(HostWriteError::GenerationExhausted)?;
            }
            // SAFETY: authenticated, placement-bounded span; the caller guarantees
            // exclusive backing access and a disjoint source slice.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes[copied..].as_ptr(), host as *mut u8, len)
            };
            copied += len;
        }
        Ok(())
    }

    /// Mark a new code incarnation and flush write planes only on activation.
    /// Returns zero (and leaves it inactive) if generation space is exhausted.
    pub fn mark_code_page(
        &mut self,
        frame_gpa: AuthenticatedGpa,
        tlbs: &mut [&mut SoftTlb],
    ) -> u64 {
        let (code_gen, _pending) = self.start_code_page(frame_gpa, None, tlbs);
        code_gen
    }

    /// Mark a new code incarnation, flush the caller's write planes, and
    /// return `(generation, pending)` so the caller can wait for every running
    /// peer to revoke its write plane outside the extents lock.
    pub fn start_code_page(
        &mut self,
        frame_gpa: AuthenticatedGpa,
        requester: Option<crate::retirement::SoftRequester<'_>>,
        tlbs: &mut [&mut SoftTlb],
    ) -> (u64, Option<PendingRetirement>) {
        let entry = self.code_pages.entry(frame_gpa.raw()).or_default();
        let changed = !entry.active;
        if changed {
            // Reactivation after retirement/clear is a new code incarnation.
            // Refuse caching on exhaustion rather than resurrect an old key.
            let Some(next) = entry.generation.checked_add(1) else {
                return (0, None);
            };
            entry.generation = next;
            entry.active = true;
            entry.revoked = false;
        }
        let code_gen = entry.generation;
        // Until one activation's wait has finished, a peer may still hold a
        // writable translation, so every CPU that wants the bytes must wait.
        if changed || (spike_fix(FIX_ACTIVATION) && !entry.revoked) {
            // Activation revokes writes in every seated CPU, including parked
            // peers whose write TLB predates the first code fetch. The local
            // caller is inside a block and must revoke immediately; every peer
            // serves the published debt before its next access/block entry.
            // No retired storage is held here, so the completion need not be
            // retained. Dropping it does not cancel the domain's debt.
            let Ok(pending) = commit_domain(&self.domain, InvalidationKind::RevokeWrite, requester)
            else {
                self.terminal = true;
                self.domain.make_terminal();
                self.clear_code_page(frame_gpa);
                return (0, None);
            };
            for tlb in tlbs {
                tlb.flush_write_plane();
            }
            return (code_gen, Some(pending));
        }
        (code_gen, None)
    }
    pub fn clear_code_page(&mut self, frame_gpa: AuthenticatedGpa) {
        if let Some(entry) = self.code_pages.get_mut(&frame_gpa.raw())
            && entry.active
        {
            entry.active = false;
            self.domain.bump_code_epoch();
        }
    }
    /// The wait of the activation that returned `generation` has finished.
    fn code_page_revoked(&mut self, frame_gpa: AuthenticatedGpa, generation: u64) {
        if let Some(entry) = self.code_pages.get_mut(&frame_gpa.raw())
            && entry.generation == generation
        {
            entry.revoked = true;
        }
    }
    /// A guest store to this code page is about to become visible: revoke the
    /// page's translations first, and refuse new ones until the store ends.
    pub fn begin_code_write(&mut self, frame_gpa: AuthenticatedGpa) -> bool {
        if !self.is_code_page(frame_gpa) || self.on_code_page_write(frame_gpa, &mut []).is_none() {
            return false;
        }
        if let Some(entry) = self.code_pages.get_mut(&frame_gpa.raw()) {
            entry.writers += 1;
        }
        true
    }
    pub fn end_code_write(&mut self, frame_gpa: AuthenticatedGpa) {
        if let Some(entry) = self.code_pages.get_mut(&frame_gpa.raw()) {
            entry.writers -= 1;
        }
    }
    fn code_write_in_progress(&self, frame_gpa: AuthenticatedGpa) -> bool {
        self.code_pages
            .get(&frame_gpa.raw())
            .is_some_and(|entry| entry.writers != 0)
    }
    pub fn is_code_page(&self, frame_gpa: AuthenticatedGpa) -> bool {
        self.code_pages
            .get(&frame_gpa.raw())
            .is_some_and(|entry| entry.active)
    }
    pub fn code_generation(&self, frame_gpa: AuthenticatedGpa) -> u64 {
        self.code_pages
            .get(&frame_gpa.raw())
            .map_or(0, |entry| entry.generation)
    }
    /// Single-lookup active code generation: `Some(generation)` iff
    /// `frame_gpa` is currently an active code page.
    pub fn active_code_generation(&self, frame_gpa: AuthenticatedGpa) -> Option<u64> {
        self.code_pages
            .get(&frame_gpa.raw())
            .and_then(|entry| entry.active.then_some(entry.generation))
    }
    /// Single-lookup check that `frame_gpa` is an active code page at `generation`.
    pub fn code_page_matches(&self, frame_gpa: AuthenticatedGpa, generation: u64) -> bool {
        self.code_pages
            .get(&frame_gpa.raw())
            .is_some_and(|entry| entry.active && entry.generation == generation)
    }

    /// Invalidate translated code for a page already written through stopped
    /// physical custody. Untouched code and data-only pages keep their stamps.
    pub fn invalidate_host_written_page(
        &mut self,
        page: FrameGpa,
        owner: OwnerGeneration,
    ) -> Result<(), HostWriteError> {
        if self.is_terminal() {
            return Err(HostWriteError::Terminal);
        }
        let frame = self
            .authenticate(Stage1Gpa::new(page.raw()), PAGE_SIZE_4K, owner)
            .ok_or(HostWriteError::Owner)?;
        if self.is_code_page(frame) && self.on_code_page_write(frame, &mut []).is_none() {
            self.make_terminal();
            return Err(HostWriteError::GenerationExhausted);
        }
        Ok(())
    }
    /// Bump `frame_gpa`'s code generation on guest write and flush `write`
    /// planes across `peer_tlbs`. `None` once the frame's generation is
    /// exhausted: the bump is refused (never saturated, which would let a
    /// stale translated block match a rewritten page) and nothing changes.
    pub fn on_code_page_write(
        &mut self,
        frame_gpa: AuthenticatedGpa,
        peer_tlbs: &mut [&mut SoftTlb],
    ) -> Option<u64> {
        let current = self
            .code_pages
            .get(&frame_gpa.raw())
            .map_or(0, |entry| entry.generation);
        let code_gen = current.checked_add(1)?;
        let entry = self.code_pages.entry(frame_gpa.raw()).or_default();
        entry.active = true;
        entry.generation = code_gen;
        self.domain.bump_code_epoch();
        for tlb in peer_tlbs {
            tlb.flush_write_plane();
        }
        Some(code_gen)
    }
}

/// A host physical write was refused before any backing bytes changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostWriteError {
    Terminal,
    Range,
    Owner,
    GenerationExhausted,
}

/// Trait representing the guest-physical memory and extent inventory seen by [`SoftWalker`].
///
/// # Safety
///
/// Implementors must uphold [`LinearPlacement::new`]'s host-memory contract for
/// every host range admitted by placement bounds and extent authentication;
/// extent metadata may describe ranges that placement rejects. Admitted
/// page-table words must support aligned `AtomicU64` accesses. Backing storage
/// must remain initialized, readable, writable and at a stable address while
/// borrowed for walks and native/JIT accesses, including callbacks. Consumers
/// of cached host addresses must retain the originating memory for every access
/// and discard stale translations before using a different placement. Shared
/// access must not introduce conflicting Rust references or data races; in
/// particular, page-table atomics must not race with non-atomic guest accesses.
/// A borrowed placement alone does not keep its backing alive.
/// Host mutations use [`Self::write_host_bytes`], which authenticates physical
/// ownership and advances code generations. Raw backing writes are only valid
/// before publication or while no translations can exist.
pub unsafe trait SoftMmuMemory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R;
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R;
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R;
    /// Whether `seat` belongs to this memory's invalidation domain. Backends
    /// with a fixed `ExtentTable` behind a lock may override this via a cached
    /// [`SoftDomainHandle::is_member`] to avoid locking on every block entry.
    fn is_seat_member(&self, seat: &SoftVcpuSeat) -> bool {
        self.with_extents(|extents| extents.is_member(seat))
    }
    /// Authenticated physical host copy through the inventory's generation
    /// authority; the exclusive memory borrow retains and protects its backing.
    fn write_host_bytes(
        &mut self,
        start: FrameGpa,
        owner: OwnerGeneration,
        bytes: &[u8],
    ) -> Result<(), HostWriteError> {
        let placement = self.with_placement(|p| p.clone());
        // SAFETY: SoftMmuMemory owns the live placement and its inventory;
        // this exclusive borrow excludes competing accesses to the destination.
        unsafe {
            self.with_extents_mut(|extents| {
                extents.write_host_bytes(&placement, start, owner, bytes)
            })
        }
    }
    fn on_descriptor_load(&self) {}
    fn before_descriptor_cas(&self, _pa: u64, _slot: &AtomicU64, _current: u64, _new: u64) {}
    fn acquire_split_lock(&self) {}
    fn release_split_lock(&self) {}
    fn mark_code_page(&mut self, frame_gpa: AuthenticatedGpa, tlbs: &mut [&mut SoftTlb]) -> u64 {
        self.mark_code_page_for(frame_gpa, None, tlbs)
    }
    fn mark_code_page_for(
        &mut self,
        frame_gpa: AuthenticatedGpa,
        requester: Option<crate::retirement::SoftRequester<'_>>,
        tlbs: &mut [&mut SoftTlb],
    ) -> u64 {
        let mut requester = Some(requester);
        let (code_gen, pending) = loop {
            // A peer's store to this page is between "revoked" and "visible":
            // its one instruction waits on nothing, so wait for it here.
            let started = self.with_extents_mut(|extents| {
                (!extents.code_write_in_progress(frame_gpa)).then(|| {
                    extents.start_code_page(frame_gpa, requester.take().flatten(), tlbs)
                })
            });
            match started {
                Some(started) => break started,
                None => core::hint::spin_loop(),
            }
        };
        if let Some(mut pending) = pending {
            loop {
                match pending.try_complete() {
                    Ok(_) => break,
                    Err(next) => {
                        pending = next;
                        core::hint::spin_loop();
                    }
                }
            }
            self.with_extents_mut(|extents| extents.code_page_revoked(frame_gpa, code_gen));
        }
        code_gen
    }
    fn is_code_page(&self, frame_gpa: AuthenticatedGpa) -> bool {
        self.with_extents(|extents| extents.is_code_page(frame_gpa))
    }
    fn code_generation(&self, frame_gpa: AuthenticatedGpa) -> u64 {
        self.with_extents(|extents| extents.code_generation(frame_gpa))
    }
}

/// Crate-owned [`LiveDescriptorWords`] adapter that authenticates every page-table frame load
/// and `ACCESSED`/`DIRTY` CAS against `root`'s registered [`OwnerGeneration`] and accesses the
/// authenticated [`AtomicU64`] at `placement.host(table_frame) + (pa & 0xfff)`.
pub struct AuthenticatedDescriptorWords<'a, M: SoftMmuMemory> {
    memory: &'a M,
    root: RootGpa,
}

impl<'a, M: SoftMmuMemory> AuthenticatedDescriptorWords<'a, M> {
    pub const fn new(memory: &'a M, root: RootGpa) -> Self {
        Self { memory, root }
    }
    fn word_slot(&self, pa: u64) -> Result<&AtomicU64, DescriptorRefusal> {
        if (pa & 0x7) != 0 {
            return Err(DescriptorRefusal::BadRange);
        }
        let table_frame = self.memory.with_extents(|extents| {
            let expected_gen = extents
                .expected_generation(self.root)
                .ok_or(DescriptorRefusal::MissingTable)?;
            extents
                .authenticate_table_frame(Stage1Gpa::new(pa & PAGE_BASE_MASK_4K), expected_gen)
                .ok_or(DescriptorRefusal::MissingTable)
        })?;
        let host_page = self
            .memory
            .with_placement(|p| p.host(table_frame))
            .map_err(|_| DescriptorRefusal::MissingTable)?;
        let word_addr = host_page.page_base() + ((pa & PAGE_OFFSET_MASK_4K) as usize);
        // SAFETY: SoftMmuMemory guarantees live, initialized backing and atomic
        // access compatibility. Authentication and placement bounds cover this
        // table page, and the checked 8-byte offset keeps the word aligned and in-page.
        Ok(unsafe { &*(word_addr as *const AtomicU64) })
    }
}

impl<M: SoftMmuMemory> LiveDescriptorWords for AuthenticatedDescriptorWords<'_, M> {
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
        let slot = self.word_slot(pa)?;
        self.memory.on_descriptor_load();
        Ok(slot.load(Ordering::Acquire))
    }
    fn compare_exchange(&self, pa: u64, current: u64, new: u64) -> Result<bool, DescriptorRefusal> {
        let slot = self.word_slot(pa)?;
        self.memory.before_descriptor_cas(pa, slot, current, new);
        Ok(slot
            .compare_exchange(current, new, Ordering::AcqRel, Ordering::Acquire)
            .is_ok())
    }
    fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
        self.word_slot(pa)?.store(value, Ordering::Release);
        Ok(())
    }
    fn publish_barrier(&self) {
        core::sync::atomic::fence(Ordering::SeqCst);
    }
    fn invalidate_range(&self, _va: u64, _len: u64) {
        core::sync::atomic::fence(Ordering::SeqCst);
    }
}

/// Successful single-page RAM translation returned by [`SoftWalker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedAccess {
    pub host_addr: usize,
    pub host_page: HostVa,
    pub frame_gpa: AuthenticatedGpa,
    pub leaf: TranslatedLeaf,
    pub is_user_page: bool,
    pub code_generation: u64,
    pub invalidated_code_page: bool,
}

/// Non-fault outcome of resolving a single-page guest memory access via [`SoftWalker::walk_and_fill`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkOutcome {
    Ram(ResolvedAccess),
    Mmio { gpa: u64, leaf: TranslatedLeaf },
}

/// Non-fault outcome of [`SoftWalker::probe_or_walk_outcome`] for a single-page access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessOutcome {
    Ram(usize),
    Mmio { gpa: u64, leaf: TranslatedLeaf },
}

/// Non-fault outcome of [`SoftWalker::resolve_span`] for an operand of length `1..=4096`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedSpan {
    SinglePage {
        host_addr: usize,
        len: usize,
    },
    Straddling {
        first_host_addr: usize,
        first_len: usize,
        second_host_addr: usize,
        second_len: usize,
    },
    Mmio {
        va: GuestVa,
        gpa: u64,
        len: usize,
        leaf: TranslatedLeaf,
    },
}

/// Deterministic structural counters for [`SoftWalker`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftWalkerStats {
    pub walks: u64,
    pub code_walks: u64,
    pub tlb_fills: u64,
    pub page_faults: u64,
    pub cpu_exceptions: u64,
    pub descriptor_load_errors: u64,
    pub ad_cas_retries_exhausted: u64,
    pub mmio_exits: u64,
    pub code_page_invalidations: u64,
    pub page_crossing_accesses: u64,
}

/// The ISA-neutral result of resolving one access through any
/// [`Stage1Walker`]: an authenticated RAM page with its host address, or an
/// MMIO exit. The ISA's binding decides how to fill its TLB from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedLeaf<L> {
    Ram {
        leaf: L,
        frame_gpa: AuthenticatedGpa,
        host_page: HostVa,
    },
    Mmio {
        gpa: u64,
        leaf: L,
    },
}

/// Why [`resolve_leaf`] produced no translation. `Walk` carries the ISA's
/// own fault or a descriptor-memory refusal; the rest are inventory and
/// placement authority failures, never guest translation faults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafResolveError<F, L> {
    Walk(WalkError<F>),
    UnauthenticatedExtent {
        stage1_gpa: Stage1Gpa,
        expected_generation: Option<OwnerGeneration>,
        leaf: L,
    },
    Placement {
        frame_gpa: AuthenticatedGpa,
        error: PlacementError,
    },
}

/// The outcome of [`resolve_leaf`] for walker `W`.
pub type LeafResolution<W> = Result<
    ResolvedLeaf<<W as Stage1Walker>::Leaf>,
    LeafResolveError<<W as Stage1Walker>::Fault, <W as Stage1Walker>::Leaf>,
>;

/// The one ISA-neutral slow path: walk `va` with `walker` through
/// `root`'s generation-authenticated descriptor words, screen the output
/// against the placement's MMIO holes, authenticate the leaf's whole span
/// against the extent inventory and convert the authenticated frame to its
/// host page. Each ISA binding (x86 [`SoftWalker::walk_and_fill`], the
/// AArch64 soft CPU) calls this with its own walker and context, by static
/// dispatch.
pub fn resolve_leaf<W: Stage1Walker, M: SoftMmuMemory>(
    walker: &W,
    memory: &M,
    root: RootGpa,
    context: &W::Context,
    va: GuestVa,
    access: Access,
) -> LeafResolution<W> {
    let leaf = {
        let checked = AuthenticatedDescriptorWords::new(memory, root);
        walker
            .walk(&checked, context, va, access)
            .map_err(LeafResolveError::Walk)?
    };
    let page_stage1 = Stage1Gpa::from_leaf_page(&leaf);
    let byte_gpa = leaf.output().raw();
    if memory.with_placement(|p| p.is_mmio_hole(page_stage1.raw()) || p.is_mmio_hole(byte_gpa)) {
        return Ok(ResolvedLeaf::Mmio {
            gpa: byte_gpa,
            leaf,
        });
    }
    let frame_gpa = memory
        .with_extents(|extents| extents.authenticate_leaf(root, &leaf))
        .map_err(
            |expected_generation| LeafResolveError::UnauthenticatedExtent {
                stage1_gpa: Stage1Gpa::from_leaf_base(&leaf),
                expected_generation,
                leaf,
            },
        )?;
    match memory.with_placement(|p| p.host(frame_gpa)) {
        Ok(host_page) => Ok(ResolvedLeaf::Ram {
            leaf,
            frame_gpa,
            host_page,
        }),
        Err(PlacementError::MmioHole { gpa }) => Ok(ResolvedLeaf::Mmio {
            gpa: gpa | (va.page_offset() as u64),
            leaf,
        }),
        Err(error) => Err(LeafResolveError::Placement { frame_gpa, error }),
    }
}

/// Stage-1 page-table walker binding that enforces x86 hardware permission rules in a single walk
/// via the [`HardwareWalker`] [`Stage1Walker`] and populates [`SoftTlb`].
#[derive(Clone, Copy, Debug)]
pub struct SoftWalker {
    max_phy_addr: u8,
    nxe: bool,
    stats: SoftWalkerStats,
}

impl Default for SoftWalker {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftWalker {
    pub const fn new() -> Self {
        Self::with_paging_config(DEFAULT_MAX_PHY_ADDR, true)
    }
    pub const fn with_max_phy_addr(max_phy_addr: u8) -> Self {
        Self::with_paging_config(max_phy_addr, true)
    }
    pub const fn with_paging_config(max_phy_addr: u8, nxe: bool) -> Self {
        let clamped = if max_phy_addr < MIN_MAX_PHY_ADDR {
            MIN_MAX_PHY_ADDR
        } else if max_phy_addr > MAX_MAX_PHY_ADDR {
            MAX_MAX_PHY_ADDR
        } else {
            max_phy_addr
        };
        Self {
            max_phy_addr: clamped,
            nxe,
            stats: SoftWalkerStats {
                walks: 0,
                code_walks: 0,
                tlb_fills: 0,
                page_faults: 0,
                cpu_exceptions: 0,
                descriptor_load_errors: 0,
                ad_cas_retries_exhausted: 0,
                mmio_exits: 0,
                code_page_invalidations: 0,
                page_crossing_accesses: 0,
            },
        }
    }
    pub const fn max_phy_addr(&self) -> u8 {
        self.max_phy_addr
    }
    pub fn set_max_phy_addr(&mut self, max_phy_addr: u8) {
        self.max_phy_addr = max_phy_addr.clamp(MIN_MAX_PHY_ADDR, MAX_MAX_PHY_ADDR);
    }
    pub const fn nxe(&self) -> bool {
        self.nxe
    }
    pub fn set_nxe(&mut self, nxe: bool) {
        self.nxe = nxe;
    }
    pub const fn stats(&self) -> SoftWalkerStats {
        self.stats
    }
    pub fn reset_stats(&mut self) {
        self.stats = SoftWalkerStats::default();
    }

    fn non_canonical_exception(
        &mut self,
        va: GuestVa,
        access: Access,
        mode: CpuAccessMode,
    ) -> SoftTranslationError {
        self.stats.cpu_exceptions += 1;
        let exc = if mode.stack_access {
            SoftCpuException::StackSegment0 { va, access }
        } else {
            SoftCpuException::GeneralProtection0 { va, access }
        };
        SoftTranslationError::CpuException(exc)
    }

    /// Perform a single slow-path stage-1 hardware walk via [`HardwareWalker`] and populate `tlb`.
    pub fn walk_and_fill<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        access: Access,
        mode: CpuAccessMode,
    ) -> Result<WalkOutcome, SoftTranslationError> {
        self.walk_and_fill_inner(memory, tlb, root, va, access, mode, false)
    }

    pub fn walk_and_fill_deferred<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        access: Access,
        mode: CpuAccessMode,
    ) -> Result<WalkOutcome, SoftTranslationError> {
        self.walk_and_fill_inner(memory, tlb, root, va, access, mode, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_and_fill_inner<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        access: Access,
        mode: CpuAccessMode,
        defer_code_invalidation: bool,
    ) -> Result<WalkOutcome, SoftTranslationError> {
        self.stats.walks += 1;
        if access == Access::Execute {
            self.stats.code_walks += 1;
        }
        let effective_nxe = self.nxe && mode.efer_nxe;
        let effective_mode = mode.with_efer_nxe(effective_nxe);
        let hw_config = HardwareWalkConfig {
            max_phy_addr: self.max_phy_addr,
            nxe: effective_nxe,
            cr0_wp: effective_mode.cr0_wp,
            cr4_smep: effective_mode.cr4_smep,
            cr4_smap: effective_mode.cr4_smap,
            rflags_ac: effective_mode.ac,
            update_ad: true,
        };

        let context = HardwareWalkContext {
            root,
            user: effective_mode.cpl.is_user(),
            config: hw_config,
        };
        let (leaf, frame_gpa, host_page) =
            match resolve_leaf(&HardwareWalker, memory, root, &context, va, access) {
                Ok(ResolvedLeaf::Ram {
                    leaf,
                    frame_gpa,
                    host_page,
                }) => (leaf, frame_gpa, host_page),
                Ok(ResolvedLeaf::Mmio { gpa, leaf }) => {
                    self.stats.mmio_exits += 1;
                    return Ok(WalkOutcome::Mmio { gpa, leaf });
                }
                Err(LeafResolveError::Walk(WalkError::Fault(HardwareFaultClass::NonCanonical))) => {
                    return Err(self.non_canonical_exception(va, access, effective_mode));
                }
                Err(LeafResolveError::Walk(WalkError::Refusal(refusal))) => {
                    self.stats.descriptor_load_errors += 1;
                    return Err(SoftTranslationError::DescriptorLoad { va, refusal });
                }
                Err(LeafResolveError::Walk(WalkError::Fault(
                    HardwareFaultClass::AdCasRetryExhausted { retries },
                ))) => {
                    self.stats.ad_cas_retries_exhausted += 1;
                    return Err(SoftTranslationError::AdCasRetryExhausted { va, retries });
                }
                Err(LeafResolveError::Walk(WalkError::Fault(hw_fault))) => {
                    let pf_class = match hw_fault {
                        HardwareFaultClass::NotPresent => PageFaultClass::NotPresent,
                        HardwareFaultClass::Reserved => PageFaultClass::ReservedBit,
                        HardwareFaultClass::Protection => PageFaultClass::Protection,
                        HardwareFaultClass::CowWrite => PageFaultClass::CowWrite,
                        HardwareFaultClass::Nx => PageFaultClass::NxProtection,
                        HardwareFaultClass::Smep => PageFaultClass::SmepProtection,
                        HardwareFaultClass::Smap => PageFaultClass::SmapProtection,
                        _ => unreachable!(),
                    };
                    self.stats.page_faults += 1;
                    self.stats.cpu_exceptions += 1;
                    let pf = PageFaultInfo::new(va, access, effective_mode, pf_class, None);
                    return Err(SoftTranslationError::CpuException(
                        SoftCpuException::PageFault(pf),
                    ));
                }
                Err(LeafResolveError::UnauthenticatedExtent {
                    stage1_gpa,
                    expected_generation,
                    leaf,
                }) => {
                    return Err(SoftTranslationError::UnauthenticatedExtent {
                        va,
                        stage1_gpa,
                        expected_generation,
                        leaf,
                    });
                }
                Err(LeafResolveError::Placement { frame_gpa, error }) => {
                    return Err(SoftTranslationError::Placement {
                        va,
                        frame_gpa,
                        error,
                    });
                }
            };

        let was_code_page = memory.is_code_page(frame_gpa);
        let mut invalidated_code_page = false;
        // Intel SDM Vol. 3A §4.5 / Table 4-14..19: bit 8 is `G` (Global).
        let is_global = (leaf.descriptor & (1u64 << 8)) != 0;
        let fill = |tlb: &mut SoftTlb, plane: Access| {
            tlb.fill_plane_with_leaf_info(
                plane,
                va,
                effective_mode,
                host_page,
                leaf.size,
                is_global,
            );
        };
        match access {
            Access::Read => {
                fill(tlb, Access::Read);
                self.stats.tlb_fills += 1;
            }
            Access::Write => {
                fill(tlb, Access::Read);
                self.stats.tlb_fills += 1;
                if was_code_page {
                    tlb.flush_write_plane();
                    if !defer_code_invalidation {
                        memory
                            .with_extents_mut(|extents| {
                                extents.on_code_page_write(frame_gpa, &mut [])
                            })
                            .ok_or(SoftTranslationError::CodeGenerationExhausted {
                                va,
                                frame_gpa,
                            })?;
                    }
                    invalidated_code_page = true;
                    self.stats.code_page_invalidations += 1;
                } else {
                    fill(tlb, Access::Write);
                    self.stats.tlb_fills += 1;
                }
            }
            Access::Execute => {
                if was_code_page {
                    let _ = tlb.evict_write_va(va);
                }
                fill(tlb, Access::Execute);
                self.stats.tlb_fills += 1;
            }
        }

        Ok(WalkOutcome::Ram(ResolvedAccess {
            host_addr: host_page.page_base() + va.page_offset(),
            host_page,
            frame_gpa,
            leaf,
            is_user_page: leaf.effective_user,
            code_generation: memory.code_generation(frame_gpa),
            invalidated_code_page,
        }))
    }

    /// Fast-path TLB probe followed by slow-path [`Self::walk_and_fill`] for a single-page access.
    #[allow(clippy::too_many_arguments)]
    pub fn probe_or_walk_outcome<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        len: usize,
        access: Access,
        mode: CpuAccessMode,
    ) -> Result<AccessOutcome, SoftTranslationError> {
        let effective_mode = mode.with_efer_nxe(self.nxe && mode.efer_nxe);
        if let Some(host_addr) = tlb.probe(va, len, access, effective_mode) {
            return Ok(AccessOutcome::Ram(host_addr));
        }
        match self.walk_and_fill(memory, tlb, root, va, access, effective_mode)? {
            WalkOutcome::Ram(resolved) => Ok(AccessOutcome::Ram(resolved.host_addr)),
            WalkOutcome::Mmio { gpa, leaf } => Ok(AccessOutcome::Mmio { gpa, leaf }),
        }
    }

    /// Resolve a potentially page-crossing guest memory operand of length `1..=4096` bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_span<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        len: usize,
        access: Access,
        mode: CpuAccessMode,
    ) -> Result<ResolvedSpan, SoftTranslationError> {
        let effective_mode = mode.with_efer_nxe(self.nxe && mode.efer_nxe);
        if !va.crosses_page(len) {
            return match self.probe_or_walk_outcome(
                memory,
                tlb,
                root,
                va,
                len,
                access,
                effective_mode,
            )? {
                AccessOutcome::Ram(host_addr) => Ok(ResolvedSpan::SinglePage { host_addr, len }),
                AccessOutcome::Mmio { gpa, leaf } => Ok(ResolvedSpan::Mmio { va, gpa, len, leaf }),
            };
        }

        let _ = tlb.probe(va, len, access, effective_mode);
        self.stats.page_crossing_accesses += 1;
        if !va.is_canonical_48bit() {
            return Err(self.non_canonical_exception(va, access, effective_mode));
        }

        let first_len = (PAGE_SIZE_4K as usize) - va.page_offset();
        let second_len = len.saturating_sub(first_len);
        let second_va = match va.checked_add(first_len as u64) {
            Some(next) if next.is_canonical_48bit() => next,
            Some(non_canon) => {
                return Err(self.non_canonical_exception(non_canon, access, effective_mode));
            }
            None => return Err(self.non_canonical_exception(va, access, effective_mode)),
        };

        let first_host_addr =
            match self.walk_and_fill(memory, tlb, root, va, access, effective_mode)? {
                WalkOutcome::Ram(r) => r.host_addr,
                WalkOutcome::Mmio { gpa, leaf } => {
                    return Ok(ResolvedSpan::Mmio {
                        va,
                        gpa,
                        len: first_len,
                        leaf,
                    });
                }
            };
        let second_host_addr =
            match self.walk_and_fill(memory, tlb, root, second_va, access, effective_mode)? {
                WalkOutcome::Ram(r) => r.host_addr,
                WalkOutcome::Mmio { gpa, leaf } => {
                    return Ok(ResolvedSpan::Mmio {
                        va: second_va,
                        gpa,
                        len: second_len,
                        leaf,
                    });
                }
            };
        Ok(ResolvedSpan::Straddling {
            first_host_addr,
            first_len,
            second_host_addr,
            second_len,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn repeated_code_mark_flushes_only_on_state_change() {
        let mut table = ExtentTable::new().unwrap();
        let frame = AuthenticatedGpa::from_authenticated_raw(0x5000);
        let mut tlb = SoftTlb::new();
        assert_eq!(table.mark_code_page(frame, &mut [&mut tlb]), 1);
        assert_eq!(table.mark_code_page(frame, &mut [&mut tlb]), 1);
        assert_eq!(tlb.stats().write_evictions, 1);
        table.clear_code_page(frame);
        assert_eq!(table.mark_code_page(frame, &mut [&mut tlb]), 2);
        assert_eq!(tlb.stats().write_evictions, 2);
    }

    #[test]
    fn code_generation_refuses_exhaustion_instead_of_saturating() {
        let mut table = ExtentTable::new().expect("fresh domain");
        let frame = AuthenticatedGpa::from_authenticated_raw(0x5000);
        assert_eq!(table.mark_code_page(frame, &mut []), 1);
        assert_eq!(table.on_code_page_write(frame, &mut []), Some(2));
        table.code_pages.insert(
            frame.raw(),
            CodePageState {
                active: true,
                generation: u64::MAX,
                ..Default::default()
            },
        );
        assert_eq!(table.on_code_page_write(frame, &mut []), None);
        assert_eq!(table.code_generation(frame), u64::MAX, "nothing changed");
        table.clear_code_page(frame);
        assert_eq!(table.mark_code_page(frame, &mut []), 0);
        assert!(
            !table.is_code_page(frame),
            "an exhausted identity stays inactive"
        );
    }

    #[test]
    fn active_code_generation_tracks_mark_write_and_clear() {
        let mut table = ExtentTable::new().expect("fresh domain");
        let frame = AuthenticatedGpa::from_authenticated_raw(0x6000);
        assert_eq!(table.active_code_generation(frame), None);
        assert_eq!(table.mark_code_page(frame, &mut []), 1);
        assert_eq!(table.active_code_generation(frame), Some(1));
        assert_eq!(table.on_code_page_write(frame, &mut []), Some(2));
        assert_eq!(table.active_code_generation(frame), Some(2));
        table.clear_code_page(frame);
        assert_eq!(table.active_code_generation(frame), None);
        assert_eq!(table.mark_code_page(frame, &mut []), 3);
        assert_eq!(table.active_code_generation(frame), Some(3));
    }
}
