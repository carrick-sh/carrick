//! # Alias Registry
//!
//! The carrier-global alias registry of the HVPatch memory engine: alias rows,
//! their ownership scopes, the per-scope window indexes, the writer
//! attribution log and the publication version chains. It is ISA-mechanic
//! free: a carrier holds one instance under its own lock and supplies host
//! liveness and frame-inventory decisions from its own layer.
//!
//! Moved verbatim from `carrick-vmm-hvf`'s `trap/memory_protection.rs`,
//! `trap.rs`, `trap/frame_inventory.rs` and `trap/global_frame.rs` (#3352
//! S3-P2a); see the PR for the per-item equivalence. The bodies keep their
//! nested `if`s and doc links verbatim, so this module carries the same lint
//! allowances `carrick-vmm-hvf`'s crate root gave them.
#![allow(clippy::collapsible_if, rustdoc::broken_intra_doc_links)]

mod identity;
mod versions;

pub use identity::*;
pub use versions::*;

use carrick_fatal::carrick_fatal;

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::core::cmp::Ord,
    ::core::cmp::PartialOrd,
)]
pub enum AliasOwnershipScope {
    /// Alias belongs to the root address space of a specific container in this carrier.
    ContainerRoot(ContainerRootToken),
    /// Alias belongs to exactly one HVPatch address space.  The scope is
    /// rebound in the forked host child when an inherited shared-anonymous
    /// frame is materialized into that child's new mm. The stage-1 root slot
    /// tuple is an ownership token only; guest frames use global IPAs.
    MmRootSlot { base: u64, size: u64 },
    /// Shared-file aliases use the historical VM-global IPA namespace.
    Global,
}

pub fn alias_ownership_scope(
    sharing: GuestMappingSharing,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> AliasOwnershipScope {
    if sharing.uses_global_ipa() {
        AliasOwnershipScope::Global
    } else if let Some((base, size)) = mm_root_slot {
        AliasOwnershipScope::MmRootSlot { base, size }
    } else {
        AliasOwnershipScope::ContainerRoot(container_root)
    }
}

/// Rescope an inherited row to its new process. This edits a branded row,
/// so it takes the brand's seal like every other row edit (#3488).
pub fn rebind_inherited_alias_to_process<O: AliasRowBrand>(
    _seal: &O::Seal,
    mut alias: AliasBacking<O>,
    mm_root_slot: (u64, u64),
) -> AliasBacking<O> {
    alias.ownership_scope = AliasOwnershipScope::MmRootSlot {
        base: mm_root_slot.0,
        size: mm_root_slot.1,
    };
    alias
}

/// The fields of an [`AliasBacking`], as a plain value: what a carrier
/// describes when it publishes a row, and what a row reads back as. It
/// carries no owner brand, so on its own it is not a row (#3488).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct AliasBackingParts {
    /// Guest VIRTUAL start of the alias (the syscall-path region key).
    pub start: u64,
    pub ipa: u64,
    pub host_addr: usize,
    /// Exact guest-visible VA/IPA extent. This deliberately excludes any
    /// host/HVF granule padding retained by `physical_size` below.
    pub size: usize,
    /// The whole HVF-granular stage-2 extent retained behind this semantic
    /// fragment. Partial Linux unmaps split only the live fields above; VM
    /// rebuild and frame inventory continue to use this exact physical extent.
    pub physical_ipa: u64,
    pub physical_host_addr: usize,
    pub physical_size: usize,
    pub perms: u64,
    /// Whether the guest may WRITE the alias (a PROT_READ MAP_SHARED file alias
    /// must EFAULT a syscall write, not SIGBUS the host through the raw pointer).
    pub guest_writable: bool,
    pub sharing: GuestMappingSharing,
    pub ownership_scope: AliasOwnershipScope,
    pub inventory_backing: InventoryBackingIdentity,
    pub shared_key_base: Option<carrick_guest_mem::SharedFutexFileIdentity>,
    pub shared_key_offset: u64,
    /// Which incarnation of the global-frame lease this row was published
    /// against — see [`GlobalFrameHostOwner::generation`]. Without it a row that
    /// outlives its lease silently re-authenticates against the next one.
    pub owner_generation: u64,
}

/// A carrier's alias-row brand, and the authority to mint rows of it.
///
/// A carrier implements this for its own private owner key, with a `Seal`
/// type that only the carrier can construct: private fields, no `Default`,
/// no public constructor. [`AliasBacking::from_parts`] and
/// [`AliasRegistry::update_newest_matching`] demand a `&Self::Seal`, so a
/// caller generic over the brand holds no way to make one (#3488).
pub trait AliasRowBrand {
    /// The carrier-held construction authority for rows of this brand.
    type Seal;
}

/// One alias row, branded with its carrier's publication-version owner `O`.
///
/// The brand is the carrier-owned key (#3488): a carrier instantiates its
/// registry, and so its rows, with its own owner key type, which no other
/// crate can name. Fields are private and there are no setters, so a row
/// exists only through [`AliasBacking::from_parts`], which takes the
/// brand's [`AliasRowBrand::Seal`]; a carrier's registry accepts rows of
/// its own brand only.
///
/// A carrier that owns its brand builds rows with its seal:
///
/// ```
/// use carrick_aarch64::alias_registry::{AliasBacking, AliasBackingParts, AliasRowBrand};
/// struct Key;
/// struct Seal(());
/// impl AliasRowBrand for Key {
///     type Seal = Seal;
/// }
/// fn build(parts: AliasBackingParts) -> AliasBacking<Key> {
///     AliasBacking::from_parts(&Seal(()), parts)
/// }
/// ```
///
/// ```compile_fail,E0451
/// use carrick_aarch64::alias_registry::AliasBacking;
/// // An outside crate cannot build a row field by field.
/// let _row: AliasBacking<u64> = AliasBacking {
///     start: 0,
///     ..todo!()
/// };
/// ```
///
/// ```compile_fail,E0603
/// use carrick_aarch64::alias_registry::{AliasBacking, AliasBackingParts};
/// mod carrier {
///     // The carrier's owner key: private to the carrier, like HVF's
///     // `HvpatchCarrierTaskStateKey`.
///     #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
///     struct Key;
/// }
/// // Outside the carrier, a row of the carrier's brand cannot be named, so
/// // it cannot be built either.
/// fn forge(parts: AliasBackingParts) -> AliasBacking<carrier::Key> {
///     AliasBacking::from_parts(todo!(), parts)
/// }
/// ```
///
/// Nor can an outside crate edit a row in place: there are no setters.
///
/// ```compile_fail,E0599
/// use carrick_aarch64::alias_registry::AliasBacking;
/// fn widen<O>(row: &mut AliasBacking<O>) {
///     row.set_size(usize::MAX);
/// }
/// ```
///
/// Generic inference does not help a forger either. Without a seal the
/// constructor does not apply at all:
///
/// ```compile_fail,E0061
/// use carrick_aarch64::alias_registry::{AliasBacking, AliasBackingParts, AliasRowBrand};
/// fn forge<O: AliasRowBrand>(parts: AliasBackingParts) -> AliasBacking<O> {
///     AliasBacking::from_parts(parts)
/// }
/// ```
///
/// and a forger that conjures the seal from a public trait (`Default`
/// here) fails where inference instantiates it with the carrier's brand,
/// because the carrier's seal has no public constructor:
///
/// ```compile_fail,E0277
/// use carrick_aarch64::alias_registry::{AliasBacking, AliasBackingParts, AliasRowBrand};
/// mod carrier {
///     use carrick_aarch64::alias_registry::{AliasBacking, AliasRowBrand};
///     pub struct Key(());
///     pub struct Seal(());
///     impl AliasRowBrand for Key {
///         type Seal = Seal;
///     }
///     // The carrier accepts rows of its own brand, so a caller's generic
///     // row infers `O = Key` here without ever naming it.
///     pub fn accept(_row: AliasBacking<Key>) {}
/// }
/// fn forge<O: AliasRowBrand>(parts: AliasBackingParts) -> AliasBacking<O>
/// where
///     O::Seal: Default,
/// {
///     AliasBacking::from_parts(&O::Seal::default(), parts)
/// }
/// fn attack(parts: AliasBackingParts) {
///     carrier::accept(forge(parts));
/// }
/// ```
pub struct AliasBacking<O> {
    /// Guest VIRTUAL start of the alias (the syscall-path region key).
    start: u64,
    ipa: u64,
    host_addr: usize,
    /// Exact guest-visible VA/IPA extent. This deliberately excludes any
    /// host/HVF granule padding retained by `physical_size` below.
    size: usize,
    /// The whole HVF-granular stage-2 extent retained behind this semantic
    /// fragment. Partial Linux unmaps split only the live fields above; VM
    /// rebuild and frame inventory continue to use this exact physical extent.
    physical_ipa: u64,
    physical_host_addr: usize,
    physical_size: usize,
    perms: u64,
    /// Whether the guest may WRITE the alias (a PROT_READ MAP_SHARED file alias
    /// must EFAULT a syscall write, not SIGBUS the host through the raw pointer).
    guest_writable: bool,
    sharing: GuestMappingSharing,
    ownership_scope: AliasOwnershipScope,
    inventory_backing: InventoryBackingIdentity,
    shared_key_base: Option<carrick_guest_mem::SharedFutexFileIdentity>,
    shared_key_offset: u64,
    /// Which incarnation of the global-frame lease this row was published
    /// against — see [`GlobalFrameHostOwner::generation`]. Without it a row that
    /// outlives its lease silently re-authenticates against the next one.
    owner_generation: u64,
    owner: core::marker::PhantomData<fn() -> O>,
}

// Not derived: a derive would bound every impl on `O`, and the brand is
// a zero-sized marker. `Debug` prints exactly the fields the derive printed.
impl<O> ::core::clone::Clone for AliasBacking<O> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<O> ::core::marker::Copy for AliasBacking<O> {}

impl<O> ::core::cmp::PartialEq for AliasBacking<O> {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl<O> ::core::cmp::Eq for AliasBacking<O> {}

impl<O> ::core::fmt::Debug for AliasBacking<O> {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.debug_struct("AliasBacking")
            .field("start", &self.start)
            .field("ipa", &self.ipa)
            .field("host_addr", &self.host_addr)
            .field("size", &self.size)
            .field("physical_ipa", &self.physical_ipa)
            .field("physical_host_addr", &self.physical_host_addr)
            .field("physical_size", &self.physical_size)
            .field("perms", &self.perms)
            .field("guest_writable", &self.guest_writable)
            .field("sharing", &self.sharing)
            .field("ownership_scope", &self.ownership_scope)
            .field("inventory_backing", &self.inventory_backing)
            .field("shared_key_base", &self.shared_key_base)
            .field("shared_key_offset", &self.shared_key_offset)
            .field("owner_generation", &self.owner_generation)
            .finish()
    }
}

impl<O: AliasRowBrand> AliasBacking<O> {
    /// Build a row of brand `O` from its fields. The seal is the
    /// construction authority: only the carrier that owns `O` can produce
    /// one, so a caller generic over `O` cannot mint a row of a brand it
    /// does not own, even where inference picks the brand (#3488).
    pub fn from_parts(_seal: &O::Seal, parts: AliasBackingParts) -> Self {
        let AliasBackingParts {
            start,
            ipa,
            host_addr,
            size,
            physical_ipa,
            physical_host_addr,
            physical_size,
            perms,
            guest_writable,
            sharing,
            ownership_scope,
            inventory_backing,
            shared_key_base,
            shared_key_offset,
            owner_generation,
        } = parts;
        Self {
            start,
            ipa,
            host_addr,
            size,
            physical_ipa,
            physical_host_addr,
            physical_size,
            perms,
            guest_writable,
            sharing,
            ownership_scope,
            inventory_backing,
            shared_key_base,
            shared_key_offset,
            owner_generation,
            owner: core::marker::PhantomData,
        }
    }
}

impl<O> AliasBacking<O> {
    // No setters: the neutral crate never edits a row in place, and a row
    // of brand `O` is rebuilt only through [`Self::from_parts`] under `O`'s
    // seal. A carrier's in-place edits go through its own mutation path built
    // on [`Self::parts`] and the sealed constructor (#3488).

    /// This row's fields, as a plain value.
    pub fn parts(&self) -> AliasBackingParts {
        AliasBackingParts {
            start: self.start,
            ipa: self.ipa,
            host_addr: self.host_addr,
            size: self.size,
            physical_ipa: self.physical_ipa,
            physical_host_addr: self.physical_host_addr,
            physical_size: self.physical_size,
            perms: self.perms,
            guest_writable: self.guest_writable,
            sharing: self.sharing,
            ownership_scope: self.ownership_scope,
            inventory_backing: self.inventory_backing,
            shared_key_base: self.shared_key_base,
            shared_key_offset: self.shared_key_offset,
            owner_generation: self.owner_generation,
        }
    }

    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn ipa(&self) -> u64 {
        self.ipa
    }

    pub fn host_addr(&self) -> usize {
        self.host_addr
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn physical_ipa(&self) -> u64 {
        self.physical_ipa
    }

    pub fn physical_host_addr(&self) -> usize {
        self.physical_host_addr
    }

    pub fn physical_size(&self) -> usize {
        self.physical_size
    }

    pub fn perms(&self) -> u64 {
        self.perms
    }

    pub fn guest_writable(&self) -> bool {
        self.guest_writable
    }

    pub fn sharing(&self) -> GuestMappingSharing {
        self.sharing
    }

    pub fn ownership_scope(&self) -> AliasOwnershipScope {
        self.ownership_scope
    }

    pub fn inventory_backing(&self) -> InventoryBackingIdentity {
        self.inventory_backing
    }

    pub fn shared_key_base(&self) -> Option<carrick_guest_mem::SharedFutexFileIdentity> {
        self.shared_key_base
    }

    pub fn shared_key_offset(&self) -> u64 {
        self.shared_key_offset
    }

    pub fn owner_generation(&self) -> u64 {
        self.owner_generation
    }
}

pub fn semantic_extent_size(start: u64, end: u64) -> usize {
    usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX)
}

/// Never publish a saturated file offset: two different words would then
/// acquire the same carrier queue. An unrepresentable offset loses its file
/// projection and uses the live host word address instead.
pub fn advance_shared_key(
    base: Option<carrick_guest_mem::SharedFutexFileIdentity>,
    offset: u64,
    delta: u64,
) -> (Option<carrick_guest_mem::SharedFutexFileIdentity>, u64) {
    match offset.checked_add(delta) {
        Some(next) => (base, next),
        None => (None, 0),
    }
}

pub fn is_kernel_only_stage1_range(start: u64, len: usize) -> bool {
    carrick_mem::memory::is_carrick_kernel_only_range(start, start.saturating_add(len as u64))
}

/// Rows in insertion-sequence order, each with its sequence.
pub type AliasRows<O> = Vec<(u64, AliasBacking<O>)>;

/// The carrier-global alias registry, partitioned by owning scope.
///
/// This was a flat `Vec<AliasBacking>`. Because the container is
/// carrier-global but almost every question asked of it is per-process, a
/// guest process exit had to walk every OTHER live process's rows to find its
/// own: measured 2026-08-30 at 45.4% of all carrier user CPU under a
/// fork/exit storm, and O(N^2) across N exiting processes. The address
/// translation path had the same shape — `lookup_shared_alias_by_va` filtered
/// by ownership scope only AFTER scanning the whole registry.
///
/// Rows are grouped by [`AliasOwnershipScope`], which is exactly the axis
/// `alias_is_owned_by_process` selects on, so retirement is a bucket removal.
/// Each row keeps a monotonic insertion sequence so the historical GLOBAL
/// order is still available exactly: several lookups take the LAST matching
/// row, and that must keep meaning "most recently registered", not "in
/// whichever scope happens to sort last".
pub type AliasExactFirstIndex<O> = std::collections::BTreeMap<
    AliasOwnershipScope,
    std::collections::BTreeMap<(u64, u64), (u64, AliasBacking<O>)>,
>;

/// Width-class partitioned start-keyed index for interval containment and overlap queries.
///
/// Lookups ask "the row registered LAST (or FIRST) whose window contains probe"
/// or "rows whose windows overlap [start, end)". Keying by `(class, start)` where
/// `class = ceil(log2(size))` bounds each class's walk by that class's own widest
/// member: the dense run of small (e.g. 4 KiB) rows is searched over one page,
/// and rare wide rows (e.g. 32 GiB arenas) are searched over their own width but only
/// against the few rows in that class. Candidate selection is O(log n + answers)
/// across active classes (<= 40 classes), eliminating full scans across thousands
/// of irrelevant rows.
#[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub struct AliasClassIndex<O> {
    pub by_class_start: std::collections::BTreeMap<(u32, u64), AliasRows<O>>,
    pub class_counts: std::collections::BTreeMap<u32, usize>,
    /// Which window of a row this index keys: its semantic window (`size`
    /// bytes from the caller's start key) or its physical stage-2 extent.
    pub domain: AliasWindowDomain,
}

/// The window an [`AliasClassIndex`] classifies and bounds rows by. The start
/// key is supplied by the caller (guest VA, stage-1 IPA or physical IPA); the
/// width must be the width of THAT domain, or containment silently answers
/// for the wrong extent.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum AliasWindowDomain {
    /// `size` bytes: the guest-VA window keyed by `start`, or the stage-1
    /// IPA window keyed by `ipa`.
    #[default]
    Semantic,
    /// `physical_size` bytes keyed by `physical_ipa`.
    Physical,
}

// Not derived: see `AliasVersionRegistry`'s `Default`.
impl<O> ::core::default::Default for AliasClassIndex<O> {
    fn default() -> Self {
        Self {
            by_class_start: Default::default(),
            class_counts: Default::default(),
            domain: Default::default(),
        }
    }
}

impl<O> AliasClassIndex<O> {
    /// An index over rows' physical stage-2 extents.
    pub fn physical() -> Self {
        Self {
            domain: AliasWindowDomain::Physical,
            ..Self::default()
        }
    }

    /// The width of `alias`'s window in this index's domain.
    pub fn width(&self, alias: &AliasBacking<O>) -> u64 {
        match self.domain {
            AliasWindowDomain::Semantic => alias.size as u64,
            AliasWindowDomain::Physical => alias.physical_size as u64,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.class_counts.is_empty()
    }

    /// Which size class a window of `size` bytes belongs to: the exponent
    /// of the smallest power of two that can hold it, so every member of class
    /// `c` has `size <= 1 << c`.
    pub fn class(size: u64) -> u32 {
        match size.max(1).checked_next_power_of_two() {
            Some(rounded) => rounded.ilog2(),
            None => u64::BITS,
        }
    }

    /// The widest window any member of class `c` can have.
    pub fn class_radius(class: u32) -> u64 {
        if class >= u64::BITS {
            u64::MAX
        } else {
            1_u64 << class
        }
    }

    pub fn insert(&mut self, start_key: u64, seq: u64, alias: AliasBacking<O>) {
        let class = Self::class(self.width(&alias));
        self.by_class_start
            .entry((class, start_key))
            .or_default()
            .push((seq, alias));
        *self.class_counts.entry(class).or_default() += 1;
    }

    pub fn remove(&mut self, start_key: u64, seq: u64, alias: AliasBacking<O>) {
        let class = Self::class(self.width(&alias));
        if let Some(rows) = self.by_class_start.get_mut(&(class, start_key)) {
            if let Some(at) = rows.iter().position(|row| *row == (seq, alias)) {
                rows.remove(at);
            }
            if rows.is_empty() {
                self.by_class_start.remove(&(class, start_key));
            }
        }
        if let std::collections::btree_map::Entry::Occupied(mut count) =
            self.class_counts.entry(class)
        {
            *count.get_mut() = count.get().saturating_sub(1);
            if *count.get() == 0 {
                count.remove();
            }
        }
    }

    pub fn clear(&mut self) {
        self.by_class_start.clear();
        self.class_counts.clear();
    }

    /// Exact rows matching `start_key` and `size`.
    pub fn rows_at(&self, start_key: u64, size: u64) -> &[(u64, AliasBacking<O>)] {
        let class = Self::class(size);
        self.by_class_start
            .get(&(class, start_key))
            .map_or(&[], |rows| {
                note_alias_state_rows_scanned(rows.len());
                rows.as_slice()
            })
    }

    /// Every row beginning at `start_key` across all active classes.
    pub fn rows_at_start(&self, start_key: u64) -> impl Iterator<Item = &(u64, AliasBacking<O>)> {
        self.class_counts.keys().copied().flat_map(move |class| {
            self.by_class_start
                .get(&(class, start_key))
                .into_iter()
                .flat_map(|rows| {
                    note_alias_state_rows_scanned(rows.len());
                    rows.iter()
                })
        })
    }

    /// Smallest `alias_start` strictly between `start` and `end` matching `predicate`.
    pub fn first_matching_start_between(
        &self,
        start: u64,
        end: u64,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<u64> {
        if start >= end {
            return None;
        }
        let lower = start.checked_add(1)?;
        let upper = end.checked_sub(1)?;
        if lower > upper {
            return None;
        }
        let mut min_start: Option<u64> = None;
        for class in self.class_counts.keys() {
            let search_end = match min_start {
                Some(best) => upper.min(best.saturating_sub(1)),
                None => upper,
            };
            if lower > search_end {
                continue;
            }
            for (&(_class, alias_start), rows) in self
                .by_class_start
                .range((*class, lower)..=(*class, search_end))
            {
                note_alias_state_rows_scanned(rows.len());
                if rows.iter().any(|(_, alias)| matches(alias)) {
                    min_start = Some(alias_start);
                    break;
                }
            }
        }
        min_start
    }

    /// Whether any row whose window can overlap `[start, end)` `matches`.
    /// Existence is order-independent, so wide classes are tried first: a
    /// retained broad mapping commonly already owns the probed page, and
    /// unrelated narrow fragments then need not be searched at all.
    pub fn any_window_row(
        &self,
        start: u64,
        end: u64,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> bool {
        for &class in self.class_counts.keys().rev() {
            let radius = Self::class_radius(class);
            let lower = start.saturating_sub(radius.saturating_sub(1));
            if lower >= end {
                continue;
            }
            for rows in self
                .by_class_start
                .range((class, lower)..(class, end))
                .map(|(_, rows)| rows)
            {
                note_alias_state_rows_scanned(rows.len());
                if rows.iter().any(|(_, alias)| matches(alias)) {
                    return true;
                }
            }
        }
        false
    }

    pub fn widest_window(&self) -> u64 {
        self.class_counts
            .keys()
            .next_back()
            .copied()
            .map_or(0, Self::class_radius)
    }

    pub fn window_rows(
        &self,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = &(u64, AliasBacking<O>)> + '_ {
        self.class_counts
            .keys()
            .copied()
            .flat_map(move |class| {
                let radius = Self::class_radius(class);
                let lower = start.saturating_sub(radius.saturating_sub(1));
                (lower < end).then_some(((class, lower), (class, end)))
            })
            .flat_map(move |(from, to)| {
                self.by_class_start.range(from..to).flat_map(|(_, rows)| {
                    note_alias_state_rows_scanned(rows.len());
                    rows.iter()
                })
            })
    }

    pub fn newest_containing(
        &self,
        probe: u64,
        matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<AliasBacking<O>> {
        self.newest_containing_with_seq(probe, matches)
            .map(|(_, alias)| alias)
    }

    /// [`Self::newest_containing`] with the winning row's sequence.
    pub fn newest_containing_with_seq(
        &self,
        probe: u64,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<(u64, AliasBacking<O>)> {
        let mut newest: Option<(u64, AliasBacking<O>)> = None;
        for class in self.class_counts.keys() {
            let radius = Self::class_radius(*class);
            let lower = probe.saturating_sub(radius.saturating_sub(1));
            for (&(_class, start_key), rows) in
                self.by_class_start.range((*class, lower)..=(*class, probe))
            {
                note_alias_state_rows_scanned(rows.len());
                for &(seq, alias) in rows {
                    if newest.as_ref().is_none_or(|&(best_seq, _)| seq > best_seq)
                        && probe < start_key.saturating_add(self.width(&alias))
                        && matches(&alias)
                    {
                        newest = Some((seq, alias));
                    }
                }
            }
        }
        newest
    }

    /// Every row containing `probe` that `matches`, NEWEST FIRST (highest
    /// insertion sequence first) — the order `newest_containing` selects in.
    ///
    /// Lock order: the alias registry is a leaf for lookups. Frame-owner
    /// authentication (`global_frame_host_owner_matches_in`) takes the
    /// carrier's owners map, which a detached retirement holds while it waits
    /// on the IPA allocator; running it inside a query closure deadlocked the
    /// go-net_http row (2026-09-12). Callers take these candidates, RELEASE the
    /// registry lock, then authenticate.
    pub fn containing_candidates(
        &self,
        probe: u64,
        matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Vec<AliasBacking<O>> {
        let mut found = self.containing_candidates_with_seq(probe, matches);
        found.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
        found.into_iter().map(|(_, alias)| alias).collect()
    }

    /// Every row containing `probe` that `matches`, with its sequence, in
    /// index encounter order (class, then start, then insertion).
    pub fn containing_candidates_with_seq(
        &self,
        probe: u64,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> AliasRows<O> {
        let mut found: AliasRows<O> = Vec::new();
        for class in self.class_counts.keys() {
            let radius = Self::class_radius(*class);
            let lower = probe.saturating_sub(radius.saturating_sub(1));
            for (&(_class, start_key), rows) in
                self.by_class_start.range((*class, lower)..=(*class, probe))
            {
                note_alias_state_rows_scanned(rows.len());
                for &(seq, alias) in rows {
                    if probe < start_key.saturating_add(self.width(&alias)) && matches(&alias) {
                        found.push((seq, alias));
                    }
                }
            }
        }
        found
    }

    /// Every row whose start lies strictly inside `(start, end)` and that
    /// `matches`, ordered by ascending start (ties by insertion sequence) —
    /// so the first candidate that survives the caller's authentication is
    /// exactly what `first_matching_start_between` would have answered with
    /// that authentication folded into `matches`. See `containing_candidates`
    /// for why authentication must not run under the registry lock.
    pub fn matching_starts_between_candidates(
        &self,
        start: u64,
        end: u64,
        matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> AliasRows<O> {
        let mut found: Vec<(u64, u64, AliasBacking<O>)> = Vec::new();
        if start >= end {
            return Vec::new();
        }
        let (Some(lower), Some(upper)) = (start.checked_add(1), end.checked_sub(1)) else {
            return Vec::new();
        };
        if lower > upper {
            return Vec::new();
        }
        let mut matches = matches;
        for class in self.class_counts.keys() {
            for (&(_class, alias_start), rows) in
                self.by_class_start.range((*class, lower)..=(*class, upper))
            {
                note_alias_state_rows_scanned(rows.len());
                for &(seq, alias) in rows {
                    if matches(&alias) {
                        found.push((alias_start, seq, alias));
                    }
                }
            }
        }
        found.sort_by_key(|(start, seq, _)| (*start, *seq));
        found
            .into_iter()
            .map(|(_, seq, alias)| (seq, alias))
            .collect()
    }

    pub fn oldest_containing(
        &self,
        probe: u64,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<AliasBacking<O>> {
        let mut oldest: Option<(u64, AliasBacking<O>)> = None;
        for class in self.class_counts.keys() {
            let radius = Self::class_radius(*class);
            let lower = probe.saturating_sub(radius.saturating_sub(1));
            for (&(_class, start_key), rows) in
                self.by_class_start.range((*class, lower)..=(*class, probe))
            {
                note_alias_state_rows_scanned(rows.len());
                for &(seq, alias) in rows {
                    if oldest.as_ref().is_none_or(|&(best_seq, _)| seq < best_seq)
                        && probe < start_key.saturating_add(self.width(&alias))
                        && matches(&alias)
                    {
                        oldest = Some((seq, alias));
                    }
                }
            }
        }
        oldest.map(|(_, alias)| alias)
    }
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct RetiredRows<O> {
    pub aliases: Vec<AliasBacking<O>>,
}

// Not derived: see `AliasVersionRegistry`'s `Default`.
impl<O> ::core::default::Default for RetiredRows<O> {
    fn default() -> Self {
        Self {
            aliases: Vec::new(),
        }
    }
}

impl<O> RetiredRows<O> {
    pub fn new(aliases: Vec<AliasBacking<O>>) -> Self {
        Self { aliases }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn len(&self) -> usize {
        self.aliases.len()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn is_empty(&self) -> bool {
        self.aliases.is_empty()
    }

    pub fn into_vec(self) -> Vec<AliasBacking<O>> {
        self.aliases
    }
}

impl<O> std::ops::Deref for RetiredRows<O> {
    type Target = [AliasBacking<O>];

    fn deref(&self) -> &Self::Target {
        &self.aliases
    }
}

impl<O> IntoIterator for RetiredRows<O> {
    type Item = AliasBacking<O>;
    type IntoIter = std::vec::IntoIter<AliasBacking<O>>;

    fn into_iter(self) -> Self::IntoIter {
        self.aliases.into_iter()
    }
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct AliasScopeBucket<O> {
    rows: AliasRows<O>,
    pub replay: std::collections::BTreeSet<ReplayMappingKey>,
    pub versions: AliasVersionRegistry<O>,
}

// Not derived: see `AliasVersionRegistry`'s `Default`.
impl<O> ::core::default::Default for AliasScopeBucket<O> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            replay: std::collections::BTreeSet::new(),
            versions: AliasVersionRegistry::default(),
        }
    }
}

impl<O> AliasScopeBucket<O> {
    pub fn rows(&self) -> &[(u64, AliasBacking<O>)] {
        &self.rows
    }

    fn edit(&mut self) -> AliasScopeBucketMut<'_, O> {
        AliasScopeBucketMut {
            rows: &self.rows,
            replay: &mut self.replay,
            versions: &mut self.versions,
        }
    }
}

/// A carrier's write view of one scope bucket: its replay set and publication
/// versions are editable, its rows are not. Rows change only through the
/// registry's own methods, which keep every derived index in step (#3488).
pub struct AliasScopeBucketMut<'bucket, O> {
    rows: &'bucket [(u64, AliasBacking<O>)],
    pub replay: &'bucket mut std::collections::BTreeSet<ReplayMappingKey>,
    pub versions: &'bucket mut AliasVersionRegistry<O>,
}

impl<O> AliasScopeBucketMut<'_, O> {
    pub fn rows(&self) -> &[(u64, AliasBacking<O>)] {
        self.rows
    }
}

impl<O> std::ops::Deref for AliasScopeBucket<O> {
    type Target = [(u64, AliasBacking<O>)];

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

/// The operation that mutated the carrier alias registry. Every write lock
/// names one (`alias_registry_write`), so a transaction that planned against
/// one registry view and committed against another can name the writer that
/// changed it instead of reporting only the difference.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum AliasRegistryWriter {
    /// A plain `alias_registry().lock()` mutated rows. Any log entry with
    /// this writer is itself a defect: the site bypassed attribution.
    #[default]
    Unattributed,
    /// Exact process-alias retirement committing its own plan.
    ProcessAliasRetirement,
    /// Non-persistent (legacy) unmap that retires without a plan.
    LegacyProcessAliasUnmap,
    /// `register_shared_alias`: fault, COW, grant, fork or foreign publication.
    SharedAliasRegistration,
    /// Carrier task-state publication of a prepared task's pending aliases.
    TaskReceiptPublication,
    /// Exact retirement of a task-state publication receipt.
    TaskReceiptRetirement,
    /// Process-exit retirement of an owned scope and its global rows.
    ProcessExitRetirement,
    /// Generic external mutation (`mutate_external_alias_state`).
    ExternalMutation,
    /// Bounded external mutation (`mutate_known_external_alias_state`).
    KnownExternalMutation,
    /// Fork-time pruning of superseded COW shadow rows.
    ForkShadowPrune,
    /// Exec reset of the whole registry.
    ExecveClear,
}

/// The address space on whose behalf a writer mutated the registry, when
/// the writer knows it. A writer may change rows of scopes it does not own
/// (a retired physical projection removes every scope's rows of it).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum AliasWriterActor {
    #[default]
    Unknown,
    Mm {
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    },
}

/// One row-changing registry mutation: the scope it changed, that scope's
/// revision after the change, and who made it.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct AliasRegistryMutation {
    pub scope: AliasOwnershipScope,
    pub scope_revision: u64,
    pub writer: AliasRegistryWriter,
    pub actor: AliasWriterActor,
    pub site: Option<&'static std::panic::Location<'static>>,
}

impl std::fmt::Display for AliasRegistryMutation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scope = |scope: AliasOwnershipScope| match scope {
            AliasOwnershipScope::MmRootSlot { base, .. } => format!("mm{base:x}"),
            AliasOwnershipScope::ContainerRoot(token) => format!("ct{}", token.raw()),
            AliasOwnershipScope::Global => "global".to_owned(),
        };
        let actor = match self.actor {
            AliasWriterActor::Unknown => "?".to_owned(),
            AliasWriterActor::Mm {
                mm_root_slot: Some((base, _)),
                ..
            } => format!("mm{base:x}"),
            AliasWriterActor::Mm { container_root, .. } => format!("ct{}", container_root.raw()),
        };
        write!(
            f,
            "{:?}@{}#{} by {actor}",
            self.writer,
            scope(self.scope),
            self.scope_revision
        )?;
        if let Some(site) = self.site {
            let file = site.file().rsplit('/').next().unwrap_or(site.file());
            write!(f, "({file}:{})", site.line())?;
        }
        Ok(())
    }
}

/// Bounded history of registry mutations, oldest first. It is written only
/// under the registry lock, so its order is the mutation order.
#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::default::Default)]
pub struct AliasRegistryMutationLog {
    entries: std::collections::VecDeque<AliasRegistryMutation>,
}

impl AliasRegistryMutationLog {
    pub const CAPACITY: usize = 256;

    fn push(&mut self, mutation: AliasRegistryMutation) {
        if self.entries.len() == Self::CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back(mutation);
    }

    /// Mutations of `scope` made after it stood at `revision`, and whether
    /// the log still reaches back to that revision.
    pub fn since(
        &self,
        scope: AliasOwnershipScope,
        revision: u64,
    ) -> (Vec<AliasRegistryMutation>, bool) {
        let entries: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| entry.scope == scope && entry.scope_revision > revision)
            .copied()
            .collect();
        let complete = entries
            .first()
            .is_none_or(|first| first.scope_revision == revision.saturating_add(1));
        (entries, complete)
    }
}

/// A process-alias retirement plan as the commit re-authenticates it: the
/// leases it retires, the process-visible scope revisions it read, and how
/// many visible rows co-held the window's physical extents.
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct AliasUnmapPlanAuthority<'plan> {
    pub planned_leases: &'plan std::collections::BTreeSet<(u64, u64)>,
    pub visible_revisions: Option<AliasVisibleRevisions>,
}

/// What a commit found when it re-authenticated a plan under the registry
/// lock.
#[derive(::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub enum AliasUnmapCommit {
    /// The rows were retired; these are the leases that left the process.
    Retired(std::collections::BTreeSet<(u64, u64)>),
    /// A writer outside the plan's MM guard changed the window's lease set
    /// between plan and commit. Nothing was mutated: the caller restarts the
    /// whole transaction from a fresh plan.
    Stale {
        live_leases: std::collections::BTreeSet<(u64, u64)>,
    },
}

/// Visible rows naming any physical extent of the rows overlapping
/// `[va, va+len)`: everything a retirement plan for that window read. Writers
/// outside the MM guard only remove such rows, so a restarted plan must see
/// strictly fewer of them; that is the restart bound.
pub fn alias_unmap_footprint<O: AliasVersionOwner>(
    registry: &AliasRegistry<O>,
    window_rows: &[AliasBacking<O>],
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> Vec<AliasBacking<O>> {
    registry.visible_extent_rows(
        window_rows
            .iter()
            .map(|alias| (alias.physical_ipa, alias.physical_size as u64)),
        mm_root_slot,
        container_root,
    )
}

/// One alias row in a fatal-report-sized form: semantic span, physical
/// extent, owner incarnation and scope.
pub fn compact_alias_row<O>(alias: &AliasBacking<O>) -> String {
    let scope = match alias.ownership_scope {
        AliasOwnershipScope::MmRootSlot { base, .. } => format!("mm{base:x}"),
        AliasOwnershipScope::ContainerRoot(token) => format!("ct{}", token.raw()),
        AliasOwnershipScope::Global => "global".to_owned(),
    };
    format!(
        "{:x}+{:x}->{:x}+{:x}/h{:x}g{}@{scope}",
        alias.start,
        alias.size,
        alias.physical_ipa,
        alias.physical_size,
        alias.physical_host_addr,
        alias.owner_generation
    )
}

/// The process-visible scope revisions a plan observed. A commit that finds
/// the registry changed compares against these to name the writers.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct AliasVisibleRevisions {
    scopes: [(AliasOwnershipScope, u64); 2],
}

impl AliasVisibleRevisions {
    pub fn capture<O: AliasVersionOwner>(
        registry: &AliasRegistry<O>,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> Self {
        let scopes = AliasRegistry::<O>::process_visible_scopes(mm_root_slot, container_root)
            .map(|scope| (scope, registry.scope_revision(scope)));
        Self { scopes }
    }

    /// Whether no process-visible scope changed since capture.
    pub fn unchanged<O: AliasVersionOwner>(&self, registry: &AliasRegistry<O>) -> bool {
        self.scopes
            .iter()
            .all(|&(scope, revision)| registry.scope_revision(scope) == revision)
    }

    /// Every logged mutation of a visible scope since capture, rendered for a
    /// fatal report; `truncated` marks a scope whose history left the log.
    pub fn writers_since<O: AliasVersionOwner>(&self, registry: &AliasRegistry<O>) -> String {
        let mut out = String::new();
        for (scope, revision) in self.scopes {
            let now = registry.scope_revision(scope);
            if now == revision {
                continue;
            }
            let (entries, complete) = registry.mutation_log.since(scope, revision);
            out.push_str(&format!("[{revision}->{now}"));
            if !complete {
                out.push_str(" truncated");
            }
            out.push(':');
            for entry in entries {
                out.push(' ');
                out.push_str(&entry.to_string());
            }
            out.push(']');
        }
        if out.is_empty() {
            out.push_str("[no visible-scope mutation]");
        }
        out
    }
}

/// The rows one guest unmap of `[va, end)` splits, as the registry's own
/// guest-VA window query selected them. Every row overlaps `[va, end)`: the
/// fields are private and [`AliasRegistry::unmap_selection`] is the only
/// constructor, so [`AliasRegistry::split_rows_around_unmap`] can only ever
/// shrink a row, never widen it (#3488).
///
/// A caller cannot hand the split a row of its choosing:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::alias_registry::{AliasBacking, AliasUnmapSelection};
/// fn forge<O>(row: AliasBacking<O>) -> AliasUnmapSelection<O> {
///     AliasUnmapSelection {
///         rows: vec![(0, row)],
///         touched_scopes: [row.ownership_scope()].into_iter().collect(),
///         va: 0,
///         end: 1,
///     }
/// }
/// ```
pub struct AliasUnmapSelection<O> {
    rows: AliasRows<O>,
    touched_scopes: std::collections::BTreeSet<AliasOwnershipScope>,
    va: u64,
    end: u64,
}

impl<O> AliasUnmapSelection<O> {
    /// The selected rows with their sequences, each overlapping the range.
    pub fn rows(&self) -> &[(u64, AliasBacking<O>)] {
        &self.rows
    }

    /// The scopes the selected rows belong to.
    pub fn touched_scopes(&self) -> &std::collections::BTreeSet<AliasOwnershipScope> {
        &self.touched_scopes
    }

    /// The unmapped range `[va, end)`.
    pub fn range(&self) -> (u64, u64) {
        (self.va, self.end)
    }
}

/// Generic over its publication-version owner `O`: the carrier instantiates
/// it with its own directory key, which only that carrier can mint (#3352).
///
/// Its rows and every derived index are private (#3488). Rows change only
/// through methods that keep the indexes in step; an outside crate reads the
/// indexes and cannot write them, nor drive the raw index maintenance:
///
/// ```compile_fail,E0616
/// use carrick_aarch64::alias_registry::AliasRegistry;
/// let mut registry = AliasRegistry::<u64>::default();
/// registry.by_physical_start.clear();
/// ```
///
/// ```compile_fail,E0624
/// use carrick_aarch64::alias_registry::{AliasBacking, AliasRegistry};
/// fn desync(registry: &mut AliasRegistry<u64>, row: AliasBacking<u64>) {
///     registry.index_insert(0, row);
/// }
/// ```
///
/// A carrier edits a bucket's replay set and versions through
/// [`AliasScopeBucketMut`], which offers its rows read-only:
///
/// ```compile_fail,E0616
/// use carrick_aarch64::alias_registry::{AliasOwnershipScope, AliasRegistry};
/// let mut registry = AliasRegistry::<u64>::default();
/// let bucket = registry.scope_bucket_entry(AliasOwnershipScope::Global);
/// let _ = bucket.rows;
/// ```
#[derive(::core::fmt::Debug, ::core::clone::Clone)]
pub struct AliasRegistry<O> {
    by_scope: std::collections::BTreeMap<AliasOwnershipScope, AliasScopeBucket<O>>,
    /// First row for each exact semantic key inside a scope: insertion sequence
    /// and value. Receipt publication asks exactly this question for every row;
    /// locating it through the scope `Vec` made a k-row publication O(k * rows-in-mm).
    exact_first_by_scope: AliasExactFirstIndex<O>,
    next_seq: u64,
    /// Monotonic semantic-mutation revision used only to prove that a fork
    /// snapshot and delayed retirement observed one coherent alias view.
    revision: u64,
    /// Per-scope monotonic revision. A fork cache keyed on the process-visible
    /// scopes avoids invalidation when a DIFFERENT scope (e.g. a child's
    /// `MmRootSlot`) is the only one that mutated. The global `revision` is
    /// still bumped on every mutation for consumers that need a carrier-wide
    /// epoch (retirement coherence).
    scope_revisions: std::collections::BTreeMap<AliasOwnershipScope, u64>,
    /// Maintained total of every bucket's length; see [`Self::len`].
    rows: usize,
    /// Exact physical stage-2 start index used by delayed owner retirement.
    /// The retired owner identity supplies the exact length/host/generation;
    /// this keeps candidate selection O(log n + rows at that physical start)
    /// instead of walking every live process in the carrier.
    by_physical_start: std::collections::BTreeMap<u64, AliasRows<O>>,
    /// Per-scope physical stage-2 window index. COW retention asks whether
    /// another semantic VA in this exact mm still projects the source frame;
    /// indexing by `(scope, physical_ipa)` keeps that question bounded to the
    /// two visible scopes and to rows capable of containing the compound.
    by_scope_physical_start: std::collections::BTreeMap<(AliasOwnershipScope, u64), AliasRows<O>>,
    /// Live physical window sizes per scope. The largest key is the exact
    /// lower-bound radius for that scope's containment query; unlike a global
    /// ever-grown maximum, removing a huge row shrinks the search again and a
    /// foreign process can never widen another mm's lookup.
    physical_size_counts_by_scope:
        std::collections::BTreeMap<AliasOwnershipScope, std::collections::BTreeMap<u64, usize>>,
    /// The VA-window and IPA-window rows, bucketed by window SIZE CLASS.
    ///
    /// Keying by `(class, start)` where `class = ceil(log2(size))` bounds each
    /// class's walk by that class's own widest member: the dense run of
    /// small (e.g. 4 KiB) rows is searched over one page, and rare wide rows
    /// (e.g. 32 GiB arenas) are searched over their own width but only
    /// against the few rows in that class. This makes interval containment
    /// queries O(log n + answers) across active classes (<= 40 classes),
    /// eliminating carrier CPU hotspots in futex resolution and alias lookup.
    va_classes: AliasClassIndex<O>,
    ipa_classes: AliasClassIndex<O>,
    /// `va_classes`, partitioned by ownership scope. A question one process
    /// asks about one of its guest VAs is answered from the (at most two)
    /// scopes it can see: fork siblings hold rows at numerically identical
    /// VAs, and the carrier-wide index would offer every one of them.
    va_classes_by_scope: std::collections::BTreeMap<AliasOwnershipScope, AliasClassIndex<O>>,
    /// Each scope's rows keyed by physical stage-2 start and classified by
    /// physical extent width, so "which of this mm's rows contains this
    /// physical page" is a lookup even when one scope holds a very wide
    /// extent beside many narrow ones.
    physical_classes_by_scope: std::collections::BTreeMap<AliasOwnershipScope, AliasClassIndex<O>>,
    /// The writer holding the lock now; see [`AliasRegistryWriter`].
    writer: AliasRegistryWriter,
    writer_actor: AliasWriterActor,
    writer_site: Option<&'static std::panic::Location<'static>>,
    /// Row-changing mutations, attributed to their writer.
    mutation_log: AliasRegistryMutationLog,
}

// Not derived: see `AliasVersionRegistry`'s `Default`.
impl<O> ::core::default::Default for AliasRegistry<O> {
    fn default() -> Self {
        Self {
            by_scope: Default::default(),
            exact_first_by_scope: Default::default(),
            next_seq: Default::default(),
            revision: Default::default(),
            scope_revisions: Default::default(),
            rows: Default::default(),
            by_physical_start: Default::default(),
            by_scope_physical_start: Default::default(),
            physical_size_counts_by_scope: Default::default(),
            va_classes: Default::default(),
            ipa_classes: Default::default(),
            va_classes_by_scope: Default::default(),
            physical_classes_by_scope: Default::default(),
            writer: Default::default(),
            writer_actor: Default::default(),
            writer_site: Default::default(),
            mutation_log: Default::default(),
        }
    }
}

impl<O: AliasVersionOwner> AliasRegistry<O> {
    pub(crate) fn bump_revision(&mut self) {
        self.revision = self.revision.checked_add(1).unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::host_alias",
                "alias registry revision counter overflow: revision={}",
                self.revision
            );
        });
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The scope buckets, read-only. A bucket's rows are mirrored by every
    /// derived index below, so only this registry's own methods may change
    /// them (#3488); carriers reach a bucket's replay set and publication
    /// versions through [`AliasScopeBucketMut`].
    pub fn by_scope(
        &self,
    ) -> &std::collections::BTreeMap<AliasOwnershipScope, AliasScopeBucket<O>> {
        &self.by_scope
    }

    /// `scope`'s bucket, for a replay or version edit. `None` when the scope
    /// holds no bucket.
    pub fn scope_bucket_mut(
        &mut self,
        scope: AliasOwnershipScope,
    ) -> Option<AliasScopeBucketMut<'_, O>> {
        self.by_scope.get_mut(&scope).map(AliasScopeBucket::edit)
    }

    /// `scope`'s bucket for a version edit, beside the exact-first index read
    /// in the same pass (receipt retirement compares a chain's top against the
    /// row live now).
    pub fn scope_bucket_mut_and_exact_first(
        &mut self,
        scope: AliasOwnershipScope,
    ) -> Option<(AliasScopeBucketMut<'_, O>, &AliasExactFirstIndex<O>)> {
        let Self {
            by_scope,
            exact_first_by_scope,
            ..
        } = self;
        by_scope
            .get_mut(&scope)
            .map(|bucket| (bucket.edit(), &*exact_first_by_scope))
    }

    /// `scope`'s bucket, created empty when absent, for a replay or version
    /// edit.
    pub fn scope_bucket_entry(&mut self, scope: AliasOwnershipScope) -> AliasScopeBucketMut<'_, O> {
        self.by_scope.entry(scope).or_default().edit()
    }

    /// Every bucket, in scope order, for a replay or version edit.
    pub fn scope_buckets_mut(
        &mut self,
    ) -> impl Iterator<Item = (AliasOwnershipScope, AliasScopeBucketMut<'_, O>)> {
        self.by_scope
            .iter_mut()
            .map(|(&scope, bucket)| (scope, bucket.edit()))
    }

    /// Name the writer that holds the carrier's registry lock now; every
    /// row-changing mutation until [`Self::clear_writer`] is attributed to it.
    pub fn set_writer(
        &mut self,
        writer: AliasRegistryWriter,
        actor: AliasWriterActor,
        site: &'static std::panic::Location<'static>,
    ) {
        self.writer = writer;
        self.writer_actor = actor;
        self.writer_site = Some(site);
    }

    /// Drop the writer attribution when the carrier releases its lock.
    pub fn clear_writer(&mut self) {
        self.writer = AliasRegistryWriter::Unattributed;
        self.writer_actor = AliasWriterActor::Unknown;
        self.writer_site = None;
    }

    pub fn writer(&self) -> AliasRegistryWriter {
        self.writer
    }

    pub fn writer_actor(&self) -> AliasWriterActor {
        self.writer_actor
    }

    pub fn writer_site(&self) -> Option<&'static std::panic::Location<'static>> {
        self.writer_site
    }

    pub fn mutation_log(&self) -> &AliasRegistryMutationLog {
        &self.mutation_log
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn exact_first_by_scope(&self) -> &AliasExactFirstIndex<O> {
        &self.exact_first_by_scope
    }

    pub fn by_physical_start(&self) -> &std::collections::BTreeMap<u64, AliasRows<O>> {
        &self.by_physical_start
    }

    pub fn by_scope_physical_start(
        &self,
    ) -> &std::collections::BTreeMap<(AliasOwnershipScope, u64), AliasRows<O>> {
        &self.by_scope_physical_start
    }

    pub fn physical_size_counts_by_scope(
        &self,
    ) -> &std::collections::BTreeMap<AliasOwnershipScope, std::collections::BTreeMap<u64, usize>>
    {
        &self.physical_size_counts_by_scope
    }

    pub fn va_classes(&self) -> &AliasClassIndex<O> {
        &self.va_classes
    }

    pub fn ipa_classes(&self) -> &AliasClassIndex<O> {
        &self.ipa_classes
    }

    pub fn va_classes_by_scope(
        &self,
    ) -> &std::collections::BTreeMap<AliasOwnershipScope, AliasClassIndex<O>> {
        &self.va_classes_by_scope
    }

    pub fn physical_classes_by_scope(
        &self,
    ) -> &std::collections::BTreeMap<AliasOwnershipScope, AliasClassIndex<O>> {
        &self.physical_classes_by_scope
    }

    /// Split every row of `overlapping` (the guest-VA window query's answer
    /// for `[va, end)`, `end > va`) around that range: the part below `va`
    /// survives as a head fragment and the part at or above `end` as a tail,
    /// each keeping the row's sequence. Every derived index, both revisions
    /// and the exact-first keys follow in the same call.
    ///
    /// Moved from `carrick-vmm-hvf`'s `unregister_alias_entries` (#3488) so
    /// the raw index mutators it drives stay private to this registry.
    ///
    /// The split rebuilds rows of brand `O`, so it takes `O`'s seal like
    /// every other row edit. It only ever shrinks a row: it takes an
    /// [`AliasUnmapSelection`], which only [`Self::unmap_selection`] builds
    /// and whose every row overlaps `[va, end)`.
    ///
    /// Without the seal, a caller holding one row of a brand it does not
    /// own cannot use a fresh registry to derive an altered row of it:
    ///
    /// ```compile_fail,E0061
    /// use carrick_aarch64::alias_registry::{
    ///     AliasBacking, AliasRegistry, AliasRowBrand, AliasVersionOwner, ContainerRootToken,
    /// };
    /// fn shrink<O: AliasVersionOwner + AliasRowBrand>(row: AliasBacking<O>) -> Vec<AliasBacking<O>> {
    ///     let mut registry = AliasRegistry::<O>::default();
    ///     registry.push(row);
    ///     let va = row.start();
    ///     let selection = registry
    ///         .unmap_selection(None, ContainerRootToken::ROOT, va, va + 1)
    ///         .unwrap();
    ///     registry.split_rows_around_unmap(&selection);
    ///     registry.scope_rows(row.ownership_scope()).iter().map(|&(_, r)| r).collect()
    /// }
    /// ```
    pub fn split_rows_around_unmap(&mut self, _seal: &O::Seal, selection: &AliasUnmapSelection<O>)
    where
        O: AliasRowBrand,
    {
        let overlapping = selection.rows();
        let (va, end) = selection.range();
        for scope in selection.touched_scopes().iter().copied() {
            let mut mutations = Vec::new();
            let mut removed_count = 0usize;
            let mut inserted_count = 0usize;
            let mut touched_keys: std::collections::BTreeSet<(u64, u64)> =
                std::collections::BTreeSet::new();
            {
                let Some(bucket) = self.by_scope.get_mut(&scope) else {
                    continue;
                };
                let rows = &mut bucket.rows;
                // The rows this unmap splits are already known: `overlapping` is
                // the bounded guest-VA window query above, and it is exact for
                // this predicate (`va_window_rows` visits, per live size class,
                // every start in `[va - (class radius - 1), end)`, and a row of
                // that class beginning below that bound ends at or before `va`).
                // Walking the scope's whole row vector to rediscover them made
                // every `munmap` cost O(rows in the mm); with the retired suffix
                // rebuild it was 60% of the carrier's user CPU on
                // `cpython-compile`
                // (docs/perf-results/2026-09-08-cpython-compile-per-fault-cost.md).
                //
                // A row's position is a binary search on its sequence, because a
                // scope bucket is ordered by sequence — `place_in_scope_bucket` is
                // what makes that true of the planner's staged registry as well as
                // this one, and `unmap_row_selection_agrees_between_the_scope_scan_
                // and_the_window_query` is the differential test that holds the two
                // selections equal. `claimed` keeps two rows that are equal in
                // every field from resolving to one position.
                let mut to_process = Vec::new();
                let mut claimed: std::collections::BTreeSet<usize> =
                    std::collections::BTreeSet::new();
                for &(seq, alias) in overlapping {
                    if alias.ownership_scope != scope {
                        continue;
                    }
                    if let Some(pos) = Self::bucket_position_in(rows, seq, &alias, Some(&claimed)) {
                        claimed.insert(pos);
                        to_process.push((pos, seq, alias));
                    }
                }
                if to_process.is_empty() {
                    continue;
                }
                to_process.sort_unstable_by_key(|&(pos, _, _)| pos);

                let inserted_count_est: usize = to_process
                    .iter()
                    .map(|&(_, _, entry)| {
                        let has_head = entry.start < va;
                        let has_tail = entry.start.saturating_add(entry.size as u64) > end;
                        usize::from(has_head) + usize::from(has_tail)
                    })
                    .sum();
                let exact_capacity = rows
                    .len()
                    .saturating_sub(to_process.len())
                    .saturating_add(inserted_count_est);
                let mut new_rows = Vec::with_capacity(exact_capacity);
                let mut last_copied = 0;

                for (pos, seq, entry) in to_process {
                    let entry_end = entry.start.saturating_add(entry.size as u64);
                    let mut fragments = Vec::with_capacity(2);
                    if entry.start < va {
                        let head = AliasBacking {
                            size: usize::try_from(va - entry.start).unwrap_or_default(),
                            ..entry
                        };
                        fragments.push((seq, head));
                    }
                    if entry_end > end {
                        let delta = end.saturating_sub(entry.start);
                        let (shared_key_base, shared_key_offset) = advance_shared_key(
                            entry.shared_key_base,
                            entry.shared_key_offset,
                            delta,
                        );
                        let tail = AliasBacking {
                            start: end,
                            ipa: entry.ipa.saturating_add(delta),
                            host_addr: entry.host_addr.saturating_add(delta as usize),
                            size: usize::try_from(entry_end - end).unwrap_or_default(),
                            shared_key_base,
                            shared_key_offset,
                            ..entry
                        };
                        fragments.push((seq, tail));
                    }
                    removed_count = removed_count.saturating_add(1);
                    inserted_count = inserted_count.saturating_add(fragments.len());
                    bucket.replay.remove(&replay_mapping_key(entry));
                    for (_, frag) in &fragments {
                        bucket.replay.insert(replay_mapping_key(*frag));
                    }
                    if pos > last_copied {
                        new_rows.extend_from_slice(&rows[last_copied..pos]);
                    }
                    new_rows.extend(fragments.iter().copied());
                    last_copied = pos.saturating_add(1);
                    mutations.push((seq, entry, fragments));
                }
                if last_copied < rows.len() {
                    new_rows.extend_from_slice(&rows[last_copied..]);
                }
                note_alias_rows_moved(new_rows.len());
                *rows = new_rows;
            }
            for (seq, entry, fragments) in mutations {
                // Every exact key this mutation can disturb: the row's own key, and
                // each fragment's. `refresh_exact_scope_suffix` used to answer this
                // by rebuilding the whole `rows[first_changed..]` suffix — the
                // `Vec::from_iter` that held 36% of the carrier's user CPU on
                // `cpython-compile` (docs/perf-results/2026-09-08-cpython-compile-per-fault-cost.md).
                touched_keys.insert((entry.start, entry.ipa));
                self.index_remove(seq, entry);
                for (frag_seq, frag_entry) in fragments {
                    touched_keys.insert((frag_entry.start, frag_entry.ipa));
                    self.index_insert(frag_seq, frag_entry);
                }
            }
            self.rows = self
                .rows
                .saturating_sub(removed_count)
                .saturating_add(inserted_count);
            self.bump_revision();
            self.bump_scope_revision(scope);
            self.promote_exact_first_keys(scope, &touched_keys);
            self.drop_empty_scope(scope);
        }
    }

    /// Select the rows a guest unmap of `[va, end)` splits, from the scopes
    /// one process can see: the bounded guest-VA window query, kept to rows
    /// that overlap the range. `None` when the range is empty or no row
    /// overlaps it.
    ///
    /// Moved from `carrick-vmm-hvf`'s `unregister_alias_entries` (#3488), so
    /// the split's only input is a selection this registry made.
    pub fn unmap_selection(
        &self,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
        va: u64,
        end: u64,
    ) -> Option<AliasUnmapSelection<O>> {
        if end <= va {
            return None;
        }
        let mut rows = Vec::new();
        for &(seq, alias) in self
            .process_va_indexes(mm_root_slot, container_root)
            .flat_map(|index| index.window_rows(va, end))
        {
            // The window query yields only starts below `end`; the start
            // check states that here rather than trusting the index.
            if alias.start < end && alias.start.saturating_add(alias.size as u64) > va {
                rows.push((seq, alias));
            }
        }
        if rows.is_empty() {
            return None;
        }
        let touched_scopes = rows
            .iter()
            .map(|(_, alias)| alias.ownership_scope)
            .collect();
        Some(AliasUnmapSelection {
            rows,
            touched_scopes,
            va,
            end,
        })
    }

    /// Bump the per-scope revision for `scope`. Called alongside
    /// `bump_revision()` at every mutation site that knows which scope
    /// changed. `clear()` bumps ALL live scope revisions since it drains
    /// every bucket.
    pub(crate) fn bump_scope_revision(&mut self, scope: AliasOwnershipScope) {
        let entry = self.scope_revisions.entry(scope).or_insert(0);
        *entry = entry.checked_add(1).unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::host_alias",
                "scope revision counter overflow: scope={:?} revision={}",
                scope,
                *entry
            );
        });
        let scope_revision = *entry;
        self.mutation_log.push(AliasRegistryMutation {
            scope,
            scope_revision,
            writer: self.writer,
            actor: self.writer_actor,
            site: self.writer_site,
        });
    }

    pub fn scope_revision(&self, scope: AliasOwnershipScope) -> u64 {
        self.scope_revisions.get(&scope).copied().unwrap_or(0)
    }

    /// Every row of a process-visible scope whose physical extent is one of
    /// `extents`, in index order.
    pub fn visible_extent_rows(
        &self,
        extents: impl IntoIterator<Item = (u64, u64)>,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> Vec<AliasBacking<O>> {
        let extents: std::collections::BTreeSet<_> = extents.into_iter().collect();
        let mut rows = Vec::new();
        for (physical_ipa, physical_size) in extents {
            for scope in Self::process_visible_scopes(mm_root_slot, container_root) {
                if let Some(found) = self.by_scope_physical_start.get(&(scope, physical_ipa)) {
                    rows.extend(
                        found
                            .iter()
                            .filter(|(_, alias)| alias.physical_size as u64 == physical_size)
                            .map(|(_, alias)| *alias),
                    );
                }
            }
        }
        rows
    }

    /// Max revision across the two scopes a process can see. The fork cache
    /// uses this instead of the global `revision()` so that mutations in
    /// OTHER processes' `MmRootSlot` scopes do not invalidate the cache.
    pub fn process_visible_revision(
        &self,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> u64 {
        let scopes = Self::process_visible_scopes(mm_root_slot, container_root);
        scopes
            .iter()
            .map(|scope| self.scope_revisions.get(scope).copied().unwrap_or(0))
            .max()
            .unwrap_or(0)
    }

    pub fn rebuild_exact_scope(&mut self, scope: AliasOwnershipScope) {
        let Some(bucket) = self.by_scope.get(&scope) else {
            self.exact_first_by_scope.remove(&scope);
            return;
        };
        let mut exact = std::collections::BTreeMap::new();
        note_alias_state_rows_scanned(bucket.rows.len());
        for &(seq, alias) in &bucket.rows {
            exact
                .entry((alias.start, alias.ipa))
                .or_insert((seq, alias));
        }
        if exact.is_empty() {
            self.exact_first_by_scope.remove(&scope);
        } else {
            self.exact_first_by_scope.insert(scope, exact);
        }
    }

    /// Binary search for `seq` in `rows` and locate the matching `alias`.
    /// The scope bucket is in monotonic insertion sequence order in production.
    /// A single row split into fragments shares the parent's sequence, so
    /// equal keys walk the equal-seq run. Probes are instrumented with
    /// [`note_alias_state_rows_scanned`].
    pub fn bucket_position_in(
        rows: &[(u64, AliasBacking<O>)],
        seq: u64,
        alias: &AliasBacking<O>,
        removed_positions: Option<&std::collections::BTreeSet<usize>>,
    ) -> Option<usize> {
        let Ok(pos) = rows.binary_search_by(|r| {
            note_alias_state_rows_scanned(1);
            r.0.cmp(&seq)
        }) else {
            return None;
        };
        let is_removed = |idx: usize| removed_positions.is_some_and(|set| set.contains(&idx));
        if rows[pos].1 == *alias && !is_removed(pos) {
            return Some(pos);
        }
        let mut i = pos + 1;
        while i < rows.len() && rows[i].0 == seq {
            note_alias_state_rows_scanned(1);
            if rows[i].1 == *alias && !is_removed(i) {
                return Some(i);
            }
            i += 1;
        }
        let mut j = pos;
        while j > 0 && rows[j - 1].0 == seq {
            j -= 1;
            note_alias_state_rows_scanned(1);
            if rows[j].1 == *alias && !is_removed(j) {
                return Some(j);
            }
        }
        None
    }

    /// Refresh only positions affected by a scope-bucket edit. Earlier first
    /// occurrences still mask duplicate keys in the suffix. Tail unmaps leave
    /// the existing prefix tree intact instead of allocating it again.
    /// Re-establish `exact_first_by_scope` for exactly the keys a mutation
    /// disturbed, by asking the scope's VA index for the surviving row with the
    /// lowest sequence — the same promotion the batch-remove path already
    /// performs, and the reason this scope's row order no longer has to be
    /// rescanned. Cost is O(touched keys * rows sharing that guest VA), never
    /// O(rows in the mm).
    pub(crate) fn promote_exact_first_keys(
        &mut self,
        scope: AliasOwnershipScope,
        keys: &std::collections::BTreeSet<(u64, u64)>,
    ) {
        for &(start, ipa) in keys {
            let next_remaining = self.va_classes_by_scope.get(&scope).and_then(|index| {
                index
                    .rows_at_start(start)
                    .filter(|r| r.1.ipa == ipa)
                    .min_by_key(|r| r.0)
                    .copied()
            });
            match next_remaining {
                Some((next_seq, next_alias)) => {
                    self.exact_first_by_scope
                        .entry(scope)
                        .or_default()
                        .insert((start, ipa), (next_seq, next_alias));
                }
                None => {
                    if let Some(exact) = self.exact_first_by_scope.get_mut(&scope) {
                        exact.remove(&(start, ipa));
                    }
                }
            }
        }
        if self
            .exact_first_by_scope
            .get(&scope)
            .is_some_and(|e| e.is_empty())
        {
            self.exact_first_by_scope.remove(&scope);
        }
    }

    pub(crate) fn index_insert(&mut self, seq: u64, alias: AliasBacking<O>) {
        self.va_classes.insert(alias.start, seq, alias);
        self.ipa_classes.insert(alias.ipa, seq, alias);
        self.va_classes_by_scope
            .entry(alias.ownership_scope)
            .or_default()
            .insert(alias.start, seq, alias);
        self.physical_classes_by_scope
            .entry(alias.ownership_scope)
            .or_insert_with(AliasClassIndex::physical)
            .insert(alias.physical_ipa, seq, alias);
        self.by_physical_start
            .entry(alias.physical_ipa)
            .or_default()
            .push((seq, alias));
        self.by_scope_physical_start
            .entry((alias.ownership_scope, alias.physical_ipa))
            .or_default()
            .push((seq, alias));
        *self
            .physical_size_counts_by_scope
            .entry(alias.ownership_scope)
            .or_default()
            .entry(alias.physical_size as u64)
            .or_default() += 1;
    }

    pub(crate) fn index_remove(&mut self, seq: u64, alias: AliasBacking<O>) {
        self.index_remove_carrier_wide(seq, alias);
        let scope = alias.ownership_scope;
        if let Some(index) = self.va_classes_by_scope.get_mut(&scope) {
            index.remove(alias.start, seq, alias);
            if index.is_empty() {
                self.va_classes_by_scope.remove(&scope);
            }
        }
        if let Some(index) = self.physical_classes_by_scope.get_mut(&scope) {
            index.remove(alias.physical_ipa, seq, alias);
            if index.is_empty() {
                self.physical_classes_by_scope.remove(&scope);
            }
        }
        let physical_key = (alias.ownership_scope, alias.physical_ipa);
        if let Some(rows) = self.by_scope_physical_start.get_mut(&physical_key) {
            if let Some(at) = rows.iter().position(|row| *row == (seq, alias)) {
                rows.remove(at);
            }
            if rows.is_empty() {
                self.by_scope_physical_start.remove(&physical_key);
            }
        }
        if let Some(counts) = self
            .physical_size_counts_by_scope
            .get_mut(&alias.ownership_scope)
        {
            if let Some(count) = counts.get_mut(&(alias.physical_size as u64)) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&(alias.physical_size as u64));
                }
            }
            if counts.is_empty() {
                self.physical_size_counts_by_scope
                    .remove(&alias.ownership_scope);
            }
        }
    }

    /// Remove one row from the indexes shared by every scope. A row's own
    /// scope indexes are removed by [`Self::index_remove`], or dropped whole
    /// when the scope retires ([`Self::retire_scope`]).
    fn index_remove_carrier_wide(&mut self, seq: u64, alias: AliasBacking<O>) {
        self.va_classes.remove(alias.start, seq, alias);
        self.ipa_classes.remove(alias.ipa, seq, alias);
        if let Some(rows) = self.by_physical_start.get_mut(&alias.physical_ipa) {
            if let Some(at) = rows.iter().position(|row| *row == (seq, alias)) {
                rows.remove(at);
            }
            if rows.is_empty() {
                self.by_physical_start.remove(&alias.physical_ipa);
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    /// A registry holding exactly `buckets`, indexed, whose next row takes
    /// sequence `next_seq`. Test reference models build their expected
    /// registry from another's buckets with this.
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_scope_buckets(
        next_seq: u64,
        buckets: impl IntoIterator<Item = (AliasOwnershipScope, AliasScopeBucket<O>)>,
    ) -> Self {
        let mut registry = Self {
            next_seq,
            ..Self::default()
        };
        for (scope, bucket) in buckets {
            registry.rows = registry.rows.saturating_add(bucket.rows.len());
            registry.by_scope.insert(scope, bucket);
        }
        registry.reindex();
        registry
    }

    /// Rebuild all window indexes from the buckets. Used where a registry is
    /// constructed directly rather than through the mutators.
    pub fn reindex(&mut self) {
        self.va_classes.clear();
        self.ipa_classes.clear();
        self.va_classes_by_scope.clear();
        self.physical_classes_by_scope.clear();
        self.by_physical_start.clear();
        self.by_scope_physical_start.clear();
        self.physical_size_counts_by_scope.clear();
        self.exact_first_by_scope.clear();
        let rows: AliasRows<O> = self
            .by_scope
            .values()
            .flat_map(|rows| rows.iter().copied())
            .collect();
        for (seq, alias) in rows {
            self.index_insert(seq, alias);
        }
        for scope in self.by_scope.keys().copied().collect::<Vec<_>>() {
            self.rebuild_exact_scope(scope);
        }
    }

    /// The widest VA window any LIVE row can have: the radius of the largest
    /// live size class. Reported by the per-fault mapping-index census as the
    /// bound the containment queries actually pay, so the probe keeps naming
    /// the thing it named before the class index replaced the monotone
    /// `widest_va` -- except that this one shrinks again when the wide row
    /// retires.
    pub fn widest_va_window(&self) -> u64 {
        self.va_classes.widest_window()
    }

    /// Every row whose guest-VA window can overlap `[start, end)`, in
    /// unspecified order, each visited at most once.
    #[cfg(any(test, feature = "test-support"))]
    pub fn va_window_rows(
        &self,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = &(u64, AliasBacking<O>)> + '_ {
        self.va_classes.window_rows(start, end)
    }

    /// Existence-only query over the guest-VA windows of the scopes one
    /// process can see; fork siblings' rows at the same VA are never offered.
    /// Candidate order carries no ownership authority: the caller must check
    /// the full range and IPA consistency.
    pub fn any_process_va_window_row(
        &self,
        start: u64,
        end: u64,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> bool {
        self.process_va_indexes(mm_root_slot, container_root)
            .any(|index| index.any_window_row(start, end, &mut matches))
    }

    /// [`Self::newest_matching`] for a predicate that requires the row's
    /// guest-VA window to contain `va`.
    pub fn newest_containing_va(
        &self,
        va: u64,
        matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<AliasBacking<O>> {
        self.va_classes.newest_containing(va, matches)
    }

    /// [`Self::oldest_matching`] for a predicate that requires the row's IPA
    /// window to contain `ipa`.
    pub fn oldest_containing_ipa(
        &self,
        ipa: u64,
        matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<AliasBacking<O>> {
        self.ipa_classes.oldest_containing(ipa, matches)
    }

    /// [`Self::newest_matching`] for a predicate that requires the row's IPA
    /// window to contain `ipa`.
    pub fn newest_containing_ipa(
        &self,
        ipa: u64,
        matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<AliasBacking<O>> {
        self.ipa_classes.newest_containing(ipa, matches)
    }

    /// Candidates for `newest_containing_ipa`, newest first; the caller
    /// authenticates frame owners AFTER releasing the registry lock.
    pub fn containing_ipa_candidates(
        &self,
        ipa: u64,
        matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Vec<AliasBacking<O>> {
        self.ipa_classes.containing_candidates(ipa, matches)
    }

    /// Private rows owned by one process whose exact physical stage-2 extent
    /// fully contains `[physical_ipa, physical_ipa + physical_len)`.
    ///
    /// The returned rows are candidates only. Callers must authenticate their
    /// host-owner generation before using them as lifetime evidence.
    pub fn private_owned_containing_physical(
        &self,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
        physical_ipa: u64,
        physical_len: u64,
    ) -> Vec<AliasBacking<O>> {
        let Some(physical_end) = physical_ipa.checked_add(physical_len) else {
            return Vec::new();
        };
        let scope = Self::owned_scope(mm_root_slot, container_root);
        let widest = self
            .physical_size_counts_by_scope
            .get(&scope)
            .and_then(|counts| counts.last_key_value().map(|(&size, _)| size))
            .unwrap_or(0);
        // A row can contain the extent only if it starts in
        // `[physical_end - widest, physical_ipa]`. When the query is longer
        // than every recorded row that interval is empty, and a reversed
        // `BTreeMap::range` panics, so clamp the lower bound to the start.
        let lower = physical_end.saturating_sub(widest).min(physical_ipa);
        let rows = self
            .by_scope_physical_start
            .range((scope, lower)..=(scope, physical_ipa))
            .flat_map(|(_, rows)| rows);
        let mut candidates = Vec::new();
        for (_, alias) in rows {
            note_alias_state_rows_scanned(1);
            if alias.sharing == GuestMappingSharing::Private
                && alias
                    .physical_ipa
                    .checked_add(alias.physical_size as u64)
                    .is_some_and(|end| physical_end <= end)
            {
                candidates.push(*alias);
            }
        }
        candidates
    }

    /// Place one row in its scope bucket, keeping the bucket ordered by
    /// sequence. The ONLY way a row enters a bucket.
    ///
    /// The order is not cosmetic. `bucket_position_in` locates a row by binary
    /// search on the sequence, so an unsorted bucket does not answer "slower",
    /// it answers "this row is not here". `push` always supplies the next
    /// sequence and so always lands at the end; the unmap planner
    /// (`staged_unmap_registry`) replays EXISTING rows in the order its two
    /// source indices yield them, and only this placement makes the staged
    /// bucket agree with the live one. Ties keep insertion order, so a split
    /// row's head still precedes its tail.
    pub(crate) fn place_in_scope_bucket(&mut self, seq: u64, alias: AliasBacking<O>) {
        let bucket = self.by_scope.entry(alias.ownership_scope).or_default();
        let at = bucket.rows.partition_point(|&(row_seq, _)| row_seq <= seq);
        bucket.rows.insert(at, (seq, alias));
        bucket.replay.insert(replay_mapping_key(alias));
    }

    pub fn push(&mut self, alias: AliasBacking<O>) {
        self.bump_revision();
        self.bump_scope_revision(alias.ownership_scope);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.place_in_scope_bucket(seq, alias);
        self.exact_first_by_scope
            .entry(alias.ownership_scope)
            .or_default()
            .entry((alias.start, alias.ipa))
            .or_insert((seq, alias));
        self.rows = self.rows.saturating_add(1);
        self.index_insert(seq, alias);
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Replace every row, in the given order, with fresh sequences.
    pub fn replace_all(&mut self, aliases: impl IntoIterator<Item = AliasBacking<O>>) {
        self.clear();
        self.extend(aliases);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn extend(&mut self, aliases: impl IntoIterator<Item = AliasBacking<O>>) {
        for alias in aliases {
            self.push(alias);
        }
    }

    pub fn clear(&mut self) {
        if self.rows != 0 {
            self.bump_revision();
            // Bump every scope that had rows — their content is drained.
            let scopes: Vec<_> = self.by_scope.keys().copied().collect();
            for scope in scopes {
                self.bump_scope_revision(scope);
            }
        }
        self.by_scope.clear();
        self.exact_first_by_scope.clear();
        self.va_classes.clear();
        self.ipa_classes.clear();
        self.va_classes_by_scope.clear();
        self.physical_classes_by_scope.clear();
        self.by_physical_start.clear();
        self.by_scope_physical_start.clear();
        self.physical_size_counts_by_scope.clear();
        self.rows = 0;
        // `next_seq` is deliberately NOT reset: sequence numbers are identity
        // for ordering comparisons that may outlive a clear.
    }

    /// Total live rows.
    ///
    /// Summing the buckets makes this O(live processes), and it is read on
    /// every generic mutation; that showed up as `AliasRegistry::len` at 4.2%
    /// of carrier CPU once the bigger scans were gone.
    // `len` was crate-private in carrick-vmm-hvf, where this lint does not
    // fire; the move (#3352) keeps the body and adds no unused `is_empty`.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.rows
    }

    /// Test-only: the total recomputed from the buckets. Production reads the
    /// maintained `rows`; `alias_registry_row_total_tracks_its_buckets` proves
    /// the two agree. Deliberately NOT a `debug_assert` inside `len`, which
    /// would re-sum every bucket in exactly the debug builds the conformance
    /// lane runs — the same mistake the frame-inventory counter made.
    #[cfg(any(test, feature = "test-support"))]
    pub fn recomputed_len(&self) -> usize {
        self.by_scope.values().map(|b| b.rows.len()).sum()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn is_empty(&self) -> bool {
        self.by_scope.values().all(|b| b.rows.is_empty())
    }

    /// Rows of one scope, oldest first.
    pub fn scope_rows(&self, scope: AliasOwnershipScope) -> &[(u64, AliasBacking<O>)] {
        self.by_scope.get(&scope).map_or(&[], |b| b.rows.as_slice())
    }

    /// Rows whose physical stage-2 extent starts exactly at `physical_ipa`.
    /// Owner retirement authenticates length/host/generation separately.
    pub fn physical_start_rows(&self, physical_ipa: u64) -> &[(u64, AliasBacking<O>)] {
        let rows: &[(u64, AliasBacking<O>)] = self
            .by_physical_start
            .get(&physical_ipa)
            .map_or(&[], Vec::as_slice);
        note_alias_state_rows_scanned(rows.len());
        rows
    }

    pub fn contains_replay(&self, key: &ReplayMappingKey) -> bool {
        self.by_scope.values().any(|b| b.replay.contains(key))
    }

    pub fn all_replay_mappings(&self) -> std::collections::BTreeSet<ReplayMappingKey> {
        self.by_scope
            .values()
            .flat_map(|b| b.replay.iter().copied())
            .collect()
    }

    /// Every row in GLOBAL insertion order, oldest first. O(n log n); use
    /// [`Self::scope_rows`] when the question is scoped.
    #[cfg(any(test, feature = "test-support"))]
    pub fn ordered(&self) -> Vec<AliasBacking<O>> {
        let mut rows: AliasRows<O> = self
            .by_scope
            .values()
            .flat_map(|b| b.rows.iter().copied())
            .collect();
        // STABLE: a row split into fragments keeps its parent's sequence,
        // so equal keys must retain their bucket-relative emission order.
        rows.sort_by_key(|(seq, _)| *seq);
        rows.into_iter().map(|(_, alias)| alias).collect()
    }

    /// Every row, in NO meaningful order, borrowed and without allocating.
    ///
    /// Use this only where the answer cannot depend on order: `any`, `min`,
    /// a per-key `find` (all rows for one `(start, ipa, scope)` live in one
    /// scope bucket, so bucket order IS their insertion order), or a whole-registry
    /// predicate. Where the caller takes the first or last match ACROSS keys,
    /// use [`Self::oldest_matching`] / [`Self::newest_matching`] instead:
    /// those answers change with the order, and getting it wrong is silent.
    /// With a thousand processes aliasing one shared futex page at the same
    /// IPA, bucket order handed different processes different `host_addr`s for
    /// the same futex word.
    ///
    /// Materializing global order here instead was measured at 89.6% of all
    /// carrier CPU (`AliasRegistry::ordered`), because these lookups are hot;
    /// the ordering primitives below are single passes with no allocation, so
    /// they cost exactly what the old flat `Vec` scan cost.
    pub fn iter(&self) -> impl Iterator<Item = &AliasBacking<O>> {
        self.by_scope
            .values()
            .flat_map(|b| b.rows.iter().map(|(_, alias)| alias))
    }

    /// The matching row registered FIRST, in global insertion order.
    ///
    /// Superseded on every production path by the window-indexed lookups, and
    /// retained as their ORACLE: `window_indexed_lookups_match_a_full_scan`
    /// asserts the two agree across mutations, because an index that drifts
    /// from its buckets fails silently — which is exactly how the first
    /// partitioning attempt lost `futexforkrequeue`'s futex wakes.
    #[cfg(any(test, feature = "test-support"))]
    pub fn oldest_matching(
        &self,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<AliasBacking<O>> {
        self.by_scope
            .values()
            .flat_map(|b| &b.rows)
            .filter(|(_, alias)| matches(alias))
            .min_by_key(|(seq, _)| *seq)
            .map(|(_, alias)| *alias)
    }

    /// The matching row registered LAST, in global insertion order. Oracle
    /// for the window-indexed lookups; see [`Self::oldest_matching`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn newest_matching(
        &self,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<AliasBacking<O>> {
        self.by_scope
            .values()
            .flat_map(|b| &b.rows)
            .filter(|(_, alias)| matches(alias))
            .max_by_key(|(seq, _)| *seq)
            .map(|(_, alias)| *alias)
    }

    #[cfg(feature = "test-support")]
    /// Mutate the row registered LAST among those matching, and report
    /// whether one was found. Selection is identical to
    /// [`Self::newest_matching`]; a row is located by (scope, position)
    /// rather than by sequence because a split row's fragments share their
    /// parent's sequence.
    ///
    /// The seal is the brand's mutation authority: a row handed out `&mut`
    /// is one only its carrier may rewrite (#3488).
    pub fn update_newest_matching(
        &mut self,
        _seal: &O::Seal,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
        update: impl FnOnce(&mut AliasBacking<O>),
    ) -> bool
    where
        O: AliasRowBrand,
    {
        let mut best: Option<(AliasOwnershipScope, usize, u64)> = None;
        for (scope, bucket) in &self.by_scope {
            for (position, (seq, alias)) in bucket.rows.iter().enumerate() {
                if matches(alias) && best.is_none_or(|(_, _, best_seq)| *seq >= best_seq) {
                    best = Some((*scope, position, *seq));
                }
            }
        }
        let Some((scope, position, _)) = best else {
            return false;
        };
        let (seq, previous, updated, changed) = {
            let Some(bucket) = self.by_scope.get_mut(&scope) else {
                return false;
            };
            let Some(slot) = bucket.rows.get_mut(position) else {
                return false;
            };
            let seq = slot.0;
            let previous = slot.1;
            update(&mut slot.1);
            let updated = slot.1;
            // The row stays in its bucket, so it must keep its scope (#3488).
            if updated.ownership_scope != previous.ownership_scope {
                carrick_fatal!(
                    "hvpatch::host_alias",
                    "update_newest_matching changed a row's scope: {:?} -> {:?}",
                    previous.ownership_scope,
                    updated.ownership_scope
                );
            }
            let changed = updated != previous;
            if changed {
                bucket.replay.remove(&replay_mapping_key(previous));
                bucket.replay.insert(replay_mapping_key(updated));
            }
            (seq, previous, updated, changed)
        };
        if changed {
            self.bump_revision();
            self.bump_scope_revision(scope);
        }
        self.index_remove(seq, previous);
        self.index_insert(seq, updated);
        self.rebuild_exact_scope(scope);
        true
    }

    /// [`Self::newest_matching`] restricted to the scopes one process can see.
    /// Exact for any predicate that already required
    /// `alias_matches_process_scope`, and O(that process's rows) rather than
    /// O(carrier).
    pub fn newest_matching_for_process(
        &self,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<AliasBacking<O>> {
        Self::process_visible_scopes(mm_root_slot, container_root)
            .into_iter()
            .flat_map(|scope| {
                let rows = self.scope_rows(scope);
                note_alias_state_rows_scanned(rows.len());
                rows
            })
            .filter(|(_, alias)| matches(alias))
            .max_by_key(|(seq, _)| *seq)
            .map(|(_, alias)| *alias)
    }

    /// The per-scope VA indexes of the (at most two) scopes one process can
    /// see, in `process_visible_scopes` order.
    pub fn process_va_indexes(
        &self,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> impl Iterator<Item = &AliasClassIndex<O>> + '_ {
        Self::process_visible_scopes(mm_root_slot, container_root)
            .into_iter()
            .filter_map(|scope| self.va_classes_by_scope.get(&scope))
    }

    /// Order candidates NEWEST FIRST exactly as a scope bucket orders them:
    /// by descending sequence, and rows sharing a sequence (fragments of one
    /// split row, or a row an upsert rewrote in place) by their bucket
    /// position -- ascending when `ties_newest_last` is false, descending when
    /// true. Equal sequences only occur within one scope. Ties are rare and
    /// each costs one binary search of that scope's bucket.
    pub fn order_newest_first(&self, found: &mut [(u64, AliasBacking<O>)], ties_newest_last: bool) {
        found.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
        let mut run = 0;
        while run < found.len() {
            let seq = found[run].0;
            let mut end = run + 1;
            while end < found.len() && found[end].0 == seq {
                end += 1;
            }
            if end - run > 1 {
                let position = |alias: &AliasBacking<O>| {
                    Self::bucket_position_in(
                        self.scope_rows(alias.ownership_scope),
                        seq,
                        alias,
                        None,
                    )
                    .unwrap_or(usize::MAX)
                };
                if ties_newest_last {
                    found[run..end].sort_by_key(|(_, alias)| std::cmp::Reverse(position(alias)));
                } else {
                    found[run..end].sort_by_key(|(_, alias)| position(alias));
                }
            }
            run = end;
        }
    }

    /// Rows of the scopes one process can see whose guest-VA window overlaps
    /// `[va, va + len)` and that `matches`, NEWEST FIRST (highest insertion
    /// sequence first; rows sharing a sequence keep their scope-bucket
    /// order). The caller authenticates frame owners AFTER releasing the
    /// registry lock (see `containing_candidates`).
    ///
    /// Answered from the per-scope VA indexes: O(log n + rows that can
    /// overlap the window) per visible scope. Fork siblings' rows at the same
    /// VA, and this process's rows elsewhere, are never offered.
    pub fn process_va_overlap_candidates(
        &self,
        va: u64,
        len: u64,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Vec<AliasBacking<O>> {
        let end = va.saturating_add(len.max(1));
        let mut found: AliasRows<O> = Vec::new();
        for index in self.process_va_indexes(mm_root_slot, container_root) {
            for &(seq, alias) in index.window_rows(va, end) {
                if alias.start < end
                    && va < alias.start.saturating_add(alias.size as u64)
                    && matches(&alias)
                {
                    found.push((seq, alias));
                }
            }
        }
        self.order_newest_first(&mut found, false);
        found.into_iter().map(|(_, alias)| alias).collect()
    }

    /// This scope's `Private` rows whose physical stage-2 extent contains
    /// `[physical_ipa, physical_end)`, NEWEST FIRST in reverse scope-bucket
    /// order (the order a newest-first walk of the bucket meets them).
    /// Candidates only: the caller authenticates the owner generation.
    pub fn private_rows_containing_physical_newest_first(
        &self,
        scope: AliasOwnershipScope,
        physical_ipa: u64,
        physical_end: u64,
    ) -> Vec<AliasBacking<O>> {
        let Some(index) = self.physical_classes_by_scope.get(&scope) else {
            return Vec::new();
        };
        let mut found: AliasRows<O> = Vec::new();
        for class in index.class_counts.keys() {
            let radius = AliasClassIndex::<O>::class_radius(*class);
            let lower = physical_ipa.saturating_sub(radius.saturating_sub(1));
            for (&(_class, start_key), rows) in index
                .by_class_start
                .range((*class, lower)..=(*class, physical_ipa))
            {
                note_alias_state_rows_scanned(rows.len());
                for &(seq, alias) in rows {
                    if alias.sharing == GuestMappingSharing::Private
                        && physical_end <= start_key.saturating_add(alias.physical_size as u64)
                    {
                        found.push((seq, alias));
                    }
                }
            }
        }
        self.order_newest_first(&mut found, true);
        found.into_iter().map(|(_, alias)| alias).collect()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn contains(&self, alias: &AliasBacking<O>) -> bool {
        self.scope_rows(alias.ownership_scope)
            .iter()
            .any(|(_, row)| row == alias)
    }

    #[allow(dead_code)]
    pub fn retain(&mut self, mut keep: impl FnMut(&AliasBacking<O>) -> bool) {
        let mut dropped = Vec::new();
        let scopes = self.by_scope.keys().copied().collect::<Vec<_>>();
        for scope in scopes {
            let Some(bucket) = self.by_scope.get_mut(&scope) else {
                continue;
            };
            bucket.rows.retain(|row| {
                let survives = keep(&row.1);
                if !survives {
                    dropped.push(*row);
                }
                survives
            });
            for &(_, alias) in &dropped {
                bucket.replay.remove(&replay_mapping_key(alias));
            }
            self.rebuild_exact_scope(scope);
        }
        self.rows = self.rows.saturating_sub(dropped.len());
        if !dropped.is_empty() {
            self.bump_revision();
            let mut affected_scopes = std::collections::BTreeSet::new();
            for &(_, alias) in &dropped {
                affected_scopes.insert(alias.ownership_scope);
            }
            for scope in affected_scopes {
                self.bump_scope_revision(scope);
            }
        }
        for (seq, alias) in dropped {
            self.index_remove(seq, alias);
        }
        self.by_scope.retain(|_, bucket| !bucket.rows.is_empty());
    }

    /// Retire all rows belonging to `scope`.
    ///
    /// Retiring a scope drops its bucket (rows, replay set, and version chains)
    /// in O(rows in scope) time, without visiting any foreign scopes.
    pub fn retire_scope(&mut self, scope: AliasOwnershipScope) -> RetiredRows<O> {
        let Some(bucket) = self.by_scope.remove(&scope) else {
            return RetiredRows::default();
        };
        self.exact_first_by_scope.remove(&scope);
        self.physical_size_counts_by_scope.remove(&scope);
        self.bump_revision();
        self.bump_scope_revision(scope);
        self.rows = self.rows.saturating_sub(bucket.rows.len());
        note_alias_state_rows_scanned(bucket.rows.len());
        // The scope's own indexes go whole; only the carrier-wide ones need a
        // per-row removal. Per-row removal from all of them cost four class
        // index edits and two bucket scans per row (26% of a cpython process
        // teardown, cow-and-teardown.md).
        self.va_classes_by_scope.remove(&scope);
        self.physical_classes_by_scope.remove(&scope);
        let scope_physical: Vec<_> = self
            .by_scope_physical_start
            .range((scope, 0)..=(scope, u64::MAX))
            .map(|(&key, _)| key)
            .collect();
        for key in scope_physical {
            self.by_scope_physical_start.remove(&key);
        }
        for &(seq, alias) in &bucket.rows {
            if alias.ownership_scope == scope {
                self.index_remove_carrier_wide(seq, alias);
            } else {
                self.index_remove(seq, alias);
            }
        }
        let aliases = bucket.rows.into_iter().map(|(_, alias)| alias).collect();
        RetiredRows::new(aliases)
    }

    /// Retain within one scope, returning the removed rows oldest first.
    pub fn retain_in_scope(
        &mut self,
        scope: AliasOwnershipScope,
        mut keep: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Vec<AliasBacking<O>> {
        let mut dropped = Vec::new();
        if let Some(bucket) = self.by_scope.get_mut(&scope) {
            bucket.rows.retain(|row| {
                let survives = keep(&row.1);
                if !survives {
                    dropped.push(*row);
                }
                survives
            });
            for &(_, alias) in &dropped {
                bucket.replay.remove(&replay_mapping_key(alias));
            }
            self.rows = self.rows.saturating_sub(dropped.len());
            if bucket.rows.is_empty() {
                self.by_scope.remove(&scope);
            }
        }
        for &(seq, alias) in &dropped {
            self.index_remove(seq, alias);
        }
        if !dropped.is_empty() {
            self.bump_revision();
            self.bump_scope_revision(scope);
        }
        self.rebuild_exact_scope(scope);
        dropped.into_iter().map(|(_, alias)| alias).collect()
    }

    /// Rebuild one scope's rows, sequences included, keeping the row total
    /// exact. A VA unmap splits rows into fragments that must inherit their
    /// parent's sequence, so the caller needs the sequences, not just the
    /// aliases.
    #[cfg(any(test, feature = "test-support"))]
    pub fn rebuild_scope_rows(
        &mut self,
        scope: AliasOwnershipScope,
        rebuild: impl FnOnce(AliasRows<O>) -> AliasRows<O>,
    ) {
        let Some(previous) = self
            .by_scope
            .get_mut(&scope)
            .map(|b| std::mem::take(&mut b.rows))
        else {
            return;
        };
        let before = previous.len();
        let replacement = rebuild(previous.clone());
        if replacement != previous {
            self.bump_revision();
            self.bump_scope_revision(scope);
        }
        self.rows = self
            .rows
            .saturating_sub(before)
            .saturating_add(replacement.len());
        let bucket = self.by_scope.get_mut(&scope).unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::host_alias",
                "missing scope in AliasRegistry::rebuild_scope_rows"
            );
        });
        bucket.rows = replacement.clone();
        for &(_, alias) in &previous {
            bucket.replay.remove(&replay_mapping_key(alias));
        }
        for &(_, alias) in &replacement {
            bucket.replay.insert(replay_mapping_key(alias));
        }
        for (seq, alias) in previous {
            self.index_remove(seq, alias);
        }
        for (seq, alias) in replacement {
            self.index_insert(seq, alias);
        }
        self.rebuild_exact_scope(scope);
        self.drop_empty_scope(scope);
    }

    pub(crate) fn drop_empty_scope(&mut self, scope: AliasOwnershipScope) {
        if self.by_scope.get(&scope).is_some_and(|b| b.rows.is_empty()) {
            self.by_scope.remove(&scope);
        }
    }

    /// The FIRST row registered for one exact semantic alias identity.
    ///
    /// Every row of one scope lives in one bucket in insertion order, so the
    /// first match in that bucket IS the first match in global insertion
    /// order — the answer the historical whole-registry `find` gave, without
    /// visiting any other process's rows.
    pub fn find_by_key(
        &self,
        start: u64,
        ipa: u64,
        scope: AliasOwnershipScope,
    ) -> Option<AliasBacking<O>> {
        let found = self
            .exact_first_by_scope
            .get(&scope)
            .and_then(|exact| exact.get(&(start, ipa)))
            .map(|(_, entry)| *entry);
        note_alias_state_rows_scanned(usize::from(found.is_some()));
        found
    }

    /// Replace the first row for `alias`'s `(start, ipa, scope)`, or append it,
    /// and report the row that was replaced.
    /// Same first-occurrence semantics as [`Self::find_by_key`]; a replaced
    /// row keeps its sequence, so it keeps its place in the global order
    /// exactly as an in-place `Vec` write did.
    pub fn upsert_by_key(&mut self, alias: AliasBacking<O>) -> Option<AliasBacking<O>> {
        let scope = alias.ownership_scope;
        let exact = self
            .exact_first_by_scope
            .get(&scope)
            .and_then(|rows| rows.get(&(alias.start, alias.ipa)))
            .copied();
        if let Some((seq, previous)) = exact {
            note_alias_state_rows_scanned(1);
            let changed = {
                let bucket = self.by_scope.get_mut(&scope).unwrap_or_else(|| {
                    carrick_fatal!(
                        "hvpatch::host_alias",
                        "exact-key index scope absent from bucket map: scope={:?} start=0x{:x} ipa=0x{:x}",
                        scope,
                        alias.start,
                        alias.ipa
                    );
                });
                let pos = Self::bucket_position_in(&bucket.rows, seq, &previous, None).unwrap_or_else(|| {
                    carrick_fatal!(
                        "hvpatch::host_alias",
                        "exact-key index sequence not found in scope bucket: scope={:?} seq={} start=0x{:x} ipa=0x{:x}",
                        scope,
                        seq,
                        previous.start,
                        previous.ipa
                    );
                });
                let slot = &mut bucket.rows[pos];
                if slot.0 != seq || slot.1 != previous {
                    carrick_fatal!(
                        "hvpatch::host_alias",
                        "exact-key index entry disagrees with scope bucket: slot_seq={} seq={} slot_ipa=0x{:x} expected_ipa=0x{:x}",
                        slot.0,
                        seq,
                        slot.1.ipa,
                        previous.ipa
                    );
                }
                slot.1 = alias;
                let changed = previous != alias;
                if changed {
                    bucket.replay.remove(&replay_mapping_key(previous));
                    bucket.replay.insert(replay_mapping_key(alias));
                }
                changed
            };
            if changed {
                self.bump_revision();
                self.bump_scope_revision(scope);
            }
            self.index_remove(seq, previous);
            self.index_insert(seq, alias);
            self.exact_first_by_scope
                .get_mut(&scope)
                .and_then(|rows| rows.get_mut(&(alias.start, alias.ipa)))
                .unwrap_or_else(|| {
                    carrick_fatal!(
                        "hvpatch::host_alias",
                        "exact-key index entry disappeared during exclusive upsert: scope={:?} start=0x{:x} ipa=0x{:x}",
                        scope,
                        alias.start,
                        alias.ipa
                    );
                })
                .1 = alias;
            return Some(previous);
        }
        self.push(alias);
        None
    }

    /// Replace several exact semantic keys without rebuilding unaffected rows.
    /// Values are appended in slice order, preserving the historical
    /// retirement behavior where a restored preimage receives a fresh global
    /// sequence after the rows that survived.
    pub fn replace_exact_keys_in_batch(
        &mut self,
        replacements: &[(AliasVersionKey, Option<AliasBacking<O>>)],
    ) {
        let mut keys_by_scope = std::collections::BTreeMap::<
            AliasOwnershipScope,
            std::collections::BTreeSet<(u64, u64)>,
        >::new();
        for &((start, ipa, scope), replacement) in replacements {
            if let Some(replacement) = replacement
                && alias_version_key(&replacement) != (start, ipa, scope)
            {
                carrick_fatal!(
                    "hvpatch::host_alias",
                    "batch replacement value does not match target key: key=(0x{start:x}, 0x{ipa:x}, {scope:?}) replacement=(0x{:x}, 0x{:x}, {:?})",
                    replacement.start,
                    replacement.ipa,
                    replacement.ownership_scope
                );
            }
            keys_by_scope.entry(scope).or_default().insert((start, ipa));
        }
        for (scope, keys) in keys_by_scope {
            let mut to_remove = Vec::new();
            for &(start, ipa) in &keys {
                for &(_, alias) in self.va_classes.rows_at_start(start) {
                    if alias.ipa == ipa && alias.ownership_scope == scope {
                        to_remove.push(alias);
                    }
                }
            }
            let _ = self.remove_exact_values_in_batch(&to_remove);
        }
        for &(_, replacement) in replacements {
            if let Some(alias) = replacement {
                self.push(alias);
            }
        }
    }

    /// Remove only values captured from an older semantic publication. A
    /// delayed exec cleanup must not interpret `(VA, IPA, scope)` as immutable:
    /// an exec successor can reuse all three while carrying a new physical
    /// owner generation. Retiring k captured rows touches only the k rows in
    /// the secondary indexes and updates the scope bucket and exact-first index
    /// in O(k log N) without rebuilding the scope from scratch.
    pub fn remove_exact_values_in_batch(
        &mut self,
        expected: &[AliasBacking<O>],
    ) -> Vec<AliasBacking<O>> {
        if expected.is_empty() {
            return Vec::new();
        }
        let mut expected_by_scope =
            std::collections::BTreeMap::<AliasOwnershipScope, Vec<AliasBacking<O>>>::new();
        for &alias in expected {
            expected_by_scope
                .entry(alias.ownership_scope)
                .or_default()
                .push(alias);
        }
        let mut removed = Vec::new();
        for (scope, scope_expected) in expected_by_scope {
            let mut removed_in_scope = Vec::new();
            let mut removed_positions = std::collections::BTreeSet::new();

            {
                let Some(bucket) = self.by_scope.get(&scope) else {
                    continue;
                };
                if bucket.rows.is_empty() {
                    self.drop_empty_scope(scope);
                    continue;
                }
                let rows = &bucket.rows;

                for alias in scope_expected {
                    note_alias_state_rows_scanned(1);
                    let first_in_exact = self
                        .exact_first_by_scope
                        .get(&scope)
                        .and_then(|exact| exact.get(&(alias.start, alias.ipa)))
                        .copied();
                    let mut found_pos = None;
                    if let Some((seq, entry)) = first_in_exact {
                        if entry == alias {
                            if let Some(pos) = Self::bucket_position_in(
                                rows,
                                seq,
                                &alias,
                                Some(&removed_positions),
                            ) {
                                found_pos = Some((pos, seq, alias));
                            }
                        }
                    }
                    if found_pos.is_none() {
                        let va_rows = self.va_classes.rows_at(alias.start, alias.size as u64);
                        for &(seq, a) in va_rows {
                            if a == alias && a.ipa == alias.ipa && a.ownership_scope == scope {
                                if let Some(pos) = Self::bucket_position_in(
                                    rows,
                                    seq,
                                    &alias,
                                    Some(&removed_positions),
                                ) {
                                    found_pos = Some((pos, seq, alias));
                                    break;
                                }
                            }
                        }
                    }
                    if let Some((pos, seq, alias)) = found_pos {
                        removed_positions.insert(pos);
                        removed_in_scope.push((pos, seq, alias));
                    }
                }
            }

            if removed_in_scope.is_empty() {
                continue;
            }

            removed_in_scope.sort_by_key(|(pos, _, _)| *pos);

            let mut promoted_keys = Vec::new();
            if let Some(exact) = self.exact_first_by_scope.get(&scope) {
                for &(_pos, seq, alias) in &removed_in_scope {
                    if let Some(&(first_seq, first_alias)) = exact.get(&(alias.start, alias.ipa)) {
                        if first_seq == seq && first_alias == alias {
                            promoted_keys.push((alias.start, alias.ipa));
                        }
                    }
                }
            }
            promoted_keys.sort_unstable();
            promoted_keys.dedup();

            for &(_, seq, alias) in &removed_in_scope {
                self.index_remove(seq, alias);
                note_alias_state_rows_scanned(1);
                removed.push(alias);
            }
            self.rows = self.rows.saturating_sub(removed_in_scope.len());
            self.bump_revision();
            self.bump_scope_revision(scope);

            let first_removed = removed_in_scope[0].0;
            if let Some(bucket) = self.by_scope.get_mut(&scope) {
                for &(_, _, alias) in &removed_in_scope {
                    bucket.replay.remove(&replay_mapping_key(alias));
                }
                let rows = &mut bucket.rows;
                let mut remove_idx = 0;
                let mut write = first_removed;
                for read in first_removed..rows.len() {
                    if remove_idx < removed_in_scope.len() && read == removed_in_scope[remove_idx].0
                    {
                        remove_idx += 1;
                    } else {
                        rows[write] = rows[read];
                        write += 1;
                    }
                }
                rows.truncate(write);
            }

            for (start, ipa) in promoted_keys {
                let next_remaining = self
                    .va_classes
                    .rows_at_start(start)
                    .filter(|r| r.1.ownership_scope == scope && r.1.ipa == ipa)
                    .min_by_key(|r| r.0)
                    .copied();
                if let Some((next_seq, next_alias)) = next_remaining {
                    self.exact_first_by_scope
                        .entry(scope)
                        .or_default()
                        .insert((start, ipa), (next_seq, next_alias));
                } else if let Some(exact) = self.exact_first_by_scope.get_mut(&scope) {
                    exact.remove(&(start, ipa));
                }
            }

            if self
                .exact_first_by_scope
                .get(&scope)
                .is_some_and(|e| e.is_empty())
            {
                self.exact_first_by_scope.remove(&scope);
            }
            self.drop_empty_scope(scope);
        }
        removed
    }

    /// Every row one process can see, in global insertion order.
    ///
    /// The fork paths materialized the WHOLE carrier registry and then
    /// filtered it by scope, which is O(all processes) per fork plus a sort
    /// and an allocation. Every consumer of that vector re-applies
    /// `alias_matches_process_scope`, so restricting it here is exact.
    pub fn process_visible_ordered(
        &self,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> Vec<AliasBacking<O>> {
        let mut rows: AliasRows<O> = Self::process_visible_scopes(mm_root_slot, container_root)
            .into_iter()
            .flat_map(|scope| self.scope_rows(scope).iter().copied())
            .collect();
        note_alias_state_rows_scanned(rows.len());
        rows.sort_by_key(|(seq, _)| *seq);
        rows.into_iter().map(|(_, alias)| alias).collect()
    }

    /// Rows whose guest-VA window overlaps `[va, va + len)` in the process-visible scopes,
    /// ordered by sequence.
    pub fn overlapping_process_aliases(
        &self,
        va: u64,
        len: usize,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> AliasRows<O> {
        if len == 0 {
            return Vec::new();
        }
        let Some(end) = va.checked_add(len as u64) else {
            return Vec::new();
        };
        if end <= va {
            return Vec::new();
        }
        let mut overlapping = Vec::new();
        for index in self.process_va_indexes(mm_root_slot, container_root) {
            for &(seq, alias) in index.window_rows(va, end) {
                if alias.start.saturating_add(alias.size as u64) > va {
                    overlapping.push((seq, alias));
                }
            }
        }
        overlapping.sort_by_key(|(seq, _)| *seq);
        overlapping
    }

    /// Smallest `alias.start` strictly between `start` and `end` matching `predicate`
    /// in the process-visible scopes.
    pub fn first_matching_process_alias_start_between(
        &self,
        start: u64,
        end: u64,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<u64> {
        self.process_va_indexes(mm_root_slot, container_root)
            .filter_map(|index| index.first_matching_start_between(start, end, &mut matches))
            .min()
    }

    /// Candidates for `first_matching_process_alias_start_between`, ascending
    /// by start; the caller authenticates frame owners AFTER releasing the
    /// registry lock and takes the first survivor's start.
    pub fn matching_process_alias_starts_between_candidates(
        &self,
        start: u64,
        end: u64,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Vec<AliasBacking<O>> {
        let mut found: Vec<(u64, u64, AliasBacking<O>)> = Vec::new();
        for index in self.process_va_indexes(mm_root_slot, container_root) {
            found.extend(
                index
                    .matching_starts_between_candidates(start, end, &mut matches)
                    .into_iter()
                    .map(|(seq, alias)| (alias.start, seq, alias)),
            );
        }
        found.sort_by_key(|(start, seq, _)| (*start, *seq));
        found.into_iter().map(|(_, _, alias)| alias).collect()
    }

    /// The newest alias visible to the process whose guest-VA window contains `va`.
    /// Bounded by the live VA size-class index.
    pub fn newest_process_alias_containing_va(
        &self,
        va: u64,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Option<AliasBacking<O>> {
        let mut newest: Option<(u64, AliasBacking<O>)> = None;
        for index in self.process_va_indexes(mm_root_slot, container_root) {
            if let Some((seq, alias)) = index.newest_containing_with_seq(va, |alias| {
                va >= alias.start
                    && va < alias.start.saturating_add(alias.size as u64)
                    && matches(alias)
            }) && newest.is_none_or(|(best, _)| seq > best)
            {
                newest = Some((seq, alias));
            }
        }
        newest.map(|(_, alias)| alias)
    }

    /// Candidates for `newest_process_alias_containing_va`, newest first; the
    /// caller authenticates frame owners AFTER releasing the registry lock.
    pub fn process_alias_containing_va_candidates(
        &self,
        va: u64,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
        mut matches: impl FnMut(&AliasBacking<O>) -> bool,
    ) -> Vec<AliasBacking<O>> {
        let mut found: AliasRows<O> = Vec::new();
        for index in self.process_va_indexes(mm_root_slot, container_root) {
            found.extend(index.containing_candidates_with_seq(va, |alias| {
                va >= alias.start
                    && va < alias.start.saturating_add(alias.size as u64)
                    && matches(alias)
            }));
        }
        // Stable: rows sharing a sequence live in one scope and keep that
        // scope index's encounter order, which is the carrier-wide index's
        // order restricted to the scope.
        found.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
        found.into_iter().map(|(_, alias)| alias).collect()
    }

    /// Insert a single row into buckets and indices with an explicit sequence.
    /// Used when staging a planned mutation subset without cloning or reindexing the whole registry.
    ///
    /// The sequence is an EXISTING row's, so it may be lower than one already
    /// staged; `place_in_scope_bucket` is what keeps the staged bucket in the
    /// same sequence order the live one is in.
    pub(crate) fn insert_indexed_row(&mut self, seq: u64, alias: AliasBacking<O>) {
        self.place_in_scope_bucket(seq, alias);
        self.exact_first_by_scope
            .entry(alias.ownership_scope)
            .or_default()
            .entry((alias.start, alias.ipa))
            .or_insert((seq, alias));
        self.rows = self.rows.saturating_add(1);
        self.next_seq = self.next_seq.max(seq.saturating_add(1));
        self.index_insert(seq, alias);
    }

    /// The miniature registry the unmap planner runs `unregister_alias_entries`
    /// over: the rows that overlap the unmap, plus every row of a
    /// process-visible scope that co-holds one of their physical extents.
    ///
    /// It is a REGISTRY, not a row list, and that is load-bearing:
    /// `unregister_alias_entries` selects the rows to split through this
    /// object's own scope buckets and window index, so every invariant those
    /// carry in the live registry has to hold here too or the plan and the
    /// live unmap disagree about which frames retire. `insert_indexed_row` is
    /// where that is enforced — these rows arrive in two index orders, not in
    /// sequence order.
    pub fn staged_unmap_registry(
        &self,
        overlapping: &[(u64, AliasBacking<O>)],
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> Self {
        let scopes = Self::process_visible_scopes(mm_root_slot, container_root);
        let mut co_holders = Vec::new();
        let mut seen_extents = std::collections::BTreeSet::new();
        for (_, entry) in overlapping {
            if seen_extents.insert((entry.physical_ipa, entry.physical_size as u64)) {
                for &scope in &scopes {
                    if let Some(rows) = self
                        .by_scope_physical_start
                        .get(&(scope, entry.physical_ipa))
                    {
                        note_alias_state_rows_scanned(rows.len());
                        for &(seq, alias) in rows {
                            if alias.physical_size == entry.physical_size {
                                co_holders.push((seq, alias));
                            }
                        }
                    }
                }
            }
        }
        // Rows are identified by (sequence, semantic start): the fragments of
        // one split row keep the row's sequence, and dedup on sequence alone
        // dropped the sibling fragment from the plan (`mincoreedge`, a
        // middle-page unmap followed by the head's).
        let mut planned = Self::default();
        let mut seen_rows = std::collections::BTreeSet::new();
        for &(seq, alias) in overlapping {
            seen_rows.insert((seq, alias.start));
            planned.insert_indexed_row(seq, alias);
        }
        for (seq, alias) in co_holders {
            if seen_rows.insert((seq, alias.start)) {
                planned.insert_indexed_row(seq, alias);
            }
        }
        planned
    }

    /// The two scopes a process can see, per `alias_matches_process_scope`:
    /// the one it owns, plus the shared-file `Global` namespace.
    pub fn process_visible_scopes(
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> [AliasOwnershipScope; 2] {
        [
            Self::owned_scope(mm_root_slot, container_root),
            AliasOwnershipScope::Global,
        ]
    }

    /// The scope a process owns, per `alias_is_owned_by_process`.
    pub fn owned_scope(
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> AliasOwnershipScope {
        match mm_root_slot {
            Some((base, size)) => AliasOwnershipScope::MmRootSlot { base, size },
            None => AliasOwnershipScope::ContainerRoot(container_root),
        }
    }
}

thread_local! {
    static ALIAS_ROWS_MOVED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Account rows shifted or rewritten during alias bucket mutations.
#[inline]
pub fn note_alias_rows_moved(rows: usize) {
    ALIAS_ROWS_MOVED.with(|cell| cell.set(cell.get().saturating_add(rows as u64)));
}

/// Total alias rows moved by bucket mutations on the calling thread.
/// Monotonic; callers compare two reads around the operation under test.
#[cfg(any(test, feature = "test-support"))]
pub fn alias_rows_moved() -> u64 {
    ALIAS_ROWS_MOVED.with(std::cell::Cell::get)
}

#[cfg(test)]
mod alias_differential_tests {
    use super::*;

    // The test brand's seal: this module is the only place that mints one.
    pub struct TestAliasRowSeal(());

    impl AliasRowBrand for u64 {
        type Seal = TestAliasRowSeal;
    }

    struct SimpleRng(u64);
    impl SimpleRng {
        fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0xdead_beef_cafe_babe
            } else {
                seed
            })
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn gen_range(&mut self, min: u64, max: u64) -> u64 {
            if min >= max {
                return min;
            }
            min + (self.next_u64() % (max - min))
        }
    }

    fn reference_newest_containing(
        index: &std::collections::BTreeMap<u64, Vec<(u64, AliasBacking<u64>)>>,
        widest: u64,
        probe: u64,
        mut matches: impl FnMut(&AliasBacking<u64>) -> bool,
    ) -> Option<AliasBacking<u64>> {
        index
            .range(probe.saturating_sub(widest)..=probe)
            .flat_map(|(_, rows)| rows)
            .filter(|(_, alias)| matches(alias))
            .max_by_key(|(seq, _)| *seq)
            .map(|(_, alias)| *alias)
    }

    fn make_alias(va: u64, ipa: u64, size: usize, scope: AliasOwnershipScope) -> AliasBacking<u64> {
        AliasBacking::from_parts(
            &TestAliasRowSeal(()),
            AliasBackingParts {
                start: va,
                ipa,
                host_addr: 0x4000_0000 + (va as usize),
                size,
                physical_ipa: ipa,
                physical_host_addr: 0x4000_0000 + (ipa as usize),
                physical_size: size,
                perms: 3,
                guest_writable: true,
                sharing: GuestMappingSharing::Private,
                ownership_scope: scope,
                inventory_backing: InventoryBackingIdentity::Private(1),
                shared_key_base: None,
                shared_key_offset: 0,
                owner_generation: 1,
            },
        )
    }

    #[test]
    fn differential_newest_containing_matches_reference() {
        let mut rng = SimpleRng::new(0x1234_5678_9abc_def0);
        let scope = AliasOwnershipScope::MmRootSlot {
            base: 0x5000_0000,
            size: 0x4000,
        };

        let widths: [usize; 16] = [
            1,
            16,
            64,
            512,
            4096,
            16384,
            65536,
            128 * 1024,
            1024 * 1024,
            2 * 1024 * 1024,
            16 * 1024 * 1024,
            64 * 1024 * 1024,
            256 * 1024 * 1024,
            1024 * 1024 * 1024,
            16 * 1024 * 1024 * 1024,
            32 * 1024 * 1024 * 1024,
        ];

        let mut registry = AliasRegistry::<u64>::default();
        let mut reference_index =
            std::collections::BTreeMap::<u64, Vec<(u64, AliasBacking<u64>)>>::new();
        let mut row_endpoints = Vec::new();
        let mut max_width = 0u64;

        for i in 0..300u64 {
            let width = widths[(rng.next_u64() as usize) % widths.len()];
            max_width = max_width.max(width as u64);
            let start = if i % 10 == 0 && !row_endpoints.is_empty() {
                row_endpoints[(rng.next_u64() as usize) % row_endpoints.len()]
            } else {
                rng.gen_range(0x1000_0000, 0x10_0000_0000)
            };
            let alias = make_alias(start, start, width, scope);
            let seq = registry.next_seq;
            registry.push(alias);
            reference_index
                .entry(alias.ipa)
                .or_default()
                .push((seq, alias));
            row_endpoints.push(start);
            if let Some(end) = start.checked_add(width as u64) {
                row_endpoints.push(end);
            }
        }

        let mut probes = Vec::with_capacity(6000);
        for &pt in &row_endpoints {
            probes.push(pt.saturating_sub(1));
            probes.push(pt);
            probes.push(pt.saturating_add(1));
            probes.push(pt.saturating_add(4096));
        }
        while probes.len() < 5500 {
            probes.push(rng.gen_range(0, 0x18_0000_0000));
        }
        probes.push(0);
        probes.push(1);
        probes.push(u64::MAX - 1);
        probes.push(u64::MAX);

        for probe in probes {
            let contains_ipa = |alias: &AliasBacking<u64>| {
                probe >= alias.ipa && probe < alias.ipa.saturating_add(alias.size as u64)
            };
            let reference =
                reference_newest_containing(&reference_index, max_width, probe, contains_ipa);
            let actual = registry.newest_containing_ipa(probe, contains_ipa);
            assert_eq!(
                actual, reference,
                "differential query mismatch at probe 0x{probe:x}"
            );
        }
    }

    #[test]
    fn candidate_count_bounded_by_classes_and_matching_rows() {
        let scope = AliasOwnershipScope::MmRootSlot {
            base: 0x5000_0000,
            size: 0x4000,
        };
        let mut registry = AliasRegistry::<u64>::default();

        // One 32 GiB row
        let huge_start = 0x1000_0000u64;
        let huge_size = 32usize * 1024 * 1024 * 1024;
        registry.push(make_alias(huge_start, huge_start, huge_size, scope));

        // 4,096 small (4 KiB) rows starting inside the 32 GiB extent
        let small_base = 0x2000_0000u64;
        let small_size = 4096usize;
        for i in 0..4096u64 {
            let start = small_base + i * (small_size as u64);
            registry.push(make_alias(start, start, small_size, scope));
        }

        // A probe that hits a small row near the end of the small row cluster
        let target_small_idx = 4000u64;
        let probe = small_base + target_small_idx * (small_size as u64) + 64;

        let before = alias_state_rows_scanned();
        let contains_ipa = |alias: &AliasBacking<u64>| {
            probe >= alias.ipa && probe < alias.ipa.saturating_add(alias.size as u64)
        };
        let found = registry.newest_containing_ipa(probe, contains_ipa);
        assert!(found.is_some());
        let examined = alias_state_rows_scanned() - before;

        // The probe hits exactly 2 rows: the small row and the 32 GiB row.
        // There are 2 classes (4 KiB = class 12, 32 GiB = class 35).
        // Examined candidates must be <= (rows containing it + classes), which is <= 4,
        // and certainly not thousands.
        let rows_containing = 2u64;
        let classes = 2u64;
        assert!(
            examined <= rows_containing + classes,
            "examined {examined} candidates, expected <= {}",
            rows_containing + classes
        );
        assert!(
            examined < 100,
            "examined {examined} candidates, expected not thousands"
        );
    }

    // #3488: a split may only shrink the rows it selects. A selected row that
    // does not overlap `[va, end)` used to come back widened: a head sized
    // `va - start` past the row's end, or a tail starting at `end` below the
    // row's start.
    const SPLIT_SLOT: (u64, u64) = (0x5000_0000, 0x4000);

    fn split_scope() -> AliasOwnershipScope {
        AliasOwnershipScope::MmRootSlot {
            base: SPLIT_SLOT.0,
            size: SPLIT_SLOT.1,
        }
    }

    fn registry_of(rows: &[AliasBacking<u64>]) -> AliasRegistry<u64> {
        let mut registry = AliasRegistry::<u64>::default();
        for &row in rows {
            registry.push(row);
        }
        registry
    }

    /// The production unmap path: the registry's own selection, then the
    /// sealed split. Returns the rows the selection held and the rows after.
    fn unmap(
        registry: &mut AliasRegistry<u64>,
        va: u64,
        end: u64,
    ) -> (Vec<AliasBacking<u64>>, Vec<AliasBacking<u64>>) {
        let selected =
            match registry.unmap_selection(Some(SPLIT_SLOT), ContainerRootToken::ROOT, va, end) {
                Some(selection) => {
                    registry.split_rows_around_unmap(&TestAliasRowSeal(()), &selection);
                    selection.rows().iter().map(|&(_, row)| row).collect()
                }
                None => Vec::new(),
            };
        (selected, registry.ordered())
    }

    #[test]
    fn split_never_widens_a_row_that_ends_below_the_unmap() {
        // 0x1001 bytes rounds to the 0x2000 size class, so the window query
        // for [0x2100, 0x3000) visits this row's start; only the overlap
        // check keeps it out of the split, where it would grow a 0x1100 head.
        let below = make_alias(0x1000, 0x1000, 0x1001, split_scope());
        let mut registry = registry_of(&[below]);
        let (selected, after) = unmap(&mut registry, 0x2100, 0x3000);
        assert!(selected.is_empty(), "a row ending at va was selected");
        assert_eq!(after, vec![below], "a row ending at va was altered");
    }

    #[test]
    fn split_never_widens_a_row_that_starts_above_the_unmap() {
        let above = make_alias(0x5000, 0x5000, 0x1000, split_scope());
        let mut registry = registry_of(&[above]);
        let (selected, after) = unmap(&mut registry, 0x1000, 0x5000);
        assert!(selected.is_empty(), "a row starting at end was selected");
        assert_eq!(after, vec![above], "a row starting at end was altered");
    }

    #[test]
    fn split_shrinks_only_the_overlapping_row_among_neighbours() {
        let below = make_alias(0x1000, 0x1000, 0x1000, split_scope());
        let spanning = make_alias(0x2800, 0x9800, 0x2000, split_scope());
        let above = make_alias(0x5000, 0x5000, 0x1000, split_scope());
        let mut registry = registry_of(&[below, spanning, above]);
        let (selected, after) = unmap(&mut registry, 0x3000, 0x4000);
        assert_eq!(selected, vec![spanning]);
        let extents: Vec<_> = after
            .iter()
            .map(|alias| (alias.start(), alias.ipa(), alias.size()))
            .collect();
        assert_eq!(
            extents,
            vec![
                (0x1000, 0x1000, 0x1000),
                (0x2800, 0x9800, 0x800),
                (0x4000, 0xb000, 0x800),
                (0x5000, 0x5000, 0x1000),
            ]
        );
    }

    #[test]
    fn split_keeps_head_and_tail_of_an_interior_unmap() {
        let row = make_alias(0x1000, 0x9000, 0x3000, split_scope());
        let mut registry = registry_of(&[row]);
        let (selected, after) = unmap(&mut registry, 0x2000, 0x3000);
        assert_eq!(selected, vec![row]);
        let extents: Vec<_> = after
            .iter()
            .map(|alias| (alias.start(), alias.ipa(), alias.size()))
            .collect();
        assert_eq!(
            extents,
            vec![(0x1000, 0x9000, 0x1000), (0x3000, 0xb000, 0x1000)]
        );
    }

    #[test]
    fn unmap_selection_of_an_empty_range_is_none() {
        let row = make_alias(0x1000, 0x1000, 0x1000, split_scope());
        let mut registry = registry_of(&[row]);
        let (selected, after) = unmap(&mut registry, 0x1800, 0x1800);
        assert!(selected.is_empty());
        assert_eq!(after, vec![row]);
    }

    fn make_scoped_alias(
        va: u64,
        size: usize,
        ipa: u64,
        physical_ipa: u64,
        physical_size: usize,
        scope: AliasOwnershipScope,
    ) -> AliasBacking<u64> {
        AliasBacking::from_parts(
            &TestAliasRowSeal(()),
            AliasBackingParts {
                start: va,
                ipa,
                host_addr: 0x1_0000_0000 + ipa as usize,
                size,
                physical_ipa,
                physical_host_addr: 0x1_0000_0000 + physical_ipa as usize,
                physical_size,
                perms: crate::stage2::stage2_perms_bits(carrick_hal::MemPerms::ReadWrite),
                guest_writable: true,
                sharing: GuestMappingSharing::Private,
                ownership_scope: scope,
                inventory_backing: InventoryBackingIdentity::Private(1),
                shared_key_base: None,
                shared_key_offset: 0,
                owner_generation: 0,
            },
        )
    }

    /// Retiring a scope drops its own indexes whole and edits only the
    /// carrier-wide ones per row, leaving exactly what rebuilding every index
    /// from the surviving buckets would give. Adversarial shape: many scopes
    /// whose rows share starts and physical extents (fork siblings mapping the
    /// same frames), so carrier-wide buckets hold rows of every scope.
    #[test]
    fn retiring_a_scope_leaves_the_indexes_a_rebuild_would() {
        let scope = |index: u64| AliasOwnershipScope::MmRootSlot {
            base: 0x9000_0000 + index * 0x20_0000,
            size: 0x20_0000,
        };
        let row = |owner: u64, page: u64, wide: bool| {
            AliasBacking::from_parts(
                &TestAliasRowSeal(()),
                AliasBackingParts {
                    start: 0x4000_0000 + page * 0x4000,
                    ipa: carrick_mem::memory::LINUX_ALIAS_IPA_BASE + page * 0x4000,
                    host_addr: 0x1000_0000 + (page as usize) * 0x4000,
                    size: if wide {
                        0x8000
                    } else {
                        crate::frame_inventory::CowArmedRanges::COMPOUND_SIZE as usize
                    },
                    physical_ipa: carrick_mem::memory::LINUX_ALIAS_IPA_BASE + (page / 4) * 0x10000,
                    physical_host_addr: 0x1000_0000 + (page as usize / 4) * 0x10000,
                    physical_size: 0x10000,
                    perms: crate::stage2::stage2_perms_bits(carrick_hal::MemPerms::ReadWrite),
                    guest_writable: true,
                    sharing: GuestMappingSharing::Private,
                    ownership_scope: scope(owner),
                    inventory_backing: InventoryBackingIdentity::Private(owner),
                    shared_key_base: None,
                    shared_key_offset: 0,
                    owner_generation: 0,
                },
            )
        };
        let mut registry = AliasRegistry::<u64>::default();
        for owner in 0..12 {
            for page in 0..64 {
                registry.push(row(owner, page, page % 3 == 0));
            }
        }
        let retired = registry.retire_scope(scope(5));
        assert_eq!(retired.len(), 64);
        assert_eq!(registry.rows, 11 * 64);
        let mut rebuilt = registry.clone();
        rebuilt.reindex();
        assert_eq!(registry.va_classes, rebuilt.va_classes);
        assert_eq!(registry.ipa_classes, rebuilt.ipa_classes);
        assert_eq!(registry.va_classes_by_scope, rebuilt.va_classes_by_scope);
        assert_eq!(
            registry.physical_classes_by_scope,
            rebuilt.physical_classes_by_scope
        );
        assert_eq!(registry.by_physical_start, rebuilt.by_physical_start);
        assert_eq!(
            registry.by_scope_physical_start,
            rebuilt.by_scope_physical_start
        );
        assert_eq!(
            registry.physical_size_counts_by_scope,
            rebuilt.physical_size_counts_by_scope
        );
        assert!(!registry.va_classes_by_scope.contains_key(&scope(5)));
    }

    #[test]
    fn containing_physical_query_wider_than_any_recorded_row_does_not_panic() {
        let root_slot = Some((0x5000_0000, 0x4000));
        let owned_scope = AliasOwnershipScope::MmRootSlot {
            base: 0x5000_0000,
            size: 0x4000,
        };
        let mut registry = AliasRegistry::<u64>::default();
        registry.push(make_scoped_alias(
            0x1000_0000,
            0x4000,
            0x8000_0000,
            0x8000_0000,
            0x4000,
            owned_scope,
        ));
        let candidates = registry.private_owned_containing_physical(
            root_slot,
            ContainerRootToken::ROOT,
            0x8000_0000,
            0x10000,
        );
        assert!(
            candidates.is_empty(),
            "a 16 KiB row cannot contain a 64 KiB extent"
        );
        let exact = registry.private_owned_containing_physical(
            root_slot,
            ContainerRootToken::ROOT,
            0x8000_0000,
            0x4000,
        );
        assert_eq!(exact.len(), 1);
    }

    #[test]
    fn retained_fragment_query_wide_hit_avoids_unrelated_narrow_rows() {
        let template = AliasBacking::<u64>::from_parts(
            &TestAliasRowSeal(()),
            AliasBackingParts {
                start: 0x1000_0000,
                ipa: 0x2000_0000,
                host_addr: 0x3000_0000,
                size: 0x1000,
                physical_ipa: 0x2000_0000,
                physical_host_addr: 0x3000_0000,
                physical_size: 0x1000,
                perms: 0,
                guest_writable: true,
                sharing: GuestMappingSharing::Private,
                ownership_scope: AliasOwnershipScope::ContainerRoot(ContainerRootToken::ROOT),
                inventory_backing: InventoryBackingIdentity::Private(1),
                shared_key_base: None,
                shared_key_offset: 0,
                owner_generation: 0,
            },
        );
        for scale in [1, 8, 32, 128] {
            let mut registry = AliasRegistry::<u64>::default();
            for index in 0..scale {
                let mut unrelated = template;
                unrelated.size = 0x1000 << (index % 8);
                unrelated.ipa += 0x1000 * (index as u64 + 1);
                registry.push(unrelated);
            }
            let mut owner = template;
            owner.size = 0x100_0000;
            registry.push(owner);
            let mut examined = 0;
            assert!(registry.any_process_va_window_row(
                template.start,
                template.start + 1,
                None,
                ContainerRootToken::ROOT,
                |alias| {
                    examined += 1;
                    alias.ipa == owner.ipa && alias.size == owner.size
                }
            ));
            assert_eq!(
                examined, 1,
                "wide owner must not inspect {scale} unrelated narrow rows"
            );
            for offset in [0, 1, 0x1000, 0x10_0000, 0x100_0000] {
                for wanted in [template.ipa, template.ipa + 0x1000, u64::MAX] {
                    let start = template.start + offset;
                    let expected = registry.va_window_rows(start, start + 1).any(|(_, a)| {
                        a.ipa == wanted && start < a.start.saturating_add(a.size as u64)
                    });
                    assert_eq!(
                        registry.any_process_va_window_row(
                            start,
                            start + 1,
                            None,
                            ContainerRootToken::ROOT,
                            |a| a.ipa == wanted && start < a.start.saturating_add(a.size as u64)
                        ),
                        expected
                    );
                }
            }
            assert!(!registry.any_process_va_window_row(
                0,
                0,
                None,
                ContainerRootToken::ROOT,
                |_| true
            ));
        }
    }

    const BUDGET_SCALES: [u64; 3] = [1, 1_000, 10_000];
    const OWN_SLOT: (u64, u64) = (0x5000_0000, 0x4000);
    const PAGE: u64 = 0x1000;
    const COMPOUND: u64 = crate::frame_inventory::CowArmedRanges::COMPOUND_SIZE;
    const TARGET_VA: u64 = 0x7000_0000;
    const TARGET_PHYS: u64 = 0x20_0000_0000;
    const ALIAS_ROWS_BUDGET: u64 = 8;

    fn own_scope() -> AliasOwnershipScope {
        AliasOwnershipScope::MmRootSlot {
            base: OWN_SLOT.0,
            size: OWN_SLOT.1,
        }
    }

    fn sibling_scope(index: u64) -> AliasOwnershipScope {
        AliasOwnershipScope::MmRootSlot {
            base: 0x6_0000_0000 + index * 0x4000,
            size: 0x4000,
        }
    }

    fn adversarial_registry(n: u64) -> (AliasRegistry<u64>, Vec<AliasBacking<u64>>) {
        let mut registry = AliasRegistry::<u64>::default();
        let compound = make_scoped_alias(
            TARGET_VA,
            COMPOUND as usize,
            TARGET_PHYS,
            TARGET_PHYS,
            COMPOUND as usize,
            own_scope(),
        );
        registry.push(compound);
        let mut answers = vec![compound];
        for page in 0..4 {
            let fragment = make_scoped_alias(
                TARGET_VA + page * PAGE,
                PAGE as usize,
                TARGET_PHYS + page * PAGE,
                TARGET_PHYS,
                COMPOUND as usize,
                own_scope(),
            );
            registry.push(fragment);
            answers.push(fragment);
        }
        for index in 0..n {
            registry.push(make_scoped_alias(
                TARGET_VA,
                COMPOUND as usize,
                0x30_0000_0000 + index * COMPOUND,
                0x30_0000_0000 + index * COMPOUND,
                COMPOUND as usize,
                sibling_scope(index),
            ));
            let elsewhere = 0x1_0000_0000 + index * 0x8000;
            registry.push(make_scoped_alias(
                elsewhere,
                PAGE as usize,
                0x40_0000_0000 + index * PAGE,
                0x40_0000_0000 + index * PAGE,
                PAGE as usize,
                own_scope(),
            ));
        }
        answers.reverse();
        (registry, answers)
    }

    #[test]
    fn physical_cow_source_candidates_are_bounded_by_the_window() {
        let compound_source_predicate = |alias: &AliasBacking<u64>| {
            let semantic_end = TARGET_VA + COMPOUND;
            alias.start < semantic_end
                && TARGET_VA < alias.start + alias.size as u64
                && alias.ipa.wrapping_sub(alias.start) == TARGET_PHYS.wrapping_sub(TARGET_VA)
                && TARGET_PHYS >= alias.physical_ipa
                && TARGET_PHYS + COMPOUND <= alias.physical_ipa + alias.physical_size as u64
        };
        let mut observed = Vec::new();
        for n in BUDGET_SCALES {
            let (registry, answers) = adversarial_registry(n);
            let before = alias_state_rows_scanned();
            let candidates = registry.process_va_overlap_candidates(
                TARGET_VA,
                COMPOUND,
                Some(OWN_SLOT),
                ContainerRootToken::ROOT,
                compound_source_predicate,
            );
            let visited = alias_state_rows_scanned() - before;
            observed.push((n, visited));
            assert_eq!(candidates, answers, "n={n}: newest-first candidate set");
        }
        for &(n, visited) in &observed {
            assert!(
                visited <= ALIAS_ROWS_BUDGET,
                "COW-source candidates visited {visited} alias rows at n={n} \
                 (budget {ALIAS_ROWS_BUDGET} + 0*n); all scales: {observed:?}"
            );
        }
    }

    #[test]
    fn containing_va_candidates_ignore_fork_siblings_at_the_same_va() {
        let probe = TARGET_VA + PAGE;
        let mut observed = Vec::new();
        for n in BUDGET_SCALES {
            let (registry, _) = adversarial_registry(n);
            let before = alias_state_rows_scanned();
            let candidates = registry.process_alias_containing_va_candidates(
                probe,
                Some(OWN_SLOT),
                ContainerRootToken::ROOT,
                |_| true,
            );
            let visited = alias_state_rows_scanned() - before;
            observed.push((n, visited));
            let expected: Vec<_> = registry
                .scope_rows(own_scope())
                .iter()
                .rev()
                .map(|(_, alias)| *alias)
                .filter(|alias| alias.start <= probe && probe < alias.start + alias.size as u64)
                .collect();
            assert_eq!(candidates, expected, "n={n}: containing candidates");
            assert_eq!(candidates.len(), 2, "n={n}: compound and one fragment");
        }
        for &(n, visited) in &observed {
            assert!(
                visited <= ALIAS_ROWS_BUDGET,
                "containing-VA candidates visited {visited} alias rows at n={n} \
                 (budget {ALIAS_ROWS_BUDGET} + 0*n); all scales: {observed:?}"
            );
        }
    }

    #[test]
    fn scoped_alias_queries_match_the_carrier_wide_oracle() {
        let mut seeds_with_split_ties = 0;
        let scopes = [
            own_scope(),
            AliasOwnershipScope::Global,
            sibling_scope(0),
            sibling_scope(1),
        ];
        let visible_scopes =
            AliasRegistry::<u64>::process_visible_scopes(Some(OWN_SLOT), ContainerRootToken::ROOT);
        let visible = |alias: &AliasBacking<u64>| visible_scopes.contains(&alias.ownership_scope);

        for seed in 1..=64_u64 {
            let mut rng = SimpleRng::new(0x9e37_79b9_7f4a_7c15 ^ seed);
            let mut registry = AliasRegistry::<u64>::default();
            for _ in 0..48 {
                let scope = scopes[(rng.next_u64() as usize) % scopes.len()];
                let va = TARGET_VA + (rng.next_u64() % 64) * PAGE;
                let size = PAGE << (rng.next_u64() % 5);
                let physical = 0x20_0000_0000 + (rng.next_u64() % 32) * COMPOUND;
                let physical_size = COMPOUND << (rng.next_u64() % 3);
                let mut row = make_scoped_alias(
                    va,
                    size as usize,
                    physical,
                    physical,
                    physical_size as usize,
                    scope,
                );
                if rng.next_u64().is_multiple_of(4) {
                    row.sharing = GuestMappingSharing::ForkSharedAnonymous;
                }
                registry.push(row);
            }
            // Split rows into same-sequence fragments via the neutral
            // `insert_indexed_row` path, then rewrite some in place.
            let split_targets: Vec<(u64, AliasBacking<u64>)> = registry
                .scope_rows(own_scope())
                .iter()
                .copied()
                .filter(|(_, a)| a.size >= (3 * PAGE) as usize)
                .take(4)
                .collect();
            for (seq, row) in split_targets {
                let tail = AliasBacking::from_parts(
                    &TestAliasRowSeal(()),
                    AliasBackingParts {
                        start: row.start + 2 * PAGE,
                        ipa: row.ipa + 2 * PAGE,
                        host_addr: row.host_addr + (2 * PAGE) as usize,
                        size: row.size - (2 * PAGE) as usize,
                        ..row.parts()
                    },
                );
                registry.insert_indexed_row(seq, tail);
            }
            let own_rows: Vec<_> = registry.scope_rows(own_scope()).to_vec();
            if own_rows.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                seeds_with_split_ties += 1;
            }
            for &(_, row) in own_rows.iter().take(3) {
                let mut rewritten = row;
                rewritten.perms ^= 1;
                registry.upsert_by_key(rewritten);
            }

            for probe_page in 0..72_u64 {
                let va = TARGET_VA - 4 * PAGE + probe_page * PAGE;
                let len = PAGE << (probe_page % 3);
                let end = va + len;

                let mut expected: Vec<(u64, AliasBacking<u64>)> = visible_scopes
                    .iter()
                    .flat_map(|&scope| registry.scope_rows(scope).iter().copied())
                    .filter(|(_, a)| a.start < end && va < a.start + a.size as u64)
                    .collect();
                expected.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
                let expected: Vec<_> = expected.into_iter().map(|(_, a)| a).collect();
                assert_eq!(
                    registry.process_va_overlap_candidates(
                        va,
                        len,
                        Some(OWN_SLOT),
                        ContainerRootToken::ROOT,
                        |_| true
                    ),
                    expected,
                    "seed {seed} overlap {va:#x}+{len:#x}"
                );

                let expected = registry.va_classes.containing_candidates(va, |a| {
                    visible(a) && va >= a.start && va < a.start + a.size as u64
                });
                assert_eq!(
                    registry.process_alias_containing_va_candidates(
                        va,
                        Some(OWN_SLOT),
                        ContainerRootToken::ROOT,
                        |_| true
                    ),
                    expected,
                    "seed {seed} containing {va:#x}"
                );
                assert_eq!(
                    registry.newest_process_alias_containing_va(
                        va,
                        Some(OWN_SLOT),
                        ContainerRootToken::ROOT,
                        |_| true
                    ),
                    registry.va_classes.newest_containing(va, |a| {
                        visible(a) && va >= a.start && va < a.start + a.size as u64
                    }),
                    "seed {seed} newest {va:#x}"
                );

                let mut expected: Vec<(u64, AliasBacking<u64>)> = registry
                    .va_window_rows(va, end)
                    .filter(|(_, a)| visible(a) && a.start + a.size as u64 > va)
                    .copied()
                    .collect();
                expected.sort_by_key(|(seq, _)| *seq);
                assert_eq!(
                    registry.overlapping_process_aliases(
                        va,
                        len as usize,
                        Some(OWN_SLOT),
                        ContainerRootToken::ROOT
                    ),
                    expected,
                    "seed {seed} overlapping {va:#x}+{len:#x}"
                );

                let wide_end = va + 16 * PAGE;
                let private = |a: &AliasBacking<u64>| a.sharing == GuestMappingSharing::Private;
                assert_eq!(
                    registry.first_matching_process_alias_start_between(
                        va,
                        wide_end,
                        Some(OWN_SLOT),
                        ContainerRootToken::ROOT,
                        private
                    ),
                    registry
                        .va_classes
                        .first_matching_start_between(va, wide_end, |a| visible(a) && private(a)),
                    "seed {seed} first start {va:#x}"
                );
                assert_eq!(
                    registry.matching_process_alias_starts_between_candidates(
                        va,
                        wide_end,
                        Some(OWN_SLOT),
                        ContainerRootToken::ROOT,
                        private
                    ),
                    registry
                        .va_classes
                        .matching_starts_between_candidates(va, wide_end, |a| visible(a)
                            && private(a))
                        .into_iter()
                        .map(|(_, a)| a)
                        .collect::<Vec<_>>(),
                    "seed {seed} starts {va:#x}"
                );

                let ipa = 0x20_0000_0000 + (probe_page % 32) * PAGE;
                let exact = |a: &AliasBacking<u64>| {
                    va >= a.start
                        && va + PAGE <= a.start + a.size as u64
                        && a.ipa.checked_add(va - a.start) == Some(ipa)
                };
                assert_eq!(
                    registry.any_process_va_window_row(
                        va,
                        va + 1,
                        Some(OWN_SLOT),
                        ContainerRootToken::ROOT,
                        exact
                    ),
                    registry
                        .va_window_rows(va, va + 1)
                        .any(|(_, a)| visible(a) && exact(a)),
                    "seed {seed} exists {va:#x}"
                );

                let expected: Vec<_> = registry
                    .scope_rows(own_scope())
                    .iter()
                    .rev()
                    .map(|(_, a)| *a)
                    .filter(|a| {
                        a.sharing == GuestMappingSharing::Private
                            && ipa >= a.physical_ipa
                            && ipa + PAGE <= a.physical_ipa + a.physical_size as u64
                    })
                    .collect();
                assert_eq!(
                    registry.private_rows_containing_physical_newest_first(
                        own_scope(),
                        ipa,
                        ipa + PAGE
                    ),
                    expected,
                    "seed {seed} physical {ipa:#x}"
                );
            }
        }
        assert!(
            seeds_with_split_ties > 0,
            "the fixture must exercise same-sequence fragments"
        );
    }

    #[test]
    fn staged_unmap_registry_keeps_sequence_order_and_window_selection() {
        let root_slot = Some(OWN_SLOT);
        let owned = own_scope();
        let global = AliasOwnershipScope::Global;
        let foreign = sibling_scope(0);
        let scope_pool = [owned, owned, owned, global, foreign];
        let mut staged_shapes = 0usize;

        for seed in 0..256_u64 {
            let mut rng =
                SimpleRng::new(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x00C0_FFEE | 1);
            let mut registry = AliasRegistry::<u64>::default();
            let row_count = 4 + (rng.next_u64() % 12) as usize;
            for _ in 0..row_count {
                let scope = scope_pool[(rng.next_u64() as usize) % scope_pool.len()];
                let size = (1_u64 << (rng.next_u64() % 4)) * PAGE;
                let start = 0x1000_0000 + (rng.next_u64() % 24) * PAGE;
                let physical_ipa = 0x8000_0000 + (rng.next_u64() % 3) * 0x1_0000;
                registry.push(make_scoped_alias(
                    start,
                    size as usize,
                    physical_ipa,
                    physical_ipa,
                    0x1_0000,
                    scope,
                ));
            }
            for _ in 0..3 {
                let va = 0x1000_0000 + (rng.next_u64() % 24) * PAGE;
                let len = ((1 + (rng.next_u64() % 4)) * PAGE) as usize;
                let end = va + len as u64;
                let overlapping = registry.overlapping_process_aliases(
                    va,
                    len,
                    root_slot,
                    ContainerRootToken::ROOT,
                );
                let staged = (!overlapping.is_empty()).then(|| {
                    staged_shapes += 1;
                    registry.staged_unmap_registry(
                        &overlapping,
                        root_slot,
                        ContainerRootToken::ROOT,
                    )
                });
                for subject in [Some(&registry), staged.as_ref()].into_iter().flatten() {
                    for (scope, bucket) in &subject.by_scope {
                        assert!(
                            bucket.rows.windows(2).all(|pair| pair[0].0 <= pair[1].0),
                            "seed {seed}: scope {scope:?} bucket must remain sequence-ordered"
                        );
                    }
                    let subject_overlapping = subject.overlapping_process_aliases(
                        va,
                        len,
                        root_slot,
                        ContainerRootToken::ROOT,
                    );
                    let touched: std::collections::BTreeSet<_> = subject_overlapping
                        .iter()
                        .map(|(_, entry)| entry.ownership_scope)
                        .collect();
                    for scope in touched {
                        let rows = &subject.by_scope[&scope].rows;
                        let scan: Vec<_> = rows
                            .iter()
                            .enumerate()
                            .filter(|(_, (_, a))| {
                                a.start.saturating_add(a.size as u64) > va && a.start < end
                            })
                            .map(|(pos, &(seq, a))| (pos, seq, a))
                            .collect();
                        let mut window: Vec<_> = subject_overlapping
                            .iter()
                            .filter(|(_, a)| a.ownership_scope == scope)
                            .filter_map(|&(seq, a)| {
                                AliasRegistry::<u64>::bucket_position_in(rows, seq, &a, None)
                                    .map(|pos| (pos, seq, a))
                            })
                            .collect();
                        window.sort_unstable_by_key(|&(pos, _, _)| pos);
                        assert_eq!(scan, window, "seed {seed} scope {scope:?}");
                    }
                }
            }
        }
        assert!(staged_shapes >= 100);
    }

    /// Two live containers in one carrier must never share private alias
    /// ownership.
    ///
    /// Moved from `carrick-vmm-hvf::trap::frame_inventory::tests`: exercises
    /// `ContainerRootToken::next`, `alias_ownership_scope` across every
    /// `GuestMappingSharing` / `mm_root_slot` combination,
    /// `memory_protection::alias_matches_process_scope`, and `AliasRegistry`
    /// cross-container visibility isolation.
    #[test]
    fn private_alias_scopes_never_collide_across_carrier_containers() {
        let alpha = ContainerRootToken::next();
        let beta = ContainerRootToken::next();
        assert_ne!(alpha, beta, "each container root mints a distinct token");
        assert_ne!(
            alpha,
            ContainerRootToken::ROOT,
            "a minted token must never alias the ROOT sentinel"
        );
        assert_ne!(
            beta,
            ContainerRootToken::ROOT,
            "each minted token must stay distinct from the ROOT sentinel"
        );

        let alpha_scope = alias_ownership_scope(GuestMappingSharing::Private, None, alpha);
        let beta_scope = alias_ownership_scope(GuestMappingSharing::Private, None, beta);
        assert_eq!(alpha_scope, AliasOwnershipScope::ContainerRoot(alpha));
        assert_eq!(beta_scope, AliasOwnershipScope::ContainerRoot(beta));
        assert_ne!(
            alpha_scope, beta_scope,
            "two containers on the carrier reuse lane (mm_root_slot = None) must \
             not share one private ownership scope"
        );
        assert_ne!(
            alpha_scope,
            AliasOwnershipScope::ContainerRoot(ContainerRootToken::ROOT),
            "minted container private scope must not collapse onto ROOT"
        );

        let slot = (0x0000_0081_2345_0000_u64, 0x0000_0000_0020_4000_u64);
        assert_eq!(
            alias_ownership_scope(GuestMappingSharing::Private, Some(slot), alpha),
            AliasOwnershipScope::MmRootSlot {
                base: slot.0,
                size: slot.1,
            },
            "explicit mm_root_slot binds Private aliases to MmRootSlot"
        );
        assert_eq!(
            alias_ownership_scope(GuestMappingSharing::ForkSharedAnonymous, None, alpha),
            AliasOwnershipScope::ContainerRoot(alpha),
            "ForkSharedAnonymous without mm_root_slot stays container-scoped"
        );
        assert_eq!(
            alias_ownership_scope(GuestMappingSharing::ForkSharedAnonymous, Some(slot), alpha),
            AliasOwnershipScope::MmRootSlot {
                base: slot.0,
                size: slot.1,
            },
            "ForkSharedAnonymous with mm_root_slot binds to MmRootSlot"
        );

        let global = alias_ownership_scope(GuestMappingSharing::GlobalShared, None, alpha);
        assert_eq!(global, AliasOwnershipScope::Global);
        assert_eq!(
            alias_ownership_scope(GuestMappingSharing::GlobalShared, Some(slot), alpha),
            AliasOwnershipScope::Global,
            "GlobalShared aliases stay VM-global regardless of mm_root_slot"
        );

        // Cross-container scope-matching assertions (moved with
        // `memory_protection::alias_matches_process_scope`).
        assert!(
            crate::memory_protection::alias_matches_process_scope(alpha_scope, None, alpha),
            "a container owns its own private aliases"
        );
        assert!(
            !crate::memory_protection::alias_matches_process_scope(alpha_scope, None, beta),
            "a container must NOT own a sibling's private aliases"
        );
        assert!(
            !crate::memory_protection::alias_matches_process_scope(beta_scope, None, alpha),
            "ownership is not symmetric-by-accident either"
        );
        assert!(crate::memory_protection::alias_matches_process_scope(
            global, None, beta
        ));

        // Cross-container isolation through AliasRegistry visibility queries.
        let va = 0x1000_0000;
        let mut registry = AliasRegistry::<u64>::default();
        registry.push(make_alias(va, 0x8000_0000, PAGE as usize, alpha_scope));
        registry.push(make_alias(va, 0x8001_0000, PAGE as usize, beta_scope));
        let mut global_alias = make_alias(va, 0x8002_0000, PAGE as usize, global);
        global_alias.sharing = GuestMappingSharing::GlobalShared;
        registry.push(global_alias);

        let alpha_visible: Vec<_> = registry
            .overlapping_process_aliases(va, PAGE as usize, None, alpha)
            .into_iter()
            .map(|(_, alias)| alias.ownership_scope)
            .collect();
        assert_eq!(
            alpha_visible,
            vec![alpha_scope, global],
            "alpha must see only its own private alias and global aliases"
        );

        let beta_visible: Vec<_> = registry
            .overlapping_process_aliases(va, PAGE as usize, None, beta)
            .into_iter()
            .map(|(_, alias)| alias.ownership_scope)
            .collect();
        assert_eq!(
            beta_visible,
            vec![beta_scope, global],
            "beta must see only its own private alias and global aliases"
        );

        let root_visible: Vec<_> = registry
            .overlapping_process_aliases(va, PAGE as usize, None, ContainerRootToken::ROOT)
            .into_iter()
            .map(|(_, alias)| alias.ownership_scope)
            .collect();
        assert_eq!(
            root_visible,
            vec![global],
            "ROOT sentinel must not see minted containers' private aliases"
        );
    }
}
