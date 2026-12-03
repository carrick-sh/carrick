//! Custody-free memory-protection leaves of the HVPatch alias layer.
//!
//! Moved from `carrick-vmm-hvf`'s `trap/memory_protection.rs` (and the
//! history bound from `trap/global_frame.rs`) by #3368 S3-P2a cluster 4.
//! Nothing here touches a hypervisor handle, carrier custody or a host
//! mapping: the process-scope predicates, the fork-path alias index, the
//! retired-alias disarm planner, the per-backing remap limiter, the
//! global-frame retirement outcome and the COW-refusal diagnostic data
//! model. The carrier keeps the custody-bound callers (unmap planning,
//! host-backing liveness, the diagnostic recorders and their global
//! history) until the carrier VM-handle trait lands.
//!
//! The two stateful types, [`AliasRemapLimiter`] and
//! [`CowDiagnosticHistory`], are branded with the carrier's
//! [`AliasRowBrand`] and built only under its seal; the functions here only
//! read rows the caller already holds and mint none.

use crate::alias_registry::*;
use crate::frame_inventory::CowArmedSpan;

pub fn alias_matches_process_scope(
    ownership_scope: AliasOwnershipScope,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> bool {
    match ownership_scope {
        AliasOwnershipScope::Global => true,
        AliasOwnershipScope::ContainerRoot(container) => {
            mm_root_slot.is_none() && container == container_root
        }
        AliasOwnershipScope::MmRootSlot { base, size } => mm_root_slot == Some((base, size)),
    }
}

/// Whether an alias is private to the address space being replaced/retired.
/// Global aliases may still be referenced by another mm and are removed only
/// when their physical extent reaches its final reference.
pub fn alias_is_owned_by_process(
    ownership_scope: AliasOwnershipScope,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> bool {
    match (ownership_scope, mm_root_slot) {
        (AliasOwnershipScope::ContainerRoot(container), None) => container == container_root,
        (AliasOwnershipScope::MmRootSlot { base, size }, Some(root_slot)) => {
            (base, size) == root_slot
        }
        (AliasOwnershipScope::Global, _)
        | (AliasOwnershipScope::ContainerRoot(_), Some(_))
        | (AliasOwnershipScope::MmRootSlot { .. }, None) => false,
    }
}

/// Exact-identity key of one process-scoped alias publication: the five
/// fields `mapping_is_current_for_process_fork` matches. Fork-path callers
/// walk EVERY mapping and previously linear-scanned the alias registry per
/// mapping — O(mappings x aliases) per fork, the dominant term of the
/// fork-cost-grows-with-live-count pathology (35 ms/fork at 1000 live
/// processes; futex_cmp_requeue01's 1000-waiter phase starves on it). The
/// index makes one pass over the registry and answers each mapping in O(1).
pub type ProcessAliasKey = (u64, u64, usize, usize, u64);

/// Extremely fast non-cryptographic hasher for fork-path alias indices,
/// replacing SipHash which otherwise consumes 40%+ of CPU in fork-heavy workloads.
#[derive(::core::default::Default, ::core::clone::Clone, ::core::marker::Copy)]
pub struct FastKeyHasher(u64);

impl core::hash::Hasher for FastKeyHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ (b as u64)).wrapping_mul(0x517cc1b727220a95);
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517cc1b727220a95);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }
}

pub type FastKeyBuildHasher = core::hash::BuildHasherDefault<FastKeyHasher>;
pub type ProcessAliasMap<V> = std::collections::HashMap<ProcessAliasKey, V, FastKeyBuildHasher>;
pub type ProcessAliasSet = std::collections::HashSet<ProcessAliasKey, FastKeyBuildHasher>;

pub fn process_alias_key<O: AliasRowBrand>(alias: AliasBacking<O>) -> ProcessAliasKey {
    (
        alias.start(),
        alias.ipa(),
        alias.host_addr(),
        alias.size(),
        alias.owner_generation(),
    )
}

/// One-pass index of the process-scoped alias publications, keyed by
/// [`ProcessAliasKey`]. First occurrence wins, mirroring the linear scans'
/// `.find` semantics this replaces.
pub fn process_alias_index<O: AliasRowBrand>(
    aliases: &[AliasBacking<O>],
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> ProcessAliasMap<AliasBacking<O>> {
    let mut index =
        ProcessAliasMap::with_capacity_and_hasher(aliases.len(), FastKeyBuildHasher::default());
    for alias in aliases {
        if alias_matches_process_scope(alias.ownership_scope(), mm_root_slot, container_root) {
            index
                .entry((
                    alias.start(),
                    alias.ipa(),
                    alias.host_addr(),
                    alias.size(),
                    alias.owner_generation(),
                ))
                .or_insert(*alias);
        }
    }
    index
}

/// Alias-registry entries owned by sibling vCPUs but absent from the forking
/// vCPU's local mapping ledger. The caller additionally checks the live stage-1
/// translation and backing lifetime before copying them.
pub fn missing_process_aliases<O: AliasRowBrand, S: core::hash::BuildHasher>(
    local_aliases: &std::collections::HashSet<ProcessAliasKey, S>,
    aliases: &[AliasBacking<O>],
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> Vec<AliasBacking<O>> {
    aliases
        .iter()
        .copied()
        .filter(|alias| {
            !local_aliases.contains(&process_alias_key(*alias))
                && alias_matches_process_scope(
                    alias.ownership_scope(),
                    mm_root_slot,
                    container_root,
                )
        })
        .collect()
}

pub fn retired_alias_disarm_spans<O: AliasRowBrand>(
    registry: &[AliasBacking<O>],
    va: u64,
    len: usize,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
    retired_leases: &std::collections::BTreeSet<(u64, u64)>,
) -> Vec<CowArmedSpan> {
    #[cfg(any(test, feature = "test-support"))]
    note_alias_state_rows_scanned(registry.len());
    let end = va.saturating_add(len as u64);
    registry
        .iter()
        .filter(|entry| {
            alias_matches_process_scope(entry.ownership_scope(), mm_root_slot, container_root)
                && retired_leases.contains(&(entry.physical_ipa(), entry.physical_size() as u64))
        })
        .filter_map(|entry| {
            let start = entry.start().max(va);
            let entry_end = entry.start().saturating_add(entry.size() as u64);
            let span_end = entry_end.min(end);
            (start < span_end).then(|| CowArmedSpan {
                va: start,
                len: usize::try_from(span_end - start).unwrap_or_default(),
                executable: false,
                kernel_only: false,
            })
        })
        .collect()
}

/// Bounds lazy alias remaps per backing IPA, not per guest-run interval.
///
/// Go's pprof mapping test can touch many distinct MAP_SHARED file aliases
/// before issuing another syscall; a small global cap turns the ninth valid
/// alias into SIGSEGV. Repeated faults on the same backing still terminate.
///
/// The limiter is branded with its carrier's alias-row brand `O`, and only
/// [`Self::new`] under that brand's seal builds one, so no crate but the
/// carrier holds a limiter it could consult or exhaust (#3368 S3-P2a).
///
/// ```compile_fail,E0061
/// use carrick_aarch64::memory_protection::AliasRemapLimiter;
/// enum Key {}
/// impl carrick_aarch64::alias_registry::AliasRowBrand for Key {
///     type Seal = ();
/// }
/// // The seal is required.
/// let _ = AliasRemapLimiter::<Key>::new();
/// ```
///
/// ```compile_fail,E0599
/// use carrick_aarch64::memory_protection::AliasRemapLimiter;
/// enum Key {}
/// impl carrick_aarch64::alias_registry::AliasRowBrand for Key {
///     type Seal = ();
/// }
/// // No unsealed `Default` constructor.
/// let _ = AliasRemapLimiter::<Key>::default();
/// ```
///
/// ```compile_fail,E0616
/// use carrick_aarch64::memory_protection::AliasRemapLimiter;
/// enum Key {}
/// impl carrick_aarch64::alias_registry::AliasRowBrand for Key {
///     type Seal = ();
/// }
/// let mut limiter = AliasRemapLimiter::<Key>::new(&());
/// // The attempt table is private: no caller can reset a backing's budget.
/// limiter.attempts_by_ipa.clear();
/// ```
pub struct AliasRemapLimiter<O: AliasRowBrand> {
    attempts_by_ipa: std::collections::HashMap<u64, u32>,
    _brand: core::marker::PhantomData<fn() -> O>,
}

impl<O: AliasRowBrand> AliasRemapLimiter<O> {
    pub const MAX_ATTEMPTS_PER_IPA: u32 = 8;

    /// An empty limiter; only the carrier holding `O`'s seal builds one.
    pub fn new(_seal: &O::Seal) -> Self {
        Self {
            attempts_by_ipa: std::collections::HashMap::new(),
            _brand: core::marker::PhantomData,
        }
    }

    pub fn allow(&mut self, ipa: u64) -> bool {
        let attempts = self.attempts_by_ipa.entry(ipa).or_default();
        if *attempts >= Self::MAX_ATTEMPTS_PER_IPA {
            return false;
        }
        *attempts += 1;
        true
    }
}

#[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub enum GlobalFrameRetirementOutcome {
    RetiredUnmapped {
        ipa: u64,
        length: u64,
        generation: u64,
    },
    DeferredActivePins {
        ipa: u64,
        length: u64,
        generation: u64,
    },
    RetryPending {
        ipa: u64,
        length: u64,
        generation: u64,
        error: String,
    },
    TerminalizedByVmDestroy {
        ipa: u64,
        length: u64,
        generation: u64,
    },
    /// No owner was registered for this (ipa, length) key.
    NotFound { ipa: u64, length: u64 },
    /// An owner was present, but its generation did not match the expected generation.
    MismatchedGeneration {
        ipa: u64,
        length: u64,
        current_generation: u64,
        expected_generation: u64,
    },
}

impl GlobalFrameRetirementOutcome {
    pub fn is_retired(&self) -> bool {
        matches!(
            self,
            Self::RetiredUnmapped { .. } | Self::TerminalizedByVmDestroy { .. }
        )
    }
}

impl From<&GlobalFrameRetirementOutcome> for CowDiagnosticRetirementOutcome {
    fn from(outcome: &GlobalFrameRetirementOutcome) -> Self {
        match *outcome {
            GlobalFrameRetirementOutcome::RetiredUnmapped { .. } => Self::Retired,
            GlobalFrameRetirementOutcome::DeferredActivePins { .. } => Self::DeferredActivePins,
            GlobalFrameRetirementOutcome::RetryPending { .. } => Self::RetryPending,
            GlobalFrameRetirementOutcome::TerminalizedByVmDestroy { .. } => {
                Self::TerminalizedByVmDestroy
            }
            GlobalFrameRetirementOutcome::NotFound { .. } => Self::NotFound,
            GlobalFrameRetirementOutcome::MismatchedGeneration {
                current_generation,
                expected_generation,
                ..
            } => Self::MismatchedGeneration {
                current_generation,
                expected_generation,
            },
        }
    }
}

/// Rows kept in the history's bounded recent window.
pub const COW_DIAGNOSTIC_HISTORY_LIMIT: usize = 256;

pub const COW_DIAGNOSTIC_EXACT_KEY_LIMIT: usize = 1_024;

pub const COW_DIAGNOSTIC_EXACT_HISTORY_LIMIT: usize = 16;

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CowDiagnosticRetirementOutcome {
    Retired,
    DeferredActivePins,
    RetryPending,
    TerminalizedByVmDestroy,
    NotFound,
    MismatchedGeneration {
        current_generation: u64,
        expected_generation: u64,
    },
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CowDiagnosticLifecycleKind {
    InventoryPublished,
    InventoryRemoved,
    AliasPublished,
    AliasRemoved,
    AliasPreservedReused,
    ForkSelected,
    ForkDeduplicated,
    ForkOmitted,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CowDiagnosticLifecycleSite {
    CowCommit,
    ForeignCowCommit,
    ForkPlan,
    ForkMaterialization,
    ProcessMaterialization,
    AliasUnmap,
    ReceiptRetirement,
    ProcessRetirement,
    ExecRetirement,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CowDiagnosticAliasRevisionSite {
    ForkSnapshotBegin,
    ForkSnapshotEnd,
    CowPublication,
    ForeignCowPublication,
    ExecPredecessorMutation,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CowDiagnosticEvent {
    PageTableBind {
        mm_access: usize,
        old_authority: usize,
        new_authority: usize,
        old_root: Option<u64>,
        new_root: Option<u64>,
    },
    ReplacementCommitted {
        custody: usize,
        linux_pid: i32,
        mm: u64,
        semantic_va: u64,
        old_physical_ipa: u64,
        new_physical_ipa: u64,
        new_host_addr: usize,
        new_owner_generation: u64,
        new_frame: u64,
        new_mapping: u64,
        retired_old_stage2: bool,
    },
    Retirement {
        custody: usize,
        ipa: u64,
        length: u64,
        expected_generation: Option<u64>,
        outcome: CowDiagnosticRetirementOutcome,
    },
    AliasRevision {
        site: CowDiagnosticAliasRevisionSite,
        custody: usize,
        linux_pid: i32,
        mm: u64,
        physical_ipa: u64,
        revision: u64,
    },
    Lifecycle {
        kind: CowDiagnosticLifecycleKind,
        site: CowDiagnosticLifecycleSite,
        custody: usize,
        linux_pid: i32,
        mm: u64,
        mm_root_slot_base: u64,
        semantic_va: u64,
        semantic_length: u64,
        logical_gpa: u64,
        logical_length: u64,
        physical_ipa: u64,
        physical_length: u64,
        owner_host_addr: usize,
        owner_generation: u64,
        frame: u64,
        mapping: u64,
    },
}

impl CowDiagnosticEvent {
    pub fn is_relevant(&self, custody: usize, physical_ipa: u64, mm_access: Option<usize>) -> bool {
        match *self {
            Self::PageTableBind {
                mm_access: event_mm_access,
                ..
            } => mm_access == Some(event_mm_access),
            Self::ReplacementCommitted {
                custody: event_custody,
                old_physical_ipa,
                new_physical_ipa,
                ..
            } => {
                event_custody == custody
                    && (old_physical_ipa == physical_ipa || new_physical_ipa == physical_ipa)
            }
            Self::Retirement {
                custody: event_custody,
                ipa,
                length,
                ..
            } => {
                event_custody == custody
                    && ipa <= physical_ipa
                    && physical_ipa < ipa.saturating_add(length)
            }
            Self::AliasRevision {
                custody: event_custody,
                physical_ipa: event_physical_ipa,
                ..
            } => {
                event_custody == custody
                    && (event_physical_ipa == 0 || event_physical_ipa == physical_ipa)
            }
            Self::Lifecycle {
                custody: event_custody,
                physical_ipa: event_physical_ipa,
                physical_length,
                ..
            } => {
                (event_custody == 0 || event_custody == custody)
                    && event_physical_ipa <= physical_ipa
                    && physical_ipa < event_physical_ipa.saturating_add(physical_length)
            }
        }
    }

    pub fn exact_physical_keys(&self) -> Vec<(usize, u64)> {
        match *self {
            Self::ReplacementCommitted {
                custody,
                old_physical_ipa,
                new_physical_ipa,
                ..
            } => {
                if old_physical_ipa == new_physical_ipa {
                    vec![(custody, old_physical_ipa)]
                } else {
                    vec![(custody, old_physical_ipa), (custody, new_physical_ipa)]
                }
            }
            Self::Retirement { custody, ipa, .. } => vec![(custody, ipa)],
            Self::AliasRevision {
                custody,
                physical_ipa,
                ..
            } if physical_ipa != 0 => vec![(custody, physical_ipa)],
            Self::AliasRevision { .. } => Vec::new(),
            Self::Lifecycle {
                custody,
                physical_ipa,
                ..
            } => vec![(custody, physical_ipa)],
            Self::PageTableBind { .. } => Vec::new(),
        }
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct CowDiagnosticRecord {
    sequence: u64,
    event: CowDiagnosticEvent,
}

/// The carrier's bounded COW-refusal diagnostic history.
///
/// Branded with the carrier's alias-row brand `O`: only [`Self::new`] under
/// that brand's seal builds one, and every field is private, so no other
/// crate can hold, fill or rewrite a carrier's history (#3368 S3-P2a).
///
/// ```compile_fail,E0061
/// use carrick_aarch64::memory_protection::CowDiagnosticHistory;
/// enum Key {}
/// impl carrick_aarch64::alias_registry::AliasRowBrand for Key {
///     type Seal = ();
/// }
/// // The seal is required.
/// let _ = CowDiagnosticHistory::<Key>::new();
/// ```
///
/// ```compile_fail,E0599
/// use carrick_aarch64::memory_protection::CowDiagnosticHistory;
/// enum Key {}
/// impl carrick_aarch64::alias_registry::AliasRowBrand for Key {
///     type Seal = ();
/// }
/// // No unsealed `Default` constructor.
/// let _ = CowDiagnosticHistory::<Key>::default();
/// ```
///
/// ```compile_fail,E0616
/// use carrick_aarch64::memory_protection::CowDiagnosticHistory;
/// enum Key {}
/// impl carrick_aarch64::alias_registry::AliasRowBrand for Key {
///     type Seal = ();
/// }
/// let mut history = CowDiagnosticHistory::<Key>::new(&());
/// // The sequence counter is private: no caller can rewind it.
/// history.next_sequence = 0;
/// ```
pub struct CowDiagnosticHistory<O: AliasRowBrand> {
    rows: std::collections::VecDeque<CowDiagnosticRecord>,
    exact_rows:
        std::collections::BTreeMap<(usize, u64), std::collections::VecDeque<CowDiagnosticRecord>>,
    exact_key_order: std::collections::VecDeque<(usize, u64)>,
    next_sequence: u64,
    _brand: core::marker::PhantomData<fn() -> O>,
}

impl<O: AliasRowBrand> CowDiagnosticHistory<O> {
    /// An empty history; only the carrier holding `O`'s seal builds one.
    pub fn new(_seal: &O::Seal) -> Self {
        Self {
            rows: std::collections::VecDeque::new(),
            exact_rows: std::collections::BTreeMap::new(),
            exact_key_order: std::collections::VecDeque::new(),
            next_sequence: 0,
            _brand: core::marker::PhantomData,
        }
    }

    /// The number of rows in the bounded recent window.
    pub fn recent_len(&self) -> usize {
        self.rows.len()
    }

    pub fn push(&mut self, event: CowDiagnosticEvent) {
        let record = CowDiagnosticRecord {
            sequence: self.next_sequence,
            event,
        };
        self.next_sequence = self.next_sequence.saturating_add(1);
        if self.rows.len() == COW_DIAGNOSTIC_HISTORY_LIMIT {
            self.rows.pop_front();
        }
        self.rows.push_back(record);
        for key in event.exact_physical_keys() {
            if !self.exact_rows.contains_key(&key) {
                if self.exact_key_order.len() == COW_DIAGNOSTIC_EXACT_KEY_LIMIT
                    && let Some(oldest) = self.exact_key_order.pop_front()
                {
                    self.exact_rows.remove(&oldest);
                }
                self.exact_key_order.push_back(key);
            }
            let rows = self.exact_rows.entry(key).or_default();
            if rows.len() == COW_DIAGNOSTIC_EXACT_HISTORY_LIMIT {
                rows.pop_front();
            }
            rows.push_back(record);
        }
    }

    pub fn relevant(
        &self,
        custody: usize,
        physical_ipa: u64,
        mm_access: Option<usize>,
        limit: usize,
    ) -> Vec<CowDiagnosticEvent> {
        let mut relevant = std::collections::BTreeMap::new();
        for record in self.rows.iter().chain(
            self.exact_rows
                .get(&(custody, physical_ipa))
                .into_iter()
                .flatten()
                .chain(
                    self.exact_rows
                        .get(&(0, physical_ipa))
                        .into_iter()
                        .flatten(),
                ),
        ) {
            if record.event.is_relevant(custody, physical_ipa, mm_access) {
                relevant.insert(record.sequence, record.event);
            }
        }
        relevant
            .into_values()
            .rev()
            .take(limit)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }
}

#[cfg(test)]
mod tests;
