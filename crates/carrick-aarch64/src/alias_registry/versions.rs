//! Per-scope alias/replay publication version chains and the hot-path
//! visited-row counters.

use super::*;

/// What the registry needs of a publication-version owner: an opaque, ordered,
/// copyable key. The registry never constructs one.
pub trait AliasVersionOwner: Copy + Ord + core::fmt::Debug {}

impl<O: Copy + Ord + core::fmt::Debug> AliasVersionOwner for O {}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::Ord,
    ::core::cmp::PartialEq,
    ::core::cmp::PartialOrd,
)]
pub struct AliasPublicationVersionId<O> {
    /// The publication's owner. The registry never inspects or mints it: the
    /// carrier instantiates the registry with its own directory key, whose
    /// constructor stays private to that carrier, so no other crate can name
    /// a publication version's owner.
    pub owner: O,
    pub ordinal: u32,
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct OwnedAliasVersion<O> {
    pub id: AliasPublicationVersionId<O>,
    pub value: AliasBacking<O>,
    pub epoch: u64,
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct AliasVersionChain<O> {
    // The `(start, ipa, scope)` tuple is the map key; it is deliberately not
    // duplicated into the value, so the key and the row can never disagree.
    pub base: Option<AliasBacking<O>>,
    pub versions: Vec<OwnedAliasVersion<O>>,
}

pub type AliasVersionKey = (u64, u64, AliasOwnershipScope);

pub fn alias_version_key<O>(alias: &AliasBacking<O>) -> AliasVersionKey {
    (alias.start, alias.ipa, alias.ownership_scope)
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct OwnedReplayVersion<O> {
    pub id: AliasPublicationVersionId<O>,
    pub value: ReplayMappingKey,
    pub epoch: u64,
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct ReplayVersionChain<O> {
    // `physical_ipa` is the map key; see `AliasVersionChain`.
    pub base: Vec<ReplayMappingKey>,
    pub versions: Vec<OwnedReplayVersion<O>>,
}

/// Per-scope alias/replay version state, keyed on every axis it is looked up by.
#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct AliasVersionRegistry<O> {
    pub aliases: std::collections::BTreeMap<AliasVersionKey, AliasVersionChain<O>>,
    pub replays: std::collections::BTreeMap<u64, ReplayVersionChain<O>>,
    pub alias_epochs: std::collections::BTreeMap<AliasVersionKey, u64>,
    pub replay_epochs: std::collections::BTreeMap<u64, u64>,
    pub alias_version_owner:
        std::collections::BTreeMap<AliasPublicationVersionId<O>, AliasVersionKey>,
    pub replay_version_owner: std::collections::BTreeMap<AliasPublicationVersionId<O>, u64>,
}

// Written out rather than derived: a derive would demand `O: Default`, and the
// owner key is minted only by its carrier directory.
impl<O> ::core::default::Default for AliasVersionRegistry<O> {
    fn default() -> Self {
        Self {
            aliases: Default::default(),
            replays: Default::default(),
            alias_epochs: Default::default(),
            replay_epochs: Default::default(),
            alias_version_owner: Default::default(),
            replay_version_owner: Default::default(),
        }
    }
}

/// Hot paths whose cost must be a function of the operation, not of the
/// carrier. Each variant owns one per-thread visited-row counter.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum HotPathScan {
    /// Linear passes over the carrier-global alias registry, replay set and
    /// alias version chains.
    AliasState,
    /// Passes over one forking process's source mappings.
    ForkMappings,
    /// Rows one task's [`TaskMappingIndex`] offered to a lookup. The ordered
    /// views are meant to make this a function of the ANSWER -- the covering
    /// row and its neighbours -- not of the table, so a per-fault count that
    /// tracks the row population names a surviving full-table walk.
    ///
    /// Unlike the other two variants this is counted per ROW, not per pass:
    /// the index's queries are lazy ordered walks whose length is not known
    /// until the consumer stops pulling, so one thread-local `Cell` add per
    /// visited row is the price of knowing the walk length at all.
    TaskMappings,
    /// Frame-inventory extents one mm's ledger offered to a containment
    /// lookup. Counted per extent visited, like [`Self::TaskMappings`]: a
    /// per-lookup count that tracks the mm's extent population names a
    /// surviving linear walk of `HvpatchFrameInventory::extents`.
    FrameExtents,
}

thread_local! {
    static ALIAS_STATE_ROWS_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static FORK_MAPPING_ROWS_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static TASK_MAPPING_ROWS_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static FRAME_EXTENTS_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Account one linear pass over the alias / replay / version state.
///
/// This exists so an algorithmic-complexity regression is a TEST FAILURE
/// rather than a timing observation. Replay sets and alias version chains
/// are partitioned per alias scope in `AliasScopeBucket`, while historical
/// carrier-global alias containers held rows belonging to every live guest process.
/// A per-process operation that scans foreign rows is O(all processes) — the
/// `docs/identity-and-scope-domains.md` scope-domain defect. Measured on 2026-08-30,
/// that made guest process exit cost 38.7 ms of globally serialized topology-lock hold
/// with 1,000 children live, decaying monotonically to 5.3 ms as they drained: an O(N^2)
/// exit path that `futexforkrequeue` could not reap inside its 40 s bound.
///
/// A wall-clock assertion for that shape is load-sensitive and would be
/// excluded from CI within a week. A visited-row count is deterministic, so
/// `retiring_one_owner_does_not_scan_foreign_alias_rows` can state the
/// complexity contract directly.
///
/// Cost is one thread-local add per PASS (never per row), so this is always
/// on: a counter nobody runs is a counter that lies. It is PER THREAD on
/// purpose — a process-global counter is polluted by every other guest thread
/// and by every concurrently running test, which made the first version of
/// `retiring_one_owner_does_not_scan_foreign_alias_rows` report 1,539 rows
/// under `cargo test`'s default parallelism and 513 in isolation for the same
/// work. Per-thread also attributes the cost to the executor that paid it.
pub fn note_alias_state_rows_scanned(rows: usize) {
    note_hot_path_rows(HotPathScan::AliasState, rows);
}

/// Account one pass over a hot-path container. See [`HotPathScan`].
pub fn note_hot_path_rows(scan: HotPathScan, rows: usize) {
    let counter = match scan {
        HotPathScan::AliasState => &ALIAS_STATE_ROWS_SCANNED,
        HotPathScan::ForkMappings => &FORK_MAPPING_ROWS_SCANNED,
        HotPathScan::TaskMappings => &TASK_MAPPING_ROWS_SCANNED,
        HotPathScan::FrameExtents => &FRAME_EXTENTS_SCANNED,
    };
    counter.with(|cell| cell.set(cell.get().saturating_add(rows as u64)));
}

/// Account one row a [`TaskMappingIndex`] ordered query offered its consumer.
#[inline]
pub fn note_task_mapping_row_visited() {
    TASK_MAPPING_ROWS_SCANNED.with(|cell| cell.set(cell.get().saturating_add(1)));
}

/// Visited rows for one hot path on the CALLING thread, readable by shipped
/// code. Monotonic; callers difference two reads around the operation.
pub fn hot_path_rows_scanned_live(scan: HotPathScan) -> u64 {
    match scan {
        HotPathScan::AliasState => ALIAS_STATE_ROWS_SCANNED.with(std::cell::Cell::get),
        HotPathScan::ForkMappings => FORK_MAPPING_ROWS_SCANNED.with(std::cell::Cell::get),
        HotPathScan::TaskMappings => TASK_MAPPING_ROWS_SCANNED.with(std::cell::Cell::get),
        HotPathScan::FrameExtents => FRAME_EXTENTS_SCANNED.with(std::cell::Cell::get),
    }
}

/// Visited rows for one hot path on the CALLING thread. Monotonic; callers
/// compare two reads around the operation under test.
#[cfg(any(test, feature = "test-support"))]
pub fn hot_path_rows_scanned(scan: HotPathScan) -> u64 {
    hot_path_rows_scanned_live(scan)
}

/// Total rows visited by linear passes over the carrier-global alias state.
/// Monotonic; callers compare two reads around the operation under test.
///
/// The COUNTER is unconditional so the shipped code path and the measured one
/// are the same instructions; only this reader is test-scoped, because the
/// value has no production consumer yet.
#[cfg(any(test, feature = "test-support"))]
pub fn alias_state_rows_scanned() -> u64 {
    hot_path_rows_scanned(HotPathScan::AliasState)
}

pub fn bump_version_epoch<K: Copy + Ord>(
    epochs: &mut std::collections::BTreeMap<K, u64>,
    key: K,
) -> Option<u64> {
    let epoch = epochs.entry(key).or_insert(0);
    *epoch = epoch.checked_add(1)?;
    Some(*epoch)
}

/// Every replay row whose leading physical IPA is `physical_ipa`.
///
/// `ReplayMappingKey` sorts on that IPA first, so this is a range query, not a
/// filter over the whole carrier-global set. The linear `filter` it replaces
/// ran once per affected key per mutation and was part of the O(N^2) exit
/// path.
pub fn replay_rows_for_ipa(
    replay: &std::collections::BTreeSet<ReplayMappingKey>,
    physical_ipa: u64,
) -> Vec<ReplayMappingKey> {
    use std::ops::Bound;
    let start = Bound::Included((physical_ipa, usize::MIN, usize::MIN, u64::MIN, u64::MIN));
    let end = match physical_ipa.checked_add(1) {
        Some(next) => Bound::Excluded((next, usize::MIN, usize::MIN, u64::MIN, u64::MIN)),
        None => Bound::Unbounded,
    };
    replay.range((start, end)).copied().collect()
}

/// Re-base one alias version chain and report the version ids it orphaned.
///
/// Split out so the chain mutation and the version-index cleanup borrow
/// disjoint `AliasVersionRegistry` fields in sequence rather than at once.
pub fn reset_alias_chain<O>(
    chains: &mut std::collections::BTreeMap<AliasVersionKey, AliasVersionChain<O>>,
    key: AliasVersionKey,
    base: Option<AliasBacking<O>>,
) -> Vec<AliasPublicationVersionId<O>> {
    match chains.get_mut(&key) {
        Some(chain) => {
            chain.base = base;
            chain.versions.drain(..).map(|version| version.id).collect()
        }
        None => Vec::new(),
    }
}

/// Replay-side counterpart of [`reset_alias_chain`].
pub fn reset_replay_chain<O>(
    chains: &mut std::collections::BTreeMap<u64, ReplayVersionChain<O>>,
    physical_ipa: u64,
    base: Vec<ReplayMappingKey>,
) -> Vec<AliasPublicationVersionId<O>> {
    match chains.get_mut(&physical_ipa) {
        Some(chain) => {
            chain.base = base;
            chain.versions.drain(..).map(|version| version.id).collect()
        }
        None => Vec::new(),
    }
}

/// Scoped fast path for the two per-COW-fault alias mutators. The general
/// `mutate_external_alias_state` CLONES the whole replay set and alias
/// registry and diffs them O(n^2) per mutation to discover the touched keys;
/// on fork-storm workloads that made every COW fault O(aliases) and
/// `futexforkrequeue` burned its whole 45s budget in the diff (sampled:
/// register_shared_alias walking the BTreeMap under perform_frame_cow).
/// The hot mutators KNOW their touched keys, so this bumps exactly those
/// epochs with the same lock order and the same chain-reset semantics.
pub fn scoped_alias_epoch_update<O: AliasVersionOwner>(
    versions: &mut AliasVersionRegistry<O>,
    alias_change: Option<(AliasVersionKey, Option<AliasBacking<O>>)>,
    replay_ipas: &[u64],
    replay: &std::collections::BTreeSet<ReplayMappingKey>,
) {
    if let Some((key, after)) = alias_change {
        bump_version_epoch(&mut versions.alias_epochs, key).unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::host_alias",
                "external alias mutation epoch exhausted"
            );
        });
        for id in reset_alias_chain(&mut versions.aliases, key, after) {
            versions.alias_version_owner.remove(&id);
        }
    }
    for physical_ipa in replay_ipas {
        bump_version_epoch(&mut versions.replay_epochs, *physical_ipa).unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::host_alias",
                "external replay mutation epoch exhausted"
            );
        });
        let base = replay_rows_for_ipa(replay, *physical_ipa);
        for id in reset_replay_chain(&mut versions.replays, *physical_ipa, base) {
            versions.replay_version_owner.remove(&id);
        }
    }
}
