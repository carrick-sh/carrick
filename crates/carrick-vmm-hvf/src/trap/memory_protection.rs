//! # Memory Protection, Alias Registry, and COW Diagnostics
//!
//! Tracks guest memory protection ranges, the carrier-global alias registry,
//! alias publication/retirement across address spaces, and copy-on-write (COW)
//! diagnostics.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use super::*;
pub(crate) use carrick_aarch64::alias_registry::*;

// The neutral registry is generic over its publication-version owner. This
// carrier instantiates it with its own directory key, which stays private to
// this crate (only `HvpatchCarrierTaskStateDirectory::publish` mints one), so
// the moved registry cannot widen who may name a version's owner (#3352).
// These local aliases shadow the glob re-export above.
pub(crate) type AliasPublicationVersionId =
    carrick_aarch64::alias_registry::AliasPublicationVersionId<HvpatchCarrierTaskStateKey>;
pub(crate) type OwnedAliasVersion =
    carrick_aarch64::alias_registry::OwnedAliasVersion<HvpatchCarrierTaskStateKey>;
pub(crate) type AliasVersionChain =
    carrick_aarch64::alias_registry::AliasVersionChain<HvpatchCarrierTaskStateKey>;
pub(crate) type OwnedReplayVersion =
    carrick_aarch64::alias_registry::OwnedReplayVersion<HvpatchCarrierTaskStateKey>;
pub(crate) type ReplayVersionChain =
    carrick_aarch64::alias_registry::ReplayVersionChain<HvpatchCarrierTaskStateKey>;
pub(crate) type AliasRegistry =
    carrick_aarch64::alias_registry::AliasRegistry<HvpatchCarrierTaskStateKey>;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn split_local_mapping_rows_for_unmap(
    mappings: &mut Vec<HvfMappedRegion>,
    va: u64,
    len: usize,
) {
    let Some(end) = va.checked_add(len as u64) else {
        return;
    };
    let mut tails = Vec::new();
    for row in mappings.iter_mut() {
        if !row.is_dynamic_alias {
            continue;
        }
        let row_size = semantic_extent_size(row.start, row.end);
        let Some(row_end) = row.start.checked_add(row_size as u64) else {
            continue;
        };
        if row_end <= va || row.start >= end {
            continue;
        }
        let head_survives = row.start < va;
        let tail_survives = row_end > end;
        if !head_survives && !tail_survives {
            continue;
        }
        if tail_survives {
            let delta = end.saturating_sub(row.start);
            let (shared_key_base, shared_key_offset) =
                advance_shared_key(row.shared_key_base, row.shared_key_offset, delta);
            tails.push(HvfMappedRegion {
                start: end,
                end: row.end,
                ipa: row.ipa.saturating_add(delta),
                physical_ipa: row.physical_ipa,
                physical_size: row.physical_size,
                host_addr: row.host_addr.wrapping_add(delta as usize),
                size: usize::try_from(row_end.saturating_sub(end)).unwrap_or_default(),
                perms: row.perms,
                memory: None,
                host_mapping: None,
                structural_owner: row.structural_owner.clone(),
                stage2_lease: None,
                is_dynamic_alias: true,
                sharing: row.sharing,
                guest_writable: row.guest_writable,
                shared_key_base,
                shared_key_offset,
                owner_generation: row.owner_generation,
            });
        }
        if head_survives {
            row.end = va;
            row.size = usize::try_from(va.saturating_sub(row.start)).unwrap_or_default();
        } else {
            // Only the tail survives: advance this row onto it and let the
            // pushed fragment be dropped below.
            let delta = end.saturating_sub(row.start);
            row.ipa = row.ipa.saturating_add(delta);
            row.host_addr = row.host_addr.wrapping_add(delta as usize);
            (row.shared_key_base, row.shared_key_offset) =
                advance_shared_key(row.shared_key_base, row.shared_key_offset, delta);
            row.start = end;
            row.size = usize::try_from(row_end.saturating_sub(end)).unwrap_or_default();
            tails.pop();
        }
    }
    mappings.retain(|row| {
        if !row.is_dynamic_alias {
            return true;
        }
        let row_size = semantic_extent_size(row.start, row.end);
        let Some(row_end) = row.start.checked_add(row_size as u64) else {
            return true;
        };
        !(row.start >= va && row_end <= end)
    });
    mappings.append(&mut tails);
}

/// Retire `[va, va+len)` from the process-visible scopes exactly as planned,
/// or report the plan stale WITHOUT mutating anything.
///
/// The plan was made under the MM guard, but the registry is carrier-global
/// and some of its writers do not hold that guard: another MM's COW or unmap
/// retires a physical projection and removes every scope's rows of it. When
/// such a writer removed a row that co-held one of this window's extents,
/// unregistering against the plan would retire a lease the plan did not
/// reserve (or keep one it did), so the commit must see that before it
/// mutates. Unchanged visible-scope revisions prove the plan still holds;
/// otherwise the plan is recomputed against the live rows under this same
/// lock.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn commit_planned_unregister_in(
    registry: &mut AliasRegistry,
    va: u64,
    len: usize,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
    plan: AliasUnmapPlanAuthority<'_>,
) -> AliasUnmapCommit {
    let unchanged = plan
        .visible_revisions
        .is_none_or(|revisions| revisions.unchanged(registry));
    if !unchanged {
        let (live_leases, _) =
            registry.plan_unregister_process_alias(va, len, mm_root_slot, container_root);
        if live_leases != *plan.planned_leases {
            return AliasUnmapCommit::Stale { live_leases };
        }
    }
    AliasUnmapCommit::Retired(unregister_alias_in(
        registry,
        va,
        len,
        mm_root_slot,
        container_root,
    ))
}

/// The carrier-layer alias-registry queries that stay in HVF: host-backing
/// liveness (`alias_backing_is_live`, a `mach_vm_region` query) and the unmap
/// planner over this carrier's frame-inventory leases
/// (`unregister_alias_entries`). Inherent methods before #3352 S3-P2a; the
/// bodies are unchanged.
pub(crate) trait HvfAliasRegistryExt {
    fn has_live_process_alias_overlapping(
        &self,
        va: u64,
        end: u64,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> bool;

    fn plan_unregister_process_alias(
        &self,
        va: u64,
        len: usize,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> (std::collections::BTreeSet<(u64, u64)>, Vec<AliasBacking>);
}

impl HvfAliasRegistryExt for AliasRegistry {
    /// Whether any live alias visible to the process overlaps `[va, end)`.
    /// Bounded to VA size classes instead of walking all carrier or scope rows.
    fn has_live_process_alias_overlapping(
        &self,
        va: u64,
        end: u64,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> bool {
        if va >= end {
            return false;
        }
        self.process_va_indexes(mm_root_slot, container_root)
            .any(|index| {
                index.window_rows(va, end).any(|&(_, alias)| {
                    alias.start < end
                        && alias.start.saturating_add(alias.size as u64) > va
                        && alias_backing_is_live(alias.physical_host_addr)
                })
            })
    }

    /// Plan the retirement of physical leases and disarm spans for an unmap of `[va, va+len)`
    /// from the process-visible scopes without cloning the registry.
    /// Returns the planned retirement leases and the overlapping rows before unmapping.
    fn plan_unregister_process_alias(
        &self,
        va: u64,
        len: usize,
        mm_root_slot: Option<(u64, u64)>,
        container_root: ContainerRootToken,
    ) -> (std::collections::BTreeSet<(u64, u64)>, Vec<AliasBacking>) {
        let overlapping = self.overlapping_process_aliases(va, len, mm_root_slot, container_root);
        let registry_before: Vec<AliasBacking> =
            overlapping.iter().map(|(_, alias)| *alias).collect();
        if overlapping.is_empty() {
            return (std::collections::BTreeSet::new(), registry_before);
        }
        let mut planned = self.staged_unmap_registry(&overlapping, mm_root_slot, container_root);
        let planned_leases =
            unregister_alias_entries(&mut planned, va, len, mm_root_slot, container_root);
        (planned_leases, registry_before)
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) const COW_DIAGNOSTIC_EXACT_KEY_LIMIT: usize = 1_024;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) const COW_DIAGNOSTIC_EXACT_HISTORY_LIMIT: usize = 16;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum CowDiagnosticRetirementOutcome {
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

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum CowDiagnosticLifecycleKind {
    InventoryPublished,
    InventoryRemoved,
    AliasPublished,
    AliasRemoved,
    AliasPreservedReused,
    ForkSelected,
    ForkDeduplicated,
    ForkOmitted,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum CowDiagnosticLifecycleSite {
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

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum CowDiagnosticAliasRevisionSite {
    ForkSnapshotBegin,
    ForkSnapshotEnd,
    CowPublication,
    ForeignCowPublication,
    ExecPredecessorMutation,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) enum CowDiagnosticEvent {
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

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl CowDiagnosticEvent {
    pub(crate) fn is_relevant(
        &self,
        custody: usize,
        physical_ipa: u64,
        mm_access: Option<usize>,
    ) -> bool {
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

    pub(crate) fn exact_physical_keys(&self) -> Vec<(usize, u64)> {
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

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub(crate) struct CowDiagnosticRecord {
    pub(crate) sequence: u64,
    pub(crate) event: CowDiagnosticEvent,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(::core::default::Default)]
pub(crate) struct CowDiagnosticHistory {
    pub(crate) rows: std::collections::VecDeque<CowDiagnosticRecord>,
    pub(crate) exact_rows:
        std::collections::BTreeMap<(usize, u64), std::collections::VecDeque<CowDiagnosticRecord>>,
    pub(crate) exact_key_order: std::collections::VecDeque<(usize, u64)>,
    pub(crate) next_sequence: u64,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl CowDiagnosticHistory {
    pub(crate) fn push(&mut self, event: CowDiagnosticEvent) {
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

    pub(crate) fn relevant(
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

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn report_stage2_map_refusal(
    custody: &CarrierVmCustody,
    host_addr: usize,
    ipa: u64,
    size: usize,
    perms: u64,
    code: u32,
) {
    if !cow_refusal_diagnostics_enabled() {
        return;
    }
    let end = ipa.saturating_add(size as u64);
    let matching = custody
        .stage2_record_identities()
        .into_iter()
        .filter_map(|identity| custody.stage2_record_snapshot(identity.record_id))
        .filter(|record| {
            let record_end = record.ipa.saturating_add(record.len as u64);
            record.ipa < end && ipa < record_end
        })
        .take(8)
        .collect::<Vec<_>>();
    eprintln!(
        "carrick: HVPatch stage-2 map refusal custody={:p} ipa=0x{ipa:x} len=0x{size:x} host=0x{host_addr:x} perms=0x{perms:x} code=0x{code:x} overlapping_records={matching:?}",
        custody,
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn record_cow_diagnostic_event(event: CowDiagnosticEvent) {
    if cow_refusal_diagnostics_enabled() {
        cow_diagnostic_history().lock().push(event);
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn record_alias_revision(
    site: CowDiagnosticAliasRevisionSite,
    custody: &CarrierVmCustody,
    identity: Option<carrick_hal::FrameCowIdentity>,
    physical_ipa: u64,
    revision: u64,
) {
    record_cow_diagnostic_event(CowDiagnosticEvent::AliasRevision {
        site,
        custody: custody as *const CarrierVmCustody as usize,
        linux_pid: identity.map_or(0, |identity| identity.linux_pid),
        mm: identity.map_or(0, |identity| identity.mm),
        physical_ipa,
        revision,
    });
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) struct CowInventoryLifecycleScope<'a> {
    pub custody: &'a CarrierVmCustody,
    pub identity: Option<carrick_hal::FrameCowIdentity>,
    pub mm_root_slot: Option<(u64, u64)>,
    pub semantic_va: u64,
    pub semantic_length: u64,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn record_cow_inventory_lifecycle(
    kind: CowDiagnosticLifecycleKind,
    site: CowDiagnosticLifecycleSite,
    scope: &CowInventoryLifecycleScope<'_>,
    logical_key: (u64, u64),
    extent: InventoryExtent,
) {
    record_cow_diagnostic_event(CowDiagnosticEvent::Lifecycle {
        kind,
        site,
        custody: scope.custody as *const CarrierVmCustody as usize,
        linux_pid: scope.identity.map_or(0, |identity| identity.linux_pid),
        mm: scope.identity.map_or(0, |identity| identity.mm),
        mm_root_slot_base: scope.mm_root_slot.map_or(0, |slot| slot.0),
        semantic_va: scope.semantic_va,
        semantic_length: scope.semantic_length,
        logical_gpa: logical_key.0,
        logical_length: logical_key.1,
        physical_ipa: extent.stage2_base,
        physical_length: extent.stage2_length,
        owner_host_addr: extent.stage2_owner.host_addr,
        owner_generation: extent.stage2_owner.generation,
        frame: extent.frame.raw(),
        mapping: extent.mapping.raw(),
    });
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn record_cow_alias_lifecycle(
    kind: CowDiagnosticLifecycleKind,
    site: CowDiagnosticLifecycleSite,
    custody: Option<&CarrierVmCustody>,
    identity: Option<carrick_hal::FrameCowIdentity>,
    mm_root_slot: Option<(u64, u64)>,
    alias: AliasBacking,
) {
    record_cow_diagnostic_event(CowDiagnosticEvent::Lifecycle {
        kind,
        site,
        custody: custody.map_or(0, |custody| custody as *const CarrierVmCustody as usize),
        linux_pid: identity.map_or(0, |identity| identity.linux_pid),
        mm: identity.map_or(0, |identity| identity.mm),
        mm_root_slot_base: mm_root_slot.map_or(0, |slot| slot.0),
        semantic_va: alias.start,
        semantic_length: alias.size as u64,
        logical_gpa: alias.ipa,
        logical_length: alias.size as u64,
        physical_ipa: alias.physical_ipa,
        physical_length: alias.physical_size as u64,
        owner_host_addr: alias.physical_host_addr,
        owner_generation: alias.owner_generation,
        frame: 0,
        mapping: 0,
    });
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn record_alias_unmap_lifecycle(
    site: CowDiagnosticLifecycleSite,
    custody: &CarrierVmCustody,
    identity: Option<carrick_hal::FrameCowIdentity>,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
    before: &[AliasBacking],
) {
    if !cow_refusal_diagnostics_enabled() {
        return;
    }
    let mut after = alias_registry()
        .lock()
        .process_visible_ordered(mm_root_slot, container_root);
    for alias in before {
        if let Some(index) = after.iter().position(|candidate| candidate == alias) {
            after.remove(index);
        } else {
            record_cow_alias_lifecycle(
                CowDiagnosticLifecycleKind::AliasRemoved,
                site,
                Some(custody),
                identity,
                mm_root_slot,
                *alias,
            );
        }
    }
    for alias in after {
        record_cow_alias_lifecycle(
            CowDiagnosticLifecycleKind::AliasPublished,
            site,
            Some(custody),
            identity,
            mm_root_slot,
            alias,
        );
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub(crate) enum GlobalFrameRetirementOutcome {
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

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl GlobalFrameRetirementOutcome {
    pub(crate) fn is_retired(&self) -> bool {
        matches!(
            self,
            Self::RetiredUnmapped { .. } | Self::TerminalizedByVmDestroy { .. }
        )
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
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

/// `alias_registry` is a process-global `static` COW-inherited across `fork(2)`,
/// so a forked child inherits entries whose `host_addr` names the PARENT's
/// mapping — a host VA that is NOT backed in the child (a different process's
/// address space). Resolving a guest syscall (e.g. a `read_futex_word`) through
/// such an entry and dereferencing `host_addr` is a carrick HOST SIGSEGV
/// (EXC_BAD_ACCESS) inside the child — the cpython multiprocessing FORKSERVER
/// SyncManager crash. `mincore` returns `-1/ENOMEM` iff the range has an
/// unmapped page, so it cheaply rejects a dead inherited backing. Only ever
/// called on the alias FALLBACK (after the per-thread `self.mappings` fast path
/// misses), never per guest instruction. Conservative: on any other mincore
/// outcome treat the backing as live (the caller's read still bounds-checks).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn alias_backing_is_live(host_addr: usize) -> bool {
    if host_addr == 0 {
        return false;
    }
    // macOS `mincore` is NO USE here: it returns 0/success even for an unmapped
    // page or an outright gap address. Use `mach_vm_region`, which returns the
    // region AT OR AFTER the queried address — `host_addr` is mapped iff that
    // region actually contains it. (This is the same query the crash report's
    // "0x… is not in any region" annotation came from.)
    pub(crate) const VM_REGION_BASIC_INFO_64: i32 = 9;
    pub(crate) const VM_REGION_BASIC_INFO_COUNT_64: u32 = 9;
    unsafe extern "C" {
        fn mach_vm_region(
            target_task: libc::vm_map_t,
            address: *mut libc::mach_vm_address_t,
            size: *mut libc::mach_vm_size_t,
            flavor: i32,
            info: *mut i32,
            info_count: *mut u32,
            object_name: *mut libc::mach_port_t,
        ) -> libc::kern_return_t;
    }
    let mut addr = host_addr as libc::mach_vm_address_t;
    let mut size: libc::mach_vm_size_t = 0;
    let mut info = [0i32; 16];
    let mut count = VM_REGION_BASIC_INFO_COUNT_64;
    let mut obj: libc::mach_port_t = 0;
    // SAFETY: queries this task's VM map; reads no guest data. mach_task_self_ is
    // the stable task port.
    #[allow(deprecated)]
    let kr = unsafe {
        mach_vm_region(
            libc::mach_task_self_,
            &mut addr,
            &mut size,
            VM_REGION_BASIC_INFO_64,
            info.as_mut_ptr(),
            &mut count,
            &mut obj,
        )
    };
    kr == 0
        && (addr as usize) <= host_addr
        && host_addr < (addr as usize).saturating_add(size as usize)
}

/// Find the registered alias whose `hv_vm_map`'d IPA window contains `ipa`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn lookup_shared_alias(ipa: u64) -> Option<AliasBacking> {
    alias_registry().lock().oldest_containing_ipa(ipa, |e| {
        ipa >= e.ipa
            && ipa < e.ipa.saturating_add(e.size as u64)
            && alias_backing_is_live(e.host_addr)
    })
}

/// Find the registered alias whose guest-VA window FULLY contains `[va, va+len)`.
/// The cross-thread fallback's IPA key (`translate_va`) reads this thread's
/// software stage-1 model, which can lack a freshly-`MAP_FIXED`-committed high-VA
/// arena page that a sibling vCPU installed — even though `add_alias` already
/// registered the backing here, keyed by guest VA. The VA key resolves it.
///
/// Two safety rules make this never resolve to the WRONG backing (the failure the
/// `mapping_index_for_range` doc warns about):
/// - **Whole range in ONE entry**: a buffer straddling two aliases returns `None`
///   (→ EFAULT), never a partial backing.
/// - **Newest-first** (`.rev()`): a Go arena page is covered by BOTH the PROT_NONE
///   reservation entry AND the later `MAP_FIXED` commit; the commit is registered
///   last, and `add_alias`/`map_aliased` register the IPA they install into stage-1
///   in the same order — so the newest entry is exactly the backing the guest's own
///   page tables use.
///
/// The caller gates on `!range_no_access` so a still-PROT_NONE reservation page
/// (uncommitted) EFAULTs even though the reservation entry would contain its VA.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn alias_matches_process_scope(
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
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn alias_is_owned_by_process(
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

/// Alias-registry entries owned by sibling vCPUs but absent from the forking
/// vCPU's local mapping ledger. The caller additionally checks the live stage-1
/// translation and backing lifetime before copying them.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn missing_process_aliases<S: core::hash::BuildHasher>(
    local_aliases: &std::collections::HashSet<ProcessAliasKey, S>,
    aliases: &[AliasBacking],
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> Vec<AliasBacking> {
    aliases
        .iter()
        .copied()
        .filter(|alias| {
            !local_aliases.contains(&process_alias_key(*alias))
                && alias_matches_process_scope(alias.ownership_scope, mm_root_slot, container_root)
        })
        .collect()
}

/// Whether a per-vCPU mapping row belongs in a new process's address-space
/// inventory. Boot mappings are structural. Dynamic aliases are lifetime
/// owners as well as lookup rows, so a retired row may remain in `mappings`
/// after munmap; only an exact live-registry publication makes it semantic.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
/// Exact-identity key of one process-scoped alias publication: the five
/// fields `mapping_is_current_for_process_fork` matches. Fork-path callers
/// walk EVERY mapping and previously linear-scanned the alias registry per
/// mapping — O(mappings x aliases) per fork, the dominant term of the
/// fork-cost-grows-with-live-count pathology (35 ms/fork at 1000 live
/// processes; futex_cmp_requeue01's 1000-waiter phase starves on it). The
/// index makes one pass over the registry and answers each mapping in O(1).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) type ProcessAliasKey = (u64, u64, usize, usize, u64);

/// Extremely fast non-cryptographic hasher for fork-path alias indices,
/// replacing SipHash which otherwise consumes 40%+ of CPU in fork-heavy workloads.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(::core::default::Default, ::core::clone::Clone, ::core::marker::Copy)]
pub(crate) struct FastKeyHasher(u64);

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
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

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) type FastKeyBuildHasher = core::hash::BuildHasherDefault<FastKeyHasher>;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) type ProcessAliasMap<V> =
    std::collections::HashMap<ProcessAliasKey, V, FastKeyBuildHasher>;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) type ProcessAliasSet = std::collections::HashSet<ProcessAliasKey, FastKeyBuildHasher>;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn process_alias_key(alias: AliasBacking) -> ProcessAliasKey {
    (
        alias.start,
        alias.ipa,
        alias.host_addr,
        alias.size,
        alias.owner_generation,
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn mapped_region_process_alias_key(mapping: &HvfMappedRegion) -> ProcessAliasKey {
    (
        mapping.start,
        mapping.ipa,
        mapping.host_addr as usize,
        semantic_extent_size(mapping.start, mapping.end),
        mapping.owner_generation,
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn thread_mapping_process_alias_key(mapping: &ThreadMappingDesc) -> ProcessAliasKey {
    (
        mapping.start,
        mapping.ipa,
        mapping.host_addr as usize,
        mapping.size,
        mapping.owner_generation,
    )
}

/// One-pass index of the process-scoped alias publications, keyed by
/// [`ProcessAliasKey`]. First occurrence wins, mirroring the linear scans'
/// `.find` semantics this replaces.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn process_alias_index(
    aliases: &[AliasBacking],
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> ProcessAliasMap<AliasBacking> {
    let mut index =
        ProcessAliasMap::with_capacity_and_hasher(aliases.len(), FastKeyBuildHasher::default());
    for alias in aliases {
        if alias_matches_process_scope(alias.ownership_scope, mm_root_slot, container_root) {
            index
                .entry((
                    alias.start,
                    alias.ipa,
                    alias.host_addr,
                    alias.size,
                    alias.owner_generation,
                ))
                .or_insert(*alias);
        }
    }
    index
}

/// Index-backed [`mapping_is_current_for_process_fork`].
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn mapping_is_current_for_process_fork_indexed(
    mapping: &HvfMappedRegion,
    index: &ProcessAliasMap<AliasBacking>,
) -> bool {
    !mapping.is_dynamic_alias
        || index.contains_key(&(
            mapping.start,
            mapping.ipa,
            mapping.host_addr as usize,
            semantic_extent_size(mapping.start, mapping.end),
            mapping.owner_generation,
        ))
}

#[cfg_attr(not(test), allow(dead_code))]
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn current_process_alias_keys<'a>(
    mappings: impl IntoIterator<Item = &'a HvfMappedRegion>,
    aliases: &[AliasBacking],
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> ProcessAliasSet {
    let index = process_alias_index(aliases, mm_root_slot, container_root);
    mappings
        .into_iter()
        .filter(|mapping| mapping_is_current_for_process_fork_indexed(mapping, &index))
        .map(mapped_region_process_alias_key)
        .collect()
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn lookup_shared_alias_by_va(
    va: u64,
    len: usize,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> Option<AliasBacking> {
    let end = va.saturating_add(len as u64);
    alias_registry().lock().newest_process_alias_containing_va(
        va,
        mm_root_slot,
        container_root,
        |e| {
            end <= e.start.saturating_add(e.size as u64)
                // Reject an entry whose backing is not mapped in THIS process
                // (a parent's host_addr COW-inherited into a forked child) —
                // dereferencing it would HOST-SIGSEGV the child. See
                // `alias_backing_is_live`.
                && alias_backing_is_live(e.host_addr.saturating_add((va - e.start) as usize))
        },
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn lookup_live_alias_by_va_any_scope(va: u64, len: usize) -> Option<AliasBacking> {
    let end = va.saturating_add(len as u64);
    alias_registry().lock().newest_containing_va(va, |entry| {
        va >= entry.start
            && end <= entry.start.saturating_add(entry.size as u64)
            && alias_backing_is_live(entry.host_addr.saturating_add((va - entry.start) as usize))
    })
}

/// Drop the index entry for any alias whose guest-VA window overlaps
/// `[va, va+len)` — called on a guest `munmap` of a high-VA alias (the only point
/// the backing is actually freed), BEFORE the stage-1 invalidate, so a stale
/// `host_addr` is never resolved after the OwnedHostMapping unmaps it. A thread
/// exit LEAKS the backing (`impl Drop for HvfVmState` `mem::forget`s
/// `self.mappings`), so no unregister is needed there — and critically MUST not
/// `munmap` it, since the buffer is shared with sibling threads + this registry.
/// Keyed on the VA `start` because `munmap` supplies a VA.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn unregister_alias_entries(
    registry: &mut AliasRegistry,
    va: u64,
    len: usize,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> std::collections::BTreeSet<(u64, u64)> {
    if len == 0 {
        return std::collections::BTreeSet::new();
    }
    let Some(end) = va.checked_add(len as u64) else {
        return std::collections::BTreeSet::new();
    };
    if end <= va {
        return std::collections::BTreeSet::new();
    }
    let mut overlapping = Vec::new();
    for &(seq, alias) in registry
        .process_va_indexes(mm_root_slot, container_root)
        .flat_map(|index| index.window_rows(va, end))
    {
        if alias.start.saturating_add(alias.size as u64) > va {
            overlapping.push((seq, alias));
        }
    }
    if overlapping.is_empty() {
        return std::collections::BTreeSet::new();
    }

    // A lease is an incarnation, not an address: a row naming an older
    // incarnation of the same extent (a COW shadow that outlived the lease a
    // child borrowed) neither retires nor co-holds the live one.
    let mut candidates = std::collections::BTreeSet::new();
    let mut touched_scopes = std::collections::BTreeSet::new();
    for (_, entry) in &overlapping {
        candidates.insert(AuthenticatedLease::of_alias(&HVF_INVENTORY_SEAL, entry));
        touched_scopes.insert(entry.ownership_scope);
    }

    for scope in touched_scopes {
        let mut mutations = Vec::new();
        let mut removed_count = 0usize;
        let mut inserted_count = 0usize;
        let mut touched_keys: std::collections::BTreeSet<(u64, u64)> =
            std::collections::BTreeSet::new();
        {
            let Some(bucket) = registry.by_scope.get_mut(&scope) else {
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
            let mut claimed: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
            for &(seq, alias) in &overlapping {
                if alias.ownership_scope != scope {
                    continue;
                }
                if let Some(pos) =
                    AliasRegistry::bucket_position_in(rows, seq, &alias, Some(&claimed))
                {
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
                    let (shared_key_base, shared_key_offset) =
                        advance_shared_key(entry.shared_key_base, entry.shared_key_offset, delta);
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
            registry.index_remove(seq, entry);
            for (frag_seq, frag_entry) in fragments {
                touched_keys.insert((frag_entry.start, frag_entry.ipa));
                registry.index_insert(frag_seq, frag_entry);
            }
        }
        registry.rows = registry
            .rows
            .saturating_sub(removed_count)
            .saturating_add(inserted_count);
        registry.bump_revision();
        registry.bump_scope_revision(scope);
        registry.promote_exact_first_keys(scope, &touched_keys);
        registry.drop_empty_scope(scope);
    }

    let scopes = AliasRegistry::process_visible_scopes(mm_root_slot, container_root);
    candidates.retain(|candidate| {
        let (physical_ipa, _) = candidate.lease();
        let mut other_incarnation = false;
        let retained = scopes.iter().any(|&scope| {
            registry
                .by_scope_physical_start
                .get(&(scope, physical_ipa))
                .is_some_and(|rows| {
                    note_alias_state_rows_scanned(rows.len());
                    rows.iter().any(|(_, alias)| {
                        let lease = AuthenticatedLease::of_alias(&HVF_INVENTORY_SEAL, alias);
                        other_incarnation |=
                            lease.lease() == candidate.lease() && lease != *candidate;
                        lease == *candidate
                    })
                })
        });
        if !retained && other_incarnation {
            note_alias_stale_incarnation_co_holder();
        }
        !retained
    });
    candidates.iter().map(AuthenticatedLease::lease).collect()
}

/// Process-wide alias-retirement census: transaction restarts after an
/// out-of-guard writer made a plan stale, and leases that retired although a
/// row of an OLDER incarnation of their extent survived (each one a lease the
/// extent-only match used to leak).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
static ALIAS_RETIREMENT_RESTARTS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
static ALIAS_STALE_INCARNATION_CO_HOLDERS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn note_alias_retirement_restart() {
    ALIAS_RETIREMENT_RESTARTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn note_alias_stale_incarnation_co_holder() {
    ALIAS_STALE_INCARNATION_CO_HOLDERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Snapshot of the alias-retirement census.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct AliasRetirementCensus {
    pub restarts: u64,
    pub stale_incarnation_co_holders: u64,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn alias_retirement_census() -> AliasRetirementCensus {
    AliasRetirementCensus {
        restarts: ALIAS_RETIREMENT_RESTARTS.load(std::sync::atomic::Ordering::Relaxed),
        stale_incarnation_co_holders: ALIAS_STALE_INCARNATION_CO_HOLDERS
            .load(std::sync::atomic::Ordering::Relaxed),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn retained_private_reuse_alias_fragment_in(
    custody: &CarrierVmCustody,
    registry: &AliasRegistry,
    va: u64,
    ipa: u64,
    len: usize,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> Option<AliasBacking> {
    if len == 0 {
        return None;
    }
    let end = va.checked_add(len as u64)?;
    let ipa_end = ipa.checked_add(len as u64)?;
    // An existing semantic fragment is already an exact lifetime owner. Do not
    // replace a wider entry with this one-page reuse observation.
    // The VA-window candidate query locates any overlapping candidate without
    // scanning unrelated processes or rows.
    let has_existing = registry.any_process_va_window_row(
        va,
        va.saturating_add(1),
        mm_root_slot,
        container_root,
        |entry| {
            va >= entry.start
                && end <= entry.start.saturating_add(entry.size as u64)
                && entry.ipa.checked_add(va.saturating_sub(entry.start)) == Some(ipa)
        },
    );
    if has_existing {
        return None;
    }

    // The newest of the process's own private rows whose physical extent
    // contains the page -- the row a newest-first walk of its scope bucket
    // would meet first -- found through the scope's physical index rather
    // than by walking every newer row the process holds.
    let owned_scope = AliasRegistry::owned_scope(mm_root_slot, container_root);
    let source = registry
        .private_rows_containing_physical_newest_first(owned_scope, ipa, ipa_end)
        .into_iter()
        .find(|entry| {
            match global_frame_host_owner_identity_in(
                custody,
                entry.physical_ipa,
                entry.physical_size as u64,
            ) {
                Some((host_addr, generation)) => {
                    entry.owner_generation != 0
                        && host_addr == entry.physical_host_addr
                        && generation == entry.owner_generation
                }
                None => entry.owner_generation == 0,
            }
        })?;
    let physical_offset = usize::try_from(ipa.checked_sub(source.physical_ipa)?).ok()?;
    Some(AliasBacking {
        start: va,
        ipa,
        host_addr: source.physical_host_addr.checked_add(physical_offset)?,
        size: len,
        physical_ipa: source.physical_ipa,
        physical_host_addr: source.physical_host_addr,
        physical_size: source.physical_size,
        perms: source.perms,
        guest_writable: true,
        sharing: GuestMappingSharing::Private,
        ownership_scope: alias_ownership_scope(
            GuestMappingSharing::Private,
            mm_root_slot,
            container_root,
        ),
        inventory_backing: source.inventory_backing,
        shared_key_base: None,
        shared_key_offset: 0,
        owner_generation: source.owner_generation,
    })
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn retained_private_reuse_alias_fragment(
    registry: &AliasRegistry,
    va: u64,
    ipa: u64,
    len: usize,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> Option<AliasBacking> {
    retained_private_reuse_alias_fragment_in(
        legacy_test_carrier_vm_custody(),
        registry,
        va,
        ipa,
        len,
        mm_root_slot,
        container_root,
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn retired_alias_disarm_spans(
    registry: &[AliasBacking],
    va: u64,
    len: usize,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
    retired_leases: &std::collections::BTreeSet<(u64, u64)>,
) -> Vec<CowArmedSpan> {
    #[cfg(test)]
    note_alias_state_rows_scanned(registry.len());
    let end = va.saturating_add(len as u64);
    registry
        .iter()
        .filter(|entry| {
            alias_matches_process_scope(entry.ownership_scope, mm_root_slot, container_root)
                && retired_leases.contains(&(entry.physical_ipa, entry.physical_size as u64))
        })
        .filter_map(|entry| {
            let start = entry.start.max(va);
            let entry_end = entry.start.saturating_add(entry.size as u64);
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

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[track_caller]
pub(crate) fn unregister_alias(
    va: u64,
    len: usize,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> std::collections::BTreeSet<(u64, u64)> {
    let mut registry = alias_registry_write(AliasRegistryWriter::LegacyProcessAliasUnmap);
    unregister_alias_in(&mut registry, va, len, mm_root_slot, container_root)
}

/// Invalidate only keys whose effective first alias changed. Replay versions
/// for their physical owners must also be invalidated even though unmap does
/// not change replay rows; otherwise retiring an old receipt can resurrect an
/// alias removed or split here.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn unregister_alias_in(
    registry: &mut AliasRegistry,
    va: u64,
    len: usize,
    mm_root_slot: Option<(u64, u64)>,
    container_root: ContainerRootToken,
) -> std::collections::BTreeSet<(u64, u64)> {
    let Some(end) = va.checked_add(len as u64).filter(|&end| end > va) else {
        return std::collections::BTreeSet::new();
    };
    let mut keys = std::collections::BTreeSet::new();
    let mut replay_before =
        std::collections::BTreeMap::<(AliasOwnershipScope, u64), Vec<ReplayMappingKey>>::new();
    for (_, entry) in registry
        .process_va_indexes(mm_root_slot, container_root)
        .flat_map(|index| index.window_rows(va, end))
    {
        let entry_end = entry.start.saturating_add(entry.size as u64);
        if entry_end <= va {
            continue;
        }
        if let Some(bucket) = registry.by_scope.get(&entry.ownership_scope) {
            replay_before
                .entry((entry.ownership_scope, entry.physical_ipa))
                .or_insert_with(|| replay_rows_for_ipa(&bucket.replay, entry.physical_ipa));
        }
        keys.insert(alias_version_key(entry));
        if entry_end > end {
            keys.insert((
                end,
                entry.ipa.saturating_add(end.saturating_sub(entry.start)),
                entry.ownership_scope,
            ));
        }
    }
    // Snapshot suffix keys too: an existing row can collide with a fragment,
    // and duplicate keys retain historical first-row semantics.
    let before = keys
        .into_iter()
        .map(|key| (key, registry.find_by_key(key.0, key.1, key.2)))
        .collect::<Vec<_>>();
    let retired = unregister_alias_entries(registry, va, len, mm_root_slot, container_root);
    let mut physical_ipas_by_scope =
        std::collections::BTreeMap::<AliasOwnershipScope, std::collections::BTreeSet<u64>>::new();
    for ((scope, physical_ipa), before_rows) in replay_before {
        let after_rows = registry
            .by_scope
            .get(&scope)
            .map(|b| replay_rows_for_ipa(&b.replay, physical_ipa))
            .unwrap_or_default();
        if before_rows != after_rows {
            physical_ipas_by_scope
                .entry(scope)
                .or_default()
                .insert(physical_ipa);
        }
    }
    for (key, old) in before {
        let after = registry.find_by_key(key.0, key.1, key.2);
        if old == after {
            continue;
        }
        let scope = key.2;
        physical_ipas_by_scope
            .entry(scope)
            .or_default()
            .extend(old.into_iter().chain(after).map(|alias| alias.physical_ipa));
        let bucket = registry.by_scope.entry(scope).or_default();
        bump_version_epoch(&mut bucket.versions.alias_epochs, key).unwrap_or_else(|| {
            carrick_fatal!(
                "hvpatch::host_alias",
                "alias epoch counter exhausted while unregistering alias: key=(0x{:x}, 0x{:x}, {:?})",
                key.0,
                key.1,
                key.2
            );
        });
        for id in reset_alias_chain(&mut bucket.versions.aliases, key, after) {
            bucket.versions.alias_version_owner.remove(&id);
        }
    }
    for (scope, physical_ipas) in physical_ipas_by_scope {
        let bucket = registry.by_scope.entry(scope).or_default();
        for physical_ipa in physical_ipas {
            bump_version_epoch(&mut bucket.versions.replay_epochs, physical_ipa).unwrap_or_else(|| {
                carrick_fatal!(
                    "hvpatch::host_alias",
                    "replay epoch counter exhausted while unregistering alias: physical_ipa=0x{physical_ipa:x}"
                );
            });
            let base = replay_rows_for_ipa(&bucket.replay, physical_ipa);
            for id in reset_replay_chain(&mut bucket.versions.replays, physical_ipa, base) {
                bucket.versions.replay_version_owner.remove(&id);
            }
        }
    }
    retired
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[track_caller]
pub(crate) fn clear_alias_registry() {
    alias_registry_write(AliasRegistryWriter::ExecveClear).clear();
}

/// Bounds lazy alias remaps per backing IPA, not per guest-run interval.
///
/// Go's pprof mapping test can touch many distinct MAP_SHARED file aliases
/// before issuing another syscall; a small global cap turns the ninth valid
/// alias into SIGSEGV. Repeated faults on the same backing still terminate.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[derive(::core::default::Default)]
pub(crate) struct AliasRemapLimiter {
    pub(crate) attempts_by_ipa: std::collections::HashMap<u64, u32>,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl AliasRemapLimiter {
    pub(crate) const MAX_ATTEMPTS_PER_IPA: u32 = 8;

    pub(crate) fn allow(&mut self, ipa: u64) -> bool {
        let attempts = self.attempts_by_ipa.entry(ipa).or_default();
        if *attempts >= Self::MAX_ATTEMPTS_PER_IPA {
            return false;
        }
        *attempts += 1;
        true
    }
}
