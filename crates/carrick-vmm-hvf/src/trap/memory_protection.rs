//! # Memory Protection, Alias Registry, and COW Diagnostics
//!
//! Tracks guest memory protection ranges, the carrier-global alias registry,
//! alias publication/retirement across address spaces, and copy-on-write (COW)
//! diagnostics.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use super::*;
pub(crate) use carrick_aarch64::alias_registry::*;
pub(crate) use carrick_aarch64::memory_protection::*;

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
// Rows are branded with the same key (#3488): this carrier's registry
// accepts its own rows only, and no other crate can name the brand.
pub(crate) type AliasBacking =
    carrick_aarch64::alias_registry::AliasBacking<HvpatchCarrierTaskStateKey>;
// The moved remap limiter and COW diagnostic history are branded with the
// same key (#3368 S3-P2a cluster 4): only this carrier, holding
// `HVF_ALIAS_ROW_SEAL`, builds one.
pub(crate) type AliasRemapLimiter =
    carrick_aarch64::memory_protection::AliasRemapLimiter<HvpatchCarrierTaskStateKey>;
pub(crate) type CowDiagnosticHistory =
    carrick_aarch64::memory_protection::CowDiagnosticHistory<HvpatchCarrierTaskStateKey>;

/// This carrier's construction and mutation authority for its alias rows
/// (#3488). The field is private, so this module mints the only value, and
/// the type is crate-private, so no other crate can hold one: the neutral
/// registry's `from_parts` and `update_newest_matching` demand it.
pub(crate) struct HvfAliasRowSeal(());

/// The one seal value; every row this carrier builds is built under it.
pub(crate) const HVF_ALIAS_ROW_SEAL: HvfAliasRowSeal = HvfAliasRowSeal(());

impl AliasRowBrand for HvpatchCarrierTaskStateKey {
    type Seal = HvfAliasRowSeal;
}

// The seal must have no zero-argument public constructor, or a caller generic
// over the brand could conjure one (`O::Seal: Default`). This fails to compile
// (E0283, ambiguous impl) if `HvfAliasRowSeal` ever implements `Default`.
const _: fn() = || {
    trait NotDefault<A> {
        fn check() {}
    }
    impl<T> NotDefault<()> for T {}
    impl<T: Default> NotDefault<u8> for T {}
    <HvfAliasRowSeal as NotDefault<_>>::check();
};

/// The carrier-owned mutation path for its rows (#3488). The neutral crate
/// exposes no setters; this carrier rewrites a row of its own brand by
/// rebuilding it under its seal. Each edit changes one field of a value the
/// caller already holds by `&mut`; a row inside a registry is reached only
/// through the sealed `update_newest_matching`. Production code builds
/// rows whole; only tests edit them field by field.
#[cfg(test)]
pub(crate) trait HvfAliasRowEdit {
    fn set_start(&mut self, start: u64);
    fn set_ipa(&mut self, ipa: u64);
    fn set_host_addr(&mut self, host_addr: usize);
    fn set_size(&mut self, size: usize);
    fn set_physical_ipa(&mut self, physical_ipa: u64);
    fn set_physical_host_addr(&mut self, physical_host_addr: usize);
    fn set_physical_size(&mut self, physical_size: usize);
    fn set_perms(&mut self, perms: u64);
    fn set_sharing(&mut self, sharing: GuestMappingSharing);
    fn set_ownership_scope(&mut self, ownership_scope: AliasOwnershipScope);
    fn set_owner_generation(&mut self, owner_generation: u64);
}

#[cfg(test)]
macro_rules! hvf_alias_row_setter {
    ($name:ident, $field:ident: $ty:ty) => {
        fn $name(&mut self, $field: $ty) {
            *self = AliasBacking::from_parts(
                &HVF_ALIAS_ROW_SEAL,
                AliasBackingParts {
                    $field,
                    ..self.parts()
                },
            );
        }
    };
}

#[cfg(test)]
impl HvfAliasRowEdit for AliasBacking {
    hvf_alias_row_setter!(set_start, start: u64);
    hvf_alias_row_setter!(set_ipa, ipa: u64);
    hvf_alias_row_setter!(set_host_addr, host_addr: usize);
    hvf_alias_row_setter!(set_size, size: usize);
    hvf_alias_row_setter!(set_physical_ipa, physical_ipa: u64);
    hvf_alias_row_setter!(set_physical_host_addr, physical_host_addr: usize);
    hvf_alias_row_setter!(set_physical_size, physical_size: usize);
    hvf_alias_row_setter!(set_perms, perms: u64);
    hvf_alias_row_setter!(set_sharing, sharing: GuestMappingSharing);
    hvf_alias_row_setter!(set_ownership_scope, ownership_scope: AliasOwnershipScope);
    hvf_alias_row_setter!(set_owner_generation, owner_generation: u64);
}
pub(crate) type RetiredRows =
    carrick_aarch64::alias_registry::RetiredRows<HvpatchCarrierTaskStateKey>;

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
                    alias.start() < end
                        && alias.start().saturating_add(alias.size() as u64) > va
                        && alias_backing_is_live(alias.physical_host_addr())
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
        semantic_va: alias.start(),
        semantic_length: alias.size() as u64,
        logical_gpa: alias.ipa(),
        logical_length: alias.size() as u64,
        physical_ipa: alias.physical_ipa(),
        physical_length: alias.physical_size() as u64,
        owner_host_addr: alias.physical_host_addr(),
        owner_generation: alias.owner_generation(),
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
    let live = kr == 0
        && (addr as usize) <= host_addr
        && host_addr < (addr as usize).saturating_add(size as usize);
    // #4093 diagnostics: remember which VM object this thread last saw live
    // at `host_addr`, so a later "still live" verdict can say whether it is
    // the same object or another owner's mapping that reused the range.
    #[cfg(test)]
    if live {
        host_backing_diagnostics::record_live(host_addr);
    }
    live
}

/// Diagnostics for #4093 (test-only): name the VM region and VM object a
/// host address resolves to. `alias_backing_is_live` answers "is any region
/// mapped here", not "is this owner's mapping still here"; when a negative
/// probe reads "live", `describe` says which object it found and whether it
/// is the object this thread last saw live at the same address.
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(crate) mod host_backing_diagnostics {
    use std::cell::RefCell;
    use std::collections::HashMap;

    const VM_REGION_BASIC_INFO_64: i32 = 9;
    const VM_REGION_BASIC_INFO_COUNT_64: u32 = 9;
    const VM_REGION_TOP_INFO: i32 = 12;
    const VM_REGION_TOP_INFO_COUNT: u32 = 5;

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

    /// One region as the kernel reports it at or after a queried address.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct HostRegion {
        pub(crate) start: usize,
        pub(crate) size: usize,
        pub(crate) protection: i32,
        pub(crate) shared: i32,
        /// `vm_region_top_info.obj_id`: the kernel's hashed VM-object id.
        pub(crate) obj_id: u32,
        pub(crate) ref_count: u32,
        pub(crate) share_mode: u8,
    }

    thread_local! {
        static LAST_LIVE: RefCell<HashMap<usize, HostRegion>> = RefCell::new(HashMap::new());
    }

    fn query(host_addr: usize, flavor: i32, count: u32) -> Option<(usize, usize, [i32; 16])> {
        let mut addr = host_addr as libc::mach_vm_address_t;
        let mut size: libc::mach_vm_size_t = 0;
        let mut info = [0i32; 16];
        let mut count = count;
        let mut obj: libc::mach_port_t = 0;
        // SAFETY: queries this task's VM map only; `info` holds every flavor
        // used here.
        #[allow(deprecated)]
        let kr = unsafe {
            mach_vm_region(
                libc::mach_task_self_,
                &mut addr,
                &mut size,
                flavor,
                info.as_mut_ptr(),
                &mut count,
                &mut obj,
            )
        };
        (kr == 0).then_some((addr as usize, size as usize, info))
    }

    /// The region at or after `host_addr`, with its VM object's identity.
    pub(crate) fn region_at(host_addr: usize) -> Option<HostRegion> {
        let (start, size, basic) = query(
            host_addr,
            VM_REGION_BASIC_INFO_64,
            VM_REGION_BASIC_INFO_COUNT_64,
        )?;
        // vm_region_basic_info_64: protection, max_protection, inheritance,
        // shared, ...; vm_region_top_info: obj_id, ref_count,
        // private_pages_resident, shared_pages_resident, share_mode (u8).
        let top = query(host_addr, VM_REGION_TOP_INFO, VM_REGION_TOP_INFO_COUNT)
            .filter(|(top_start, _, _)| *top_start == start)
            .map(|(_, _, info)| info);
        Some(HostRegion {
            start,
            size,
            protection: basic[0],
            shared: basic[3],
            obj_id: top.map_or(0, |info| info[0] as u32),
            ref_count: top.map_or(0, |info| info[1] as u32),
            share_mode: top.map_or(0, |info| (info[4] & 0xff) as u8),
        })
    }

    pub(crate) fn record_live(host_addr: usize) {
        if let Some(region) = region_at(host_addr) {
            LAST_LIVE.with(|last| last.borrow_mut().insert(host_addr, region));
        }
    }

    /// One line for a failing negative probe: the region found now and the
    /// region this thread last saw live at the same address. A different
    /// `obj_id` (or start/size) proves another owner's mapping reused the
    /// range; the same `obj_id` means this owner's object is still mapped
    /// (or the kernel reused the object's slot, which a ref_count of 1 and a
    /// fresh, empty object would show).
    pub(crate) fn describe(host_addr: usize) -> String {
        let now = region_at(host_addr);
        let before = LAST_LIVE.with(|last| last.borrow().get(&host_addr).copied());
        let verdict = match (now, before) {
            (Some(now), Some(before))
                if now.obj_id != before.obj_id
                    || now.start != before.start
                    || now.size != before.size =>
            {
                "a DIFFERENT object now occupies the address: address reuse by another owner"
            }
            (Some(_), Some(_)) => "the SAME object is still mapped: retained custody",
            (Some(_), None) => "no live observation recorded on this thread",
            (None, _) => "no region at or after the address",
        };
        format!(
            "#4093 host_addr={host_addr:#x}: now={now:x?} last_seen_live={before:x?}: {verdict}"
        )
    }
}

/// Find the registered alias whose `hv_vm_map`'d IPA window contains `ipa`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn lookup_shared_alias(ipa: u64) -> Option<AliasBacking> {
    alias_registry().lock().oldest_containing_ipa(ipa, |e| {
        ipa >= e.ipa()
            && ipa < e.ipa().saturating_add(e.size() as u64)
            && alias_backing_is_live(e.host_addr())
    })
}

/// Whether a per-vCPU mapping row belongs in a new process's address-space
/// inventory. Boot mappings are structural. Dynamic aliases are lifetime
/// owners as well as lookup rows, so a retired row may remain in `mappings`
/// after munmap; only an exact live-registry publication makes it semantic.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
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
            end <= e.start().saturating_add(e.size() as u64)
                // Reject an entry whose backing is not mapped in THIS process
                // (a parent's host_addr COW-inherited into a forked child) —
                // dereferencing it would HOST-SIGSEGV the child. See
                // `alias_backing_is_live`.
                && alias_backing_is_live(e.host_addr().saturating_add((va - e.start()) as usize))
        },
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn lookup_live_alias_by_va_any_scope(va: u64, len: usize) -> Option<AliasBacking> {
    let end = va.saturating_add(len as u64);
    alias_registry().lock().newest_containing_va(va, |entry| {
        va >= entry.start()
            && end <= entry.start().saturating_add(entry.size() as u64)
            && alias_backing_is_live(
                entry
                    .host_addr()
                    .saturating_add((va - entry.start()) as usize),
            )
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
    let Some(selection) = registry.unmap_selection(mm_root_slot, container_root, va, end) else {
        return std::collections::BTreeSet::new();
    };

    // A lease is an incarnation, not an address: a row naming an older
    // incarnation of the same extent (a COW shadow that outlived the lease a
    // child borrowed) neither retires nor co-holds the live one.
    let mut candidates = std::collections::BTreeSet::new();
    for (_, entry) in selection.rows() {
        candidates.insert(AuthenticatedLease::of_alias(&HVF_INVENTORY_SEAL, entry));
    }

    registry.split_rows_around_unmap(&HVF_ALIAS_ROW_SEAL, &selection);

    let scopes = AliasRegistry::process_visible_scopes(mm_root_slot, container_root);
    candidates.retain(|candidate| {
        let (physical_ipa, _) = candidate.lease();
        let mut other_incarnation = false;
        let retained = scopes.iter().any(|&scope| {
            registry
                .by_scope_physical_start()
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
            va >= entry.start()
                && end <= entry.start().saturating_add(entry.size() as u64)
                && entry.ipa().checked_add(va.saturating_sub(entry.start())) == Some(ipa)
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
                entry.physical_ipa(),
                entry.physical_size() as u64,
            ) {
                Some((host_addr, generation)) => {
                    entry.owner_generation() != 0
                        && host_addr == entry.physical_host_addr()
                        && generation == entry.owner_generation()
                }
                None => entry.owner_generation() == 0,
            }
        })?;
    let physical_offset = usize::try_from(ipa.checked_sub(source.physical_ipa())?).ok()?;
    Some(AliasBacking::from_parts(
        &HVF_ALIAS_ROW_SEAL,
        AliasBackingParts {
            start: va,
            ipa,
            host_addr: source.physical_host_addr().checked_add(physical_offset)?,
            size: len,
            physical_ipa: source.physical_ipa(),
            physical_host_addr: source.physical_host_addr(),
            physical_size: source.physical_size(),
            perms: source.perms(),
            guest_writable: true,
            sharing: GuestMappingSharing::Private,
            ownership_scope: alias_ownership_scope(
                GuestMappingSharing::Private,
                mm_root_slot,
                container_root,
            ),
            inventory_backing: source.inventory_backing(),
            shared_key_base: None,
            shared_key_offset: 0,
            owner_generation: source.owner_generation(),
        },
    ))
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
        let entry_end = entry.start().saturating_add(entry.size() as u64);
        if entry_end <= va {
            continue;
        }
        if let Some(bucket) = registry.by_scope().get(&entry.ownership_scope()) {
            replay_before
                .entry((entry.ownership_scope(), entry.physical_ipa()))
                .or_insert_with(|| replay_rows_for_ipa(&bucket.replay, entry.physical_ipa()));
        }
        keys.insert(alias_version_key(entry));
        if entry_end > end {
            keys.insert((
                end,
                entry
                    .ipa()
                    .saturating_add(end.saturating_sub(entry.start())),
                entry.ownership_scope(),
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
            .by_scope()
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
        physical_ipas_by_scope.entry(scope).or_default().extend(
            old.into_iter()
                .chain(after)
                .map(|alias| alias.physical_ipa()),
        );
        let bucket = registry.scope_bucket_entry(scope);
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
        let bucket = registry.scope_bucket_entry(scope);
        for physical_ipa in physical_ipas {
            bump_version_epoch(&mut bucket.versions.replay_epochs, physical_ipa).unwrap_or_else(|| {
                carrick_fatal!(
                    "hvpatch::host_alias",
                    "replay epoch counter exhausted while unregistering alias: physical_ipa=0x{physical_ipa:x}"
                );
            });
            let base = replay_rows_for_ipa(bucket.replay, physical_ipa);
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
