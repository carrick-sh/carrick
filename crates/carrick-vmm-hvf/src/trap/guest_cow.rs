//! Host side of guest EL1 fork COW: grant provisioning and settlement.
//!
//! On the guest-owned descriptor lane EL1 resolves a fork-COW write itself
//! with a *grant* from the carrier's [`CowGrantPool`]: a 16 KiB replacement
//! compound whose stage-2 owner, backend inventory extent and kernel
//! mapping this module made live for exactly one MM beforehand
//! ([`provision_guest_cow_grants`]). A provisioned grant is an ordinary
//! extent of the MM's inventory that no VA maps yet, so the MM's retirement
//! retires it with every other mapping and nothing ever has to roll it back.
//!
//! EL1 then copies and repoints without a host exit and records what moved.
//! Until the host *settles* that completion, the MM's inventory still says
//! the span maps the old compound. [`settle_guest_cow_completions`] folds
//! each completion into the host authorities exactly as the host COW path
//! would have after a verified `CowRepoint` receipt: the inventory split of
//! the old compound (its frame references, retained fragments, and stage-2
//! retirement when this MM held the last reference), the replacement alias,
//! and the disarm of the span.
//!
//! Ordering is a type property: settlement, like every other free of a
//! pool record, requires an [`ExcludedEditor`] for the MM, which only the
//! shared address-space table mints when the host raises (or closes) the
//! MM's gate and no EL1 editor remains. The carrier installs
//! [`CarrierGuestCowSettlement`] into that exclusion, so every host pause of
//! the MM, and every host mutation guard, settles before the host reads or
//! edits the MM's translations or frames. Other MMs sharing the old
//! compound need no settlement of this one: this MM's unsettled mapping
//! keeps the old frame referenced (never retired under a peer), and EL1
//! never wrote it.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use super::*;
use carrick_el1_abi::{CowGrantCompletion, CowGrantPool, CowGrantSettlement, ExcludedEditor};
use carrick_fatal::carrick_fatal;

/// Grants a fresh MM receives at its first empty-pool COW exit.
pub(crate) const GUEST_COW_FIRST_BATCH: usize = 2;
/// The most grants one refill provisions (and so the most an MM leaves
/// unused when it retires): 1 MiB of compounds.
pub(crate) const GUEST_COW_MAX_BATCH: usize = 64;

/// The next refill size after one of `batch`: doubling while an MM keeps
/// emptying its pool, so the exits a workload pays grow with the log of the
/// COW faults it takes, not with their number.
pub(crate) fn next_guest_cow_batch(batch: usize) -> usize {
    batch
        .saturating_mul(2)
        .clamp(GUEST_COW_FIRST_BATCH, GUEST_COW_MAX_BATCH)
}

/// Provision up to `count` grants for the MM of `state` and publish them in
/// `pool`. Returns how many were published; a full probe chain stops early
/// (the unpublished grant is rolled back). The MM must be bound to its COW
/// runtime and own the guest descriptor lane.
pub(crate) fn provision_guest_cow_grants(
    state: &MmAccessState,
    custody: &std::sync::Arc<CarrierVmCustody>,
    pool: &CowGrantPool,
    _admission: carrick_el1_abi::CowSupplyAdmission,
    count: usize,
    split_tables: usize,
) -> Result<usize, TrapError> {
    let runtime =
        state.cow_runtime.read().clone().ok_or_else(|| {
            TrapError::Hypervisor("guest COW grant has no COW runtime".to_owned())
        })?;
    let mm = std::num::NonZeroU64::new(runtime.identity.mm)
        .ok_or_else(|| TrapError::Hypervisor("guest COW grant has no MM".to_owned()))?;
    if state.page_tables_authority().live_descriptor_owner()
        != carrick_mmu_core::aarch64::LiveDescriptorOwner::Guest
    {
        return Err(TrapError::Hypervisor(
            "guest COW grants serve only a guest-owned MM".to_owned(),
        ));
    }
    let stage2_perms = carrick_hal::physical_grants::COW_GRANT_PERMISSIONS;
    let mut published = 0;
    while published < count {
        let (new_host_ptr, new_physical_ipa, owner_generation) =
            allocate_grant_compound(custody, stage2_perms)?;
        let mut owner_rollback = GlobalFrameOwnerRollback::new(std::sync::Arc::clone(custody));
        owner_rollback.record((new_physical_ipa, CowArmedRanges::COMPOUND_SIZE));
        let reservation = runtime
            .authority
            .reserve(1, 1, 2)
            .map_err(|error| TrapError::Hypervisor(format!("reserve guest COW grant: {error}")))?;
        let mut grant = super::cow_engine::GuestPreparedBacking::prepare_owned(
            std::sync::Arc::clone(custody),
            std::sync::Arc::clone(&runtime.authority),
            std::sync::Arc::clone(&state.frame_inventory.ledger),
            reservation,
            mm,
            InventoryMappingStage {
                gpa: new_physical_ipa,
                length: CowArmedRanges::COMPOUND_SIZE,
                permissions: carrick_hal::physical_grants::COW_GRANT_PERMISSIONS,
                backing: HvfVmState::private_backing_identity(),
                inherited_frame: None,
                stage2_lease: Some((new_physical_ipa, CowArmedRanges::COMPOUND_SIZE)),
                stage2_owner: hvf_seal(InventoryStage2OwnerIdentity {
                    host_addr: new_host_ptr as usize,
                    generation: owner_generation,
                }),
            },
            owner_rollback,
        )?;
        let backing = grant.backing()?;
        // An armed block's first write links these tables when its repoint
        // splits the block (#2276); settlement takes back the rest.
        let tables = if split_tables == 0 {
            carrick_el1_abi::CowSplitTables::NONE
        } else {
            let reserved = state
                .page_tables_authority()
                .reserve_cow_split_tables(split_tables)
                .map_err(|error| {
                    TrapError::Hypervisor(format!("reserve guest COW split tables: {error:?}"))
                })?;
            carrick_el1_abi::CowSplitTables::new(reserved.as_slice()).ok_or_else(|| {
                TrapError::Hypervisor("guest COW split tables exceed one grant".to_owned())
            })?
        };
        if pool
            .publish_with_tables(mm.get(), new_physical_ipa, backing, tables)
            .is_none()
        {
            // Dropping the armed grant rolls back the kernel mapping, the
            // inventory extent and the new owner.
            drop(grant);
            state
                .page_tables_authority()
                .release_cow_split_tables(tables.as_slice())
                .map_err(|error| {
                    TrapError::Hypervisor(format!("release guest COW split tables: {error:?}"))
                })?;
            break;
        }
        // Published: the grant is now one of the MM's inventory extents.
        grant.commit();
        published += 1;
    }
    state
        .host_cow_stats
        .record_guest_cow_provisioned(published as u64);
    Ok(published)
}

impl HvfTaskState {
    /// A guest COW write fault reached the host: see [`refill_guest_cow_pool`].
    pub(crate) fn refill_guest_cow_pool(
        &self,
        custody: &std::sync::Arc<CarrierVmCustody>,
        fault_va: u64,
    ) -> Result<bool, TrapError> {
        let Some(pool) = carrick_el1_abi::cow_grant_pool_host() else {
            return Ok(false);
        };
        // Row 7: a carrier whose record is not `GuestGrant` issues no guest
        // grant; the host resolves the fault itself.
        let Some(admission) = carrick_el1_abi::cow_supply_admission_host() else {
            return Ok(false);
        };
        refill_guest_cow_pool(&self.mm_access, custody, pool, admission, fault_va, |mm| {
            carrick_el1_abi::zone_tables().is_some_and(|zone| zone.spaces.find(mm).is_some())
        })
    }
}

/// A guest COW write fault at `fault_va` reached the host. When EL1 could
/// have taken it but found no grant for this MM (the MM is guest-owned and
/// `published` for EL1, the leaf is an armed EL1-private Linux-writable
/// page, and the pool holds none of the MM's grants), provision the MM's
/// next elastic batch and report `true`: retrying the instruction lets EL1
/// resolve it. Otherwise (`false`) the host resolves the fault itself.
/// `admission` is row 7's permission to issue guest grants at all.
pub(crate) fn refill_guest_cow_pool(
    state: &MmAccessState,
    custody: &std::sync::Arc<CarrierVmCustody>,
    pool: &CowGrantPool,
    admission: carrick_el1_abi::CowSupplyAdmission,
    fault_va: u64,
    published: impl FnOnce(u64) -> bool,
) -> Result<bool, TrapError> {
    let tables = state.page_tables_authority();
    if tables.live_descriptor_owner() != carrick_mmu_core::aarch64::LiveDescriptorOwner::Guest {
        return Ok(false);
    }
    let Some(mm) = state
        .cow_runtime
        .read()
        .as_ref()
        .map(|runtime| runtime.identity.mm)
    else {
        return Ok(false);
    };
    let Some(split_tables) = guest_cow_fault_split(state, fault_va) else {
        return Ok(false);
    };
    if pool.ready(mm).any(|grant| grant.serves(split_tables)) || !published(mm) {
        return Ok(false);
    }
    // An armed block's first write needs exactly one grant carrying its
    // split tables; pages refill the MM's elastic batch.
    let batch = if split_tables == 0 {
        state
            .guest_cow_batch()
            .load(std::sync::atomic::Ordering::Relaxed)
    } else {
        1
    };
    // A grant that cannot be made (no frame, a full kernel reservation)
    // leaves this fault to the host COW path; grants already published stay.
    let provisioned =
        match provision_guest_cow_grants(state, custody, pool, admission, batch, split_tables) {
            Ok(provisioned) => provisioned,
            Err(error) => {
                tracing::debug!(target: "carrick::guest_cow", %error, "guest COW refill failed");
                0
            }
        };
    if split_tables == 0 {
        state.guest_cow_batch().store(
            next_guest_cow_batch(batch),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    Ok(provisioned > 0)
}

/// Tables the first EL1 COW write at `fault_va` must link, when the live
/// terminal there is an EL1-private, COW-armed, Linux-writable page or
/// block; `None` when the fault is not EL1's guest COW (#2276).
pub(crate) fn guest_cow_fault_split(state: &MmAccessState, fault_va: u64) -> Option<usize> {
    use carrick_mmu_core::aarch64::descriptor_txn::guest_cow::{
        is_guest_cow_write_leaf, split_tables_for_level,
    };
    state
        .page_tables_authority()
        .with_manager(|manager| {
            let (level, leaf) =
                carrick_mmu_core::aarch64::terminal_entry(manager.debug_walk(fault_va));
            is_guest_cow_write_leaf(level, leaf).then(|| split_tables_for_level(level))
        })
        .flatten()
}

/// An MM's copy-on-write and backing authority: see
/// [`CarrierVmCustody::mm_authority`].
pub(crate) enum MmAuthority {
    /// A root: its host task state.
    Root(std::sync::Arc<MmAccessState>),
    /// A native child: its exact fork-stock owner. The native fault service
    /// supplies its pages, as it serves the child's own writes.
    NativeChild(carrick_el1_abi::El1MmHandle),
    /// Quarantined, or a root whose state is gone.
    Refused,
}

impl CarrierVmCustody {
    /// Record `state` as the backend state of MM `mm`, where every binding
    /// of the MM's COW runtime lands (the state its executors use).
    pub(crate) fn register_guest_cow_state(&self, mm: u64, state: &std::sync::Arc<MmAccessState>) {
        let mut states = self.guest_cow_states.lock();
        states.retain(|_, weak| weak.strong_count() > 0);
        states.insert(mm, std::sync::Arc::downgrade(state));
    }

    /// Who holds MM `mm`'s copy-on-write and backing authority on this
    /// carrier. A native (ring-forked or ring-exec'd) child's is its
    /// fork-stock owner, and the native fault service supplies its pages; a
    /// root's is its host task state. This is the native service's
    /// child-first dispatch, as one answer for every reader (#2976): a
    /// reader never infers a child from a failed root lookup.
    pub(crate) fn mm_authority(&self, mm: carrick_el1_abi::ReservationMm) -> MmAuthority {
        {
            let stock = self.fork_stock.lock();
            if stock.owner.is_quarantined(mm) {
                return MmAuthority::Refused;
            }
            if let Some(owner) = stock.owner.child_owner(mm) {
                return MmAuthority::NativeChild(owner);
            }
        }
        match self.guest_cow_state(mm.raw()) {
            Ok(Some(state)) => MmAuthority::Root(state),
            _ => MmAuthority::Refused,
        }
    }

    /// The live backend state bound for MM `mm`: `Err` when none was ever
    /// bound, `Ok(None)` when it has been dropped (the MM retired).
    pub(crate) fn guest_cow_state(
        &self,
        mm: u64,
    ) -> Result<Option<std::sync::Arc<MmAccessState>>, ()> {
        self.guest_cow_states
            .lock()
            .get(&mm)
            .map(std::sync::Weak::upgrade)
            .ok_or(())
    }
}

/// Fail closed where the host is about to build from, or edit, `mm`'s frames
/// and translations: every EL1 COW completion of the MM must already be
/// settled (the exclusion the caller holds runs the settlement). Building a
/// fork child or a host COW from unsettled state inherits or retires a frame
/// by the host's stale view while a live leaf still names another one.
pub(crate) fn require_guest_cow_settled(mm: u64, site: &'static str) {
    if carrick_el1_abi::cow_grant_pool_host().is_some_and(|pool| pool.has_completions_for(mm)) {
        carrick_fatal!(
            "hvpatch::guest_cow",
            "{site} for MM {mm} with unsettled EL1 COW completions"
        );
    }
}

/// One replacement compound, stage-2 mapped and registered as a live global
/// frame owner: its host pointer, IPA and owner generation.
pub(crate) fn allocate_grant_compound(
    custody: &std::sync::Arc<CarrierVmCustody>,
    stage2_perms: carrick_hal::MemPerms,
) -> Result<(*mut u8, u64, u64), TrapError> {
    allocate_grant_extent(custody, stage2_perms, CowArmedRanges::COMPOUND_SIZE)
}
pub(crate) fn allocate_grant_extent(
    custody: &std::sync::Arc<CarrierVmCustody>,
    stage2_perms: carrick_hal::MemPerms,
    length: u64,
) -> Result<(*mut u8, u64, u64), TrapError> {
    if length == 0
        || !length.is_multiple_of(CowArmedRanges::COMPOUND_SIZE)
        || length > carrick_el1_abi::EL1_FRAME_GRANT_TARGET_SIZE + 32768
    {
        return Err(TrapError::Hypervisor("native grant extent bound".into()));
    }
    if length == CowArmedRanges::COMPOUND_SIZE
        && let Some(handle) = custody
            .frame_pool()
            .and_then(|pool| pool.allocate_compound())
    {
        let host_ptr = handle.as_mut_ptr();
        let physical_ipa = handle.ipa();
        let generation = register_pooled_global_frame_host_owner_in(
            custody,
            handle,
            carrick_aarch64::stage2::stage2_perms_bits(stage2_perms),
        )?;
        return Ok((host_ptr, physical_ipa, generation));
    }
    let new_host = crate::host_mapping::OwnedHostMapping::map_shared_anon(
        length as usize,
        crate::host_mapping::HostMappingKind::FrameCow,
    )
    .map_err(|error| TrapError::Hypervisor(format!("allocate guest COW grant: {error}")))?;
    let host_ptr = new_host.as_ptr();
    #[allow(unused_mut)]
    let mut lease = GlobalFrameStage2Lease::reserve(length, CowArmedRanges::COMPOUND_SIZE)?;
    let physical_ipa = lease.base;
    #[cfg(not(any(test, feature = "foreign-cow-test-support")))]
    {
        // SAFETY: the host mapping outlives its stage-2 record, which the
        // owner registration below transfers into carrier custody.
        let rc = unsafe {
            inventory_stage2_map(
                host_ptr.cast(),
                physical_ipa,
                length as usize,
                carrick_aarch64::stage2::stage2_perms_bits(stage2_perms),
            )
        };
        if rc != 0 {
            return Err(TrapError::Hypervisor(format!(
                "map guest COW grant IPA 0x{physical_ipa:x}: 0x{rc:x}"
            )));
        }
        lease.mark_mapped();
    }
    #[cfg(any(test, feature = "foreign-cow-test-support"))]
    lease.mark_test_mapped_without_backend();
    let generation = register_global_frame_host_owner_in(
        custody,
        lease,
        new_host,
        carrick_aarch64::stage2::stage2_perms_bits(stage2_perms),
    )?;
    Ok((host_ptr, physical_ipa, generation))
}

/// Settle every guest COW completion of the excluded MM. Returns how many
/// were settled. An inconsistency between EL1's completion and the host
/// authorities is fatal: EL1 already runs the MM on the repointed leaves.
pub(crate) fn settle_guest_cow_completions(
    state: &MmAccessState,
    custody: &std::sync::Arc<CarrierVmCustody>,
    pool: &CowGrantPool,
    excluded: &ExcludedEditor<'_>,
) -> usize {
    if !pool.any_completed() {
        return 0;
    }
    let _serial = state.guest_cow_settlement().lock();
    if pool.claimed_by(excluded) {
        carrick_fatal!(
            "hvpatch::guest_cow",
            "an EL1 COW grant is still claimed while its MM's editor is excluded"
        );
    }
    let mut completions: Vec<CowGrantCompletion> = pool.completions(excluded).collect();
    if completions.is_empty() {
        return 0;
    }
    carrick_el1_abi::order_cow_settlement(&mut completions);
    let runtime = state.cow_runtime.read().clone().unwrap_or_else(|| {
        carrick_fatal!(
            "hvpatch::guest_cow",
            "guest COW completions for an MM with no COW runtime"
        )
    });
    if runtime.identity.mm != excluded.key() {
        carrick_fatal!(
            "hvpatch::guest_cow",
            "guest COW settlement for MM {} ran on the state of MM {}",
            excluded.key(),
            runtime.identity.mm
        );
    }
    for (index, completion) in completions.iter().enumerate() {
        let later = &completions[index + 1..];
        settle_one(state, custody, &runtime, completion, later).unwrap_or_else(|error| {
            carrick_fatal!(
                "hvpatch::guest_cow",
                "settle EL1 COW of span 0x{:x}+0x{:x} (grant 0x{:x}): {error}",
                completion.span_va,
                completion.span_len,
                completion.grant.physical_ipa
            )
        });
        if !pool.finish(excluded, &completion.grant) {
            carrick_fatal!(
                "hvpatch::guest_cow",
                "settled EL1 COW grant could not be freed"
            );
        }
        state.host_cow_stats.record_guest_cow_settled();
    }
    completions.len()
}

/// Settle one completion. `later` are the completions of the same batch that
/// settle after it ([`carrick_el1_abi::order_cow_settlement`]): one may have
/// moved this completion's pages on again, or still need its old compound.
pub(crate) fn settle_one(
    state: &MmAccessState,
    custody: &std::sync::Arc<CarrierVmCustody>,
    runtime: &MmCowRuntimeBinding,
    completion: &CowGrantCompletion,
    later: &[CowGrantCompletion],
) -> Result<(), TrapError> {
    const PAGE: u64 = 0x1000;
    let refuse = |what: &str| Err(TrapError::Hypervisor(what.to_owned()));
    if !completion.is_well_formed() || completion.grant.mm_key != runtime.identity.mm {
        return refuse("malformed completion");
    }
    let span_len = usize::try_from(completion.span_len)
        .map_err(|_| TrapError::Hypervisor("span length".to_owned()))?;
    let new_physical_ipa = completion.grant.physical_ipa;
    let new_key = (new_physical_ipa, CowArmedRanges::COMPOUND_SIZE);
    let old_ipa = completion.old_ipa;
    let old_physical_ipa = align_down(old_ipa, CowArmedRanges::COMPOUND_SIZE);
    let old_offset = old_ipa - old_physical_ipa;

    // The grant is the MM's exact extent and live owner EL1 claimed.
    let grant_extent = state
        .frame_inventory
        .ledger
        .lock()
        .extents
        .get(&new_key)
        .copied()
        .filter(|extent| {
            extent.mapping.raw() == completion.grant.backing.mapping_id.get()
                && extent.frame.raw() == completion.grant.backing.frame_id.get()
                && extent.stage2_owner.generation == completion.grant.backing.owner_generation.get()
        })
        .ok_or_else(|| TrapError::Hypervisor("grant is not this MM's extent".to_owned()))?;
    let (new_host_addr, owner_generation) =
        global_frame_host_owner_identity_in(custody, new_key.0, new_key.1)
            .filter(|(host, generation)| {
                *host == grant_extent.stage2_owner.host_addr
                    && *generation == grant_extent.stage2_owner.generation
            })
            .ok_or_else(|| TrapError::Hypervisor("grant owner is not live".to_owned()))?;

    // EL1's repoint is what the live graph holds for every page of the span,
    // unless a later completion of this batch moved the page on again.
    let tables = state.page_tables_authority();
    tables
        .with_manager(|manager| {
            (0..completion.span_len / PAGE).all(|index| {
                let va = completion.span_va + index * PAGE;
                manager.translate_retained_output(va)
                    == Some(carrick_el1_abi::cow_settled_output(completion, later, va))
            })
        })
        .filter(|live| *live)
        .ok_or_else(|| TrapError::Hypervisor("live leaves do not name the grant".to_owned()))?;

    let retired = completion.purpose == carrick_el1_abi::CowGrantPurpose::RetiredBacking;
    let executable = if retired {
        // The owner-maintenance completion cannot widen access. Its exact
        // retained outputs were checked above; every replacement stays invalid.
        let invalid = tables
            .with_manager(|manager| {
                (0..completion.span_len / PAGE).all(|index| {
                    carrick_mmu_core::aarch64::terminal_descriptor(
                        manager.debug_walk(completion.span_va + index * PAGE),
                    ) & 1
                        == 0
                })
            })
            .unwrap_or(false);
        if !invalid {
            return refuse("maintenance replacement became accessible");
        }
        false
    } else {
        // Owner fork arms COW in its live descriptors, without host semantic
        // arm ranges. The exact MM grant and outputs above authenticate the
        // physical handoff; permissions come from the completed live leaves.
        // The owner can retire or rearm those leaves before the next host exit.
        // Settlement reconciles the earlier physical move, preserving that
        // later semantic state rather than requiring a completed-write shape.
        tables
            .with_manager(|manager| {
                (0..completion.span_len / PAGE).try_fold(false, |executable, index| {
                    use carrick_mmu_core::aarch64::{El1PrivateLeafState, LeafAccess};
                    let leaf = carrick_mmu_core::aarch64::terminal_descriptor(
                        manager.debug_walk(completion.span_va + index * PAGE),
                    );
                    if !matches!(
                        carrick_mmu_core::aarch64::el1_private_leaf_state(leaf),
                        El1PrivateLeafState::Prepared
                            | El1PrivateLeafState::Resident
                            | El1PrivateLeafState::Retired
                    ) {
                        return None;
                    }
                    Some(
                        executable
                            || carrick_mmu_core::aarch64::terminal_descriptor_permits_el0(
                                leaf,
                                LeafAccess::Execute,
                            ),
                    )
                })
            })
            .flatten()
            .ok_or_else(|| {
                TrapError::Hypervisor("live leaves lack private owner authority".to_owned())
            })?
    };
    let span = CowArmedSpan {
        va: completion.span_va,
        len: span_len,
        executable,
        kernel_only: false,
    };

    // The VMA's Linux write permission rides on the replacement's alias,
    // exactly as on the host COW path. Its source is the leaf itself, not a
    // registry alias: the owner may protect or retire after the repoint, so
    // its current descriptor bounds access, including a later fork arm.
    // A leaf the host
    // published (stack, image) has no registry alias at all, so requiring one
    // made every such span unsettleable.
    let source_guest_writable = tables
        .with_manager(|manager| {
            (0..completion.span_len / PAGE).any(|index| {
                carrick_mmu_core::aarch64::terminal_descriptor_permits_host_buffer(
                    carrick_mmu_core::aarch64::terminal_descriptor(
                        manager.debug_walk(completion.span_va + index * PAGE),
                    ),
                    carrick_mmu_core::aarch64::LeafAccess::Write,
                )
            })
        })
        .ok_or_else(|| TrapError::Hypervisor("page tables are absent".to_owned()))?;

    let retention_aliases = authenticated_cow_retention_aliases_in(
        custody,
        runtime.mm_root_slot,
        runtime.container_root,
        old_physical_ipa,
    );
    let retain_old_compound = carrick_el1_abi::cow_old_compound_still_named(completion, later)
        || tables
            .with_manager(|manager| {
                cow_source_has_retained_projection(
                    span,
                    old_ipa,
                    old_physical_ipa,
                    &retention_aliases,
                    |va| manager.translate_retained_output(va),
                )
            })
            .ok_or_else(|| TrapError::Hypervisor("page tables are absent".to_owned()))?;
    let CowInventorySplitShape {
        old_key,
        old,
        fragments,
        retirement,
        sole_owner: _,
    } = HvfVmState::cow_inventory_split_shape(
        &state.frame_inventory.ledger.lock(),
        old_physical_ipa,
        retain_old_compound,
        |frame| {
            runtime
                .authority
                .frame_mapping_count(frame)
                .map_err(|error| TrapError::Hypervisor(format!("frame mapping count: {error}")))
        },
    )?;
    let mapping_candidates = fragments.len().saturating_add(1);
    let event_count = 1usize
        .saturating_add(mapping_candidates.saturating_mul(2))
        .saturating_add(usize::from(retirement.retire_old_frame));
    let mut reservation = runtime
        .authority
        .reserve(1, mapping_candidates, event_count)
        .map_err(|error| TrapError::Hypervisor(format!("reserve settlement: {error}")))?;
    let split = HvfVmState::stage_cow_inventory_split(
        &mut reservation,
        old_key,
        old,
        &fragments,
        retirement,
        CowInventoryReplacementStage {
            existing: Some(grant_extent),
            gpa: new_physical_ipa,
            backing: grant_extent.backing,
            stage2_owner: grant_extent.stage2_owner,
        },
    )?;
    let registry = crate::fork_quiesce::FrameRegistryGuard::acquire(
        carrick_observability::probes::HvpatchTopologyOperation::FrameCow,
        runtime.identity.linux_pid,
        runtime.identity.linux_tid,
    );
    runtime
        .authority
        .apply(reservation.commit(()))
        .map_err(|error| TrapError::Hypervisor(format!("settlement inventory: {error}")))?;
    let retired_old_stage2 = HvfVmState::commit_cow_inventory_split(
        &mut state.frame_inventory.ledger.lock(),
        &split,
        || {
            HvfVmState::retire_stage2_extent_from_mappings_in(
                custody,
                &mut TaskMappingIndex::new(),
                split.old.stage2_base,
                split.old.stage2_length,
            )
        },
    )?;
    drop(registry);
    if retired_old_stage2 {
        let retired = [RetiredStage2Projection::from(split.old)];
        let _ = mutate_known_external_alias_state(
            AliasWriterActor::Mm {
                mm_root_slot: runtime.mm_root_slot,
                container_root: runtime.container_root,
            },
            |aliases| retired_projection_mutation_keys(aliases, &retired, &[]),
            |aliases| remove_rows_for_retired_stage2_projections(aliases, &retired),
        );
    }
    register_shared_alias(AliasBacking::from_parts(
        &HVF_ALIAS_ROW_SEAL,
        AliasBackingParts {
            start: span.va,
            ipa: completion.new_ipa,
            host_addr: new_host_addr + old_offset as usize,
            size: span_len,
            physical_ipa: new_physical_ipa,
            physical_host_addr: new_host_addr,
            physical_size: CowArmedRanges::COMPOUND_SIZE as usize,
            perms: carrick_aarch64::stage2::stage2_perms_bits(carrick_hal::MemPerms::ReadWriteExec),
            guest_writable: source_guest_writable,
            sharing: GuestMappingSharing::Private,
            ownership_scope: alias_ownership_scope(
                GuestMappingSharing::Private,
                runtime.mm_root_slot,
                runtime.container_root,
            ),
            inventory_backing: grant_extent.backing,
            shared_key_base: None,
            shared_key_offset: 0,
            owner_generation,
        },
    ));
    let cow_length = carrick_hal::FrameLength::from_mapping_extent(
        std::num::NonZeroU64::new(CowArmedRanges::COMPOUND_SIZE)
            .ok_or_else(|| TrapError::Hypervisor("zero compound".to_owned()))?,
    );
    if runtime
        .authority
        .mapping_is_live(
            split.new_extent.mapping,
            split.new_extent.frame,
            carrick_guest_mem::Gpa::new(new_physical_ipa),
            cow_length,
        )
        .ok()
        != Some(true)
    {
        return refuse("replacement mapping is not live after settlement");
    }
    state.supersede_cow_receipts(span.va, span.len as u64);
    state.cow_armed.lock().hvf_mut().disarm(span);
    // The repoint's linked split tables are now live tables of this image;
    // the rest of the grant's reservation returns to its allocator.
    tables
        .release_cow_split_tables(completion.unused_tables())
        .map_err(|error| TrapError::Hypervisor(format!("release split tables: {error:?}")))?;
    Ok(())
}

/// The carrier's settlement, run by every host exclusion of an MM's EL1
/// editor: the MM's backend state is the one its COW runtime was last bound
/// to, by exact MM id, in the carrier's custody.
pub struct CarrierGuestCowSettlement {
    custody: std::sync::Weak<CarrierVmCustody>,
    pool: CarrierCowPool,
}

enum CarrierCowPool {
    Retained {
        carrier: std::sync::Weak<PersistentCarrierMappings>,
        generation: Option<CarrierVmGeneration>,
    },
    #[cfg(test)]
    Fixture(&'static CowGrantPool),
}

impl CarrierGuestCowSettlement {
    pub(crate) fn new(carrier: std::sync::Arc<PersistentCarrierMappings>) -> Self {
        Self {
            custody: std::sync::Arc::downgrade(&carrier.custody),
            pool: CarrierCowPool::Retained {
                generation: carrier.custody.live_generation(),
                carrier: std::sync::Arc::downgrade(&carrier),
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        custody: &std::sync::Arc<CarrierVmCustody>,
        pool: &'static CowGrantPool,
    ) -> Self {
        Self {
            custody: std::sync::Arc::downgrade(custody),
            pool: CarrierCowPool::Fixture(pool),
        }
    }

    pub(super) fn with_pool<T>(&self, use_pool: impl FnOnce(&CowGrantPool) -> T) -> Option<T> {
        match &self.pool {
            CarrierCowPool::Retained {
                carrier,
                generation,
            } => {
                let carrier = carrier.upgrade()?;
                if generation.is_none() || carrier.custody.live_generation() != *generation {
                    return None;
                }
                let pointer = carrier.host_pointer(
                    carrick_el1_abi::EL1_REGION_BASE + carrick_el1_abi::EL1_COW_GRANT_POOL_OFFSET,
                    core::mem::size_of::<CowGrantPool>(),
                )?;
                if !pointer
                    .as_ptr()
                    .addr()
                    .is_multiple_of(core::mem::align_of::<CowGrantPool>())
                {
                    return None;
                }
                // SAFETY: this exact carrier owns the initialized, aligned ABI
                // record; its mapping remains retained through this borrow.
                Some(use_pool(unsafe {
                    &*pointer.as_ptr().cast::<CowGrantPool>()
                }))
            }
            #[cfg(test)]
            CarrierCowPool::Fixture(pool) => Some(use_pool(pool)),
        }
    }
}

impl CowGrantSettlement for CarrierGuestCowSettlement {
    fn settle(&self, excluded: &ExcludedEditor<'_>) {
        let Some(custody) = self.custody.upgrade() else {
            return;
        };
        if let Some(Err(error)) = self.with_pool(|pool| self.settle_in(&custody, pool, excluded)) {
            carrick_fatal!("hvpatch::guest_cow", "COW completion settlement: {error}");
        }
    }

    fn release(&self, excluded: &ExcludedEditor<'_>) {
        self.with_pool(|pool| pool.release_mm(excluded));
    }
}

impl CarrierGuestCowSettlement {
    fn settle_in(
        &self,
        custody: &std::sync::Arc<CarrierVmCustody>,
        pool: &CowGrantPool,
        excluded: &ExcludedEditor<'_>,
    ) -> Result<(), TrapError> {
        // The one sequence (#1482 P0-3): COW completions, then a native
        // child's owed returns; the host-served root's settle at its host
        // venue.
        crate::metadata_grant::settle_native_exclusion_in(custody, Some(pool), excluded).map(|_| ())
    }
}

/// The carrier's COW step of every exclusion (#1482 P0-3): settle the
/// excluded MM's outstanding completions, a native child's through its
/// supplied grants and any other MM's through its guest COW state. A retired
/// leaf may name a replacement frame whose completion is still unsettled, so
/// this runs before any owed return is settled.
pub(crate) fn settle_cow_completions(
    custody: &std::sync::Arc<CarrierVmCustody>,
    pool: &CowGrantPool,
    excluded: &ExcludedEditor<'_>,
) -> Result<(), TrapError> {
    if !pool.any_completed() || pool.completions(excluded).next().is_none() {
        return Ok(());
    }
    crate::metadata_grant::settle_native_cow(custody, pool, excluded).and_then(|settled| {
        if settled.is_some() {
            return Ok(());
        }
        let state = custody.guest_cow_state(excluded.key()).map_err(|()| {
            TrapError::Hypervisor(format!(
                "EL1 COW completions for MM {} whose COW runtime was never bound",
                excluded.key()
            ))
        })?;
        if let Some(state) = state {
            settle_guest_cow_completions(&state, custody, pool, excluded);
        }
        // A retired MM settles its inventory and releases its records
        // through publication retirement, without another live state.
        Ok(())
    })
}
