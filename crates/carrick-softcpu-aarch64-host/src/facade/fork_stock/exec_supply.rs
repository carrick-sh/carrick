//! Soft AArch64 native-exec successor preparation and `ServiceOperation::Exec`
//! service handling (#4102 L6a-2 PR 3).
//!
//! Builds the successor's stage-1 page tables in a freshly allocated 2 MiB slot
//! inside `AARCH64_STAGE1_TABLE_POOL_BASE` (disjoint from fork-stock slots
//! `0..SOFT_FORK_TABLE_ARENAS` and the soft root slot), maps non-lazy user
//! regions (initial stack, vDSO, vvar, eager data) into owned stage-2 windows,
//! retains the lazy ELF byte sources and executable identity in
//! `SoftChildPhysical`, and stages/seals the preparation in
//! `ExecPreparations<PreparedSoftExecSuccessor>`.
//!
//! Every refusal, cancellation, or carrier teardown releases all owned stage-2
//! windows and unpublished ASIDs linearly so nothing leaks on early return.

use std::num::NonZeroU64;
use std::sync::Arc;

use carrick_aarch64::fork_crossing::{ArmPreparedExecSuccessor, WakeEffects};
use carrick_aarch64::owner_fork::NativeChildPhysical;
use carrick_aarch64::persistent::{Aarch64NativeService as _, RetainedNativeService};
use carrick_aarch64::stage1_authority::STAGE1_TABLE_ARENA_SIZE;
use carrick_el1_abi::service::{
    ExecSuccessorBacking, ExecSuccessorEntry, ServiceFailureCode, ServiceOperation, ServiceRequest,
};
use carrick_el1_abi::{
    AARCH64_STAGE1_TABLE_POOL_BASE, AARCH64_STAGE1_TABLE_POOL_SIZE, EL1_REGION_BASE,
    EL1_REGION_SIZE, ReservationMm,
};
use carrick_guest_arch::{AARCH64_USER_VA_END, RootGpa, UserVa};
use carrick_hal::asid::{AsidAllocator, AsidGeneration, UnpublishedAsid};
use carrick_hal::exec_owner::ExecRetireReason;
use carrick_hal::fork_stock::{ExecutableIdentity, HostBackingRetention};
use carrick_hal::{MemPerms, TrapError};
use carrick_mem::memory::{
    AARCH64_LINUX_PAGE_TABLE_LAYOUT, AddressSpace, LINUX_EL1_KERNEL_BASE, LINUX_EL1_KERNEL_SIZE,
    LINUX_HEAP_BASE, LINUX_HEAP_SIZE, LINUX_MMAP_BASE, LINUX_PAGE_TABLES_BASE,
    LINUX_PAGE_TABLES_SIZE, apply_image_page_spans, mmap_arena_size,
    overlaps_fresh_image_sealed_window, provision_el1_stack_guards, seal_fresh_image_windows,
    seal_unowned_user_space, stage1_hvpatch_page_tables,
};
use carrick_mmu_core::aarch64::{PageTableManager, UserLeafAccess};
use carrick_softcpu_aarch64::GUEST_CPU_PROFILE;

use super::{SOFT_FORK_TABLE_ARENAS, SoftChildPhysical, SoftForkStock};
use crate::facade::owner_fork::{SOFT_OWNER_FORK_SEAL, SoftNativeOwner};
use crate::facade::{GUEST_PAGE_BYTES, SoftStage2, soft_carrier_broken};

const LINUX_AT_NULL: u64 = 0;
const LINUX_AT_HWCAP: u64 = 16;
const LINUX_AT_HWCAP2: u64 = 26;

/// A prepared AArch64 native-exec successor image ready to be installed into
/// soft stage-2 windows and stage-1 page tables.
pub struct SoftNativeExecImage {
    pub address_space: AddressSpace,
    pub lazy_regions: Vec<(u64, u64)>,
    pub sources: Vec<Arc<dyn HostBackingRetention>>,
    pub executable: Arc<dyn ExecutableIdentity>,
    /// The run root's exec only: its Kernel half, which the exec owner's row
    /// carries to the root's settlement (#4225).
    pub root: Option<super::SoftRootExecLoad>,
}

/// Unpublished soft AArch64 native-exec successor staged in `ExecPreparations`.
/// Must either be consumed by `GRANT_OP_EXEC_ADOPT` or released linearly via
/// [`Self::release_in`] on cancel, publish-cancel, or carrier teardown.
pub(crate) struct PreparedSoftExecSuccessor {
    physical: SoftChildPhysical,
    asid: UnpublishedAsid,
    root: RootGpa,
    entry: u64,
    stack_pointer: u64,
}

impl PreparedSoftExecSuccessor {
    pub(crate) fn prepared_asid(&self) -> AsidGeneration {
        self.asid.generation()
    }

    pub(crate) fn root(&self) -> RootGpa {
        self.root
    }

    pub(crate) fn entry(&self) -> u64 {
        self.entry
    }

    pub(crate) fn stack_pointer(&self) -> u64 {
        self.stack_pointer
    }

    /// Release all owned stage-2 windows (stage-1 table slot + eager user
    /// mappings) and any pins linearly in `stage2`; dropping `self.asid`
    /// returns the unpublished ASID to the carrier's allocator.
    pub(crate) fn release_in(self, stage2: &mut SoftStage2) {
        let Self { physical, asid, .. } = self;
        drop(asid);
        release_soft_child_physical(physical, stage2);
    }
}

// SAFETY: `PreparedSoftExecSuccessor` holds soft A64's real staged stage-1
// successor tables, ASID reservation, and owned stage-2 physical backings
// matching the sealed exec manifest.
unsafe impl ArmPreparedExecSuccessor<SoftChildPhysical> for PreparedSoftExecSuccessor {
    fn root(&self) -> RootGpa {
        self.root
    }

    fn entry(&self) -> u64 {
        self.entry
    }

    fn stack_pointer(&self) -> u64 {
        self.stack_pointer
    }

    fn consume(self) -> (SoftChildPhysical, AsidGeneration) {
        (self.physical, self.asid.publish())
    }
}

/// Release a `SoftChildPhysical` linearly in `stage2`.
pub(crate) fn release_soft_child_physical(physical: SoftChildPhysical, stage2: &mut SoftStage2) {
    physical.release_with_backings(&SOFT_OWNER_FORK_SEAL, stage2, |stage2, backing| {
        if let Err(error) = backing.release_unused_in(stage2) {
            soft_carrier_broken(format_args!(
                "soft exec physical backing release refused: {error:?}"
            ));
        }
    });
}

/// Mask `AT_HWCAP` and `AT_HWCAP2` in the initial user stack's auxv so a
/// dynamically or statically linked AArch64 successor probes only CPU features
/// implemented by the soft AArch64 interpreter (`GUEST_CPU_PROFILE`).
fn patch_soft_exec_auxv(image: &mut AddressSpace) -> Result<(), TrapError> {
    let Some(sp) = image.initial_stack_pointer() else {
        return Ok(());
    };
    let stack_idx = image
        .regions()
        .iter()
        .position(|r| sp >= r.start && sp < r.end)
        .ok_or_else(|| TrapError::Hypervisor(format!("soft exec SP {sp:#x} outside regions")))?;
    let region_start = image.regions()[stack_idx].start;
    let bytes = image
        .region_bytes_mut(stack_idx)
        .ok_or_else(|| TrapError::Hypervisor("soft exec missing stack bytes".into()))?;
    let sp_off = usize::try_from(sp - region_start)
        .map_err(|_| TrapError::Hypervisor("soft exec SP offset overflow".into()))?;
    let read_u64_at = |buf: &[u8], off: usize| -> Result<u64, TrapError> {
        let slice = buf.get(off..off.saturating_add(8)).ok_or_else(|| {
            TrapError::Hypervisor(format!("soft exec auxv truncated at {off:#x}"))
        })?;
        let mut word = [0u8; 8];
        word.copy_from_slice(slice);
        Ok(u64::from_le_bytes(word))
    };
    let argc = usize::try_from(read_u64_at(bytes, sp_off)?)
        .map_err(|_| TrapError::Hypervisor("soft exec argc overflow".into()))?;
    let mut cursor = sp_off
        .checked_add((1usize.saturating_add(argc).saturating_add(1)).saturating_mul(8))
        .ok_or_else(|| TrapError::Hypervisor("soft exec argv cursor overflow".into()))?;
    loop {
        let env_ptr = read_u64_at(bytes, cursor)?;
        cursor = cursor
            .checked_add(8)
            .ok_or_else(|| TrapError::Hypervisor("soft exec envp cursor overflow".into()))?;
        if env_ptr == 0 {
            break;
        }
    }
    let hwcap = GUEST_CPU_PROFILE.hwcap().bits();
    let hwcap2 = GUEST_CPU_PROFILE.hwcap2().bits();
    loop {
        let tag = read_u64_at(bytes, cursor)?;
        let val_off = cursor
            .checked_add(8)
            .ok_or_else(|| TrapError::Hypervisor("soft exec auxv value offset overflow".into()))?;
        if tag == LINUX_AT_HWCAP {
            let slot = bytes
                .get_mut(val_off..val_off.saturating_add(8))
                .ok_or_else(|| {
                    TrapError::Hypervisor(format!(
                        "soft exec auxv AT_HWCAP truncated at {val_off:#x}"
                    ))
                })?;
            slot.copy_from_slice(&hwcap.to_le_bytes());
        } else if tag == LINUX_AT_HWCAP2 {
            let slot = bytes
                .get_mut(val_off..val_off.saturating_add(8))
                .ok_or_else(|| {
                    TrapError::Hypervisor(format!(
                        "soft exec auxv AT_HWCAP2 truncated at {val_off:#x}"
                    ))
                })?;
            slot.copy_from_slice(&hwcap2.to_le_bytes());
        }
        cursor = cursor
            .checked_add(16)
            .ok_or_else(|| TrapError::Hypervisor("soft exec auxv cursor overflow".into()))?;
        if tag == LINUX_AT_NULL {
            break;
        }
    }
    Ok(())
}

fn overlaps(start: u64, end: u64, other_start: u64, other_end: u64) -> bool {
    start < other_end && other_start < end
}

fn is_carrier_owned_range(start: u64, end: u64) -> bool {
    start >= AARCH64_USER_VA_END
        || overlaps(
            start,
            end,
            EL1_REGION_BASE,
            EL1_REGION_BASE + EL1_REGION_SIZE,
        )
        || overlaps(
            start,
            end,
            LINUX_EL1_KERNEL_BASE,
            LINUX_EL1_KERNEL_BASE + LINUX_EL1_KERNEL_SIZE,
        )
        || overlaps(
            start,
            end,
            LINUX_PAGE_TABLES_BASE,
            LINUX_PAGE_TABLES_BASE + LINUX_PAGE_TABLES_SIZE,
        )
        || overlaps(
            start,
            end,
            LINUX_MMAP_BASE,
            LINUX_MMAP_BASE + mmap_arena_size(),
        )
        || overlaps(
            start,
            end,
            AARCH64_STAGE1_TABLE_POOL_BASE,
            AARCH64_STAGE1_TABLE_POOL_BASE + AARCH64_STAGE1_TABLE_POOL_SIZE,
        )
}

/// A carrier-wide window of a fresh image (`FRESH_IMAGE_SEALED_WINDOWS`
/// other than the per-process heap: the `MAP_SHARED` aperture, the private
/// overlay, the alias and Rosetta IPA windows). Boot maps each once for the
/// whole carrier, at its identity IPA; a successor's tables reach that same
/// backing, sealed, rather than a fresh copy of it.
fn is_carrier_wide_window(start: u64, end: u64) -> bool {
    overlaps_fresh_image_sealed_window(start, end)
        && !overlaps(
            start,
            end,
            LINUX_HEAP_BASE,
            LINUX_HEAP_BASE + LINUX_HEAP_SIZE,
        )
}

/// First 2 MiB slot in `AARCH64_STAGE1_TABLE_POOL_BASE` reserved for soft
/// native-exec successor roots (after fork-stock slots `0..SOFT_FORK_TABLE_ARENAS`
/// and the root's relocated slot `SOFT_FORK_TABLE_ARENAS`).
pub(crate) fn soft_exec_table_pool_bounds() -> (u64, u64) {
    let start = AARCH64_STAGE1_TABLE_POOL_BASE
        + (SOFT_FORK_TABLE_ARENAS as u64 + 1) * STAGE1_TABLE_ARENA_SIZE;
    let end = AARCH64_STAGE1_TABLE_POOL_BASE + AARCH64_STAGE1_TABLE_POOL_SIZE;
    (start, end)
}

/// Stage one prepared AArch64 successor image into `stage2`, building its
/// stage-1 root table and mapping every non-lazy user region. On any error,
/// every stage-2 window allocated by this call is released linearly before
/// returning.
pub(crate) fn prepare_soft_exec_successor(
    stage2: &mut SoftStage2,
    asids: &AsidAllocator,
    mut image: SoftNativeExecImage,
) -> Result<PreparedSoftExecSuccessor, TrapError> {
    patch_soft_exec_auxv(&mut image.address_space)?;
    let entry = image.address_space.entry();
    let stack_pointer = image.address_space.initial_stack_pointer().ok_or_else(|| {
        TrapError::Hypervisor("soft native exec successor has no initial stack".into())
    })?;

    let mut owned_backings: Vec<SoftNativeOwner> = Vec::new();
    let result = (|| -> Result<PreparedSoftExecSuccessor, TrapError> {
        // 1. Allocate a 2 MiB stage-1 root slot inside the EL1-mapped table pool.
        let (pool_start, pool_end) = soft_exec_table_pool_bounds();
        let (table_host, root, table_owner) =
            stage2.allocate_owned_table_slot(pool_start, pool_end)?;
        owned_backings.push(table_owner);

        // 2. Map every non-lazy user region into an owned stage-2 window.
        let is_lazy = |start: u64, end: u64| {
            image
                .lazy_regions
                .iter()
                .any(|&(lazy_start, lazy_end)| overlaps(start, end, lazy_start, lazy_end))
        };
        struct MappedUserRegion {
            va: u64,
            ipa: u64,
            len: u64,
            writable: bool,
            executable: bool,
        }
        let mut mapped_regions: Vec<MappedUserRegion> = Vec::new();
        let rw = MemPerms {
            read: true,
            write: true,
            exec: false,
        };
        for region in image.address_space.regions() {
            if region.is_empty()
                || is_carrier_owned_range(region.start, region.end)
                || is_lazy(region.start, region.end)
            {
                continue;
            }
            let len = region.len();
            if !region.start.is_multiple_of(GUEST_PAGE_BYTES)
                || !len.is_multiple_of(GUEST_PAGE_BYTES)
            {
                return Err(TrapError::Hypervisor(format!(
                    "soft exec unaligned user region {:#x}..{:#x}",
                    region.start, region.end
                )));
            }
            // A carrier-wide window keeps the carrier's boot backing (its
            // identity IPA), as HVF's exec rebuild keeps the global frames:
            // a fresh copy would split the window from every other image's
            // view of it, and its 4 KiB-aligned backing would map the 2 GiB
            // aperture leaf by leaf past the successor's table slot. Its
            // leaves are sealed below (`seal_fresh_image_windows`).
            if is_carrier_wide_window(region.start, region.end)
                && region.bytes().is_empty()
                && usize::try_from(len)
                    .ok()
                    .and_then(|bytes| stage2.host_ptr(region.start, bytes))
                    .is_some()
            {
                mapped_regions.push(MappedUserRegion {
                    va: region.start,
                    ipa: region.start,
                    len,
                    writable: region.perms.write,
                    executable: region.perms.execute,
                });
                continue;
            }
            let (host, ipa, owner) =
                stage2.allocate_owned_backing_aligned(len, GUEST_PAGE_BYTES, rw)?;
            owned_backings.push(owner);
            let payload = region.bytes();
            let copy_len = payload.len().min(len as usize);
            if copy_len > 0 {
                // SAFETY: `host` points to `len` newly allocated zeroed bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(payload.as_ptr(), host.as_ptr(), copy_len);
                }
            }
            if region.perms.execute {
                stage2.publish_user_executable(ipa, len).map_err(|error| {
                    TrapError::Hypervisor(format!(
                        "soft exec publish executable region {:#x}: {error:?}",
                        region.start
                    ))
                })?;
            }
            mapped_regions.push(MappedUserRegion {
                va: region.start,
                ipa,
                len,
                writable: region.perms.write,
                executable: region.perms.execute,
            });
        }

        // 3. Build the fresh stage-1 page table image using the shared neutral builder.
        let mut page_tables = PageTableManager::new(
            stage1_hvpatch_page_tables(),
            LINUX_PAGE_TABLES_BASE,
            AARCH64_LINUX_PAGE_TABLE_LAYOUT,
        );
        page_tables
            .rebase(root.address().raw(), None)
            .map_err(|error| {
                TrapError::Hypervisor(format!("rebase soft exec page tables: {error:?}"))
            })?;
        // Map EL1's primary stage-1 table alias (`AARCH64_STAGE1_TABLES_ALIAS_BASE`)
        // to this successor's allocated 2 MiB root slot in the table pool,
        // matching `Stage1Authority::publish_initial_table_root` and HVF
        // `execve_rebuild`: EL1's `memory.rs` walks and edits the current MM's
        // primary tables through this alias (CPython libregrtest vfork+execve).
        page_tables
            .map_kernel_data_aliased(
                carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE,
                root.address().raw(),
                carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE,
                None,
            )
            .map_err(|error| {
                TrapError::Hypervisor(format!("map soft exec stage-1 tables alias: {error:?}"))
            })?;
        // Isolate the per-process identity page (`LINUX_IDENTITY_PAGE_BASE`) on
        // its own zeroed backing so `IDENTITY_OFF_SHIM_ENABLED == 0`: otherwise
        // the successor inherits the root's identity page (pid=1, shim=1) from
        // `stage1_hvpatch_page_tables()` and `getpid()` returns the root's PID.
        let (_identity_host, identity_ipa, identity_owner) = stage2
            .allocate_owned_backing_aligned(
                carrick_mem::memory::LINUX_IDENTITY_PAGE_SIZE,
                GUEST_PAGE_BYTES,
                rw,
            )?;
        owned_backings.push(identity_owner);
        page_tables
            .map_kernel_data_aliased(
                carrick_mem::memory::LINUX_IDENTITY_PAGE_BASE,
                identity_ipa,
                carrick_mem::memory::LINUX_IDENTITY_PAGE_SIZE,
                None,
            )
            .map_err(|error| {
                TrapError::Hypervisor(format!("map soft exec identity page: {error:?}"))
            })?;
        for mapped in &mapped_regions {
            page_tables
                .map_aliased(
                    mapped.va,
                    mapped.ipa,
                    mapped.len,
                    UserLeafAccess {
                        writable: mapped.writable,
                        executable: mapped.executable,
                    },
                    None,
                )
                .map_err(|error| {
                    TrapError::Hypervisor(format!(
                        "map soft exec VA {:#x} -> IPA {:#x}: {error:?}",
                        mapped.va, mapped.ipa
                    ))
                })?;
        }
        page_tables
            .reserve_placeholder(LINUX_MMAP_BASE, mmap_arena_size() as usize, None)
            .map_err(|error| {
                TrapError::Hypervisor(format!("reserve soft exec mmap arena: {error:?}"))
            })?;
        page_tables.declare_offline_private_image();
        page_tables
            .clear_offline_fork_range(LINUX_MMAP_BASE, mmap_arena_size() as usize)
            .map_err(|error| {
                TrapError::Hypervisor(format!("clear soft exec mmap arena: {error:?}"))
            })?;
        for &(start, end) in &image.lazy_regions {
            page_tables
                .clear_offline_fork_range(start, (end - start) as usize)
                .map_err(|error| {
                    TrapError::Hypervisor(format!(
                        "clear soft exec lazy region {start:#x}..{end:#x}: {error:?}"
                    ))
                })?;
        }
        page_tables.declare_live_hardware_image();

        let ro_spans: Vec<_> = image
            .address_space
            .ro_spans()
            .iter()
            .copied()
            .filter(|span| !is_lazy(span.start, span.start + span.len))
            .collect();
        let rw_spans: Vec<_> = image
            .address_space
            .rw_spans()
            .iter()
            .copied()
            .filter(|span| !is_lazy(span.start, span.start + span.len))
            .collect();
        apply_image_page_spans(&mut page_tables, &ro_spans, &rw_spans).map_err(|error| {
            TrapError::Hypervisor(format!("apply soft exec PT_LOAD spans: {error}"))
        })?;
        for mapped in &mapped_regions {
            if page_tables.translate(mapped.va) != Some(mapped.ipa) {
                return Err(TrapError::Hypervisor(format!(
                    "soft exec translation mismatch for VA {:#x}: expected {:#x}",
                    mapped.va, mapped.ipa
                )));
            }
        }
        if page_tables.translate(carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE)
            != Some(root.address().raw())
        {
            return Err(TrapError::Hypervisor(format!(
                "soft exec stage-1 tables alias mismatch: expected {:#x}",
                root.address().raw()
            )));
        }
        seal_fresh_image_windows(&mut page_tables).map_err(|error| {
            TrapError::Hypervisor(format!("seal soft exec carrier windows: {error:?}"))
        })?;
        let owned_va_ranges: Vec<(u64, u64)> = mapped_regions
            .iter()
            .map(|m| (m.va, m.va.saturating_add(m.len)))
            .collect();
        seal_unowned_user_space(&mut page_tables, &owned_va_ranges).map_err(|error| {
            TrapError::Hypervisor(format!("seal soft exec unowned user space: {error:?}"))
        })?;
        carrick_aarch64::engine::reserve_hvpatch_process_apertures(&mut page_tables).map_err(
            |error| TrapError::Hypervisor(format!("reserve soft exec apertures: {error:?}")),
        )?;
        page_tables
            .provision_cow_copy_window(None)
            .map_err(|error| {
                TrapError::Hypervisor(format!("provision soft exec COW copy window: {error:?}"))
            })?;
        provision_el1_stack_guards(&mut page_tables, None).map_err(|error| {
            TrapError::Hypervisor(format!("provision soft exec stack guards: {error:?}"))
        })?;
        let table_bytes = page_tables.into_occupied_bytes().map_err(|error| {
            TrapError::Hypervisor(format!("soft exec stage-1 into_occupied_bytes: {error:?}"))
        })?;
        if table_bytes.len() > STAGE1_TABLE_ARENA_SIZE as usize {
            return Err(TrapError::Hypervisor(format!(
                "soft exec stage-1 tables exceed 2 MiB slot: {} bytes",
                table_bytes.len()
            )));
        }
        // SAFETY: `table_host` points to `STAGE1_TABLE_ARENA_SIZE` zeroed bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                table_bytes.as_ptr(),
                table_host.as_ptr(),
                table_bytes.len(),
            );
        }

        // 4. Allocate an unpublished ASID and assemble physical custody.
        let asid = asids
            .allocate_unpublished()
            .map_err(|error| TrapError::Hypervisor(format!("soft exec ASID: {error}")))?;
        let mut physical = NativeChildPhysical::with_owned_backings(
            &SOFT_OWNER_FORK_SEAL,
            core::mem::take(&mut owned_backings),
        );
        physical.sources_mut().bind_executable(image.executable);
        for source in image.sources {
            physical.sources_mut().inherit(source);
        }
        Ok(PreparedSoftExecSuccessor {
            physical,
            asid,
            root,
            entry,
            stack_pointer,
        })
    })();

    if result.is_err() {
        for backing in owned_backings {
            let _ = backing.release_unused_in(stage2);
        }
    }
    result
}

/// Serve one `ServiceOperation::Exec` native-service ticket on soft A64.
/// Claims a preparation receipt, calls `prepare_image` to load the AArch64 ELF
/// and import its lazy rows into the successor's reservation root, builds the
/// successor's stage-2 windows and stage-1 tables, seals the manifest, and
/// publishes the receipt into the ring. Any refusal or pre-delivery
/// cancellation retires the preparation and releases every allocated stage-2
/// window linearly.
pub(crate) fn serve_soft_native_child_exec<P: Send + 'static, R: Send + 'static>(
    stage2: &mut SoftStage2,
    stock: &SoftForkStock,
    service: RetainedNativeService<P, R>,
    prepare_image: impl FnOnce(
        ServiceRequest,
        &[u8],
        ReservationMm,
    ) -> Result<SoftNativeExecImage, ServiceFailureCode>,
) -> Result<WakeEffects, TrapError> {
    let request = service.request();
    if !matches!(request.operation, ServiceOperation::Exec { .. }) {
        return service.refuse();
    }
    let Some(payload) = service.exec_payload().map(<[u8]>::to_vec) else {
        return service.refuse();
    };
    let Some((successor_mm, root_generation)) = service.exec_manifest_proposal() else {
        return service.refuse();
    };
    let receipt =
        match stock.claim_exec_preparation(request.identity, successor_mm, root_generation) {
            Ok(receipt) => receipt,
            Err(error) => {
                stock.note_exec_refusal("claim_exec_preparation", &error);
                return service.complete_exec_failure(
                    ServiceFailureCode::new(11).unwrap_or(ServiceFailureCode::MINIMUM),
                );
            }
        };
    let mut image = match prepare_image(request, &payload, successor_mm) {
        Ok(image) => image,
        Err(failure) => {
            stock.note_exec_refusal("prepare_image", &failure);
            stock.retire_exec_preparation(receipt, ExecRetireReason::Refused, stage2);
            return service.complete_exec_failure(failure);
        }
    };
    // The root's Kernel half rides the exec owner's row from here, and
    // retires with it on any refusal or cancellation (#4225).
    if let Some(root) = image.root.take()
        && !stock.attach_root_exec_load(receipt, root)
    {
        stock.note_exec_refusal("attach_root_exec_load", &receipt);
        stock.retire_exec_preparation(receipt, ExecRetireReason::Refused, stage2);
        return service.complete_exec_failure(
            ServiceFailureCode::new(12).unwrap_or(ServiceFailureCode::MINIMUM),
        );
    }
    let asids = stock.asids();
    let prepared = match prepare_soft_exec_successor(stage2, &asids, image) {
        Ok(prepared) => prepared,
        Err(error) => {
            stock.note_exec_refusal("prepare_soft_exec_successor", &error);
            stock.retire_exec_preparation(receipt, ExecRetireReason::Refused, stage2);
            return service.complete_exec_failure(
                ServiceFailureCode::new(12).unwrap_or(ServiceFailureCode::MINIMUM),
            );
        }
    };
    let asid = prepared.prepared_asid();
    let Some(asid_generation) = NonZeroU64::new(asid.generation()) else {
        stock.note_exec_refusal("asid_generation", &asid.generation());
        prepared.release_in(stage2);
        stock.retire_exec_preparation(receipt, ExecRetireReason::Refused, stage2);
        return service.complete_exec_failure(
            ServiceFailureCode::new(12).unwrap_or(ServiceFailureCode::MINIMUM),
        );
    };
    let backing = ExecSuccessorBacking {
        root: prepared.root(),
        asid: asid.asid(),
        asid_generation,
    };
    let entry = ExecSuccessorEntry {
        entry: UserVa::new(prepared.entry()),
        stack_pointer: UserVa::new(prepared.stack_pointer()),
    };
    let mut staged = Some(prepared);
    let stage2 = core::cell::RefCell::new(stage2);
    let result = service.publish_exec_prepared(
        receipt,
        successor_mm,
        root_generation,
        backing,
        entry,
        || {
            let Some(prepared) = staged.take() else {
                return Err(TrapError::Hypervisor("soft exec staged once".into()));
            };
            stock.seal_exec_preparation(receipt, prepared).map_err(|p| {
                (*p).release_in(&mut stage2.borrow_mut());
                TrapError::Hypervisor("soft exec owner refused seal".into())
            })
        },
        || {
            stock.retire_exec_preparation(
                receipt,
                ExecRetireReason::PublishCancelled,
                &mut stage2.borrow_mut(),
            );
        },
    );
    let stage2 = stage2.into_inner();
    if let Some(unsealed) = staged {
        unsealed.release_in(stage2);
        stock.retire_exec_preparation(receipt, ExecRetireReason::Refused, stage2);
    }
    result
}

#[cfg(test)]
mod tests;
