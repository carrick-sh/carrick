//! In-guest EL1 fault handling and dispatch.

use carrick_core::mm::fault::FaultWindowRefusal;
use carrick_el1_abi::{
    Action, Counters, CurrentTask, FrameGrantMailbox, FrameGrantMailboxes, ReservationIncarnation,
    TrapFrame,
};
use carrick_guest_arch::SegvCause;
use carrick_mmu_core::aarch64::descriptor_txn::{
    DescriptorOutcome, DescriptorReceipt, DescriptorTxnSlot,
};
use carrick_mmu_core::aarch64::{GuestPreparedCommit, GuestPreparedCommitError, LeafAccess};
use carrick_sched_core::spaces::notification::SpaceAccess;
use core::num::NonZeroU64;
#[cfg(any(test, target_os = "none"))]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering;

/// The host now owns frame-grant publication; EL1 has no publication error.
pub fn panic_publication_detail() -> u64 {
    0
}

pub use carrick_core::mm::fault::{
    RootMappingIncarnation, request_lazy_frames, root_fault_admission, root_mapping_incarnation,
};

/// Decode an EL0 translation fault that can be satisfied by publishing fresh
/// anonymous backing. Permission faults name an already-mapped page and must
/// follow the protection/COW path; requesting another frame for them adds a
/// host round trip and can never authorize the denied access.
fn frame_grant_access(esr: u64) -> Option<u64> {
    let ec = (esr >> 26) & 0x3f;
    let dfsc = esr & 0x3f;
    if !matches!(ec, 0x20 | 0x21 | 0x24 | 0x25) || !(0x04..=0x07).contains(&dfsc) {
        return None;
    }
    Some(if matches!(ec, 0x20 | 0x21) {
        4
    } else if esr & (1 << 6) != 0 {
        2
    } else {
        1
    })
}

fn prepared_fault_access(esr: u64) -> Option<LeafAccess> {
    let ec = (esr >> 26) & 0x3f;
    let status = esr & 0x3f;
    if !(0x04..=0x07).contains(&status) {
        return None;
    }
    match ec {
        0x20 | 0x21 => Some(LeafAccess::Execute),
        0x24 | 0x25 if esr & (1 << 6) != 0 => Some(LeafAccess::Write),
        0x24 | 0x25 => Some(LeafAccess::Read),
        _ => None,
    }
}

/// The guest fault policy's input after the native entry leaf has classified
/// its own fault encoding. No ISA syndrome is interpreted by the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultClass {
    Translation {
        access: LeafAccess,
        grant_access: u64,
    },
    WritePermission,
    Protection(LeafAccess),
    Other,
}

fn arm_fault_class(esr: u64) -> FaultClass {
    if is_write_permission_fault(esr) {
        return FaultClass::WritePermission;
    }
    match (prepared_fault_access(esr), frame_grant_access(esr)) {
        (Some(access), Some(grant_access)) => FaultClass::Translation {
            access,
            grant_access,
        },
        _ => FaultClass::Other,
    }
}

fn x86_fault_class(fault: carrick_guest_arch::FaultInfo) -> FaultClass {
    use carrick_guest_arch::Access;
    if fault.address.raw() >= (1 << 47) {
        return FaultClass::Other;
    }
    use carrick_guest_arch::FaultCause;
    match (fault.cause, fault.access) {
        // The policy already answered it: nothing here may serve it again.
        (FaultCause::Declined(_) | FaultCause::HostOwned, _) => FaultClass::Other,
        (FaultCause::Permission, Access::Write) => FaultClass::WritePermission,
        (FaultCause::Permission, Access::Read) => FaultClass::Protection(LeafAccess::Read),
        (FaultCause::Permission, Access::Execute) => FaultClass::Protection(LeafAccess::Execute),
        (FaultCause::Translation, Access::Read) => FaultClass::Translation {
            access: LeafAccess::Read,
            grant_access: 1,
        },
        (FaultCause::Translation, Access::Write) => FaultClass::Translation {
            access: LeafAccess::Write,
            grant_access: 2,
        },
        (FaultCause::Translation, Access::Execute) => FaultClass::Translation {
            access: LeafAccess::Execute,
            grant_access: 4,
        },
    }
}

/// Decode an EL0 write permission fault that can be satisfied by in-guest COW resolution.
pub fn is_write_permission_fault(esr: u64) -> bool {
    let ec = (esr >> 26) & 0x3f;
    let dfsc = esr & 0x3f;
    let is_write = (esr & (1 << 6)) != 0;
    matches!(ec, 0x24 | 0x25) && is_write && matches!(dfsc, 0x0c..=0x0f)
}

pub use carrick_core::mm::transfer::resolver::{
    CowResolution, CowResolver, NoopCowResolver, NoopPreparedResolver, PreparedPageResolver,
};

/// The hardware fault path and VM-free arena witnesses share this settlement.
/// A failed rollback is fatal: the caller cannot resume or forward a fault with
/// indeterminate live translations.
#[cfg(any(target_os = "none", test, feature = "host-test"))]
pub fn handle_cow_outcome(
    outcome: Result<crate::cow::GuestCowOutcome, crate::cow::CowError>,
    completion: &mut Option<carrick_el1_abi::CowGrantCompletion>,
) -> CowResolution {
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(crate::cow::CowError::Indeterminate) => crate::substrate::ring_fatal!(
            carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
            "el1::fault",
            "EL1 COW translation state indeterminate: failed rollback or alias restore"
        ),
        Err(crate::cow::CowError::Corrupt) => crate::substrate::ring_fatal!(
            carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
            "el1::fault",
            "EL1 COW descriptor state corrupt"
        ),
        Err(crate::cow::CowError::Internal) => crate::substrate::ring_fatal!(
            carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
            "el1::fault",
            "EL1 COW internal invariant violation"
        ),
        Err(crate::cow::CowError::Refused) => return CowResolution::Refused(None),
    };
    *completion = match outcome {
        crate::cow::GuestCowOutcome::Resolved(completion) => Some(completion),
        _ => None,
    };
    match outcome {
        crate::cow::GuestCowOutcome::Declined(carrick_el1_abi::CowDecline::PoolEmpty) => {
            CowResolution::NeedsSupply
        }
        crate::cow::GuestCowOutcome::Declined(reason) => CowResolution::Refused(Some(reason)),
        crate::cow::GuestCowOutcome::ResidencyCapacity => CowResolution::NeedsResidency,
        crate::cow::GuestCowOutcome::Resolved(_) | crate::cow::GuestCowOutcome::AlreadyWritable => {
            CowResolution::Resolved
        }
    }
}

pub struct PreparedFaultPath<
    'a, P: PreparedPageResolver,
    G: carrick_core::mm::reservation::ReservationGeometry = crate::memory::reservations::NativeReservationGeometry,
> {
    pub residency: &'a carrick_el1_abi::FrameGrantResidencyTable,
    pub resolver: &'a mut P,
    /// The shared reservation roots. A delegated MM's prepared backing may
    /// include first-touch stock over root holes: it is committed only where
    /// the root holds a node that permits the access.
    pub roots: Option<&'a carrick_core::mm::reservation::SharedReservations<carrick_personality_linux::mm::LinuxReservationPolicy, G>>,
    pub file_slots: Option<&'a carrick_el1_abi::MmPortalSlots>,
}

#[cfg(target_os = "none")]
pub struct HardwarePreparedResolver;

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const fn hardware_inherited_prepared_supply() -> bool {
    true
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) fn hardware_live_ttbr() -> u64 {
    crate::isa::aarch64::hardware_live_ttbr()
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
fn hardware_target_table_window(
    target: u64,
) -> Option<carrick_mmu_core::aarch64::descriptor_txn::TableWindow> {
    carrick_el1_abi::service_target_table_window(hardware_live_ttbr(), target)
}

/// Only the executing slot uses its pair, so local ASID-0 invalidation is
/// sufficient and never flushes another executor's maintenance translations.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
struct ServiceCopyMaintenance;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl carrick_mmu_core::aarch64::descriptor_txn::TableMaintenance for ServiceCopyMaintenance {
    fn publish_barrier(&self) {
        unsafe {
            core::arch::asm!("dsb ishst", options(nostack));
        }
    }
    fn invalidate_range(&self, va: u64, len: u64) {
        unsafe {
            core::arch::asm!("dsb ishst", options(nostack));
            for page in (va..va + len).step_by(4096) {
                core::arch::asm!("tlbi vae1, {}", in(reg) page >> 12, options(nostack));
            }
            core::arch::asm!("dsb ish", "isb", options(nostack));
        }
    }
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl PreparedPageResolver for HardwarePreparedResolver {
    fn select_backing_window(
        &mut self,
        root: u64,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<
        carrick_el1_abi::PortalGrantWindow,
        carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
    > {
        use carrick_mmu_core::aarch64::descriptor_txn::{DescriptorRefusal, PrimaryTableWords};
        let table = hardware_target_table_window(root).ok_or(DescriptorRefusal::BadRange)?;
        // SAFETY: the shared fault owner retains the target MM editor; the
        // current primary alias and admitted pool remain mapped throughout.
        let words = unsafe {
            PrimaryTableWords::new(
                table.words,
                table.physical_base,
                carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE as usize,
                &ServiceCopyMaintenance,
            )
            .and_then(|words| words.with_window(carrick_el1_abi::stage1_table_pool_window()))
        }?;
        carrick_core::mm::frames::select_backing_window::<carrick_mmu_core::owner_mmu::Aarch64Mmu, _>(
            &words, root, window,
        )
    }
    fn commit_prepared(
        &mut self,
        ttbr0: u64,
        va: u64,
        expected_ipa: u64,
        access: LeafAccess,
    ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
        let table =
            hardware_target_table_window(ttbr0).ok_or(GuestPreparedCommitError::NotPrepared)?;
        let outcome = unsafe {
            carrick_mmu_core::aarch64::commit_existing_el1_prepared_page(
                table.words,
                ttbr0 & TTBR_BADDR_MASK,
                carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE as usize,
                Some(carrick_el1_abi::stage1_table_pool_window()),
                va,
                expected_ipa,
                access,
            )?
        };
        let mut cpu = crate::substrate::sched::HardwareCpu;
        crate::substrate::sched::ThreadCpu::invalidate_asid(&mut cpu, ttbr0);
        Ok(outcome)
    }
    fn inherited_prepared_supply(&self) -> bool {
        hardware_inherited_prepared_supply()
    }
}

/// Invalidate this CPL0 CPU's TLB entry for the page holding `va` in the
/// live root.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[inline(always)]
pub fn invalidate_local_page(va: u64) {
    // SAFETY: INVLPG is local to this CPL0 CPU and the live root.
    unsafe {
        core::arch::asm!(
            "invlpg [{}]",
            in(reg) va & !4095,
            options(nostack, preserves_flags)
        )
    }
}

/// CPL0 publication of a host-backed prepared leaf while the shared fault
/// dispatcher holds this MM's exact guest editor.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub struct X86PreparedResolver<'a, W: carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords> {
    mm_key: NonZeroU64,
    words: &'a W,
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
static X86_EDIT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl<'a, W: carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords> X86PreparedResolver<'a, W> {
    /// # Safety
    /// The shared fault dispatcher must retain this MM's exact editor across
    /// each operation. words retains the owner-admitted table window and
    /// performs checked invalidation for its actual live address context.
    pub unsafe fn under_editor(mm_key: NonZeroU64, words: &'a W) -> Self {
        Self { mm_key, words }
    }

    fn admitted_root(
        &self,
        root_pa: u64,
    ) -> Result<carrick_guest_arch::RootGpa, GuestPreparedCommitError> {
        let root =
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(root_pa))
                .ok_or(GuestPreparedCommitError::BadAddress)?;
        if crate::isa::x86::hardware_live_root() != Ok(root) {
            return Err(GuestPreparedCommitError::BadAddress);
        }
        Ok(root)
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl<W: carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords> PreparedPageResolver
    for X86PreparedResolver<'_, W>
{
    fn select_backing_window(
        &mut self,
        root: u64,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<
        carrick_el1_abi::PortalGrantWindow,
        carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
    > {
        use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
        self.admitted_root(root)
            .map_err(|_| DescriptorRefusal::StaleRoot)?;
        carrick_core::mm::frames::select_backing_window::<carrick_mmu_core::x86::owner_mmu::X86Mmu, _>(
            self.words, root, window,
        )
    }
    fn commit_prepared(
        &mut self,
        root_pa: u64,
        va: u64,
        expected_pa: u64,
        access: LeafAccess,
    ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
        use carrick_guest_arch::{
            EditIntent, EditOperation, EditOwner, FrameGpa, GuestLen, UserRange, UserVa,
        };
        use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
        use carrick_mmu_core::x86::descriptor_txn::{
            Access, DescriptorOutcome, DescriptorTxn, InlineJournal, execute_descriptor_txn,
            resident_satisfies_publication,
        };
        let root = self.admitted_root(root_pa)?;
        let range = UserRange::checked(UserVa::new(va), GuestLen::new(4096))
            .ok_or(GuestPreparedCommitError::BadAddress)?;
        let expected = FrameGpa::new(expected_pa);
        let (fault_access, native_access) = match access {
            LeafAccess::Read => (carrick_guest_arch::Access::Read, Access::Read),
            LeafAccess::Write => (carrick_guest_arch::Access::Write, Access::Write),
            LeafAccess::Execute => (carrick_guest_arch::Access::Execute, Access::Execute),
        };
        let sequence = X86_EDIT_SEQUENCE
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or(GuestPreparedCommitError::BadAddress)?;
        // SAFETY: constructor and shared dispatch retain the exact editor;
        // live_root above authenticates the executing hardware context.
        let owner = unsafe { EditOwner::issue(root, self.mm_key, sequence) };
        let intent = EditIntent::checked(
            owner,
            range,
            EditOperation::Publish {
                expected,
                access: fault_access,
            },
            &[],
        )
        .ok_or(GuestPreparedCommitError::BadAddress)?;
        let txn = DescriptorTxn::from_intent(&intent)
            .map_err(|_| GuestPreparedCommitError::BadAddress)?;
        let receipt = execute_descriptor_txn(self.words, &txn, root, &mut InlineJournal::new());
        match receipt.outcome {
            DescriptorOutcome::Applied { .. } => Ok(GuestPreparedCommit::Committed),
            DescriptorOutcome::Refused(DescriptorRefusal::NotPrepared) => {
                if resident_satisfies_publication(
                    self.words,
                    root,
                    UserVa::new(va),
                    expected,
                    native_access,
                ) {
                    Ok(GuestPreparedCommit::AlreadyResident)
                } else {
                    Err(GuestPreparedCommitError::NotPrepared)
                }
            }
            DescriptorOutcome::Refused(DescriptorRefusal::WrongBacking) => {
                Err(GuestPreparedCommitError::WrongBacking)
            }
            DescriptorOutcome::Refused(DescriptorRefusal::PermissionDenied) => {
                Err(GuestPreparedCommitError::PermissionDenied)
            }
            DescriptorOutcome::Refused(DescriptorRefusal::MissingTable) => {
                Err(GuestPreparedCommitError::MissingTable)
            }
            DescriptorOutcome::Refused(DescriptorRefusal::TableOutsidePrimary) => {
                Err(GuestPreparedCommitError::TableOutsidePrimary)
            }
            DescriptorOutcome::Indeterminate(_) => Err(GuestPreparedCommitError::RollbackFailed),
            _ => Err(GuestPreparedCommitError::NotPrepared),
        }
    }

    fn inherited_prepared_supply(&self) -> bool {
        true
    }
}

/// Read the COW caller's exact root incarnation from its retained record.
/// A reused root GPA does not authorize an older or newer incarnation.
///
/// # Safety
/// The caller owns this stopped slot and its record for the entire snapshot.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub unsafe fn cow_address_for_record(
    zone: &carrick_sched_core::ZoneTables<carrick_sched_core::Aarch64ParkedContext>,
    task: &CurrentTask,
    slot: carrick_sched_core::SlotId,
    target: carrick_guest_arch::AddressContext<carrick_guest_arch::RootGpa>,
) -> Option<(
    carrick_el1_abi::ExecutionBinding,
    carrick_guest_arch::AddressContext<carrick_guest_arch::RootGpa>,
)> {
    let binding = carrick_core::entry::binding(&task.execution, &task.mm);
    let lane = zone.slot(slot);
    let record = zone.record(lane.current().or_else(|| lane.host_record())?);
    let identity = record.identity();
    // SAFETY: the caller retains exclusive custody of this stopped record.
    let source = unsafe { record.ctx_mut() }.address_context()?;
    (binding.issued()
        && identity.tid == binding.task.raw()
        && identity.generation == binding.generation.raw()
        && identity.serial == binding.thread_generation.raw()
        && identity.mm == binding.mm.raw()
        && lane.mm() == binding.mm.raw()
        && source.mm.raw().get() == binding.mm.raw()
        && source == target)
        .then_some((binding, source))
}

/// EL1 execution of host-submitted live descriptor transactions.
pub trait DescriptorTxnApplier {
    /// Claim and execute the submission in `slot` for `mm_key` against the
    /// live graph rooted at `ttbr0`'s table base, invalidating `ttbr0`'s ASID
    /// when the outcome stored anything, before the receipt is published
    /// (`ClaimedDescriptorTxn::complete`). The caller holds the exact editor.
    fn apply(
        &mut self,
        slot: &DescriptorTxnSlot,
        mm_key: u64,
        ttbr0: u64,
    ) -> Option<DescriptorReceipt>;
}

/// The descriptor-transaction slots EL1 serves, plus the executor.
pub struct DescriptorTxnPath<'a, X: DescriptorTxnApplier> {
    pub slots: &'a carrick_el1_abi::DescriptorTxnSlots,
    pub applier: &'a mut X,
}

#[cfg(target_os = "none")]
const TTBR_BADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) use crate::isa::arm_edit::El1TableMaintenance;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) struct El1TableMaintenance {
    pub(crate) ttbr0: u64,
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl carrick_mmu_core::aarch64::descriptor_txn::TableMaintenance for El1TableMaintenance {
    fn publish_barrier(&self) {
        let mut cpu = crate::substrate::sched::HardwareCpu;
        crate::substrate::sched::ThreadCpu::invalidate_asid(&mut cpu, self.ttbr0);
    }

    fn invalidate_range(&self, _va: u64, _len: u64) {
        let mut cpu = crate::substrate::sched::HardwareCpu;
        crate::substrate::sched::ThreadCpu::invalidate_asid(&mut cpu, self.ttbr0);
    }
}

/// Apply one claimed descriptor transaction against `words` and `residency`,
/// running `copy_cow_pages` for `DescriptorOp::CowRepoint` and `invalidate_asid`
/// before completing the slot receipt.
///
/// For `DescriptorOp::CowRepoint`, preclaim overlapping residency rows before
/// copying or mutating descriptors, commit the retirement only when the repoint
/// applies, and drop (reopen) the preclaim on refusal or rollback so host-driven
/// COW never leaves a `GRANT_LIVE` row pointing at retired `split.old` backing.
pub fn apply_descriptor_txn_slot<W, S, FCopy, FInv>(
    slot: &DescriptorTxnSlot,
    mm_key: u64,
    root: carrick_mmu_core::aarch64::SubstrateGpa,
    words: &W,
    residency: &carrick_el1_abi::FrameGrantResidencyTable<S>,
    copy_cow_pages: FCopy,
    invalidate_asid: FInv,
) -> Option<DescriptorReceipt>
where
    W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
    S: carrick_core_abi::mm::residency::FrameGrantResidencyAccess,
    FCopy: FnOnce(
        carrick_mmu_core::aarch64::SubstrateGpa,
        carrick_mmu_core::aarch64::SubstrateGpa,
        u64,
    ) -> Result<(), DescriptorOutcome>,
    FInv: FnOnce(),
{
    use carrick_mmu_core::aarch64::descriptor_txn::{
        DescriptorOp, DescriptorRefusal, InlineJournal, execute_descriptor_txn, plan_descriptor_op,
    };
    let mut journal = InlineJournal::new();
    let claimed = slot.claim_for_mm(mm_key)?;
    let outcome = match claimed.txn() {
        Err(refusal) => DescriptorOutcome::Refused(refusal),
        Ok(txn) if txn.root != root => DescriptorOutcome::Refused(DescriptorRefusal::StaleRoot),
        Ok(txn) => {
            // COW's bytes, live repoint, and predecessor residency release are
            // one guest operation under the caller's exact-MM editor. Host
            // custody retains both backing owners until this receipt settles.
            let cow_retirement = if let DescriptorOp::CowRepoint { va, len, .. } = txn.op {
                // The carrier submitted this repoint and keeps its own
                // ledger: a split row's part with no slot is declined.
                match residency.begin_retire_overlapping(
                    mm_key,
                    va,
                    len,
                    carrick_core_abi::mm::residency::SplitRowCustody::Declinable,
                ) {
                    Ok(retirement) => Some(retirement),
                    Err(_) => {
                        let receipt = claimed.complete(
                            DescriptorOutcome::Refused(DescriptorRefusal::Contended),
                            invalidate_asid,
                        );
                        return Some(receipt);
                    }
                }
            } else {
                None
            };
            let copied = if let DescriptorOp::CowRepoint {
                old_ipa,
                new_ipa,
                len,
                ..
            } = txn.op
            {
                plan_descriptor_op(words, root, txn.op)
                    .map_err(DescriptorOutcome::Refused)
                    .and_then(|_| copy_cow_pages(old_ipa, new_ipa, len))
            } else {
                Ok(())
            };
            let outcome = match copied {
                Ok(()) => execute_descriptor_txn(words, root, txn, &mut journal).outcome,
                Err(outcome) => outcome,
            };
            if let Some(retirement) = cow_retirement {
                if matches!(outcome, DescriptorOutcome::Applied(_)) {
                    let _ = retirement.commit();
                } else {
                    drop(retirement);
                }
            }
            outcome
        }
    };
    let receipt = claimed.complete(outcome, invalidate_asid);
    if let DescriptorOutcome::Indeterminate(refusal) = receipt.outcome {
        crate::substrate::ring_fatal!(
            carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
            "el1::fault",
            "EL1 descriptor transaction rollback failed: {refusal:?}"
        );
    }
    Some(receipt)
}

#[cfg(target_os = "none")]
pub struct HardwareDescriptorTxnApplier;

#[cfg(target_os = "none")]
impl DescriptorTxnApplier for HardwareDescriptorTxnApplier {
    fn apply(
        &mut self,
        slot: &DescriptorTxnSlot,
        mm_key: u64,
        ttbr0: u64,
    ) -> Option<DescriptorReceipt> {
        use carrick_mmu_core::aarch64::SubstrateGpa;
        use carrick_mmu_core::aarch64::descriptor_txn::PrimaryTableWords;
        use carrick_mmu_core::aarch64::descriptor_txn::copy_window::with_cow_copy_aliases;
        let maintenance = El1TableMaintenance { ttbr0 };
        let words = unsafe {
            PrimaryTableWords::new(
                carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE as *mut AtomicU64,
                ttbr0 & TTBR_BADDR_MASK,
                carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE as usize,
                &maintenance,
            )
            .and_then(|words| words.with_window(carrick_el1_abi::stage1_table_pool_window()))
        }
        .ok()?;
        let root = SubstrateGpa(ttbr0 & TTBR_BADDR_MASK);
        apply_descriptor_txn_slot(
            slot,
            mm_key,
            root,
            &words,
            crate::isa::frame_grant_residency_guest(),
            |old_ipa, new_ipa, len| {
                for offset in (0..len).step_by(4096) {
                    with_cow_copy_aliases(
                        &words,
                        root,
                        carrick_el1_abi::EL1_COW_COPY_BASE,
                        SubstrateGpa(old_ipa.raw() + offset),
                        SubstrateGpa(new_ipa.raw() + offset),
                        |source, destination| {
                            // SAFETY: aliases expose pinned, distinct pages:
                            // source RO, destination RW, both kernel-only;
                            // revoked before returning.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    source as *const u8,
                                    destination as *mut u8,
                                    4096,
                                );
                            }
                        },
                    )?;
                }
                Ok(())
            },
            || {
                let mut cpu = crate::substrate::sched::HardwareCpu;
                crate::substrate::sched::ThreadCpu::invalidate_asid(&mut cpu, ttbr0);
            },
        )
    }
}

/// Execute every host submission for the faulting MM under its exact
/// editor. A fault inside an applied submission's span retries (`Served`):
/// its descriptor now exists or was refused and the retry takes the normal
/// path. `None` leaves the fault to the ordinary dispatch.
pub fn serve_descriptor_txns<X: DescriptorTxnApplier>(
    frame: &TrapFrame,
    current_tasks: &[CurrentTask],
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    path: &mut DescriptorTxnPath<'_, X>,
) -> Option<Action> {
    let mm_key = current_tasks
        .get(frame.slot as usize)?
        .mm
        .key
        .load(Ordering::Acquire);
    if mm_key == 0 || path.slots.submitted_for(mm_key).next().is_none() {
        return None;
    }
    let index = spaces.find(mm_key)?;
    let grant = spaces.grant(index, mm_key)?;
    let owner = carrick_sched_core::EditorHolder::from_worker(u32::try_from(frame.slot).ok()?)?;
    // A closed gate (host pause or retirement) leaves the submission for the
    // host boundary, which recognizes it as in flight.
    let _editor = spaces.try_begin_edit(index, mm_key, owner)?;
    let mut covered = false;
    for slot in path.slots.submitted_in_order(mm_key) {
        let covers = slot.pending_covering(mm_key, frame.far);
        if let Some(receipt) = path.applier.apply(slot, mm_key, grant.ttbr0) {
            covered |= covers && matches!(receipt.outcome, DescriptorOutcome::Applied(_));
        }
    }
    covered.then_some(Action::Served)
}

/// [`dispatch_fault_with_prepared`] after serving host descriptor
/// transactions for the faulting MM.
///
/// Never inlined: the resolver's own frame stays live while a declined fault
/// delivers its signal, so this body's locals must not join it.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn dispatch_fault_with_descriptor_txns<'supply, P, C, X>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    mut txns: Option<DescriptorTxnPath<'_, X>>,
    supply: impl Into<FaultSupply<'supply>>,
    prepared: Option<PreparedFaultPath<'_, P>>,
    cow_resolver: &mut C,
) -> Action
where
    P: PreparedPageResolver,
    C: CowResolver,
    X: DescriptorTxnApplier,
{
    if let Some(action) = txns
        .as_mut()
        .and_then(|path| serve_descriptor_txns(frame, current_tasks, spaces, path))
    {
        counters.fault_taken.fetch_add(1, Ordering::Relaxed);
        return action;
    }
    dispatch_fault_with_prepared(
        frame,
        counters,
        current_tasks,
        spaces,
        supply,
        prepared,
        cow_resolver,
    )
}

/// Where EL1 reads the still-shared frame and writes its private
/// replacement for one COW grant (each exactly one page).
pub trait CowCopyWindow {
    fn frames(
        &mut self,
        grant: &carrick_mmu_core::aarch64::descriptor_txn::CowCopyGrant,
    ) -> Option<(&[u8], &mut [u8])>;
}

/// Borrow the existing slot-scoped copy aliases for one bounded owner operation.
/// The closure cannot carry table words or copy aliases across a host supply.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[allow(clippy::result_unit_err)]
pub fn with_hardware_cow_venue<R>(
    ttbr0: u64,
    service_slot: Option<carrick_el1_abi::SlotId>,
    publication: Option<&'static carrick_core_abi::PortalExecutableSlot>,
    run: impl for<'a> FnOnce(
        &crate::cow::GuestCowVenue<
            'a,
            dyn carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + 'a,
        >,
    ) -> R,
) -> Result<R, ()> {
    use carrick_mmu_core::aarch64::descriptor_txn::PrimaryTableWords;
    let Some(table) = hardware_target_table_window(ttbr0) else {
        return Err(());
    };
    let maintenance = El1TableMaintenance { ttbr0 };
    // SAFETY: the alias maps this MM's primary arena, the pool window
    // every other arena, and the caller holds the MM's exact editor.
    let Ok(words) = (unsafe {
        PrimaryTableWords::new(
            table.words,
            table.physical_base,
            carrick_el1_abi::AARCH64_STAGE1_TABLES_PRIMARY_SIZE as usize,
            &maintenance,
        )
        .and_then(|words| words.with_window(carrick_el1_abi::stage1_table_pool_window()))
    }) else {
        return Err(());
    };
    let live = hardware_live_ttbr();
    let service_lease = if live == carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE {
        let Some(slot) = service_slot else {
            return Err(());
        };
        // SAFETY: the carrier owns this ABI region for its whole lifetime;
        // only a successful exact-slot claim can touch this pair of leaves.
        let table = unsafe {
            &*(carrick_el1_abi::EL1_SERVICE_COPY_TABLE_BASE
                as *const carrick_el1_abi::ServiceCopyTable)
        };
        let Some(lease) = table.try_claim(slot) else {
            return Err(());
        };
        Some(lease)
    } else {
        None
    };
    let service_maintenance = ServiceCopyMaintenance;
    let service_words = if service_lease.is_some() {
        let words = unsafe {
            PrimaryTableWords::new(
                carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE as *mut AtomicU64,
                carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE,
                carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_SIZE as usize,
                &service_maintenance,
            )
            .and_then(|words| {
                words.with_window(carrick_mmu_core::aarch64::descriptor_txn::TableWindow {
                    words: carrick_el1_abi::EL1_SERVICE_COPY_TABLE_BASE as *mut AtomicU64,
                    physical_base: carrick_el1_abi::EL1_SERVICE_COPY_TABLE_BASE,
                    byte_len: 4096,
                })
            })
        };
        let Ok(words) = words else {
            return Err(());
        };
        Some(words)
    } else {
        None
    };
    let copy_window = match (&service_lease, &service_words) {
        (Some(lease), Some(copy_words)) => {
            let Some(window) = crate::cow::CowCopyWindow::maintenance(copy_words, live, lease)
            else {
                return Err(());
            };
            window
        }
        (None, None) => crate::cow::CowCopyWindow::target(
            &words,
            carrick_mmu_core::aarch64::SubstrateGpa(ttbr0 & TTBR_BADDR_MASK),
        ),
        _ => unreachable!(),
    };
    let publish = |grant, ipa, len| {
        publication.is_some_and(|slot| {
            slot.publish_with(
                carrick_core_abi::PortalExecutablePublication { grant, ipa, len },
                || {
                    #[cfg(target_arch = "aarch64")]
                    unsafe {
                        core::arch::asm!("hvc #7", options(nostack));
                    }
                    #[cfg(target_arch = "x86_64")]
                    crate::isa::x86::yield_host_effect();
                },
            )
        })
    };
    Ok(run(&crate::cow::GuestCowVenue {
        publish_executable: publication.map(|_| &publish as &dyn Fn(_, _, _) -> bool),
        words: &words,
        root: carrick_mmu_core::aarch64::SubstrateGpa(ttbr0 & TTBR_BADDR_MASK),
        pool: carrick_el1_abi::cow_grant_pool_guest(),
        residency: crate::isa::frame_grant_residency_guest(),
        copy_window,
    }))
}
/// Guest COW copy: claim the grant MM's exact editor, check that the live
/// leaf still maps the shared frame COW-armed, copy it into the granted
/// replacement, and return the proof that authorizes exactly one repoint.
/// A closed gate or another editor refuses (`Contended`); nothing is copied.
pub fn copy_granted_cow_page<W, C>(
    words: &W,
    grant: carrick_mmu_core::aarch64::descriptor_txn::CowCopyGrant,
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    owner: NonZeroU64,
    window: &mut C,
) -> Result<
    carrick_mmu_core::aarch64::descriptor_txn::CowCopyComplete,
    carrick_mmu_core::aarch64::descriptor_txn::CowCopyError,
>
where
    W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
    C: CowCopyWindow,
{
    use carrick_mmu_core::aarch64::descriptor_txn::{CowCopyError, DescriptorRefusal};
    let mm_key = grant.mm_key.get();
    let index = spaces
        .find(mm_key)
        .ok_or(CowCopyError::Refused(DescriptorRefusal::WrongMm))?;
    let space = spaces
        .grant(index, mm_key)
        .ok_or(CowCopyError::Refused(DescriptorRefusal::Contended))?;
    if space.ttbr0 & 0x0000_FFFF_FFFF_F000 != grant.root.raw() {
        return Err(CowCopyError::Refused(DescriptorRefusal::StaleRoot));
    }
    let holder = carrick_sched_core::EditorHolder::from_owner_u64(owner)
        .ok_or(CowCopyError::Refused(DescriptorRefusal::Contended))?;
    let _editor = spaces
        .try_begin_edit(index, mm_key, holder)
        .ok_or(CowCopyError::Refused(DescriptorRefusal::Contended))?;
    let (source, destination) = window.frames(&grant).ok_or(CowCopyError::BadWindow)?;
    carrick_mmu_core::aarch64::descriptor_txn::copy_granted_cow_page(
        words,
        grant,
        source,
        destination,
    )
}

/// Result of draining one MM's host descriptor submissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainOutcome {
    /// Nothing was submitted for the MM.
    Clean,
    /// This many submissions were applied (each answered with a receipt).
    Drained(u32),
    /// Submissions remain and this vCPU may not edit the MM now: the MM is
    /// unpublished, or a host pause closed its gate without delegating.
    Blocked,
}

/// Apply every submission for `mm_key` on the live graph `ttbr0` names.
///
/// With the MM's gate open, the exact editor is claimed first, waiting out
/// another EL1 editor (a bounded critical section: EL1 editors never block
/// on anything). `host_custody` is set only by the host-driven drain call:
/// the host holds this MM's pause, has excluded every EL1 editor, and
/// delegates the edit to this vCPU, so a closed gate is its custody rather
/// than a refusal.
///
/// Nothing is reported drained while any of the MM's submissions is still
/// submitted or being applied by another editor: its receipt, and the ASID
/// invalidation that precedes it, are still to come, and a caller that
/// settled or resumed EL0 on the report would run against stale
/// translations.
pub fn drain_mm_descriptor_txns<X: DescriptorTxnApplier>(
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    slots: &carrick_el1_abi::DescriptorTxnSlots,
    mm_key: u64,
    ttbr0: u64,
    owner: NonZeroU64,
    applier: &mut X,
    host_custody: bool,
) -> DrainOutcome {
    if mm_key == 0 || !slots.in_flight_for(mm_key) {
        return DrainOutcome::Clean;
    }
    loop {
        if let Some(outcome) =
            try_drain_mm_descriptor_txns(spaces, slots, mm_key, ttbr0, owner, applier, host_custody)
        {
            return outcome;
        }
        core::hint::spin_loop();
    }
}

/// One attempt of [`drain_mm_descriptor_txns`]. `None`: another EL1 editor
/// holds the MM while some of its submissions are still in flight; retry.
fn try_drain_mm_descriptor_txns<X: DescriptorTxnApplier>(
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    slots: &carrick_el1_abi::DescriptorTxnSlots,
    mm_key: u64,
    ttbr0: u64,
    owner: NonZeroU64,
    applier: &mut X,
    host_custody: bool,
) -> Option<DrainOutcome> {
    let Some(index) = spaces.find(mm_key) else {
        return Some(DrainOutcome::Blocked);
    };
    let apply_all = |applier: &mut X| {
        let mut applied = 0;
        for slot in slots.submitted_in_order(mm_key) {
            if applier.apply(slot, mm_key, ttbr0).is_some() {
                applied += 1;
            }
        }
        DrainOutcome::Drained(applied)
    };
    if spaces.grant(index, mm_key).is_none() {
        return Some(if host_custody {
            apply_all(applier)
        } else {
            DrainOutcome::Blocked
        });
    }
    let holder = carrick_sched_core::EditorHolder::from_owner_u64(owner)?;
    // Descriptor drain spins and never enrols, so it takes the holder part
    // only (Passing class, #3633) and never spins on a fork intent.
    if spaces.try_begin_passing_edit(index, mm_key, holder).is_ok() {
        return Some(apply_all(applier));
    }
    // Another editor applied them and published every receipt, each after
    // its invalidation.
    (!slots.in_flight_for(mm_key)).then_some(DrainOutcome::Drained(0))
}

fn is_syscall(frame: &TrapFrame) -> bool {
    (frame.esr >> 26) & 0x3f == 0x15
}

/// The last EL1 step before a thread of an MM returns to EL0 (a served
/// syscall, fault or interrupt, including a thread the scheduler switched
/// in, whose record the slot's task now names), and before a kicked
/// interrupt leaves for the host: apply that MM's pending descriptor
/// submissions, so no instruction of the MM runs against a descriptor edit
/// the host already committed to (a fork-COW arm above all). When they
/// cannot be applied here, the thread leaves through the host instead:
/// a served syscall keeps its result (`ServedWithWork`), anything else
/// forwards.
pub fn drain_before_el0<X: DescriptorTxnApplier>(
    frame: &TrapFrame,
    action: Action,
    current_tasks: &[CurrentTask],
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    slots: &carrick_el1_abi::DescriptorTxnSlots,
    applier: &mut X,
) -> Action {
    let to_el0 = matches!(action, Action::Served | Action::ServedWithWork);
    let kicked = action == Action::Forward && frame.esr == 0;
    if !(to_el0 || kicked) {
        return action;
    }
    let Some(task) = current_tasks.get(frame.slot as usize) else {
        return action;
    };
    let mm_key = task.mm.key.load(Ordering::Acquire);
    if mm_key == 0 || !slots.in_flight_for(mm_key) {
        return action;
    }
    let (Some(owner), Some(index)) = (NonZeroU64::new(frame.slot + 1), spaces.find(mm_key)) else {
        return action;
    };
    let outcome = match spaces.grant(index, mm_key) {
        Some(grant) => {
            drain_mm_descriptor_txns(spaces, slots, mm_key, grant.ttbr0, owner, applier, false)
        }
        None => DrainOutcome::Blocked,
    };
    match (outcome, action) {
        (DrainOutcome::Blocked, Action::Served | Action::ServedWithWork) if is_syscall(frame) => {
            task.linux.record_completed_with_work();
            Action::ServedWithWork
        }
        (DrainOutcome::Blocked, Action::Served) => Action::Forward,
        _ => action,
    }
}

/// EL1 side of the host-driven drain call ([`carrick_el1_abi::DESCRIPTOR_DRAIN_ESR`]).
/// Answers in `frame.x[0]`: applied count, plus the blocked bit.
pub fn serve_host_drain<X: DescriptorTxnApplier>(
    frame: &mut TrapFrame,
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    slots: &carrick_el1_abi::DescriptorTxnSlots,
    applier: &mut X,
) {
    let mm_key = frame.x[carrick_el1_abi::DESCRIPTOR_DRAIN_MM];
    let ttbr0 = frame.x[carrick_el1_abi::DESCRIPTOR_DRAIN_TTBR0];
    let Some(owner) = NonZeroU64::new(frame.slot + 1) else {
        frame.x[0] = carrick_el1_abi::DESCRIPTOR_DRAIN_BLOCKED;
        return;
    };
    frame.x[0] = match drain_mm_descriptor_txns(spaces, slots, mm_key, ttbr0, owner, applier, true)
    {
        DrainOutcome::Clean => 0,
        DrainOutcome::Drained(applied) => u64::from(applied),
        DrainOutcome::Blocked => carrick_el1_abi::DESCRIPTOR_DRAIN_BLOCKED,
    };
}

/// Hardware entry of [`drain_before_el0`] (`carrick_el1_syscall`).
#[cfg(target_os = "none")]
pub fn drain_before_el0_hw(frame: &TrapFrame, action: Action) -> Action {
    let current_tasks = unsafe {
        &*(carrick_el1_abi::EL1_CURRENT_TASKS_BASE
            as *const [CurrentTask; carrick_el1_abi::EL1_STACK_SLOTS as usize])
    };
    let zone = unsafe { &*(carrick_el1_abi::EL1_ZONE_BASE as *const carrick_el1_abi::ZoneTables) };
    drain_before_el0(
        frame,
        action,
        current_tasks,
        crate::substrate::sched::object_wait::space_access(
            zone,
            carrick_sched_core::SlotId::new(frame.slot as u8),
        ),
        carrick_el1_abi::descriptor_txn_slots_guest(),
        &mut HardwareDescriptorTxnApplier,
    )
}

/// Hardware entry of [`serve_host_drain`] (`carrick_el1_syscall`).
#[cfg(target_os = "none")]
pub fn serve_host_drain_hw(frame: &mut TrapFrame) {
    let zone = unsafe { &*(carrick_el1_abi::EL1_ZONE_BASE as *const carrick_el1_abi::ZoneTables) };
    serve_host_drain(
        frame,
        crate::substrate::sched::object_wait::space_access(
            zone,
            carrick_sched_core::SlotId::new(frame.slot as u8),
        ),
        carrick_el1_abi::descriptor_txn_slots_guest(),
        &mut HardwareDescriptorTxnApplier,
    );
}

/// The faulting vCPU's frame-grant mailbox, plus every vCPU's mailbox so a
/// retry migrated by the EL1 scheduler can consume a refusal left elsewhere.
/// Successful grants leave no guest-owned response.
#[derive(Clone, Copy)]
pub struct GrantMailboxes<'a> {
    pub own: &'a FrameGrantMailbox,
    pub peers: Option<&'a FrameGrantMailboxes>,
}

impl<'a> GrantMailboxes<'a> {
    pub fn own(own: &'a FrameGrantMailbox) -> Self {
        Self { own, peers: None }
    }

    pub fn with_owner(self, owner: &'a OwnerFaultSupply<'a>) -> FaultSupply<'a> {
        FaultSupply::Mailbox {
            mailboxes: self,
            owner: Some(owner),
        }
    }
}

/// A CPL0 fault can request physical supply without delegating leaf publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerFaultSupplyOutcome {
    Wait(carrick_el1_abi::PortalOwnerWait),
    Unavailable,
    PolicyDeclined(SegvCause),
    /// The faulting page lies in an owed return (#3312): the fault entry
    /// settles the MM's owed returns through the settlement doorbell, then
    /// reruns the fault. Nothing was selected or published.
    Settle,
    /// The host mapped the page from its own store ([`FaultVerdict::HostOwned`]).
    /// Nothing was selected; the fault is the host's to supply.
    HostOwned,
    Selected,
    CowSelected,
}

/// The branch of the shared fault policy that left a fault to its forwarding
/// venue. It changes no verdict: an owner supply records the last deciding
/// branch so the failure-only diagnostic of either ISA can name it (#2668).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FaultVerdict {
    /// No branch below decided (a served fault, or a supply with no owner).
    #[default]
    Undecided,
    NoTask,
    NoMm,
    /// The MM has no published address-space slot, or no editor owner word.
    NoSpace,
    /// The reservation root was held; the supply carries the wait.
    RootBusy,
    /// The root maps the page without this access.
    RootDeclined,
    /// The root has no mapping at the page.
    RootUnmapped,
    /// No admitted root answers for this MM.
    RootUnavailable,
    EditorBusy,
    /// The COW classifier or repoint declined the armed write.
    CowRefused(Option<carrick_el1_abi::CowDecline>),
    /// The COW needs a replacement frame and none could be selected, at the
    /// step named (`None` before the selection's first step decides).
    CowSupplyUnselected(Option<CowSupplyStep>),
    /// A protection fault the root permits and no resolver here serves.
    ProtectionForwarded,
    NotTranslation,
    PreparedCommitRefused,
    /// The first-touch window selector found a root hole.
    WindowHole,
    /// The first-touch window selector found the page mapped without this
    /// access (a host-backed page the root admits whatever its protection,
    /// or a sibling's `mprotect` after the admission).
    WindowDenied,
    WindowRefused,
    /// The page lies in an owed return: settle, then rerun (#3312).
    OwedReturn,
    /// The root maps the page, permits the access and retains no source of its
    /// bytes: the host mapped it, and supplies it.
    HostOwned,
    /// The descriptor owner refused the selected backing window.
    BackingWindowRefused(carrick_mmu_core::descriptor_refusal::DescriptorRefusal),
    /// The selection could not be built or published, at the step named
    /// (`None` before the selection's first step decides).
    SelectionUnavailable(Option<carrick_el1_abi::FaultSelectionStep>),
    /// A supply window was published for the host; not a refusal.
    Selected,
}

impl FaultVerdict {
    /// A stable nonzero word for the diagnostic record: the branch in the
    /// low byte (bits 0..=7); above it a COW decline reason plus one, or a
    /// descriptor refusal's wire code.
    ///
    /// For [`Self::CowSupplyUnselected`]`(Some(step))`, `step.code() + 1` is
    /// shifted left by 8, placing the step index plus one in bits 8..=15
    /// (`0` when `None`); for [`CowSupplyStep::Publish`], `state & 0xff` sits
    /// in bits 16..=23 and `held_page >> 12` from bit 24 upward.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::Undecided => 0x01,
            Self::NoTask => 0x02,
            Self::NoMm => 0x03,
            Self::NoSpace => 0x04,
            Self::RootBusy => 0x05,
            Self::RootDeclined => 0x06,
            Self::RootUnmapped => 0x07,
            Self::RootUnavailable => 0x08,
            Self::EditorBusy => 0x09,
            Self::CowRefused(None) => 0x0a,
            Self::CowRefused(Some(reason)) => 0x0a | ((reason as u64 + 1) << 8),
            Self::CowSupplyUnselected(None) => 0x0b,
            Self::CowSupplyUnselected(Some(step)) => 0x0b | ((step.code() + 1) << 8),
            Self::ProtectionForwarded => 0x0c,
            Self::NotTranslation => 0x0d,
            Self::PreparedCommitRefused => 0x0e,
            Self::WindowHole => 0x0f,
            Self::WindowRefused => 0x10,
            Self::BackingWindowRefused(refusal) => 0x11 | ((refusal as u64) << 8),
            Self::SelectionUnavailable(None) => 0x12,
            Self::SelectionUnavailable(Some(step)) => 0x12 | ((step as u64 + 1) << 8),
            Self::Selected => 0x13,
            Self::WindowDenied => 0x14,
            Self::OwedReturn => 0x15,
            Self::HostOwned => 0x16,
        }
    }
}

/// The step at which a copy-on-write supply selection was not made
/// (diagnostic only, #3393): the failure-only record names it with the
/// lane slot's real values when publication lost to an occupied slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CowSupplyStep {
    /// The dispatch carried no prepared path with reservation roots.
    Roots,
    /// The root contended and the supply carries the owner's wait.
    RootWait,
    /// The root contended with no notification source to wait on.
    RootNoWaitSource,
    /// The root lock refused for a reason other than contention.
    RootRefused,
    /// The owner's portal is bound to no carrier.
    Carrier,
    /// The root's transfer sequence is exhausted.
    Sequence,
    /// The root refused the COW window, for the cause named: only
    /// [`WindowCause::Unmapped`] and [`WindowCause::Access`] are guest
    /// faults (#3398 review P0-4).
    Window(WindowCause),
    /// The CPU has no grant slot.
    Slot,
    /// The lane slot was not idle: its state and held selection's page.
    Publish { state: u64, held_page: u64 },
}

/// Why the root refused a COW supply window
/// (`carrick_core::mm::fault::select_cow_supply_window`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowCause {
    /// No mapping covers the page any more: a guest fault (`SEGV_MAPERR`).
    Unmapped,
    /// The mapping does not permit read-write: a guest fault (`SEGV_ACCERR`).
    Access,
    /// A fork is pending without this write's authority. The root was
    /// locked for this fault refusing a fork-pending root, so here it is a
    /// broken invariant, not contention.
    ForkPending,
    /// The operation's MM or incarnation differs from the locked root.
    Stale,
    /// Any other refusal.
    Other,
}

impl WindowCause {
    /// `mapped`: whether the locked root still maps the page, which splits a
    /// window's `MmError::Fault` into its two Linux causes.
    pub const fn of(error: carrick_core::mm::transaction::MmError, mapped: bool) -> Self {
        use carrick_core::mm::transaction::MmError;
        match error {
            MmError::Fault if mapped => Self::Access,
            MmError::Fault => Self::Unmapped,
            MmError::Busy => Self::ForkPending,
            MmError::Stale => Self::Stale,
            _ => Self::Other,
        }
    }
}

impl CowSupplyStep {
    const fn code(self) -> u64 {
        match self {
            Self::Roots => 0,
            Self::RootWait => 1,
            Self::RootNoWaitSource => 2,
            Self::RootRefused => 3,
            Self::Carrier => 4,
            Self::Sequence => 5,
            Self::Window(cause) => 6 | ((cause as u64) << 8),
            Self::Slot => 7,
            Self::Publish { state, held_page } => {
                8 | ((state & 0xff) << 8) | ((held_page >> 12) << 16)
            }
        }
    }

    /// What an unselected COW supply answers (#3398 P0-4), through the
    /// shared [`ServiceRefusal`]: the owner's wait is "not now", a window
    /// the root no longer permits is Linux's `SIGSEGV`, and every other
    /// step is a broken invariant. None forwards a fault unselected.
    ///
    /// [`ServiceRefusal`]: carrick_core_abi::service::refusal::ServiceRefusal
    pub fn refusal(
        self,
        outcome: OwnerFaultSupplyOutcome,
    ) -> carrick_core_abi::service::refusal::ServiceRefusal {
        use carrick_core_abi::service::refusal::{
            BrokenReason as Broken, GuestRefusal, ServiceRefusal, ServiceWait,
        };
        let broken = |reason| ServiceRefusal::Broken(reason);
        match self {
            Self::RootWait => match outcome {
                OwnerFaultSupplyOutcome::Wait(wait) => ServiceRefusal::NotNow(ServiceWait(wait)),
                _ => broken(Broken::FaultSupplyNoWaitSource),
            },
            Self::Window(WindowCause::Unmapped) => {
                ServiceRefusal::Guest(GuestRefusal::Fault(SegvCause::Unmapped))
            }
            Self::Window(WindowCause::Access) => {
                ServiceRefusal::Guest(GuestRefusal::Fault(SegvCause::Access))
            }
            // The root was locked for this fault, refusing a fork-pending
            // root first, and the operation was built from it.
            Self::Window(WindowCause::ForkPending | WindowCause::Stale | WindowCause::Other) => {
                broken(Broken::FaultSupplyWindow)
            }
            Self::Roots => broken(Broken::FaultSupplyNoRoots),
            Self::RootNoWaitSource => broken(Broken::FaultSupplyNoWaitSource),
            // The on-CPU task uses its own installed MM's admitted root and
            // notification incarnation. Final-MM teardown closes the space
            // and waits for its installed CPUs to leave before retiring the
            // root. Exec installs a successor MM before draining the old one,
            // and fork rollback retires only an unpublished child. Root reuse
            // requires retirement first. The fault also holds the space editor
            // through selection, which excludes retirement of a bound root
            // even if the gate closes. A Stale here violates that binding and
            // ends the run with fatal reason 202 (FaultSupplyBroken).
            Self::RootRefused => broken(Broken::FaultSupplyRootRefused),
            Self::Carrier => broken(Broken::FaultSupplyNoCarrier),
            Self::Sequence => broken(Broken::FaultSupplySequenceExhausted),
            Self::Slot => broken(Broken::FaultSupplyNoLane),
            Self::Publish { .. } => broken(Broken::FaultSupplyLaneOccupied),
        }
    }
}

/// A fault supply's broken invariant ends the run on either ISA; it is never
/// forwarded as a fault the host would answer with `SIGSEGV` (#3398 P0-4).
#[cold]
#[inline(never)]
#[track_caller]
fn fault_supply_broken(reason: carrick_core_abi::service::refusal::BrokenReason) -> ! {
    crate::substrate::ring_fatal!(
        carrick_el1_abi::EntryBindingFatalReason::FaultSupplyBroken,
        "el1::fault",
        "fault supply invariant broken: {reason:?}"
    )
}

impl FaultVerdict {
    /// Typed service refusal for a native owner (`FaultSupply::Owner`) whose
    /// fault took this verdict without selecting physical supply (#3424).
    ///
    /// Returns `None` for verdicts that already succeeded (`Selected`),
    /// already settled/declined (`RootDeclined`, `RootUnmapped`, `WindowHole`,
    /// `WindowDenied`, `OwedReturn`), name the host (`HostOwned`), or are
    /// non-owner/pre-task exits.
    pub fn owner_refusal(
        self,
        outcome: OwnerFaultSupplyOutcome,
    ) -> Option<carrick_core_abi::service::refusal::ServiceRefusal> {
        use carrick_core_abi::service::refusal::{
            BrokenReason as Broken, GuestRefusal, ServiceRefusal as Refusal, ServiceWait,
        };
        use carrick_el1_abi::CowDecline;
        use carrick_el1_abi::FaultSelectionStep as Step;
        let not_now_or = |broken: Broken| match outcome {
            OwnerFaultSupplyOutcome::Wait(wait) => Refusal::NotNow(ServiceWait(wait)),
            _ => Refusal::Broken(broken),
        };
        match self {
            Self::CowRefused(Some(CowDecline::Unmapped)) => Some(Refusal::Rerun),
            Self::CowRefused(Some(CowDecline::NotCowArmed | CowDecline::NoWriteIntent)) => {
                Some(Refusal::Guest(GuestRefusal::Fault(SegvCause::Access)))
            }
            Self::CowRefused(
                Some(
                    CowDecline::NotEl1Private
                    | CowDecline::Unreachable
                    | CowDecline::PoolEmpty
                    | CowDecline::EditorBusy
                    | CowDecline::Refused
                    | CowDecline::Executable,
                )
                | None,
            ) => Some(Refusal::Broken(Broken::FaultSupplyCowRefused)),
            Self::CowSupplyUnselected(Some(step)) => Some(step.refusal(outcome)),
            Self::CowSupplyUnselected(None) => Some(Refusal::Broken(Broken::FaultSupplyUnselected)),
            Self::EditorBusy | Self::RootBusy => Some(not_now_or(Broken::FaultSupplyNoWaitSource)),
            Self::ProtectionForwarded => {
                Some(Refusal::Guest(GuestRefusal::Fault(SegvCause::Access)))
            }
            Self::RootUnavailable => Some(Refusal::Broken(Broken::FaultSupplyRootRefused)),
            Self::WindowRefused | Self::BackingWindowRefused(_) | Self::PreparedCommitRefused => {
                Some(Refusal::Broken(Broken::FaultSupplyWindow))
            }
            Self::SelectionUnavailable(step) => Some(match step {
                Some(Step::Roots | Step::Mm | Step::Space) => {
                    Refusal::Broken(Broken::FaultSupplyNoRoots)
                }
                Some(Step::Editor) => not_now_or(Broken::FaultSupplyNoWaitSource),
                Some(Step::Root) => not_now_or(Broken::FaultSupplyRootRefused),
                Some(Step::Carrier) => Refusal::Broken(Broken::FaultSupplyNoCarrier),
                Some(Step::Slot | Step::InheritedSlot) => {
                    Refusal::Broken(Broken::FaultSupplyNoLane)
                }
                Some(Step::Publish | Step::InheritedPublish) => {
                    Refusal::Broken(Broken::FaultSupplyLaneOccupied)
                }
                Some(
                    Step::Protection | Step::Path | Step::InheritedSource | Step::InheritedRange,
                ) => Refusal::Broken(Broken::FaultSupplyWindow),
                None => Refusal::Broken(Broken::FaultSupplyUnselected),
            }),
            Self::NoTask | Self::NoMm | Self::NoSpace => {
                Some(Refusal::Broken(Broken::FaultSupplyNoRoots))
            }
            Self::Undecided
            | Self::Selected
            | Self::NotTranslation
            | Self::RootDeclined
            | Self::RootUnmapped
            | Self::WindowHole
            | Self::WindowDenied
            | Self::HostOwned
            | Self::OwedReturn => None,
        }
    }
}

/// Apply a typed `FaultVerdict` refusal for `FaultSupply::Owner`. Host-owned
/// `FaultSupply::Mailbox` faults keep forwarding unchanged.
fn apply_owner_verdict(supply: FaultSupply<'_>, verdict: FaultVerdict) -> Action {
    use carrick_core_abi::service::refusal::{BrokenReason, GuestRefusal, ServiceRefusal};
    supply.note(verdict);
    let FaultSupply::Owner(owner) = supply else {
        return Action::Forward;
    };
    let Some(refusal) = verdict.owner_refusal(owner.outcome()) else {
        return Action::Forward;
    };
    match refusal {
        // The owner's wait is already recorded in `owner.outcome`.
        ServiceRefusal::NotNow(_) => Action::Forward,
        ServiceRefusal::Rerun => Action::Served,
        ServiceRefusal::Guest(GuestRefusal::Fault(cause)) => {
            supply.decline(cause);
            Action::Forward
        }
        ServiceRefusal::Guest(GuestRefusal::Errno(_)) => {
            fault_supply_broken(BrokenReason::FaultSupplyWindow)
        }
        ServiceRefusal::Broken(reason) => fault_supply_broken(reason),
    }
}

/// The ISA's crossing that asks the carrier to settle this MM's owed
/// returns (#1369 slice 3): ARM's `HVC`, x86's CPL0 doorbell.
pub type ReturnSettlementRing<'a> = &'a dyn Fn(&mut carrick_el1_abi::ReturnSettlementDoorbell);

pub struct OwnerFaultSupply<'a> {
    handle: Option<carrick_el1_abi::El1MmHandle>,
    pub slots: &'a carrick_el1_abi::MmPortalSlots,
    outcome: core::cell::Cell<OwnerFaultSupplyOutcome>,
    verdict: core::cell::Cell<FaultVerdict>,
    /// How a fault on an owed page settles it (#3312). `None`: this venue
    /// has no doorbell, and such a fault is unavailable.
    settlement: Option<ReturnSettlementRing<'a>>,
}
impl<'a> OwnerFaultSupply<'a> {
    pub fn new(slots: &'a carrick_el1_abi::MmPortalSlots) -> Self {
        Self {
            handle: None,
            slots,
            outcome: core::cell::Cell::new(OwnerFaultSupplyOutcome::Unavailable),
            verdict: core::cell::Cell::new(FaultVerdict::Undecided),
            settlement: None,
        }
    }
    pub fn with_handle(mut self, handle: carrick_el1_abi::El1MmHandle) -> Self {
        self.handle = Some(handle);
        self
    }
    /// The doorbell a fault on an owed page rings before it reruns (#3312).
    pub fn with_settlement(mut self, ring: ReturnSettlementRing<'a>) -> Self {
        self.settlement = Some(ring);
        self
    }
    pub fn outcome(&self) -> OwnerFaultSupplyOutcome {
        self.outcome.get()
    }
    /// The last deciding branch of this dispatch (diagnostic only).
    pub fn verdict(&self) -> FaultVerdict {
        self.verdict.get()
    }
}
#[derive(Clone, Copy)]
pub enum FaultSupply<'a> {
    Mailbox {
        mailboxes: GrantMailboxes<'a>,
        owner: Option<&'a OwnerFaultSupply<'a>>,
    },
    Owner(&'a OwnerFaultSupply<'a>),
}
impl<'a> From<GrantMailboxes<'a>> for FaultSupply<'a> {
    fn from(mailboxes: GrantMailboxes<'a>) -> Self {
        Self::Mailbox {
            mailboxes,
            owner: None,
        }
    }
}
impl<'s> FaultSupply<'s> {
    fn owner(self) -> Option<&'s OwnerFaultSupply<'s>> {
        match self {
            Self::Mailbox { owner, .. } => owner,
            Self::Owner(owner) => Some(owner),
        }
    }
    fn is_owner(self) -> bool {
        matches!(self, Self::Owner(_))
    }
    fn contend<T, C: Copy + Send + Sync + zerocopy::FromZeros>(
        self,
        spaces: SpaceAccess<'_, C>,
        mm: u64,
        mut probe: impl FnMut() -> Result<T, carrick_sched_core::spaces::notification::SpaceWaitCause>,
    ) -> Option<T> {
        use carrick_core_abi::wait::{PortalWaitAuthority, ReleaseTicketPortalExt};
        use carrick_sched_core::refusal::{Attempt, ContentionSource, Refusal, ReleaseCause};
        let Some(owner) = self.owner() else {
            return probe().ok();
        };
        let Some(handle) = owner.handle.filter(|handle| {
            handle.mm().raw() == mm && owner.slots.carrier() == Some(handle.carrier())
        }) else {
            return probe().ok();
        };
        let Some(venue) = spaces.venue() else {
            return probe().ok();
        };
        let Some(source) = venue
            .zone
            .space_entry(NonZeroU64::new(mm)?)
            .and_then(|entry| entry.notifications(handle.incarnation()).ok())
        else {
            return probe().ok();
        };
        match source.contend(|| {
            probe().map_err(|cause| Attempt::<()>::Contended(ReleaseCause::Space(cause)))
        }) {
            Ok(value) => Some(value),
            Err(Refusal::Contended(ticket)) => {
                // SAFETY: the fault entry borrows this zone and owner slots
                // from one retained region; its carrier was checked above.
                let authority =
                    unsafe { PortalWaitAuthority::from_retained_zone(venue.zone, handle) };
                let wait = ticket.into_portal_wait(&authority).unwrap_or_else(|kind| {
                    crate::substrate::ring_fatal!(
                        carrick_el1_abi::EntryBindingFatalReason::FaultSupplyBroken,
                        "el1::fault",
                        "fault ticket authority invariant: {kind:?}"
                    )
                });
                owner.outcome.set(OwnerFaultSupplyOutcome::Wait(wait));
                None
            }
            Err(_) => None,
        }
    }
    /// The fault's one MM-editor admission, for every leaf edit it makes:
    /// a copy-on-write repoint, a prepared commit, a fresh grant.
    ///
    /// A fork publishes its parent fork-pending under this editor, then
    /// releases it while the carrier checks every frame it selected against
    /// the parent's live leaf, and owns those leaves until its commit. So an
    /// editor taken while a publication is pending is released at once and
    /// the fault waits on that publication's release (`PendingEdit`); the
    /// rerun edits after the commit. Checked under the editor, the answer
    /// cannot change before the edit: a fork publishes only under it. A
    /// fault admitted before the fork, with its copy-on-write grant already
    /// in the pool, edits nothing the fork selected (#2923).
    fn editor<
        'a,
        C: Copy + Send + Sync + zerocopy::FromZeros,
        G: carrick_core::mm::reservation::ReservationGeometry,
    >(
        self,
        spaces: SpaceAccess<'a, C>,
        roots: Option<
            &carrick_core::mm::reservation::SharedReservations<
                carrick_personality_linux::mm::LinuxReservationPolicy,
                G,
            >,
        >,
        index: carrick_sched_core::SpaceIndex,
        mm: u64,
        slot: u64,
    ) -> Option<carrick_sched_core::spaces::SpaceEditor<'a, C>> {
        let owner = carrick_sched_core::EditorHolder::from_worker(u32::try_from(slot).ok()?)?;
        // Every fault on the MM, a Mailbox one included, answers to the
        // same pending publication.
        let publication_settled = || match (roots, carrick_el1_abi::ReservationMm::new(mm)) {
            (Some(roots), Some(reservation)) => {
                lock_supply_root(roots, spaces, index.index(), reservation, slot).map(drop)
            }
            _ => Ok(()),
        };
        if matches!(self, Self::Mailbox { .. })
            && let Some(editor) = spaces.try_begin_edit_bounded(
                index,
                mm,
                owner,
                carrick_el1_abi::EL1_GUEST_LOCK_SPINS,
            )
        {
            if publication_settled().is_ok() {
                return Some(editor);
            }
            // Pending or busy: the owner's contended admission below
            // waits on it, and with no owner the host resolves the fault.
            drop(editor);
        }
        use carrick_sched_core::spaces::{EditAdmissionRefusal, notification::SpaceWaitCause};
        self.owner()?;
        self.contend(spaces, mm, || {
            let editor = match spaces
                .table()
                .try_begin_edit_cause(index, mm, owner, spaces.venue())
            {
                Ok(editor) => editor,
                Err(EditAdmissionRefusal::Editor) => return Err(SpaceWaitCause::Editor),
                // An owner fault waits out a closed target like the owner
                // portal's transfers: the gate key is published when the
                // entry opens, and the source's terminal publication ends
                // the wait at retirement.
                Err(EditAdmissionRefusal::Gate | EditAdmissionRefusal::Closed) => {
                    return Err(SpaceWaitCause::Gate);
                }
                Err(EditAdmissionRefusal::Stale) => return Ok(None),
            };
            // A refusal drops the editor before the wait is enrolled.
            publication_settled()?;
            Ok(Some(editor))
        })
        .flatten()
    }

    fn decline(self, cause: SegvCause) {
        if let Some(owner) = self.owner() {
            owner
                .outcome
                .set(OwnerFaultSupplyOutcome::PolicyDeclined(cause));
        }
    }

    fn note(self, verdict: FaultVerdict) {
        if let Some(owner) = self.owner() {
            owner.verdict.set(verdict);
        }
    }
}

/// Fault dispatch with explicitly supplied shared regions and COW resolver.
/// A refusal is consumed and forwarded once through the host fault path.
/// Successful publication and first-touch commit both happen on the host.
pub fn dispatch_fault_with_regions<C: CowResolver>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    mailboxes: GrantMailboxes<'_>,
    cow_resolver: &mut C,
) -> Action {
    dispatch_fault_with_prepared(
        frame,
        counters,
        current_tasks,
        spaces,
        mailboxes,
        None::<PreparedFaultPath<'_, NoopPreparedResolver>>,
        cow_resolver,
    )
}

/// Release one observed refusal. A racing consumer may have released it
/// first; either way it no longer occupies the mailbox for this fault.
/// Settle the owed returns a fault met on its page (#3312), then rerun it.
/// `Served`: the MM settled, so the unchanged access reruns and supplies a
/// fresh page where the retired one was. `Forward` with an owner `Wait`: the
/// settlement is not now; the fault parks on its release and reruns. Any
/// other answer leaves the fault unavailable, with its verdict.
fn settle_owed_fault<G, Context>(
    supply: FaultSupply<'_>,
    owner: &OwnerFaultSupply<'_>,
    spaces: SpaceAccess<'_, Context>,
    roots: Option<
        &carrick_core::mm::reservation::SharedReservations<
            carrick_personality_linux::mm::LinuxReservationPolicy,
            G,
        >,
    >,
    current_task: Option<&CurrentTask>,
    slot: u64,
) -> Action
where
    G: carrick_core::mm::reservation::ReservationGeometry,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
{
    use crate::memory::SettlementProbe;
    use carrick_core_abi::service::refusal::BrokenReason;
    let (Some(ring), Some(roots), Some(task)) = (owner.settlement, roots, current_task) else {
        fault_supply_broken(BrokenReason::FaultSupplyNoRoots)
    };
    let mm_key = task.mm.key.load(Ordering::Acquire);
    let settled = supply.contend(spaces, mm_key, || {
        match crate::memory::drive_return_settlement(task, spaces, roots, slot as u32, |record| {
            ring(record)
        }) {
            SettlementProbe::Rerun => Ok(true),
            // The carrier answers a holder only after this MM's own returns
            // settled (`drain_owed_return_table` runs on `Settled`): the
            // shared table is full of other MMs' slots, which only a call
            // that journals a new return needs. A fault journals none, so
            // its page is no longer owed and it reruns now.
            SettlementProbe::Holder(_) => Ok(true),
            SettlementProbe::Park(cause) => Err(cause),
            // The MM is gone.
            SettlementProbe::Stale => Ok(false),
        }
    });
    match settled {
        Some(true) => {
            supply.note(FaultVerdict::Undecided);
            Action::Served
        }
        // Parked: the contention recorded the owner wait.
        None if matches!(owner.outcome(), OwnerFaultSupplyOutcome::Wait(_)) => Action::Forward,
        None => fault_supply_broken(BrokenReason::FaultSupplyNoWaitSource),
        Some(false) => fault_supply_broken(BrokenReason::FaultSupplyRootRefused),
    }
}

/// Claim and release a refusal. A mailbox housed in the peer arena retires
/// through its slot, clearing its pending bit before the slot becomes IDLE
/// (#3797); an unhoused one (CPL0's single mailbox) has no summary bit.
fn release_refusal(
    mailboxes: GrantMailboxes<'_>,
    source: &FrameGrantMailbox,
    mm_key: u64,
    request_generation: u64,
) {
    let housed = mailboxes.peers.and_then(|arena| arena.housing(source));
    if source.claim_response(mm_key, request_generation).is_some() {
        let finished = match housed {
            Some(housed) => housed.finish_response(mm_key, request_generation),
            None => source.finish_response(mm_key, request_generation),
        };
        assert!(finished);
    }
}

/// Consume the refusal answering this fault, left on the faulting vCPU's
/// mailbox or, after an EL1 scheduler migration, on a peer's. `true` only
/// when it still answers the current mapping; an older node's refusal is
/// retired and the replacement may issue its own request.
fn consume_refusal(
    mailboxes: GrantMailboxes<'_>,
    mm_key: u64,
    far: u64,
    access: u64,
    current_incarnation: impl FnOnce() -> Option<ReservationIncarnation>,
) -> bool {
    let found = mailboxes
        .own
        .response_for_fault(mm_key, far, access)
        .map(|response| (mailboxes.own, response))
        .or_else(|| {
            mailboxes.peers?.find_pending_response(|peer| {
                let peer = peer.mailbox();
                peer.response_covering_fault(mm_key, far, access)
                    .map(|response| (peer, response))
            })
        });
    let Some((source, response)) = found else {
        return false;
    };
    let current = current_incarnation() == Some(response.request.reservation_incarnation);
    release_refusal(
        mailboxes,
        source,
        mm_key,
        response.request.request_generation,
    );
    current
}

/// A fault the residency table served may still have a refusal outstanding
/// for its page: its request raced the host settling the grant that now
/// covers it, and the host refused the no-longer-pristine span. The retry
/// never reaches the refusal path, so every refusal covering the page is
/// consumed here; the page is resident, so none of them still answers a
/// fault. Left in RESPONSE, a mailbox could never carry another request, and
/// every later first touch on that vCPU slot, in any MM, would fall back to
/// page-granular host service. Peers are visited through the pending summary,
/// so the cost is O(outstanding refusals), not O(slots) (#3797).
fn consume_served_refusals(mailboxes: GrantMailboxes<'_>, mm_key: u64, far: u64, access: u64) {
    let release = |source: &FrameGrantMailbox| {
        if let Some(response) = source.response_covering_fault(mm_key, far, access) {
            release_refusal(
                mailboxes,
                source,
                mm_key,
                response.request.request_generation,
            );
        }
    };
    release(mailboxes.own);
    if let Some(peers) = mailboxes.peers {
        peers.find_pending_response(|peer| {
            release(peer.mailbox());
            None::<()>
        });
    }
}

/// Lock the owner root to select physical supply. Selection takes a transfer
/// sequence, which a fork publication in flight owns until it publishes, so
/// a sibling's COW or first touch then waits on that publication's
/// PendingEdit release instead of losing its supply (#2581).
fn lock_supply_root<
    'a,
    G: carrick_core::mm::reservation::ReservationGeometry,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    roots: &'a carrick_core::mm::reservation::SharedReservations<
        carrick_personality_linux::mm::LinuxReservationPolicy,
        G,
    >,
    spaces: SpaceAccess<'a, Context>,
    index: usize,
    mm: carrick_el1_abi::ReservationMm,
    slot: u64,
) -> Result<
    Option<
        carrick_core::mm::reservation::Reservations<
            'a,
            carrick_personality_linux::mm::LinuxReservationPolicy,
            G,
            Context,
        >,
    >,
    carrick_sched_core::spaces::notification::SpaceWaitCause,
> {
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    match roots.lock_in(spaces, index, mm, slot as u32) {
        Err(crate::memory::reservations::Refusal::Busy) => Err(SpaceWaitCause::Reservations),
        Ok(root) if root.fork_pending() => Err(SpaceWaitCause::PendingEdit),
        result => Ok(result.ok()),
    }
}

pub fn dispatch_fault_with_prepared<'supply, P: PreparedPageResolver, C: CowResolver>(
    frame: &mut TrapFrame,
    counters: &Counters,
    current_tasks: &[CurrentTask],
    spaces: SpaceAccess<'_, impl Copy + Send + Sync + zerocopy::FromZeros>,
    supply: impl Into<FaultSupply<'supply>>,
    prepared: Option<PreparedFaultPath<'_, P>>,
    cow_resolver: &mut C,
) -> Action {
    dispatch_classified_fault(
        frame.slot,
        frame.far,
        arm_fault_class(frame.esr),
        counters,
        current_tasks.get(frame.slot as usize),
        spaces,
        supply.into(),
        prepared,
        cow_resolver,
    )
}

/// Execute the same guest fault policy for a decoded CPL3 x86 page fault.
/// The entry backend must have checked the fault's user origin before calling.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_x86_fault_with_prepared<
    'supply,
    P: PreparedPageResolver,
    C: CowResolver,
    G: carrick_core::mm::reservation::ReservationGeometry,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    slot: carrick_guest_arch::CpuId,
    fault: carrick_guest_arch::FaultInfo,
    counters: &Counters,
    current_task: &CurrentTask,
    spaces: SpaceAccess<'_, Context>,
    supply: impl Into<FaultSupply<'supply>>,
    prepared: Option<PreparedFaultPath<'_, P, G>>,
    cow_resolver: &mut C,
) -> Action {
    dispatch_classified_fault(
        u64::from(slot.raw()),
        fault.address.raw(),
        x86_fault_class(fault),
        counters,
        Some(current_task),
        spaces,
        supply.into(),
        prepared,
        cow_resolver,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_classified_fault<
    P: PreparedPageResolver,
    C: CowResolver,
    G: carrick_core::mm::reservation::ReservationGeometry,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    slot: u64,
    far: u64,
    fault: FaultClass,
    counters: &Counters,
    current_task: Option<&CurrentTask>,
    spaces: SpaceAccess<'_, Context>,
    supply: FaultSupply<'_>,
    mut prepared: Option<PreparedFaultPath<'_, P, G>>,
    cow_resolver: &mut C,
) -> Action {
    use carrick_core::mm::fault::RootFaultAdmission;
    counters.fault_taken.fetch_add(1, Ordering::Relaxed);
    if fault == FaultClass::WritePermission {
        let Some(task) = current_task else {
            return apply_owner_verdict(supply, FaultVerdict::NoTask);
        };
        let mm_key = task.mm.key.load(Ordering::Acquire);
        if mm_key == 0 {
            return apply_owner_verdict(supply, FaultVerdict::NoMm);
        };
        let Some(index) = spaces.find(mm_key) else {
            return apply_owner_verdict(supply, FaultVerdict::NoSpace);
        };
        if supply.owner().is_some() {
            match supply
                .contend(spaces, mm_key, || {
                    let admission = root_fault_admission(
                        prepared.as_ref().and_then(|path| path.roots),
                        spaces,
                        slot as u32,
                        mm_key,
                        far & !4095,
                        LeafAccess::Write,
                    );
                    if admission == RootFaultAdmission::Busy {
                        Err(carrick_sched_core::spaces::notification::SpaceWaitCause::Reservations)
                    } else {
                        Ok(admission)
                    }
                })
                .unwrap_or(RootFaultAdmission::Busy)
            {
                RootFaultAdmission::Allowed => {}
                RootFaultAdmission::Busy => {
                    return apply_owner_verdict(supply, FaultVerdict::RootBusy);
                }
                RootFaultAdmission::Declined => {
                    supply.decline(SegvCause::Access);
                    supply.note(FaultVerdict::RootDeclined);
                    return Action::Forward;
                }
                RootFaultAdmission::Unmapped if supply.is_owner() => {
                    supply.decline(SegvCause::Unmapped);
                    supply.note(FaultVerdict::RootUnmapped);
                    return Action::Forward;
                }
                _ if supply.is_owner() => {
                    return apply_owner_verdict(supply, FaultVerdict::RootUnavailable);
                }
                _ => {}
            }
        }
        // A closed gate (host pause or retirement) or another EL1 editor:
        // the host resolves this fault.
        // Sibling threads fault on the same forked MM together; each COW
        // holds the editor only for one compound copy and repoint.
        let roots = prepared.as_ref().and_then(|path| path.roots);
        let Some(_editor) = supply.editor(spaces, roots, index, mm_key, slot) else {
            cow_resolver.editor_busy();
            return apply_owner_verdict(supply, FaultVerdict::EditorBusy);
        };
        let grant = _editor.grant();
        match cow_resolver.resolve_cow_outcome(grant.ttbr0, mm_key, far) {
            CowResolution::Resolved => return Action::Served,
            CowResolution::Refused(reason) => {
                return apply_owner_verdict(supply, FaultVerdict::CowRefused(reason));
            }
            // Nothing changed. The table grows outside the MM editor, and
            // the faulting instruction's rerun takes the copy-on-write
            // again against the larger table (#2813).
            CowResolution::NeedsResidency => {
                drop(_editor);
                if cow_resolver.grow_residency() {
                    return Action::Served;
                }
                return apply_owner_verdict(supply, FaultVerdict::CowRefused(None));
            }
            CowResolution::NeedsSupply => {
                supply.note(FaultVerdict::CowSupplyUnselected(None));
                if let FaultSupply::Owner(owner) = supply {
                    let selected = (|| -> Result<(), CowSupplyStep> {
                        let roots = prepared.as_ref().and_then(|path| path.roots);
                        let roots = roots.ok_or(CowSupplyStep::Roots)?;
                        let mm = carrick_el1_abi::ReservationMm::new(mm_key)
                            .ok_or(CowSupplyStep::Roots)?;
                        let mut root = match supply.contend(spaces, mm_key, || {
                            lock_supply_root(roots, spaces, index.index(), mm, slot)
                        }) {
                            Some(Some(root)) => root,
                            Some(None) => return Err(CowSupplyStep::RootRefused),
                            None => {
                                return Err(match owner.outcome() {
                                    OwnerFaultSupplyOutcome::Wait(_) => CowSupplyStep::RootWait,
                                    _ => CowSupplyStep::RootNoWaitSource,
                                });
                            }
                        };
                        let carrier = owner.slots.carrier().ok_or(CowSupplyStep::Carrier)?;
                        let sequence = root
                            .next_transfer_sequence()
                            .map_err(|_| CowSupplyStep::Sequence)?;
                        let operation = carrick_el1_abi::PortalOperation {
                            carrier,
                            mm,
                            incarnation: NonZeroU64::new(root.incarnation().raw())
                                .ok_or(CowSupplyStep::Window(WindowCause::Stale))?,
                            sequence,
                        };
                        let window = match carrick_core::mm::fault::select_cow_supply_window(
                            &mut root,
                            operation,
                            carrick_guest_arch::UserVa::new(far),
                            None,
                        ) {
                            Ok(window) => window,
                            Err(error) => {
                                let mapped = root.node(far).is_some();
                                return Err(CowSupplyStep::Window(WindowCause::of(error, mapped)));
                            }
                        };
                        drop(root);
                        let grant = owner
                            .slots
                            .grant(slot as usize)
                            .ok_or(CowSupplyStep::Slot)?;
                        if _editor.publish_selection(|| {
                            grant.publish_cow_fault_selection(operation.sequence.get(), window)
                        }) {
                            Ok(())
                        } else {
                            let (state, _, held) = grant.selection_snapshot();
                            Err(CowSupplyStep::Publish {
                                state,
                                held_page: held.map_or(0, |held| held.fault_page),
                            })
                        }
                    })();
                    match selected {
                        Ok(()) => {
                            owner.outcome.set(OwnerFaultSupplyOutcome::CowSelected);
                            supply.note(FaultVerdict::Selected);
                        }
                        Err(step) => {
                            use carrick_core_abi::service::refusal::{
                                GuestRefusal, ServiceRefusal,
                            };
                            supply.note(FaultVerdict::CowSupplyUnselected(Some(step)));
                            match step.refusal(owner.outcome()) {
                                // The owner's wait is already the outcome.
                                ServiceRefusal::NotNow(_) => {}
                                ServiceRefusal::Rerun => return Action::Served,
                                ServiceRefusal::Guest(GuestRefusal::Fault(cause)) => {
                                    supply.decline(cause);
                                }
                                ServiceRefusal::Guest(GuestRefusal::Errno(_)) => {
                                    fault_supply_broken(
                                        carrick_core_abi::service::refusal::BrokenReason::FaultSupplyWindow,
                                    )
                                }
                                ServiceRefusal::Broken(reason) => fault_supply_broken(reason),
                            }
                        }
                    }
                }
            }
        }
        return Action::Forward;
    }

    if let FaultClass::Protection(access) = fault {
        if supply.owner().is_some()
            && let Some(task) = current_task
        {
            let mm = task.mm.key.load(Ordering::Acquire);
            match supply
                .contend(spaces, mm, || {
                    let admission = root_fault_admission(
                        prepared.as_ref().and_then(|path| path.roots),
                        spaces,
                        slot as u32,
                        mm,
                        far & !4095,
                        access,
                    );
                    if admission == RootFaultAdmission::Busy {
                        Err(carrick_sched_core::spaces::notification::SpaceWaitCause::Reservations)
                    } else {
                        Ok(admission)
                    }
                })
                .unwrap_or(RootFaultAdmission::Busy)
            {
                RootFaultAdmission::Declined => {
                    supply.decline(SegvCause::Access);
                    supply.note(FaultVerdict::RootDeclined);
                }
                RootFaultAdmission::Unmapped if supply.is_owner() => {
                    supply.decline(SegvCause::Unmapped);
                    supply.note(FaultVerdict::RootUnmapped);
                }
                RootFaultAdmission::Busy => {
                    return apply_owner_verdict(supply, FaultVerdict::RootBusy);
                }
                RootFaultAdmission::Unavailable => {
                    return apply_owner_verdict(supply, FaultVerdict::RootUnavailable);
                }
                _ => {
                    return apply_owner_verdict(supply, FaultVerdict::ProtectionForwarded);
                }
            }
        }
        return Action::Forward;
    }
    let FaultClass::Translation {
        access: prepared_access,
        grant_access: access,
    } = fault
    else {
        supply.note(FaultVerdict::NotTranslation);
        return Action::Forward;
    };
    let Some(task) = current_task else {
        return apply_owner_verdict(supply, FaultVerdict::NoTask);
    };
    let mm_key = task.mm.key.load(Ordering::Acquire);
    if mm_key == 0 {
        return apply_owner_verdict(supply, FaultVerdict::NoMm);
    }

    if let Some(path) = prepared
        .as_mut()
        .filter(|path| path.residency.lookup(mm_key, far).is_some())
    {
        let roots = path.roots;
        // First-touch stock over a root hole is backing, not a mapping: the
        // host answers a touch the root does not map (SIGSEGV), and asks
        // for no grant.
        match supply
            .contend(spaces, mm_key, || {
                let admission = root_fault_admission(
                    roots,
                    spaces,
                    slot as u32,
                    mm_key,
                    far & !4095,
                    prepared_access,
                );
                if admission == RootFaultAdmission::Busy {
                    Err(carrick_sched_core::spaces::notification::SpaceWaitCause::Reservations)
                } else {
                    Ok(admission)
                }
            })
            .unwrap_or(RootFaultAdmission::Busy)
        {
            RootFaultAdmission::Declined => {
                supply.decline(SegvCause::Access);
                supply.note(FaultVerdict::RootDeclined);
                return Action::Forward;
            }
            RootFaultAdmission::Unmapped => {
                if supply.is_owner() {
                    supply.decline(SegvCause::Unmapped);
                }
                supply.note(FaultVerdict::RootUnmapped);
                return Action::Forward;
            }
            RootFaultAdmission::Busy => {
                return apply_owner_verdict(supply, FaultVerdict::RootBusy);
            }
            RootFaultAdmission::Unavailable => {
                return apply_owner_verdict(supply, FaultVerdict::RootUnavailable);
            }
            _ => {}
        }
        let Some(index) = spaces.find(mm_key) else {
            return apply_owner_verdict(supply, FaultVerdict::NoSpace);
        };
        let Some(_editor) = supply.editor(spaces, roots, index, mm_key, slot) else {
            return apply_owner_verdict(supply, FaultVerdict::EditorBusy);
        };
        let grant = _editor.grant();
        // The lookup that chose this path ran before the editor. A sibling's
        // edit of another page of the same grant may since have retired the
        // row and republished its other pages in fresh slots (#2948). Rows
        // change only under this editor, so only a lookup made now names the
        // row the commit records into. With no row left the page has no
        // prepared backing: fresh selection below serves it.
        if let Some(page) = path.residency.lookup(mm_key, far) {
            match path.resolver.commit_prepared(
                grant.ttbr0,
                far & !4095,
                page.expected_ipa,
                prepared_access,
            ) {
                Ok(GuestPreparedCommit::Committed) => {
                    assert!(path.residency.record_commit(page));
                    if let FaultSupply::Mailbox { mailboxes, .. } = supply {
                        consume_served_refusals(mailboxes, mm_key, far, access);
                    }
                    return Action::Served;
                }
                Ok(GuestPreparedCommit::AlreadyResident) => {
                    if let FaultSupply::Mailbox { mailboxes, .. } = supply {
                        consume_served_refusals(mailboxes, mm_key, far, access);
                    }
                    return Action::Served;
                }
                Err(GuestPreparedCommitError::RollbackFailed) => crate::substrate::ring_fatal!(
                    carrick_el1_abi::EntryBindingFatalReason::PhysicalCustody,
                    "el1::fault",
                    "EL1 prepared-page commit rollback failed"
                ),
                // Retirement can invalidate the descriptor before its residency
                // row is reclaimed. The admitted owner mapping remains the
                // authority: continue into fresh backing selection instead of
                // turning the stale lookup into a terminal fault.
                Err(GuestPreparedCommitError::NotPrepared)
                    if matches!(supply, FaultSupply::Owner(_)) => {}
                Err(_) if matches!(supply, FaultSupply::Owner(_)) => {
                    return apply_owner_verdict(supply, FaultVerdict::PreparedCommitRefused);
                }
                Err(_) => {}
            }
        }
    }

    if let FaultSupply::Owner(owner) = supply {
        use carrick_el1_abi::FaultSelectionStep as Step;
        let mut retry = false;
        // A step that fails with no branch of its own names itself; a branch
        // that notes its own verdict answers `Err(None)`.
        supply.note(FaultVerdict::SelectionUnavailable(None));
        let at = |step: Step| Some(step);
        let selected = (|| -> Result<(), Option<Step>> {
            let roots = prepared
                .as_ref()
                .and_then(|path| path.roots)
                .ok_or(at(Step::Roots))?;
            let mm = carrick_el1_abi::ReservationMm::new(mm_key).ok_or(at(Step::Mm))?;
            let index = spaces.find(mm_key).ok_or(at(Step::Space))?;
            let editor = supply
                .editor(spaces, Some(roots), index, mm_key, slot)
                .ok_or(at(Step::Editor))?;
            let mut root = supply
                .contend(spaces, mm_key, || {
                    lock_supply_root(roots, spaces, index.index(), mm, slot)
                })
                .flatten()
                .ok_or(at(Step::Root))?;
            let window = match carrick_core::mm::fault::select_fault_window(
                &mut root,
                owner.slots.carrier().ok_or(at(Step::Carrier))?,
                carrick_guest_arch::UserVa::new(far),
                carrick_guest_arch::GuestLen::new(carrick_el1_abi::EL1_FRAME_GRANT_TARGET_SIZE),
                carrick_el1_abi::ReservationProtection::from_bits(access)
                    .ok_or(at(Step::Protection))?,
            ) {
                Ok(window) => window,
                Err(FaultWindowRefusal::Root(crate::memory::reservations::Refusal::Hole)) => {
                    // The root admitted the page, but its window found no
                    // mapping there.
                    owner
                        .outcome
                        .set(OwnerFaultSupplyOutcome::PolicyDeclined(SegvCause::Unmapped));
                    supply.note(FaultVerdict::WindowHole);
                    return Err(None);
                }
                Err(FaultWindowRefusal::Root(crate::memory::reservations::Refusal::Limit)) => {
                    // The page is mapped and its protection denies this
                    // access: Linux's SEGV_ACCERR, never a hole (#3170).
                    owner
                        .outcome
                        .set(OwnerFaultSupplyOutcome::PolicyDeclined(SegvCause::Access));
                    supply.note(FaultVerdict::WindowDenied);
                    return Err(None);
                }
                // The page is owed back (#3312): settle the MM's owed
                // returns, then rerun the fault as a plain first touch.
                Err(FaultWindowRefusal::OwedReturn) => {
                    owner.outcome.set(OwnerFaultSupplyOutcome::Settle);
                    supply.note(FaultVerdict::OwedReturn);
                    return Err(None);
                }
                // The host mapped this page from its own store, and no byte
                // source of it is retained here (#4258, M4).
                Err(FaultWindowRefusal::Root(
                    crate::memory::reservations::Refusal::ForeignMapping,
                )) => {
                    owner.outcome.set(OwnerFaultSupplyOutcome::HostOwned);
                    supply.note(FaultVerdict::HostOwned);
                    return Err(None);
                }
                Err(FaultWindowRefusal::Root(_)) => {
                    supply.note(FaultVerdict::WindowRefused);
                    return Err(None);
                }
            };
            let path = prepared.as_mut().ok_or(at(Step::Path))?;
            let window = match path
                .resolver
                .select_backing_window(editor.grant().ttbr0, window)
            {
                Ok(window) => window,
                Err(carrick_mmu_core::descriptor_refusal::DescriptorRefusal::Occupied)
                    if path.resolver.inherited_prepared_supply() =>
                {
                    // The output exists but is still invalid. The child's
                    // inherited physical custody, not fresh zero backing, must
                    // authorize this page's first publication.
                    let mut page = window;
                    page.host_backing = match window.host_backing {
                        Some(source) => Some(
                            source
                                .advance(window.fault_page - window.range.start())
                                .ok_or(at(Step::InheritedSource))?,
                        ),
                        None => None,
                    };
                    page.range = window
                        .fault_page
                        .checked_add(4096)
                        .and_then(|end| {
                            carrick_el1_abi::ReservationRange::new(window.fault_page, end)
                        })
                        .ok_or(at(Step::InheritedRange))?;
                    let slot = owner
                        .slots
                        .grant(slot as usize)
                        .ok_or(at(Step::InheritedSlot))?;
                    return editor
                        .publish_selection(|| {
                            slot.publish_prepared_fault_selection(
                                window.operation.sequence.get(),
                                page,
                            )
                        })
                        .then_some(())
                        .ok_or(at(Step::InheritedPublish));
                }
                // A valid publication raced the observed fault, or this lane
                // has no inherited-prepared supply for an occupied leaf.
                // Re-enter without physical supply.
                Err(
                    carrick_mmu_core::descriptor_refusal::DescriptorRefusal::AlreadyValid
                    | carrick_mmu_core::descriptor_refusal::DescriptorRefusal::Occupied,
                ) => {
                    retry = true;
                    return Err(None);
                }
                Err(refusal) => {
                    supply.note(FaultVerdict::BackingWindowRefused(refusal));
                    return Err(None);
                }
            };
            let slot = owner.slots.grant(slot as usize).ok_or(at(Step::Slot))?;
            editor
                .publish_selection(|| {
                    slot.publish_fault_selection(window.operation.sequence.get(), window)
                })
                .then_some(())
                .ok_or(at(Step::Publish))
        })();
        if retry {
            return Action::Served;
        }
        // The page is owed back (#3312). The selection dropped the editor and
        // the root; settle the MM's owed returns through the carrier, then
        // rerun the access as a plain first touch. A settlement the MM's own
        // release must finish first parks the fault on it, observed before
        // the doorbell rang, exactly as a parked anonymous call does.
        if owner.outcome() == OwnerFaultSupplyOutcome::Settle {
            return settle_owed_fault(
                supply,
                owner,
                spaces,
                prepared.as_ref().and_then(|path| path.roots),
                current_task,
                slot,
            );
        }
        match selected {
            Ok(()) => {
                owner.outcome.set(OwnerFaultSupplyOutcome::Selected);
                supply.note(FaultVerdict::Selected);
            }
            // The step is the verdict only when no branch it called (the
            // editor's or root's contention) decided one, and the fault has
            // no supply: a parked fault is no unavailable selection.
            Err(Some(step))
                if owner.verdict() == FaultVerdict::SelectionUnavailable(None)
                    && owner.outcome() == OwnerFaultSupplyOutcome::Unavailable =>
            {
                counters.capacity.record_fault_selection(step);
                return apply_owner_verdict(supply, FaultVerdict::SelectionUnavailable(Some(step)));
            }
            Err(_) => {
                let verdict = owner.verdict();
                if owner.outcome() == OwnerFaultSupplyOutcome::Unavailable {
                    return apply_owner_verdict(supply, verdict);
                }
            }
        }
        return Action::Forward;
    }
    let FaultSupply::Mailbox { mailboxes, .. } = supply else {
        return Action::Forward;
    };
    let mailbox = mailboxes.own;
    let incarnation = supply
        .contend(spaces, mm_key, || {
            let incarnation = root_mapping_incarnation(
                prepared.as_ref().and_then(|path| path.roots),
                spaces,
                slot as u32,
                mm_key,
                far,
            );
            if incarnation == RootMappingIncarnation::Busy {
                Err(carrick_sched_core::spaces::notification::SpaceWaitCause::Reservations)
            } else {
                Ok(incarnation)
            }
        })
        .unwrap_or(RootMappingIncarnation::Busy);
    if incarnation == RootMappingIncarnation::Busy {
        return Action::Forward;
    }
    let mapped = incarnation.mapped();
    // Only refusals cross back to EL1. Successful grants have already
    // published and released their slot on the host, even after migration.
    if consume_refusal(mailboxes, mm_key, far, access, || mapped) {
        return Action::Forward;
    }

    #[cfg(target_os = "none")]
    if let Some(roots) = prepared.as_ref().and_then(|path| path.roots)
        && let Some(slots) = prepared.as_ref().and_then(|path| path.file_slots)
    {
        match supply
            .contend(
                spaces,
                mm_key,
                || match (carrick_core::mm::fault::FileFaultVenue {
                    roots,
                    spaces,
                    slots,
                    worker: slot as u32,
                    mailbox,
                })
                .try_publish(mm_key, far, access)
                {
                    Err(crate::memory::reservations::Refusal::Busy) => {
                        Err(carrick_sched_core::spaces::notification::SpaceWaitCause::Reservations)
                    }
                    result => Ok(result),
                },
            )
            .unwrap_or(Err(crate::memory::reservations::Refusal::Busy))
        {
            Ok(true) => return Action::Forward,
            Ok(false) => {}
            Err(crate::memory::reservations::Refusal::Busy) => {
                return Action::Forward;
            }
            Err(_) => {}
        }
    }
    if let Some(incarnation) = mapped {
        let _ = request_lazy_frames(mailbox, mm_key, far, access, incarnation);
    }
    Action::Forward
}

/// File first-touch selects the source and access policy in the admitted root.
/// The host sees only this exact owner window and retained handle byte service.
pub type FileFaultVenue<'a> = carrick_core::mm::fault::FileFaultVenue<
    'a,
    carrick_personality_linux::mm::LinuxReservationPolicy,
    crate::memory::reservations::NativeReservationGeometry,
    carrick_el1_abi::MmPortalSlots,
>;

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_el1_abi::CurrentTask;
    use carrick_el1_abi::{
        EL1_FRAME_GRANT_TARGET_SIZE, FRAME_GRANT_ERR_DENIED, FRAME_GRANT_MAILBOX_IDLE,
        FrameGrantMailbox, FrameGrantReady, FrameGrantRequest,
    };
    use carrick_sched_core::AddressSpaces;

    #[test]
    fn arm_hardware_resolver_supplies_inherited_prepared_fault_pages() {
        assert!(hardware_inherited_prepared_supply());
    }

    #[test]
    fn cow_caller_receives_exact_parked_root_incarnation() {
        use carrick_el1_abi::{El1TaskId, ThreadControlSlot, ThreadLifecyclePage};
        use carrick_guest_arch::{
            AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa,
        };
        use carrick_sched_core::{
            Aarch64ParkedContext, SlotId, ThreadCtx, ThreadIdentity, ZoneTables,
        };

        let layout = std::alloc::Layout::new::<ZoneTables<Aarch64ParkedContext>>();
        // SAFETY: the allocation is aligned and owns the complete zero-valid zone.
        let zone = unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables<Aarch64ParkedContext>>();
            assert!(!ptr.is_null());
            Box::from_raw(ptr)
        };
        let page = ThreadLifecyclePage::new();
        let control = ThreadControlSlot::new();
        let task = CurrentTask::new();
        task.set(
            El1TaskId::from_linux_tid(41),
            carrick_el1_abi::SnapshotGeneration::from_raw(11),
            5,
        );
        task.mm.key.store(1, Ordering::Release);
        task.mm.thread_generation.store(101, Ordering::Release);
        let slot = SlotId::new(0);
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(slot, 1, Some(0), 1, &carrick_sched_core::OwedPasses::new());
        let record = zone
            .current_or_new(
                slot,
                ThreadIdentity {
                    tid: 41,
                    serial: 101,
                    mm: 1,
                    file_table: 5,
                    generation: 11,
                    affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                    affinity: 1,
                    lifecycle_page: &page as *const _ as u64,
                    control_slot: &control as *const _ as u64,
                },
            )
            .unwrap();
        let address = AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::MIN),
            generation: ContextGeneration::new(NonZeroU64::new(7).unwrap()),
        };
        // SAFETY: this test owns the unpublished record and no other reader exists.
        unsafe {
            *zone.record(record).ctx_mut() =
                Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, address);
        }
        let got = unsafe { cow_address_for_record(&zone, &task, slot, address) };
        assert_eq!(got.map(|(_, address)| address), Some(address));
        let stale = AddressContext {
            generation: ContextGeneration::new(NonZeroU64::new(8).unwrap()),
            ..address
        };
        assert!(unsafe { cow_address_for_record(&zone, &task, slot, stale) }.is_none());
        // Reincarnate the same root GPA and MM in the retained slot. The old
        // address must now be refused, even though its numeric root matches.
        unsafe {
            *zone.record(record).ctx_mut() =
                Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, stale);
        }
        assert!(unsafe { cow_address_for_record(&zone, &task, slot, address) }.is_none());
        assert_eq!(
            unsafe { cow_address_for_record(&zone, &task, slot, stale) }
                .map(|(_, address)| address),
            Some(stale)
        );
    }

    #[test]
    fn instruction_translation_fault_can_request_owner_file_grant() {
        assert_eq!(frame_grant_access((0x20 << 26) | 0x07), Some(4));
        assert_eq!(frame_grant_access((0x20 << 26) | 0x0f), None);
    }

    fn write_translation_fault(slot: u64, address: u64) -> TrapFrame {
        TrapFrame {
            esr: (0x24 << 26) | (1 << 6) | 0x07,
            far: address,
            slot,
            ..TrapFrame::default()
        }
    }

    fn write_permission_fault(slot: u64, address: u64) -> TrapFrame {
        TrapFrame {
            esr: (0x24 << 26) | (1 << 6) | 0x0f,
            far: address,
            slot,
            ..TrapFrame::default()
        }
    }

    fn published_space(mm: u64, ttbr0: u64) -> AddressSpaces {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(mm, ttbr0, ttbr0).unwrap();
        spaces.open(index);
        spaces
    }

    #[test]
    fn prepared_grant_fault_commits_in_guest_and_records_residency() {
        let mm = 77;
        let va = 0x4000_1000;
        let base = 0x4000_0000;
        let table = carrick_el1_abi::FrameGrantResidencyTable::new();
        let identity = carrick_el1_abi::FrameGrantResidencyIdentity {
            mm_key: mm,
            semantic_base: base,
            physical_ipa: 0x9000_0000,
            len: 3 * 4096,
            mapping_id: 11,
            frame_id: 12,
            owner_generation: 13,
            inventory_revision: 14,
        };
        table.publish(identity).unwrap();
        // A host-served TLS/guard mapping can replace another page in this
        // bulk grant. The unchanged prepared leaf must still commit on its
        // first fault, without a grant refusal and a second host fault.
        table.retire_overlapping(mm, base + 2 * 4096, 4096);
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let spaces = published_space(mm, 0x8800_0000);
        let mailbox = FrameGrantMailbox::new();
        let mut frame = write_translation_fault(0, va);
        let mut prepared = RecordingPreparedResolver::default();
        assert_eq!(
            dispatch_fault_with_prepared(
                &mut frame,
                &Counters::default(),
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                Some(PreparedFaultPath::<_> {
                    residency: &table,
                    resolver: &mut prepared,
                    roots: None,
                    file_slots: None,
                }),
                &mut NoopCowResolver,
            ),
            Action::Served
        );
        assert_eq!(prepared.calls, vec![(0x8800_0000, va, 0x9000_1000)]);
        assert!(table.is_guest_committed(mm, va));
        assert!(!mailbox.has_guest_work());
    }

    #[test]
    fn x86_translation_fault_uses_shared_prepared_owner_path() {
        use carrick_guest_arch::{Access, FaultInfo, UserVa};
        let mm = 91;
        let va = 0x4000_1000;
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        residency
            .publish(carrick_el1_abi::FrameGrantResidencyIdentity {
                mm_key: mm,
                semantic_base: va,
                physical_ipa: 0x9000_0000,
                len: 4096,
                mapping_id: 11,
                frame_id: 12,
                owner_generation: 13,
                inventory_revision: 14,
            })
            .unwrap();
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let spaces = published_space(mm, 0x8800_0000);
        let mailbox = FrameGrantMailbox::new();
        let mut prepared = RecordingPreparedResolver::default();
        let counters = Counters::default();
        assert_eq!(
            dispatch_x86_fault_with_prepared(
                carrick_guest_arch::CpuId::new(0),
                FaultInfo {
                    address: UserVa::new(va),
                    access: Access::Read,
                    cause: carrick_guest_arch::FaultCause::Translation,
                },
                &counters,
                &tasks[0],
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut prepared,
                    roots: None,
                    file_slots: None,
                }),
                &mut NoopCowResolver,
            ),
            Action::Served
        );
        assert_eq!(prepared.calls, vec![(0x8800_0000, va, 0x9000_0000)]);
        assert!(residency.is_guest_committed(mm, va));
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 1);
        assert!(!mailbox.has_guest_work());
    }

    #[test]
    fn x86_cpu1_fault_uses_bound_task_without_cpu0_padding() {
        use carrick_guest_arch::{Access, FaultInfo, UserVa};
        let mm = 91;
        let va = 0x4000_1000;
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        residency
            .publish(carrick_el1_abi::FrameGrantResidencyIdentity {
                mm_key: mm,
                semantic_base: va,
                physical_ipa: 0x9000_0000,
                len: 4096,
                mapping_id: 11,
                frame_id: 12,
                owner_generation: 13,
                inventory_revision: 14,
            })
            .unwrap();
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let spaces = published_space(mm, 0x8800_0000);
        let mailbox = FrameGrantMailbox::new();
        let mut prepared = RecordingPreparedResolver::default();
        let counters = Counters::default();
        assert_eq!(
            dispatch_x86_fault_with_prepared(
                carrick_guest_arch::CpuId::new(1),
                FaultInfo {
                    address: UserVa::new(va),
                    access: Access::Read,
                    cause: carrick_guest_arch::FaultCause::Translation,
                },
                &counters,
                &tasks[0],
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut prepared,
                    roots: None,
                    file_slots: None,
                }),
                &mut NoopCowResolver,
            ),
            Action::Served
        );
        assert_eq!(prepared.calls, vec![(0x8800_0000, va, 0x9000_0000)]);
        assert!(residency.is_guest_committed(mm, va));
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 1);
        assert!(!mailbox.has_guest_work());
    }

    #[test]
    fn x86_kernel_half_fault_never_requests_guest_backing() {
        use carrick_guest_arch::{Access, FaultInfo, UserVa};
        assert_eq!(
            x86_fault_class(FaultInfo {
                address: UserVa::new(0xffff_ffff_9000_0000),
                access: Access::Write,
                cause: carrick_guest_arch::FaultCause::Translation,
            }),
            FaultClass::Other
        );
    }

    /// A zeroed shared reservation table with `mm`'s root admitted in its
    /// address-space slot, holding `nodes` (`(address, len, prot bits)`).
    fn admitted_root(
        spaces: &AddressSpaces,
        mm: u64,
        nodes: &[(u64, u64, u64)],
    ) -> std::boxed::Box<crate::memory::reservations::SharedReservations> {
        use crate::memory::reservations::{Decision, Layout, Placement, SharedReservations};
        use carrick_el1_abi::{
            ReservationBackingReceipt, ReservationCompletion, ReservationMm, ReservationProtection,
            ReservationRange,
        };
        let ptr =
            unsafe { std::alloc::alloc_zeroed(std::alloc::Layout::new::<SharedReservations>()) };
        assert!(!ptr.is_null());
        let table: std::boxed::Box<SharedReservations> =
            unsafe { std::boxed::Box::from_raw(ptr.cast()) };
        let index = spaces.find(mm).unwrap().index();
        let raw = ReservationMm::new(mm).unwrap();
        table
            .publish(
                index,
                raw,
                Layout {
                    heap: ReservationRange::new(0x1000, 0x10_0000).unwrap(),
                    arena: ReservationRange::new(0x4000_0000, 0x8000_0000).unwrap(),
                    brk: 0x1000,
                    address_limit: u64::MAX,
                    data_limit: u64::MAX,
                    external_address_bytes: 0,
                    external_data_bytes: 0,
                },
            )
            .unwrap();
        let mut model = table.lock(index, raw).unwrap();
        model.finish_import().unwrap();
        for &(address, len, prot) in nodes {
            let Ok(Decision::Work(request)) = model.mmap(
                Placement::Fixed(address),
                len,
                ReservationProtection::from_bits(prot).unwrap(),
            ) else {
                panic!("a fresh mapping is a transaction");
            };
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
            model.complete(completion).unwrap();
        }
        drop(model);
        table
    }

    /// Contract `kernel.el1.anonymous-reservations` (first-touch stock): a
    /// delegated MM's prepared backing commits only where its root holds a
    /// node that permits the access. Stock over a hole, or under a node the
    /// access is denied by, forwards without a grant request: the host
    /// delivers the signal.
    #[test]
    fn first_touch_stock_commits_only_under_a_permitting_root_node() {
        let mm = 79;
        let base = 0x4000_0000;
        let spaces = published_space(mm, 0x8800_0000);
        let roots = admitted_root(
            &spaces,
            mm,
            &[(base + 0x1000, 0x1000, 3), (base + 0x2000, 0x1000, 1)],
        );
        let residency = std::boxed::Box::new(carrick_el1_abi::FrameGrantResidencyTable::new());
        residency
            .publish(carrick_el1_abi::FrameGrantResidencyIdentity {
                mm_key: mm,
                semantic_base: base,
                physical_ipa: 0x9000_0000,
                len: 4 * 4096,
                mapping_id: 11,
                frame_id: 12,
                owner_generation: 13,
                inventory_revision: 14,
            })
            .unwrap();
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let read_translation_fault = |address| TrapFrame {
            esr: (0x24 << 26) | 0x07,
            far: address,
            ..TrapFrame::default()
        };
        for (mut frame, served) in [
            (write_translation_fault(0, base), false),
            (write_translation_fault(0, base + 0x3000), false),
            (write_translation_fault(0, base + 0x2000), false),
            (write_translation_fault(0, base + 0x1000), true),
            (read_translation_fault(base + 0x2000), true),
        ] {
            let mailbox = FrameGrantMailbox::new();
            let mut prepared = RecordingPreparedResolver::default();
            let action = dispatch_fault_with_prepared(
                &mut frame,
                &Counters::default(),
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut prepared,
                    roots: Some(&roots),
                    file_slots: None,
                }),
                &mut NoopCowResolver,
            );
            let far = frame.far;
            assert_eq!(action == Action::Served, served, "fault at {far:#x}");
            assert_eq!(
                prepared.calls.len(),
                usize::from(served),
                "fault at {far:#x}"
            );
            assert!(!mailbox.has_guest_work(), "no grant request at {far:#x}");
        }
    }

    #[test]
    fn prepared_executable_leaf_commits_on_instruction_translation_fault() {
        let mm = 78;
        let va = 0x4000_0000;
        let table = carrick_el1_abi::FrameGrantResidencyTable::new();
        let identity = carrick_el1_abi::FrameGrantResidencyIdentity {
            mm_key: mm,
            semantic_base: va,
            physical_ipa: 0x9000_0000,
            len: 4096,
            mapping_id: 11,
            frame_id: 12,
            owner_generation: 13,
            inventory_revision: 14,
        };
        table.publish(identity).unwrap();
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let mut frame = TrapFrame {
            esr: (0x20 << 26) | 0x07,
            far: va,
            ..TrapFrame::default()
        };
        assert_eq!(
            dispatch_fault_with_prepared(
                &mut frame,
                &Counters::default(),
                &[task],
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(
                    &published_space(mm, 0x8800_0000)
                ),
                GrantMailboxes::own(&FrameGrantMailbox::new()),
                Some(PreparedFaultPath::<_> {
                    residency: &table,
                    resolver: &mut RecordingPreparedResolver::default(),
                    roots: None,
                    file_slots: None,
                }),
                &mut NoopCowResolver,
            ),
            Action::Served
        );
        assert!(table.is_guest_committed(mm, va));
    }

    #[derive(Default)]
    struct RecordingCowResolver {
        succeeds: bool,
        calls: Vec<(u64, u64, u64)>,
    }

    impl CowResolver for RecordingCowResolver {
        fn resolve_cow(&mut self, ttbr0: u64, mm_key: u64, far: u64) -> bool {
            self.calls.push((ttbr0, mm_key, far));
            self.succeeds
        }
    }

    #[derive(Default)]
    struct RecordingPreparedResolver {
        calls: Vec<(u64, u64, u64)>,
    }

    impl PreparedPageResolver for RecordingPreparedResolver {
        fn commit_prepared(
            &mut self,
            ttbr0: u64,
            va: u64,
            expected_ipa: u64,
            _access: LeafAccess,
        ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
            self.calls.push((ttbr0, va, expected_ipa));
            Ok(GuestPreparedCommit::Committed)
        }
    }

    struct RetiredResidencyResolver {
        descriptor: u64,
        selections: usize,
    }

    impl PreparedPageResolver for RetiredResidencyResolver {
        fn select_backing_window(
            &mut self,
            _root: u64,
            window: carrick_el1_abi::PortalGrantWindow,
        ) -> Result<
            carrick_el1_abi::PortalGrantWindow,
            carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
        > {
            assert!(carrick_mmu_core::aarch64::terminal_descriptor_is_retired(
                self.descriptor
            ));
            assert_eq!(self.descriptor & 1, 0);
            assert_eq!(self.descriptor & 0x0000_ffff_ffff_f000, 0x009c_452c_1000);
            self.selections += 1;
            Ok(window)
        }

        fn commit_prepared(
            &mut self,
            _ttbr0: u64,
            _va: u64,
            _expected_ipa: u64,
            _access: LeafAccess,
        ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
            assert!(carrick_mmu_core::aarch64::terminal_descriptor_is_retired(
                self.descriptor
            ));
            Err(GuestPreparedCommitError::NotPrepared)
        }
    }

    fn retired_leaf_with_stale_residency_selects_fresh_owner_grant(x86: bool) {
        const MM: u64 = 77;
        // Keep the production fault offset inside this VM-free fixture's
        // compact arena; DESCRIPTOR below is the exact hardware leaf.
        const VA: u64 = 0x6000_1000;
        // Real pip-install leaf captured on director-mac: invalid, retired,
        // private, writable, NX, and retaining its old output frame.
        const DESCRIPTOR: u64 = 0x03e0_009c_452c_1f42;
        let spaces = published_space(MM, 0x8800_0000);
        let roots = admitted_root(&spaces, MM, &[(VA, 4096, 3)]);
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        residency
            .publish(carrick_el1_abi::FrameGrantResidencyIdentity {
                mm_key: MM,
                semantic_base: VA,
                physical_ipa: DESCRIPTOR & 0x0000_ffff_ffff_f000,
                len: 4096,
                mapping_id: 11,
                frame_id: 12,
                owner_generation: 13,
                inventory_revision: 14,
            })
            .unwrap();
        let task = CurrentTask::new();
        task.mm.key.store(MM, Ordering::Release);
        let slots = unsafe {
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<
                carrick_el1_abi::MmPortalSlots,
            >());
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr.cast::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(slots.bind_carrier(NonZeroU64::new(9).unwrap()));
        let supply = OwnerFaultSupply::new(&slots);
        let mut resolver = RetiredResidencyResolver {
            descriptor: DESCRIPTOR,
            selections: 0,
        };
        let prepared = Some(PreparedFaultPath::<_> {
            residency: &residency,
            resolver: &mut resolver,
            roots: Some(&roots),
            file_slots: None,
        });
        let action = if x86 {
            dispatch_x86_fault_with_prepared(
                carrick_guest_arch::CpuId::new(0),
                carrick_guest_arch::FaultInfo {
                    address: carrick_guest_arch::UserVa::new(VA),
                    access: carrick_guest_arch::Access::Write,
                    cause: carrick_guest_arch::FaultCause::Translation,
                },
                &Counters::default(),
                &task,
                SpaceAccess::source_free(&spaces),
                FaultSupply::Owner(&supply),
                prepared,
                &mut NoopCowResolver,
            )
        } else {
            dispatch_fault_with_prepared(
                &mut write_translation_fault(0, VA),
                &Counters::default(),
                &[task],
                SpaceAccess::source_free(&spaces),
                FaultSupply::Owner(&supply),
                prepared,
                &mut NoopCowResolver,
            )
        };
        assert_eq!(action, Action::Forward);
        assert_eq!(supply.outcome(), OwnerFaultSupplyOutcome::Selected);
        assert_eq!(resolver.selections, 1);
        assert!(
            slots
                .grant(0)
                .unwrap()
                .pending_fault_selection(MM, VA)
                .is_some()
        );
    }

    /// What the test doorbell answers, standing in for the carrier.
    #[derive(Clone, Copy)]
    enum SettleAnswer {
        Settled,
        Holder,
        Editor,
        Stale,
    }

    /// #3312: a first touch of a page its MM's discard left owed rings the
    /// settlement doorbell, exactly once, and never selects a supply over
    /// the retired leaf. The carrier's answer decides the rest: a settled MM
    /// (or one whose own returns settled before a holder answer) reruns the
    /// access; contention parks the fault on the owner's release; a gone MM
    /// is unavailable. Both ISAs' fault entries.
    fn owed_page_fault_settles_before_supply(x86: bool, answer: SettleAnswer) {
        use crate::memory::reservations::Decision;
        use carrick_el1_abi::{
            ReservationBackingReceipt, ReservationCompletion, ReservationMm, ReservationRange,
            SettlementDoorbellReply,
        };
        const MM: u64 = 81;
        const BASE: u64 = 0x4000_0000;
        const VA: u64 = BASE + 0x5000;
        let spaces = published_space(MM, 0x8800_0000);
        let roots = admitted_root(&spaces, MM, &[(BASE, 0x10000, 3)]);
        let raw = ReservationMm::new(MM).unwrap();
        let index = spaces.find(MM).unwrap().index();
        {
            // MADV_DONTNEED of [BASE+0x4000, BASE+0x8000): the node stays,
            // the range is owed until the carrier settles it.
            let mut model = roots.lock(index, raw).unwrap();
            let Ok(Decision::Work(request)) =
                model.discard_range(ReservationRange::new(BASE + 0x4000, BASE + 0x8000).unwrap())
            else {
                panic!("a discard of resident memory is a transaction");
            };
            let slot = model.reserve_return(request.range).unwrap();
            // SAFETY: this VM-free test models completed descriptor retirement.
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
            model.complete_deferring_return(completion, slot).unwrap();
            assert!(model.owed_return_at(VA));
        }
        let task = CurrentTask::new();
        task.mm.key.store(MM, Ordering::Release);
        let slots = unsafe {
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<
                carrick_el1_abi::MmPortalSlots,
            >());
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr.cast::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(slots.bind_carrier(NonZeroU64::new(9).unwrap()));
        let rings = core::cell::Cell::new(0u32);
        let ring = |record: &mut carrick_el1_abi::ReturnSettlementDoorbell| {
            rings.set(rings.get() + 1);
            let (mm, claim) = record.decode().expect("the ring names its claim");
            assert_eq!(mm, raw);
            // The carrier's epilogue releases the claim whatever it answers.
            assert!(roots.release_return_settlement(claim));
            match answer {
                SettleAnswer::Settled => record.answer(SettlementDoorbellReply::Settled),
                SettleAnswer::Holder => {
                    record.answer(carrick_el1_abi::SettlementDoorbellAnswer::Holder(
                        carrick_el1_abi::HolderWait::new(
                            ReservationMm::new(MM + 1).unwrap(),
                            carrick_el1_abi::HolderRefusal::Reservations,
                            1,
                        ),
                    ))
                }
                SettleAnswer::Editor => record.answer(SettlementDoorbellReply::Editor),
                SettleAnswer::Stale => record.answer(SettlementDoorbellReply::Stale),
            }
        };
        let supply = OwnerFaultSupply::new(&slots).with_settlement(&ring);
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        let mut resolver = RetiredResidencyResolver {
            descriptor: 0,
            selections: 0,
        };
        let prepared = Some(PreparedFaultPath::<_> {
            residency: &residency,
            resolver: &mut resolver,
            roots: Some(&roots),
            file_slots: None,
        });
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if x86 {
                dispatch_x86_fault_with_prepared(
                    carrick_guest_arch::CpuId::new(0),
                    carrick_guest_arch::FaultInfo {
                        address: carrick_guest_arch::UserVa::new(VA),
                        access: carrick_guest_arch::Access::Write,
                        cause: carrick_guest_arch::FaultCause::Translation,
                    },
                    &Counters::default(),
                    &task,
                    SpaceAccess::source_free(&spaces),
                    FaultSupply::Owner(&supply),
                    prepared,
                    &mut NoopCowResolver,
                )
            } else {
                dispatch_fault_with_prepared(
                    &mut write_translation_fault(0, VA),
                    &Counters::default(),
                    &[task],
                    SpaceAccess::source_free(&spaces),
                    FaultSupply::Owner(&supply),
                    prepared,
                    &mut NoopCowResolver,
                )
            }
        }));
        assert_eq!(
            rings.get(),
            1,
            "the owed page rings the doorbell exactly once"
        );
        assert_eq!(
            resolver.selections, 0,
            "no supply is selected over the owed leaf"
        );
        assert!(
            slots
                .grant(0)
                .unwrap()
                .pending_fault_selection(MM, VA)
                .is_none()
        );
        match answer {
            SettleAnswer::Settled | SettleAnswer::Holder => {
                assert_eq!(
                    run.expect("settled MM must not panic"),
                    Action::Served,
                    "the settled MM reruns the access"
                );
            }
            SettleAnswer::Editor => {
                let panic = run.expect_err("missing wait source must break invariant");
                let msg = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or_default();
                assert!(msg.contains("FaultSupplyNoWaitSource"), "{msg}");
            }
            SettleAnswer::Stale => {
                let panic = run.expect_err("stale settlement must break invariant");
                let msg = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or_default();
                assert!(msg.contains("FaultSupplyRootRefused"), "{msg}");
            }
        }
    }

    #[test]
    fn arm_owed_page_fault_settles_before_supply() {
        for answer in [
            SettleAnswer::Settled,
            SettleAnswer::Holder,
            SettleAnswer::Editor,
            SettleAnswer::Stale,
        ] {
            owed_page_fault_settles_before_supply(false, answer);
        }
    }

    #[test]
    fn x86_owed_page_fault_settles_before_supply() {
        for answer in [
            SettleAnswer::Settled,
            SettleAnswer::Holder,
            SettleAnswer::Editor,
            SettleAnswer::Stale,
        ] {
            owed_page_fault_settles_before_supply(true, answer);
        }
    }

    fn owed_page_fault_parks_on_editor_release_and_reruns(x86: bool) {
        use crate::memory::reservations::{Decision, Layout, Placement, SharedReservations};
        use carrick_el1_abi::{
            OwedReturnRetirement, PortalWaitCause, ReservationBackingReceipt,
            ReservationCompletion, ReservationMm, ReservationProtection, ReservationRange,
            ReturnJournal, ReturnSettlementRequest, SettlementBound, SettlementDoorbellReply,
        };
        use carrick_sched_core::object_wait::OwnedObjectWakeEffects;
        use carrick_sched_core::spaces::notification::{
            SpaceAccess, SpaceReleaseVenue, SpaceWaitCause, SpaceWakeDelivery,
        };
        use carrick_sched_core::{ThreadCtx, Waker, ZoneTables};

        fn noop_deliver(
            _: &ZoneTables<ThreadCtx>,
            _: Waker,
            _: OwnedObjectWakeEffects<'_, ThreadCtx>,
        ) {
        }

        const MM: u64 = 82;
        const BASE: u64 = 0x4000_0000;
        const VA: u64 = BASE + 0x5000;
        let mut region = carrick_test_support::TestEl1Region::zeroed();
        let ptr = region.as_mut_ptr();
        // SAFETY: TestEl1Region owns the aligned zero-valid EL1 ABI storage.
        let zone = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<ZoneTables<ThreadCtx>>()
        };
        // SAFETY: SharedReservations sits at EL1_RESERVATIONS_OFFSET in TestEl1Region.
        let roots = unsafe {
            &*ptr
                .add(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
                .cast::<SharedReservations>()
        };
        let space = zone.spaces.publish_closed(MM, 0x8800_0000, 0).unwrap();
        let venue = SpaceReleaseVenue {
            zone,
            waker: Waker::Host,
            deliver: SpaceWakeDelivery::Function(noop_deliver),
        };
        let access = SpaceAccess::notified(venue);
        access.open(space);
        let raw = ReservationMm::new(MM).unwrap();
        let index = zone.spaces.find(MM).unwrap().index();
        roots
            .publish(
                index,
                raw,
                Layout {
                    heap: ReservationRange::new(0x1000, 0x10_0000).unwrap(),
                    arena: ReservationRange::new(0x4000_0000, 0x8000_0000).unwrap(),
                    brk: 0x1000,
                    address_limit: u64::MAX,
                    data_limit: u64::MAX,
                    external_address_bytes: 0,
                    external_data_bytes: 0,
                },
            )
            .unwrap();
        let expected_rev;
        {
            let mut model = roots.lock_in(access, index, raw, 0).unwrap();
            model.finish_import().unwrap();
            let entry = zone.space_entry(NonZeroU64::new(MM).unwrap()).unwrap();
            expected_rev = entry
                .notifications(NonZeroU64::new(1).unwrap())
                .unwrap()
                .key(SpaceWaitCause::Editor)
                .generation();
            let Ok(Decision::Work(map_req)) = model.mmap(
                Placement::Fixed(BASE),
                0x10000,
                ReservationProtection::from_bits(3).unwrap(),
            ) else {
                panic!("initial mapping must produce a transaction");
            };
            // SAFETY: VM-free test models completed descriptor commit.
            let map_done = unsafe {
                ReservationCompletion::after_descriptor_and_backing_commit(
                    map_req,
                    ReservationBackingReceipt {
                        receipt: map_req.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            model.complete(map_done).unwrap();
            let Ok(Decision::Work(request)) =
                model.discard_range(ReservationRange::new(BASE + 0x4000, BASE + 0x8000).unwrap())
            else {
                panic!("discard of resident memory must produce a transaction");
            };
            let slot = model.reserve_return(request.range).unwrap();
            // SAFETY: VM-free test models completed descriptor retirement.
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
            model.complete_deferring_return(completion, slot).unwrap();
            assert!(model.owed_return_at(VA));
        }
        let task = CurrentTask::new();
        task.mm.key.store(MM, Ordering::Release);
        let slots = unsafe {
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<
                carrick_el1_abi::MmPortalSlots,
            >());
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr.cast::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(slots.bind_carrier(NonZeroU64::new(9).unwrap()));
        let phase = core::cell::Cell::new(0u32);
        let held_editor = core::cell::RefCell::new(None);
        let ring = |record: &mut carrick_el1_abi::ReturnSettlementDoorbell| {
            let (mm, claim) = record.decode().expect("the ring names its claim");
            assert_eq!(mm, raw);
            assert!(roots.release_return_settlement(claim));
            if phase.get() == 0 {
                let mut held = held_editor.borrow_mut();
                if held.is_none() {
                    *held = Some(
                        zone.spaces
                            .try_begin_edit_with_venue(
                                space,
                                MM,
                                carrick_sched_core::EditorHolder::from_worker(8).unwrap(),
                                Some(venue),
                            )
                            .expect("fixture editor must be available"),
                    );
                }
                record.answer(SettlementDoorbellReply::Editor);
            } else {
                phase.set(2);
                struct NoopRetire;
                impl OwedReturnRetirement for NoopRetire {
                    type Prepared = ();
                    type Error = ();
                    fn prepare(&mut self, _: &ReturnSettlementRequest) -> Result<(), ()> {
                        Ok(())
                    }
                    fn apply(&mut self, (): ()) {}
                }
                let exclusion = access.try_exclude_editor(space, MM).unwrap();
                let mut model = roots.lock_in(access, index, raw, 0).unwrap();
                loop {
                    let request = model.owed_returns().unwrap();
                    if request.is_empty() {
                        break;
                    }
                    let settled = request
                        .retire_and_apply(
                            exclusion.proof(),
                            SettlementBound::Chunk,
                            &mut NoopRetire,
                        )
                        .unwrap()
                        .unwrap();
                    for chunk in settled.into_chunks() {
                        model.acknowledge_chunk(chunk).unwrap();
                    }
                }
                record.answer(SettlementDoorbellReply::Settled);
            }
        };
        // SAFETY: fixture binds carrier 9 to admitted space MM with incarnation 1.
        let handle = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                NonZeroU64::new(9).unwrap(),
                raw,
                NonZeroU64::new(1).unwrap(),
            )
        };
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        struct FirstTouchResolver {
            selections: usize,
        }
        impl PreparedPageResolver for FirstTouchResolver {
            fn select_backing_window(
                &mut self,
                _root: u64,
                window: carrick_el1_abi::PortalGrantWindow,
            ) -> Result<
                carrick_el1_abi::PortalGrantWindow,
                carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
            > {
                self.selections += 1;
                Ok(window)
            }
            fn commit_prepared(
                &mut self,
                _ttbr0: u64,
                _va: u64,
                _expected_ipa: u64,
                _access: LeafAccess,
            ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
                unreachable!("owner supply forwards instead of committing")
            }
        }
        let mut resolver = FirstTouchResolver { selections: 0 };
        let dispatch = |resolver: &mut FirstTouchResolver| {
            let supply = OwnerFaultSupply::new(&slots)
                .with_handle(handle)
                .with_settlement(&ring);
            let prepared = Some(PreparedFaultPath::<_> {
                residency: &residency,
                resolver,
                roots: Some(roots),
                file_slots: None,
            });
            let action = if x86 {
                dispatch_x86_fault_with_prepared(
                    carrick_guest_arch::CpuId::new(0),
                    carrick_guest_arch::FaultInfo {
                        address: carrick_guest_arch::UserVa::new(VA),
                        access: carrick_guest_arch::Access::Write,
                        cause: carrick_guest_arch::FaultCause::Translation,
                    },
                    &Counters::default(),
                    &task,
                    access,
                    FaultSupply::Owner(&supply),
                    prepared,
                    &mut NoopCowResolver,
                )
            } else {
                dispatch_fault_with_prepared(
                    &mut write_translation_fault(0, VA),
                    &Counters::default(),
                    core::slice::from_ref(&task),
                    access,
                    FaultSupply::Owner(&supply),
                    prepared,
                    &mut NoopCowResolver,
                )
            };
            (action, supply.outcome())
        };

        // Entry 1: editor is contended -> parks on live owner release with exact revision.
        let (action1, outcome1) = dispatch(&mut resolver);
        assert_eq!(action1, Action::Forward);
        assert!(held_editor.borrow().is_some());
        assert_eq!(resolver.selections, 0);
        assert!(
            slots
                .grant(0)
                .unwrap()
                .pending_fault_selection(MM, VA)
                .is_none()
        );
        let editor_rev = || {
            use carrick_core_abi::ReleaseTicketPortalExt;
            use carrick_sched_core::refusal::{Attempt, ContentionSource, Refusal, ReleaseCause};
            let source = zone
                .space_entry(NonZeroU64::new(MM).unwrap())
                .unwrap()
                .notifications(NonZeroU64::new(1).unwrap())
                .unwrap();
            let Err(Refusal::Contended(ticket)) = source.contend(|| {
                Err::<(), _>(Attempt::<()>::Contended(ReleaseCause::Space(
                    SpaceWaitCause::Editor,
                )))
            }) else {
                panic!("contended Editor probe must observe live Editor source");
            };
            // SAFETY: fixture binds carrier 9 to admitted space MM with incarnation 1.
            let authority =
                unsafe { carrick_core_abi::PortalWaitAuthority::from_retained_zone(zone, handle) };
            ticket.into_portal_wait(&authority).unwrap().revision()
        };
        let waited_rev = match outcome1 {
            OwnerFaultSupplyOutcome::Wait(wait) => {
                assert_eq!(wait.cause(), PortalWaitCause::Editor);
                assert_eq!(wait.revision(), expected_rev + 1);
                wait.revision()
            }
            other => panic!("expected OwnerFaultSupplyOutcome::Wait(Editor), got {other:?}"),
        };
        assert_eq!(
            editor_rev(),
            waited_rev,
            "editor source must not advance while SpaceEditor is held"
        );

        // Entry 2: editor released -> live Editor source advances before settlement reruns.
        phase.set(1);
        drop(
            held_editor
                .borrow_mut()
                .take()
                .expect("editor was held during entry 1"),
        );
        assert_eq!(
            editor_rev(),
            waited_rev + 1,
            "dropping SpaceEditor must advance the live Editor wait source"
        );
        let (action2, _outcome2) = dispatch(&mut resolver);
        assert_eq!(action2, Action::Served);
        assert_eq!(phase.get(), 2);
        assert_eq!(resolver.selections, 0);

        // Entry 3: unchanged access reruns as plain first touch and supplies.
        let (action3, outcome3) = dispatch(&mut resolver);
        assert_eq!(action3, Action::Forward);
        assert_eq!(outcome3, OwnerFaultSupplyOutcome::Selected);
        assert_eq!(resolver.selections, 1);
        assert!(
            slots
                .grant(0)
                .unwrap()
                .pending_fault_selection(MM, VA)
                .is_some()
        );
    }

    #[test]
    fn arm_owed_page_fault_parks_on_editor_release_and_reruns() {
        owed_page_fault_parks_on_editor_release_and_reruns(false);
    }

    #[test]
    fn x86_owed_page_fault_parks_on_editor_release_and_reruns() {
        owed_page_fault_parks_on_editor_release_and_reruns(true);
    }

    #[test]
    fn arm_retired_leaf_with_stale_residency_selects_fresh_owner_grant() {
        retired_leaf_with_stale_residency_selects_fresh_owner_grant(false);
    }

    #[test]
    fn x86_retired_leaf_with_stale_residency_selects_fresh_owner_grant() {
        retired_leaf_with_stale_residency_selects_fresh_owner_grant(true);
    }

    /// Two slots can fault before either host boundary runs. Publication is
    /// scoped to the MM extent, not the slot that happened to request it.
    #[test]
    fn concurrent_and_migrated_faults_share_one_host_publication() {
        use core::cell::Cell;
        for pages in [1, 2, 512] {
            let mm = 9;
            let tasks = [CurrentTask::new(), CurrentTask::new()];
            for task in &tasks {
                task.mm.key.store(mm, Ordering::Release);
            }
            let spaces = published_space(mm, 0x8800_0000);
            let boxes = FrameGrantMailboxes::new();
            let counters = Counters::default();
            let origin = boxes.slot(0).unwrap();
            let peer = boxes.slot(1).unwrap();
            let mut cow = NoopCowResolver;
            let base = 0x4000_0000;
            let roots = admitted_root(&spaces, mm, &[(base, 0x20_0000, 3)]);
            let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
            let mut first = write_translation_fault(0, base);
            let mut second = write_translation_fault(1, base + (pages - 1) * 4096);
            for (frame, own) in [(&mut first, origin), (&mut second, peer)] {
                assert_eq!(
                    dispatch_fault_with_prepared(
                        frame,
                        &counters,
                        &tasks,
                        carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                        GrantMailboxes {
                            own,
                            peers: Some(&boxes)
                        },
                        Some(PreparedFaultPath::<_> {
                            residency: &residency,
                            resolver: &mut NoopPreparedResolver,
                            roots: Some(&roots),
                            file_slots: None
                        }),
                        &mut cow,
                    ),
                    Action::Forward
                );
            }
            let request = origin.claim_request().unwrap();
            let ready = FrameGrantReady {
                mm_key: mm,
                request_generation: request.request_generation,
                semantic_base: base,
                physical_ipa: 0x9000_0000,
                len: pages * 4096,
                permissions: 3,
                frame_id: 1,
                mapping_id: 2,
                owner_generation: 3,
                inventory_revision: 4,
            };
            let published = Cell::new(false);
            let armed = Cell::new(true);
            let publications = Cell::new(0);
            assert_eq!(
                origin.complete_grant(
                    ready,
                    |grant| {
                        assert!(armed.get());
                        assert_eq!(grant.len, pages * 4096);
                        // The second fault cannot consume unpublished frame authority.
                        assert!(
                            origin
                                .claim_response(mm, request.request_generation)
                                .is_none()
                        );
                        publications.set(publications.get() + 1);
                        published.set(true);
                        Ok::<_, ()>(true)
                    },
                    || {
                        assert!(published.get());
                        armed.set(false);
                    }
                ),
                Ok(true)
            );
            assert!(!armed.get());
            assert!(!origin.has_guest_work());
            // Slot 1's queued fault reaches the host after slot 0 committed.
            // The live-leaf path resolves it and cancels its unused request.
            assert!(published.get(), "stale fault must retry, not signal");
            assert!(peer.cancel_request_for_fault(mm, second.far, 2));
            // An already queued retry may migrate to the original slot. EL1
            // forwards; it never republishes stale frame metadata on that slot.
            second.slot = 0;
            assert_eq!(
                dispatch_fault_with_prepared(
                    &mut second,
                    &counters,
                    &tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    GrantMailboxes {
                        own: origin,
                        peers: Some(&boxes)
                    },
                    Some(PreparedFaultPath::<_> {
                        residency: &residency,
                        resolver: &mut NoopPreparedResolver,
                        roots: Some(&roots),
                        file_slots: None
                    }),
                    &mut cow,
                ),
                Action::Forward
            );
            assert!(published.get());
            assert!(origin.cancel_request_for_fault(mm, second.far, 2));
            assert_eq!(publications.get(), 1, "one bulk publication for the extent");
            assert!(!peer.has_guest_work());
        }
    }

    #[test]
    fn missing_guest_table_is_handled_before_commit_without_guest_handback() {
        use core::cell::Cell;
        let task = CurrentTask::new();
        task.mm.key.store(7, Ordering::Release);
        let tasks = [task];
        let spaces = published_space(7, 0x8800_0000);
        let roots = admitted_root(&spaces, 7, &[(0x4000_0000, 0x20_0000, 3)]);
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        let mailbox = FrameGrantMailbox::new();
        let mut frame = write_translation_fault(0, 0x4000_1000);
        assert_eq!(
            dispatch_fault_with_prepared(
                &mut frame,
                &Counters::default(),
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut NoopPreparedResolver,
                    roots: Some(&roots),
                    file_slots: None
                }),
                &mut NoopCowResolver,
            ),
            Action::Forward
        );
        let request = mailbox.claim_request().unwrap();
        let tables = Cell::new(false);
        let leaves = Cell::new(false);
        assert_eq!(
            mailbox.complete_grant(
                FrameGrantReady {
                    mm_key: 7,
                    request_generation: request.request_generation,
                    semantic_base: 0x4000_0000,
                    physical_ipa: 0x9000_0000,
                    len: EL1_FRAME_GRANT_TARGET_SIZE,
                    permissions: 3,
                    frame_id: 1,
                    mapping_id: 2,
                    owner_generation: 3,
                    inventory_revision: 4,
                },
                |_| {
                    // This used to require GUEST_FAILED and another host exit. The
                    // host publisher allocates the missing table in this transaction.
                    tables.set(true);
                    leaves.set(true);
                    Ok::<_, ()>(true)
                },
                || {
                    assert!(tables.get() && leaves.get());
                }
            ),
            Ok(true)
        );
        assert!(!mailbox.has_guest_work());
        assert!(
            mailbox
                .claim_response(7, request.request_generation)
                .is_none()
        );
    }

    #[test]
    fn refused_frame_grant_falls_back_without_republishing_in_the_same_dispatch() {
        let mm = 8;
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let spaces = published_space(mm, (32_u64 << 48) | 0x8900_0000_0000);
        let roots = admitted_root(&spaces, mm, &[(0x5000_0000, 0x20_0000, 3)]);
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        let frame_grant_arena = std::boxed::Box::new(FrameGrantMailboxes::new());
        let mailbox = frame_grant_arena.housed(0).unwrap();
        let counters = Counters::default();
        let mut cow_resolver = NoopCowResolver;
        let mut frame = write_translation_fault(0, 0x5000_1000);

        assert_eq!(
            dispatch_fault_with_prepared(
                &mut frame,
                &counters,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut NoopPreparedResolver,
                    roots: Some(&roots),
                    file_slots: None
                }),
                &mut cow_resolver,
            ),
            Action::Forward
        );
        let request = mailbox.claim_request().unwrap();
        assert!(mailbox.publish_refusal(FRAME_GRANT_ERR_DENIED));
        assert_eq!(
            dispatch_fault_with_prepared(
                &mut frame,
                &counters,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut NoopPreparedResolver,
                    roots: Some(&roots),
                    file_slots: None
                }),
                &mut cow_resolver,
            ),
            Action::Forward
        );
        assert!(!mailbox.has_guest_work());
        assert_ne!(request.request_generation, 0);
    }

    /// A refusal answers the mapping that faulted, not a later mapping at
    /// the same VA. The host may have refused an obsolete request after a
    /// sibling published its leaf; munmap and mmap can then reuse the VA
    /// before EL1 next sees the mailbox response.
    #[test]
    fn old_mapping_refusal_does_not_block_first_touch_after_va_reuse() {
        use crate::memory::reservations::{Decision, Placement};
        use carrick_el1_abi::{
            ReservationBackingReceipt, ReservationCompletion, ReservationMm, ReservationProtection,
            ReservationRange,
        };
        let mm = 88;
        let va = 0x4000_5000;
        let spaces = published_space(mm, 0x8800_0000);
        let roots = admitted_root(&spaces, mm, &[(va, 4096, 3)]);
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let frame_grant_arena = std::boxed::Box::new(FrameGrantMailboxes::new());
        let mailbox = frame_grant_arena.housed(0).unwrap();
        let mut fault = write_translation_fault(0, va);
        let dispatch = |frame: &mut TrapFrame| {
            dispatch_fault_with_prepared(
                frame,
                &Counters::default(),
                &tasks,
                SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut NoopPreparedResolver,
                    roots: Some(&roots),
                    file_slots: None,
                }),
                &mut NoopCowResolver,
            )
        };
        assert_eq!(dispatch(&mut fault), Action::Forward);
        let old_request = mailbox
            .claim_request()
            .expect("old mapping requested backing");
        let old_incarnation = old_request.reservation_incarnation;
        assert!(mailbox.publish_refusal(FRAME_GRANT_ERR_DENIED));

        let index = spaces.find(mm).unwrap().index();
        let mut root = roots.lock(index, ReservationMm::new(mm).unwrap()).unwrap();
        let range = ReservationRange::new(va, va + 4096).unwrap();
        let Decision::Work(retire) = root.munmap(range).unwrap() else {
            panic!("the old node must retire");
        };
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                retire,
                ReservationBackingReceipt {
                    receipt: retire.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete(completion).unwrap();
        let Decision::Work(replace) = root
            .mmap(
                Placement::Fixed(va),
                4096,
                ReservationProtection::READ_WRITE,
            )
            .unwrap()
        else {
            panic!("VA reuse must create a new node");
        };
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                replace,
                ReservationBackingReceipt {
                    receipt: replace.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete(completion).unwrap();
        drop(root);

        assert_eq!(dispatch(&mut fault), Action::Forward);
        let new_request = mailbox
            .claim_request()
            .expect("the replacement mapping must issue its own grant request");
        assert_ne!(new_request.reservation_incarnation, old_incarnation);
    }

    #[test]
    fn contended_root_retries_stale_refusal_without_untagged_request() {
        use crate::memory::reservations::{Decision, Placement};
        use carrick_el1_abi::{
            ReservationBackingReceipt, ReservationCompletion, ReservationMm, ReservationProtection,
            ReservationRange,
        };
        let mm = 88;
        let va = 0x4000_5000;
        let spaces = published_space(mm, 0x8800_0000);
        let roots = admitted_root(&spaces, mm, &[(va, 4096, 3)]);
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let frame_grant_arena = std::boxed::Box::new(FrameGrantMailboxes::new());
        let mailbox = frame_grant_arena.housed(0).unwrap();
        let mut fault = write_translation_fault(0, va);
        let dispatch = |frame: &mut TrapFrame| {
            dispatch_fault_with_prepared(
                frame,
                &Counters::default(),
                &tasks,
                SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut NoopPreparedResolver,
                    roots: Some(&roots),
                    file_slots: None,
                }),
                &mut NoopCowResolver,
            )
        };
        assert_eq!(dispatch(&mut fault), Action::Forward);
        let old_request = mailbox
            .claim_request()
            .expect("old mapping requested backing");
        let old_incarnation = old_request.reservation_incarnation;
        assert!(mailbox.publish_refusal(FRAME_GRANT_ERR_DENIED));

        let index = spaces.find(mm).unwrap().index();
        let mut root = roots.lock(index, ReservationMm::new(mm).unwrap()).unwrap();
        let range = ReservationRange::new(va, va + 4096).unwrap();
        let Decision::Work(retire) = root.munmap(range).unwrap() else {
            panic!("the old node must retire");
        };
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                retire,
                ReservationBackingReceipt {
                    receipt: retire.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete(completion).unwrap();
        let Decision::Work(replace) = root
            .mmap(
                Placement::Fixed(va),
                4096,
                ReservationProtection::READ_WRITE,
            )
            .unwrap()
        else {
            panic!("VA reuse must create a new node");
        };
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                replace,
                ReservationBackingReceipt {
                    receipt: replace.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete(completion).unwrap();
        // Root still held (host/sibling critical section) at the retry.
        assert!(
            !consume_refusal(GrantMailboxes::own(&mailbox), mm, va, 2, || {
                root_mapping_incarnation(Some(&roots), SpaceAccess::source_free(&spaces), 0, mm, va)
                    .mapped()
            }),
            "unreadable incarnation cannot authenticate an old refusal"
        );
        assert_eq!(dispatch(&mut fault), Action::Forward);
        assert!(
            mailbox.claim_request().is_none(),
            "contended root must not create an untagged request"
        );
        drop(root);
        assert_eq!(dispatch(&mut fault), Action::Forward);
        let new_request = mailbox
            .claim_request()
            .expect("the replacement mapping must issue its own grant request");
        assert_ne!(new_request.reservation_incarnation, old_incarnation);
    }

    /// Guest-lane shape: a fault inside a grant EL1 already applied, before
    /// the host settled it, requests again; the host settles (publishing
    /// residency) and refuses the now non-pristine span. The retry is then
    /// served from residency. Its refusal must be consumed there too: left in
    /// RESPONSE, the vCPU slot's mailbox can never carry another request, so
    /// every later first touch on that slot, in any MM, is page-granular.
    #[test]
    fn a_refusal_whose_retry_is_served_from_residency_is_consumed() {
        let mm = 83;
        let base = 0x4000_0000;
        let va = base + 0x5000;
        for migrated in [false, true] {
            let task = CurrentTask::new();
            task.mm.key.store(mm, Ordering::Release);
            let tasks = [task, CurrentTask::new()];
            tasks[1].mm.key.store(mm, Ordering::Release);
            let spaces = published_space(mm, 0x8800_0000);
            let roots = admitted_root(&spaces, mm, &[(base, 0x40_0000, 3)]);
            let boxes = FrameGrantMailboxes::new();
            let origin = boxes.slot(0).unwrap();
            let counters = Counters::default();
            let table = carrick_el1_abi::FrameGrantResidencyTable::new();
            let mut first = write_translation_fault(0, va);
            assert_eq!(
                dispatch_fault_with_prepared(
                    &mut first,
                    &counters,
                    &tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    GrantMailboxes {
                        own: origin,
                        peers: Some(&boxes),
                    },
                    Some(PreparedFaultPath::<_> {
                        residency: &table,
                        resolver: &mut RecordingPreparedResolver::default(),
                        roots: Some(&roots),
                        file_slots: None,
                    }),
                    &mut NoopCowResolver,
                ),
                Action::Forward
            );
            assert!(origin.claim_request().is_some());
            table
                .publish(carrick_el1_abi::FrameGrantResidencyIdentity {
                    mm_key: mm,
                    semantic_base: base,
                    physical_ipa: 0x9000_0000,
                    len: 16 * 4096,
                    mapping_id: 11,
                    frame_id: 12,
                    owner_generation: 13,
                    inventory_revision: 14,
                })
                .unwrap();
            assert!(
                boxes
                    .housed(0)
                    .unwrap()
                    .publish_refusal(FRAME_GRANT_ERR_DENIED)
            );

            let retry_slot = u64::from(migrated);
            let mut retry = write_translation_fault(retry_slot, va);
            let own = boxes.slot(retry_slot as usize).unwrap();
            assert_eq!(
                dispatch_fault_with_prepared(
                    &mut retry,
                    &counters,
                    &tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    GrantMailboxes {
                        own,
                        peers: Some(&boxes),
                    },
                    Some(PreparedFaultPath::<_> {
                        residency: &table,
                        resolver: &mut RecordingPreparedResolver::default(),
                        roots: Some(&roots),
                        file_slots: None,
                    }),
                    &mut NoopCowResolver,
                ),
                Action::Served
            );
            assert!(
                boxes.iter().all(|mailbox| !mailbox.has_guest_work()),
                "migrated={migrated}: a refusal outlived the fault it answered"
            );
            assert_eq!(
                boxes.pending().snapshot(),
                [0; carrick_el1_abi::FRAME_GRANT_PENDING_WORDS],
                "migrated={migrated}: a consumed refusal left its summary bit"
            );

            let mut next = write_translation_fault(0, base + 0x20_0000);
            assert_eq!(
                dispatch_fault_with_prepared(
                    &mut next,
                    &counters,
                    &tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    GrantMailboxes {
                        own: origin,
                        peers: Some(&boxes),
                    },
                    Some(PreparedFaultPath::<_> {
                        residency: &table,
                        resolver: &mut RecordingPreparedResolver::default(),
                        roots: Some(&roots),
                        file_slots: None,
                    }),
                    &mut NoopCowResolver,
                ),
                Action::Forward
            );
            assert!(
                origin.claim_request().is_some(),
                "migrated={migrated}: the next first touch could not request a grant"
            );
        }
    }

    /// #3797: a retry migrated off the vCPU whose request the host refused,
    /// for a page that is not resident, reaches `consume_refusal` (not the
    /// served path). It must find the refusal on the peer's mailbox through
    /// the pending summary, consume it and retire its bit, and forward once
    /// without publishing a second request on its own slot. Missing the peer
    /// would re-request the page on slot 1 and strand slot 0 in RESPONSE.
    #[test]
    fn a_migrated_retry_of_a_refused_fault_consumes_the_peer_refusal() {
        let mm = 0x8000_0000_0000_0057;
        let base = 0x5000_0000;
        let va = base + 0x3018;
        let tasks = [(); 2].map(|()| {
            let task = CurrentTask::new();
            task.mm.key.store(mm, Ordering::Release);
            task
        });
        let spaces = published_space(mm, (36_u64 << 48) | 0x8d00_0000_0000);
        let roots = admitted_root(&spaces, mm, &[(base, 0x20_0000, 3)]);
        let residency = carrick_el1_abi::FrameGrantResidencyTable::new();
        let boxes = Box::new(FrameGrantMailboxes::new());
        let counters = Counters::default();
        // Outcomes are judged by the mailboxes and the summary below.
        let fault = |slot: u64| {
            let mut frame = write_translation_fault(slot, va);
            let _ = dispatch_fault_with_prepared(
                &mut frame,
                &counters,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes {
                    own: boxes.slot(slot as usize).unwrap(),
                    peers: Some(&boxes),
                },
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut NoopPreparedResolver,
                    roots: Some(&roots),
                    file_slots: None,
                }),
                &mut NoopCowResolver,
            );
        };

        fault(0);
        let origin = boxes.housed(0).unwrap();
        let request = origin
            .claim_request()
            .expect("the first touch requests a grant");
        assert!(origin.publish_refusal(FRAME_GRANT_ERR_DENIED));
        assert_eq!(boxes.pending().snapshot()[0], 1);

        fault(1);
        assert_eq!(
            boxes.slot(1).unwrap().state.load(Ordering::Acquire),
            FRAME_GRANT_MAILBOX_IDLE,
            "the migrated retry re-requested a page its peer's refusal answered"
        );
        assert_eq!(
            origin.state.load(Ordering::Acquire),
            FRAME_GRANT_MAILBOX_IDLE,
            "the peer's refusal (generation {:#x}) outlived the retry",
            request.request_generation
        );
        assert_eq!(
            boxes.pending().snapshot(),
            [0; carrick_el1_abi::FRAME_GRANT_PENDING_WORDS],
            "the consumed refusal left its summary bit"
        );
    }

    /// #3797, three live threads: vCPU 1 keeps taking served first touches
    /// on resident pages while the host publishes a refusal on vCPU 0's
    /// mailbox for the page vCPU 1 is about to retry, and vCPU 2 scans the
    /// summary throughout from served faults of its own in another MM (it
    /// shares the peer arena but never contends for vCPU 1's MM editor).
    /// Each publication races both scanners, so a bit hidden or lost leaves
    /// the refusal in RESPONSE after a fault that should have consumed it,
    /// and vCPU 0's slot can never request again; a bit left behind by a
    /// consumed refusal shows in the final summary.
    #[test]
    fn a_refusal_published_while_a_peer_faults_is_consumed_by_its_retry() {
        const ROUNDS: u64 = 64;
        let mm = 0x8000_0000_0000_0053;
        let base = 0x4000_0000;
        let page = |round: u64| base + round * 4096;
        let other_mm = 0x8000_0000_0000_0059;
        let tasks = [mm, mm, other_mm].map(|key| {
            let task = CurrentTask::new();
            task.mm.key.store(key, Ordering::Release);
            task
        });
        let spaces = published_space(mm, 0x8800_0000);
        let roots = admitted_root(&spaces, mm, &[(base, 0x40_0000, 3)]);
        let boxes = Box::new(FrameGrantMailboxes::new());
        let scanning = core::sync::atomic::AtomicBool::new(true);
        let counters = Counters::default();
        let table = carrick_el1_abi::FrameGrantResidencyTable::new();
        table
            .publish(carrick_el1_abi::FrameGrantResidencyIdentity {
                mm_key: mm,
                semantic_base: base,
                physical_ipa: 0x9000_0000,
                len: ROUNDS * 4096,
                mapping_id: 11,
                frame_id: 12,
                owner_generation: 13,
                inventory_revision: 14,
            })
            .unwrap();
        table
            .publish(carrick_el1_abi::FrameGrantResidencyIdentity {
                mm_key: other_mm,
                semantic_base: base,
                physical_ipa: 0x9800_0000,
                len: 4096,
                mapping_id: 21,
                frame_id: 22,
                owner_generation: 23,
                inventory_revision: 24,
            })
            .unwrap();
        let (boxes, counters, tasks, table, scanning) =
            (&*boxes, &counters, &tasks, &table, &scanning);
        let (spaces, roots) = (&spaces, &*roots);
        let (round_tx, round_rx) = std::sync::mpsc::channel::<u64>();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel::<(u64, bool)>();
        let fault =
            move |slot: u64,
                  page_va: u64,
                  spaces: &AddressSpaces,
                  roots: &crate::memory::reservations::SharedReservations| {
                let mut retry = write_translation_fault(slot, page_va);
                // A served retry consumes every refusal covering its page; any
                // other outcome leaves work the final sweep reports. Only a
                // served fault commits its prepared page, so the resolver's
                // record says whether this one was served.
                let mut resolver = RecordingPreparedResolver::default();
                let _ = dispatch_fault_with_prepared(
                    &mut retry,
                    counters,
                    tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(spaces),
                    GrantMailboxes {
                        own: boxes.slot(slot as usize).unwrap(),
                        peers: Some(boxes),
                    },
                    Some(PreparedFaultPath::<_> {
                        residency: table,
                        resolver: &mut resolver,
                        roots: Some(roots),
                        file_slots: None,
                    }),
                    &mut NoopCowResolver,
                );
                !resolver.calls.is_empty()
            };
        std::thread::scope(|scope| {
            // The second scanner: its MM never carries a refusal. Its
            // address space lives on its own thread's stack.
            scope.spawn(move || {
                let other_spaces = published_space(other_mm, 0x8a00_0000);
                let other_roots = admitted_root(&other_spaces, other_mm, &[(base, 0x40_0000, 3)]);
                while scanning.load(Ordering::Acquire) {
                    assert!(
                        fault(2, base, &other_spaces, &other_roots),
                        "vCPU 2's fault was not served, so it never scanned"
                    );
                }
            });
            // Stop the second scanner however the rounds end, so a failed
            // round reports instead of hanging the scope.
            struct StopScanning<'a>(&'a core::sync::atomic::AtomicBool);
            impl Drop for StopScanning<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _stop = StopScanning(scanning);
            scope.spawn(move || {
                let fault = |page_va: u64| fault(1, page_va, spaces, roots);
                let mut last = None;
                loop {
                    match round_rx.try_recv() {
                        // The host published this round's refusal before
                        // sending it: one served fault on its page must
                        // consume it.
                        Ok(current) => {
                            let served = fault(page(current));
                            last = Some(current);
                            finished_tx.send((current, served)).unwrap();
                        }
                        // Keep scanning the last page while the host
                        // publishes the next refusal, racing its summary bit.
                        Err(std::sync::mpsc::TryRecvError::Empty) => {
                            if let Some(previous) = last {
                                let _ = fault(page(previous));
                            }
                        }
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                    }
                }
            });
            let origin = boxes.housed(0).unwrap();
            for current in 0..ROUNDS {
                let generation = 0x8000_0000_0000_0100 + current;
                assert!(origin.try_publish_request(FrameGrantRequest {
                    mm_key: mm,
                    reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
                    request_generation: generation,
                    fault_va: page(current) + 0x18,
                    requested_len: 4096,
                    access: 2,
                }));
                assert!(origin.claim_request().is_some());
                // Published while vCPU 1 may be mid-scan of the last page.
                assert!(origin.publish_refusal(FRAME_GRANT_ERR_DENIED));
                round_tx.send(current).unwrap();
                let (finished, served) = finished_rx.recv().expect("the faulting vCPU stopped");
                assert_eq!(
                    (finished, served),
                    (current, true),
                    "round {current} was not served"
                );
                let state = origin.state.load(Ordering::Acquire);
                assert_eq!(
                    state,
                    FRAME_GRANT_MAILBOX_IDLE,
                    "round {current}: the refusal outlived a fault on its page (summary {:x?})",
                    boxes.pending().snapshot()
                );
            }
            drop(round_tx);
        });
        assert!(
            boxes.iter().all(|mailbox| !mailbox.has_guest_work()),
            "a refusal outlived the fault it answered"
        );
        assert_eq!(
            boxes.pending().snapshot(),
            [0; carrick_el1_abi::FRAME_GRANT_PENDING_WORDS],
            "a consumed refusal left its summary bit"
        );
    }

    #[test]
    fn permission_fault_never_requests_a_first_touch_frame_grant() {
        let mm = 82;
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let spaces = published_space(mm, (35_u64 << 48) | 0x8c00_0000_0000);
        let mailbox = FrameGrantMailbox::new();
        let counters = Counters::default();
        let mut cow_resolver = NoopCowResolver;
        let mut frame = write_permission_fault(0, 0x5300_1000);

        assert_eq!(
            dispatch_fault_with_regions(
                &mut frame,
                &counters,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                &mut cow_resolver,
            ),
            Action::Forward
        );
        assert!(
            !mailbox.has_guest_work(),
            "a mapped-page permission denial must not request new physical backing"
        );
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn non_translation_or_permission_fault_never_requests_a_grant() {
        let task = CurrentTask::new();
        task.mm.key.store(9, Ordering::Release);
        let tasks = [task];
        let spaces = published_space(9, (33_u64 << 48) | 0x8a00_0000_0000);
        let mailbox = FrameGrantMailbox::new();
        let counters = Counters::default();
        let mut cow_resolver = NoopCowResolver;
        let mut frame = write_translation_fault(0, 0x6000_1000);
        frame.esr = (0x24 << 26) | 0x21;

        assert_eq!(
            dispatch_fault_with_regions(
                &mut frame,
                &counters,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                &mut cow_resolver,
            ),
            Action::Forward
        );
        assert!(!mailbox.has_guest_work());
    }

    #[test]
    fn owner_cow_fault_preserves_validated_empty_pool_supply() {
        use crate::cow::test_support::{Arena, OLD, ROOT, VA};
        use carrick_el1_abi::FrameGrantResidencyTable;
        /// The armed leaf's base permissions: valid page, EL0 access, AF, UXN.
        const RW: u64 = 3 | (1 << 6) | (1 << 10) | (1 << 54);
        struct EmptyCow<'a>(
            &'a Arena,
            &'a carrick_el1_abi::CowGrantPool,
            &'a FrameGrantResidencyTable,
        );
        impl CowResolver for EmptyCow<'_> {
            fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
                panic!("typed COW outcome must survive fault dispatch")
            }
            fn resolve_cow_outcome(&mut self, ttbr: u64, mm: u64, va: u64) -> CowResolution {
                let live = self.0.words();
                let result = crate::cow::resolve_guest_cow(
                    &crate::cow::GuestCowVenue {
                        words: &live,
                        root: carrick_mmu_core::aarch64::SubstrateGpa(ttbr),
                        pool: self.1,
                        residency: self.2,
                        copy_window: crate::cow::CowCopyWindow::target(
                            &live,
                            carrick_mmu_core::aarch64::SubstrateGpa(ttbr),
                        ),
                        publish_executable: None,
                    },
                    mm,
                    va,
                    |_, _| panic!("empty pool must not copy"),
                    || {},
                );
                assert_eq!(
                    result,
                    Ok(crate::cow::GuestCowOutcome::Declined(
                        carrick_el1_abi::CowDecline::PoolEmpty
                    ))
                );
                CowResolution::NeedsSupply
            }
        }
        let mm = 77;
        let spaces = published_space(mm, ROOT);
        let roots = admitted_root(&spaces, mm, &[(VA, 4096, 3)]);
        let tables = Arena::new(false);
        tables.set_leaf(VA, OLD | RW | (3 << 6) | (1 << 55) | (1 << 56) | (1 << 57));
        let pool = carrick_el1_abi::CowGrantPool::new();
        let resident_ptr = unsafe {
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<FrameGrantResidencyTable>())
        };
        assert!(!resident_ptr.is_null());
        let residency =
            unsafe { std::boxed::Box::from_raw(resident_ptr.cast::<FrameGrantResidencyTable>()) };
        let ptr = unsafe {
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(!ptr.is_null());
        let slots =
            unsafe { std::boxed::Box::from_raw(ptr.cast::<carrick_el1_abi::MmPortalSlots>()) };
        assert!(slots.bind_carrier(NonZeroU64::new(9).unwrap()));
        let supply = OwnerFaultSupply::new(&slots);
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        assert_eq!(
            dispatch_classified_fault(
                0,
                VA + 3,
                FaultClass::WritePermission,
                &Counters::default(),
                Some(&task),
                SpaceAccess::source_free(&spaces),
                FaultSupply::Owner(&supply),
                Some(PreparedFaultPath::<_> {
                    residency: &residency,
                    resolver: &mut NoopPreparedResolver,
                    roots: Some(&roots),
                    file_slots: None
                }),
                &mut EmptyCow(&tables, &pool, &residency)
            ),
            Action::Forward
        );
        assert_eq!(supply.outcome(), OwnerFaultSupplyOutcome::CowSelected);
        let (_, window) = slots
            .grant(0)
            .unwrap()
            .pending_cow_fault_selection(mm, VA + 3)
            .unwrap();
        assert_eq!(window.operation.mm.raw(), mm);
        assert_eq!(window.operation.carrier.get(), 9);
        let mut root = roots
            .lock(
                spaces.find(mm).unwrap().index(),
                carrick_el1_abi::ReservationMm::new(mm).unwrap(),
            )
            .unwrap();
        assert_eq!(window.operation.incarnation.get(), root.incarnation().raw());
        assert_eq!(window.mapping_incarnation, root.node(VA).unwrap().1);
        drop(root);
        assert_eq!(window.range.start(), VA);
        assert_eq!(window.range.len(), 4096);
        assert!(window.host_backing.is_none());
        assert!(
            slots
                .grant(0)
                .unwrap()
                .pending_fault_selection(mm, VA)
                .is_none()
        );
        assert!(
            spaces
                .try_begin_edit(
                    spaces.find(mm).unwrap(),
                    mm,
                    carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
                )
                .is_some()
        );
    }

    #[test]
    fn cow_write_permission_fault_serves_in_guest_when_resolved() {
        let mm = 90;
        let ttbr0 = (36_u64 << 48) | 0x8d00_0000_0000;
        let fault = 0x4000_3000;
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let spaces = published_space(mm, ttbr0);
        let mailbox = FrameGrantMailbox::new();
        let counters = Counters::default();
        let mut cow_resolver = RecordingCowResolver {
            succeeds: true,
            ..RecordingCowResolver::default()
        };
        let mut frame = write_permission_fault(0, fault);

        assert_eq!(
            dispatch_fault_with_regions(
                &mut frame,
                &counters,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                &mut cow_resolver,
            ),
            Action::Served
        );
        assert_eq!(cow_resolver.calls, vec![(ttbr0, mm, fault)]);
        assert!(!mailbox.has_guest_work());
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn cow_write_permission_fault_forwards_when_not_authorized() {
        let mm = 91;
        let ttbr0 = (37_u64 << 48) | 0x8e00_0000_0000;
        let fault = 0x4000_4000;
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let tasks = [task];
        let spaces = published_space(mm, ttbr0);
        let mailbox = FrameGrantMailbox::new();
        let counters = Counters::default();
        let mut cow_resolver = RecordingCowResolver {
            succeeds: false,
            ..RecordingCowResolver::default()
        };
        let mut frame = write_permission_fault(0, fault);

        assert_eq!(
            dispatch_fault_with_regions(
                &mut frame,
                &counters,
                &tasks,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                GrantMailboxes::own(&mailbox),
                &mut cow_resolver,
            ),
            Action::Forward
        );
        assert_eq!(cow_resolver.calls, vec![(ttbr0, mm, fault)]);
        assert!(!mailbox.has_guest_work());
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 1);
    }

    mod descriptor_txns {
        use super::*;
        use carrick_mmu_core::aarch64::descriptor_txn::{
            BackingIdentity, DescriptorOp, DescriptorRefusal, DescriptorTxn, DescriptorTxnId,
            InlineJournal, PageSpan, PrimaryTableWords, TableGrants, TableMaintenance,
            apply_submitted_descriptor_txn,
        };
        use carrick_mmu_core::aarch64::{
            El1PrivateLeafState, GuestLeafPublication, SubstrateGpa, el1_private_leaf_state,
            indices,
        };
        use core::cell::RefCell;

        const ROOT: u64 = 0x8800_0000_0000;
        const ASID: u64 = 5 << 48;
        const VA: u64 = 0x4000_0000;
        const IPA: u64 = 0x009b_4000_0000;

        struct Arena {
            words: Vec<AtomicU64>,
        }

        impl Arena {
            /// L0 -> L1 -> L2 -> L3 for `VA` in pages 0..=3 of a 16-page arena.
            fn new() -> Self {
                let words: Vec<AtomicU64> = (0..16 * 512).map(|_| AtomicU64::new(0)).collect();
                let idx = indices(VA);
                words[idx[0]].store((ROOT + 0x1000) | 0b11, Ordering::Relaxed);
                words[512 + idx[1]].store((ROOT + 0x2000) | 0b11, Ordering::Relaxed);
                words[1024 + idx[2]].store((ROOT + 0x3000) | 0b11, Ordering::Relaxed);
                Self { words }
            }
            fn leaf(&self, va: u64) -> u64 {
                self.words[1536 + indices(va)[3]].load(Ordering::Acquire)
            }
            fn image(&self) -> Vec<u64> {
                self.words
                    .iter()
                    .map(|w| w.load(Ordering::Relaxed))
                    .collect()
            }
        }

        struct NoBarrier;
        impl TableMaintenance for NoBarrier {
            fn publish_barrier(&self) {}
            fn invalidate_range(&self, _va: u64, _len: u64) {}
        }

        /// The EL1 applier over host memory, recording ASID invalidations
        /// and whether the host could already see the receipt when each ran.
        struct ArenaApplier<'a> {
            arena: &'a Arena,
            invalidated: RefCell<Vec<u64>>,
            receipt_visible_at_invalidation: RefCell<Vec<bool>>,
        }

        impl<'a> ArenaApplier<'a> {
            fn new(arena: &'a Arena) -> Self {
                Self {
                    arena,
                    invalidated: RefCell::new(Vec::new()),
                    receipt_visible_at_invalidation: RefCell::new(Vec::new()),
                }
            }
        }

        impl DescriptorTxnApplier for ArenaApplier<'_> {
            fn apply(
                &mut self,
                slot: &DescriptorTxnSlot,
                mm_key: u64,
                ttbr0: u64,
            ) -> Option<DescriptorReceipt> {
                let words = unsafe {
                    PrimaryTableWords::new(
                        self.arena.words.as_ptr().cast_mut(),
                        ROOT,
                        self.arena.words.len() * 8,
                        &NoBarrier,
                    )
                }
                .unwrap();
                let mut journal = InlineJournal::new();
                apply_submitted_descriptor_txn(
                    slot,
                    mm_key,
                    &words,
                    SubstrateGpa(ttbr0 & 0x0000_FFFF_FFFF_F000),
                    &mut journal,
                    || {
                        self.invalidated.borrow_mut().push(ttbr0);
                        self.receipt_visible_at_invalidation.borrow_mut().push(
                            slot.state()
                                == carrick_mmu_core::aarch64::descriptor_txn::DESCRIPTOR_TXN_RECEIPT,
                        );
                    },
                )
            }
        }

        fn nz(value: u64) -> NonZeroU64 {
            NonZeroU64::new(value).unwrap()
        }

        fn grant_txn(mm: u64, root: u64, fault: u64) -> DescriptorTxn {
            DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: nz(mm),
                    generation: nz(1),
                },
                root: SubstrateGpa(root),
                op: DescriptorOp::Prepare {
                    publication: GuestLeafPublication {
                        va: VA,
                        ipa: IPA,
                        len: 4 * 4096,
                        writable: true,
                        executable: false,
                    },
                    resident: PageSpan::new(fault, 4096),
                    backing: BackingIdentity {
                        frame_id: nz(1),
                        mapping_id: nz(2),
                        owner_generation: nz(3),
                        inventory_revision: nz(4),
                    },
                },
                tables: TableGrants::NONE,
            }
        }

        fn dispatch(
            mm: u64,
            spaces: &AddressSpaces,
            slots: &carrick_el1_abi::DescriptorTxnSlots,
            applier: &mut ArenaApplier<'_>,
            fault: u64,
            counters: &Counters,
        ) -> Action {
            let task = CurrentTask::new();
            task.mm.key.store(mm, Ordering::Release);
            let mut frame = write_translation_fault(0, fault);
            dispatch_fault_with_descriptor_txns(
                &mut frame,
                counters,
                &[task],
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(spaces),
                Some(DescriptorTxnPath { slots, applier }),
                GrantMailboxes::own(&FrameGrantMailbox::new()),
                None::<PreparedFaultPath<'_, NoopPreparedResolver>>,
                &mut NoopCowResolver,
            )
        }

        #[test]
        fn submitted_grant_is_applied_by_its_mm_and_serves_the_faulting_retry() {
            let mm = 77;
            let arena = Arena::new();
            let fault = VA + 2 * 4096;
            let txn = grant_txn(mm, ROOT, fault);
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(1, &txn));
            let spaces = published_space(mm, ROOT | ASID);
            let mut applier = ArenaApplier::new(&arena);
            let counters = Counters::default();
            assert_eq!(
                dispatch(mm, &spaces, &slots, &mut applier, fault, &counters),
                Action::Served
            );
            assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 1);
            // Invalid -> valid: no TLB held the old (invalid) leaves, so
            // nothing is invalidated.
            assert!(applier.invalidated.borrow().is_empty());
            for page in 0..4 {
                let expected = if VA + page * 4096 == fault {
                    El1PrivateLeafState::Resident
                } else {
                    El1PrivateLeafState::Prepared
                };
                assert_eq!(
                    el1_private_leaf_state(arena.leaf(VA + page * 4096)),
                    expected
                );
            }
            let receipt = slots.take_receipt(1, txn.id).expect("receipt for the host");
            let verified = txn.verify_receipt(&receipt).expect("authentic");
            assert_eq!(verified.resident(), PageSpan::new(fault, 4096));
        }

        #[test]
        fn another_mm_or_a_closed_gate_never_applies_a_submission() {
            let arena = Arena::new();
            let before = arena.image();
            let txn = grant_txn(77, ROOT, VA);
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(0, &txn));
            let mut applier = ArenaApplier::new(&arena);
            // A different MM's fault takes the ordinary path.
            let other = published_space(78, ROOT | ASID);
            assert_eq!(
                dispatch(78, &other, &slots, &mut applier, VA, &Counters::default()),
                Action::Forward
            );
            // The right MM behind a closed (paused/retiring) gate leaves the
            // submission for the host boundary.
            let closed = AddressSpaces::new();
            closed.publish_closed(77, ROOT | ASID, ROOT | ASID).unwrap();
            assert_eq!(
                dispatch(77, &closed, &slots, &mut applier, VA, &Counters::default()),
                Action::Forward
            );
            assert_eq!(slots.submitted_for(77).count(), 1);
            assert_eq!(arena.image(), before);
            assert!(applier.invalidated.borrow().is_empty());
        }

        #[test]
        fn a_stale_root_submission_is_refused_without_a_store() {
            let mm = 77;
            let arena = Arena::new();
            let before = arena.image();
            // Built against a root this MM no longer publishes.
            let txn = grant_txn(mm, ROOT + 0x4000, VA);
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(0, &txn));
            let mut applier = ArenaApplier::new(&arena);
            let spaces = published_space(mm, ROOT | ASID);
            assert_eq!(
                dispatch(mm, &spaces, &slots, &mut applier, VA, &Counters::default()),
                Action::Forward,
                "a refused transaction does not serve the fault"
            );
            assert_eq!(arena.image(), before);
            let receipt = slots.take_receipt(0, txn.id).unwrap();
            assert_eq!(
                receipt.outcome,
                DescriptorOutcome::Refused(DescriptorRefusal::StaleRoot)
            );
            assert!(applier.invalidated.borrow().is_empty());
        }

        /// A resident writable page at `VA` and a fork arm for it.
        fn armable() -> (Arena, DescriptorTxn) {
            use carrick_mmu_core::aarch64::descriptor_txn::TerminalEdit;
            let arena = Arena::new();
            let idx = indices(VA);
            // Resident, writable, nG, EL1-private leaf.
            let leaf = (IPA & 0x0000_FFFF_FFFF_F000)
                | 0b11
                | (1 << 10)
                | (0b11 << 8)
                | (0b01 << 6)
                | (1 << 11)
                | (1 << 53)
                | (1 << 54)
                | (1 << 56)
                | (1 << 57);
            arena.words[1536 + idx[3]].store(leaf, Ordering::Relaxed);
            let txn = DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: nz(77),
                    generation: nz(9),
                },
                root: SubstrateGpa(ROOT),
                op: DescriptorOp::Terminal {
                    span: PageSpan::new(VA, 4096),
                    edit: TerminalEdit::fork_arm(false, false, false, true, 0, 0),
                },
                tables: TableGrants::NONE,
            };
            (arena, txn)
        }

        fn writable(arena: &Arena) -> bool {
            carrick_mmu_core::aarch64::terminal_descriptor_permits_el0(
                arena.leaf(VA),
                LeafAccess::Write,
            )
        }

        fn task(mm: u64) -> CurrentTask {
            let task = CurrentTask::new();
            task.mm.key.store(mm, Ordering::Release);
            task
        }

        fn frame(esr: u64) -> TrapFrame {
            TrapFrame {
                esr,
                slot: 0,
                ..TrapFrame::default()
            }
        }

        const SVC: u64 = 0x15 << 26;

        #[test]
        fn a_served_syscall_drains_its_mms_arm_before_returning_to_el0() {
            let (arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(3, &txn));
            let spaces = published_space(77, ROOT | ASID);
            let mut applier = ArenaApplier::new(&arena);
            assert!(writable(&arena));
            assert_eq!(
                drain_before_el0(
                    &frame(SVC),
                    Action::Served,
                    &[task(77)],
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &slots,
                    &mut applier
                ),
                Action::Served
            );
            assert!(!writable(&arena), "the arm landed before EL0 resumes");
            assert_eq!(*applier.invalidated.borrow(), vec![ROOT | ASID]);
            assert!(slots.take_receipt(3, txn.id).is_some());
        }

        #[test]
        fn a_kicked_sibling_cannot_resume_el0_before_the_arm_lands() {
            // Kick: the sibling leaves for the host, arm applied on the way.
            let (arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(0, &txn));
            let spaces = published_space(77, ROOT | ASID);
            let mut applier = ArenaApplier::new(&arena);
            assert_eq!(
                drain_before_el0(
                    &frame(0),
                    Action::Forward,
                    &[task(77)],
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &slots,
                    &mut applier
                ),
                Action::Forward
            );
            assert!(!writable(&arena));
            // Reschedule/timer interrupt served in EL1: drained before eret.
            let (arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(0, &txn));
            let mut applier = ArenaApplier::new(&arena);
            assert_eq!(
                drain_before_el0(
                    &frame(0),
                    Action::Served,
                    &[task(77)],
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &slots,
                    &mut applier
                ),
                Action::Served
            );
            assert!(!writable(&arena));
            // A parked thread's idle exit is not a return to EL0.
            let (arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(0, &txn));
            let mut applier = ArenaApplier::new(&arena);
            assert_eq!(
                drain_before_el0(
                    &frame(SVC),
                    Action::Idle,
                    &[task(77)],
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &slots,
                    &mut applier
                ),
                Action::Idle
            );
            assert!(writable(&arena));
        }

        /// A syscall EL1 already served (its effect taken: bytes read,
        /// written or consumed) that must leave through the host because
        /// the drain is blocked keeps its result only if the host is told
        /// it was served. Without `served_with_work` the host dispatches
        /// the call again from the frame, whose `x0` is now the result:
        /// the read's bytes are lost and the result is read as an fd.
        #[test]
        fn a_blocked_drain_marks_a_served_syscall_served_for_the_host() {
            let (_arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(0, &txn));
            let closed = AddressSpaces::new();
            closed.publish_closed(77, ROOT | ASID, ROOT | ASID).unwrap();
            let mut applier = ArenaApplier::new(&_arena);
            let tasks = [task(77)];
            assert_eq!(
                drain_before_el0(
                    &frame(SVC),
                    Action::Served,
                    &tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&closed),
                    &slots,
                    &mut applier
                ),
                Action::ServedWithWork
            );
            assert_eq!(
                tasks[0].linux.served_word(),
                1,
                "the host must complete, not re-dispatch, the served call"
            );
        }

        #[test]
        fn a_blocked_drain_never_returns_to_el0_unarmed() {
            let (arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(0, &txn));
            let closed = AddressSpaces::new();
            closed.publish_closed(77, ROOT | ASID, ROOT | ASID).unwrap();
            let mut applier = ArenaApplier::new(&arena);
            let tasks = [task(77)];
            assert_eq!(
                drain_before_el0(
                    &frame(SVC),
                    Action::Served,
                    &tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&closed),
                    &slots,
                    &mut applier
                ),
                Action::ServedWithWork,
                "a served syscall keeps its result and leaves through the host"
            );
            assert_eq!(
                drain_before_el0(
                    &frame(0),
                    Action::Served,
                    &tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&closed),
                    &slots,
                    &mut applier
                ),
                Action::Forward
            );
            let fault = (0x24 << 26) | 0x07;
            assert_eq!(
                drain_before_el0(
                    &frame(fault),
                    Action::Served,
                    &tasks,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&closed),
                    &slots,
                    &mut applier
                ),
                Action::Forward
            );
            assert!(writable(&arena), "nothing applied behind a closed gate");
        }

        #[test]
        fn a_switched_in_thread_drains_only_its_own_mm() {
            let (arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            let other = DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: nz(78),
                    generation: nz(1),
                },
                ..txn
            };
            assert!(slots.submit(1, &other));
            let spaces = AddressSpaces::new();
            for (mm, root) in [(77, ROOT), (78, ROOT)] {
                let index = spaces.publish_closed(mm, root | ASID, root | ASID).unwrap();
                spaces.open(index);
            }
            let mut applier = ArenaApplier::new(&arena);
            // The slot's task record names the switched-in thread (MM 77).
            assert_eq!(
                drain_before_el0(
                    &frame(SVC),
                    Action::Served,
                    &[task(77)],
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &slots,
                    &mut applier
                ),
                Action::Served
            );
            assert_eq!(
                slots.submitted_for(78).count(),
                1,
                "MM 78 waits for its own thread"
            );
            assert!(writable(&arena));
        }

        #[test]
        fn the_host_drain_applies_under_delegated_custody_only_for_its_mm() {
            let (arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(5, &txn));
            // The host holds the MM's pause: the gate is closed.
            let closed = AddressSpaces::new();
            closed.publish_closed(77, ROOT | ASID, ROOT | ASID).unwrap();
            let mut applier = ArenaApplier::new(&arena);
            let mut call = TrapFrame {
                esr: carrick_el1_abi::DESCRIPTOR_DRAIN_ESR,
                slot: 5,
                ..TrapFrame::default()
            };
            call.x[carrick_el1_abi::DESCRIPTOR_DRAIN_MM] = 78;
            call.x[carrick_el1_abi::DESCRIPTOR_DRAIN_TTBR0] = ROOT | ASID;
            serve_host_drain(
                &mut call,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&closed),
                &slots,
                &mut applier,
            );
            assert_eq!(call.x[0], 0, "another MM's call applies nothing");
            assert!(writable(&arena));
            call.x[carrick_el1_abi::DESCRIPTOR_DRAIN_MM] = 77;
            serve_host_drain(
                &mut call,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&closed),
                &slots,
                &mut applier,
            );
            assert_eq!(call.x[0], 1);
            assert!(!writable(&arena));
            let receipt = slots.take_receipt(5, txn.id).unwrap();
            assert!(txn.verify_receipt(&receipt).is_ok());
        }

        /// The host settles a receipt and may then retire or reuse the
        /// backing and tables the edit removed. The receipt must therefore
        /// be observable only after the ASID invalidation that makes the
        /// applied edit exclusive, never before it.
        #[test]
        fn a_receipt_is_published_only_after_its_asid_invalidation() {
            let (arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(3, &txn));
            let spaces = published_space(77, ROOT | ASID);
            let mut applier = ArenaApplier::new(&arena);
            drain_before_el0(
                &frame(SVC),
                Action::Served,
                &[task(77)],
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                &slots,
                &mut applier,
            );
            assert_eq!(*applier.invalidated.borrow(), vec![ROOT | ASID]);
            assert_eq!(
                *applier.receipt_visible_at_invalidation.borrow(),
                vec![false],
                "the host could settle the arm before its TLBI ran"
            );
            assert!(slots.take_receipt(3, txn.id).is_some());
        }

        /// Another EL1 editor claimed the host's submission and is still
        /// applying it (its TLBI has not run). The drain must not report
        /// the MM drained: the host would settle before that invalidation.
        #[test]
        fn a_drain_never_reports_drained_while_another_editor_is_applying() {
            let (_arena, txn) = armable();
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(0, &txn));
            let spaces = published_space(77, ROOT | ASID);
            let index = spaces.find(77).unwrap();
            let other = spaces
                .try_begin_edit(
                    index,
                    77,
                    carrick_sched_core::EditorHolder::from_worker(8).unwrap(),
                )
                .unwrap();
            let claimed = slots.slot(0).unwrap().claim_for_mm(77).unwrap();
            let mut applier = ArenaApplier::new(&_arena);
            let mut step = || {
                try_drain_mm_descriptor_txns(
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &slots,
                    77,
                    ROOT | ASID,
                    nz(1),
                    &mut applier,
                    false,
                )
            };
            assert_eq!(
                step(),
                None,
                "reported drained while the claim is unfinished"
            );
            // The other editor finishes: invalidation, then the receipt.
            let invalidated = core::cell::Cell::new(false);
            claimed.complete(
                DescriptorOutcome::RolledBack(DescriptorRefusal::Contended),
                || invalidated.set(true),
            );
            assert!(invalidated.get());
            assert_eq!(step(), Some(DrainOutcome::Drained(0)));
            drop(other);
            assert_eq!(
                drain_mm_descriptor_txns(
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &slots,
                    77,
                    ROOT | ASID,
                    nz(1),
                    &mut applier,
                    false
                ),
                DrainOutcome::Clean,
                "a published receipt is not in flight"
            );
        }

        /// The host prepares and submits one MM's transactions in
        /// generation order under that MM's mutation guard, but they sit in
        /// whichever vCPU slot was free. An async frame-grant `Prepare`
        /// left in a higher slot must still land before a later munmap
        /// retirement of the same range in a lower slot; applied in slot
        /// order, the grant would re-expose backing the host has retired.
        #[test]
        fn a_drain_applies_one_mms_submissions_in_generation_order() {
            use carrick_mmu_core::aarch64::descriptor_txn::TerminalEdit;
            use carrick_mmu_core::aarch64::{PtOp, TerminalRule};
            let mm = 77;
            let arena = Arena::new();
            let mut grant = grant_txn(mm, ROOT, VA);
            grant.id.generation = nz(4);
            let retire = DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: nz(mm),
                    generation: nz(5),
                },
                root: SubstrateGpa(ROOT),
                op: DescriptorOp::Terminal {
                    span: PageSpan::new(VA, 4 * 4096),
                    edit: TerminalEdit {
                        rule: TerminalRule::pt(PtOp::Retire),
                        asid_scoped: true,
                        excluded_ipa: 0,
                        excluded_len: 0,
                        reclaim_budget: 0,
                    },
                },
                tables: TableGrants::NONE,
            };
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            // The faulting vCPU's slot is above the munmap caller's.
            assert!(slots.submit(6, &grant));
            assert!(slots.submit(2, &retire));
            let spaces = published_space(mm, ROOT | ASID);
            let mut applier = ArenaApplier::new(&arena);
            assert_eq!(
                drain_mm_descriptor_txns(
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &slots,
                    mm,
                    ROOT | ASID,
                    nz(1),
                    &mut applier,
                    false
                ),
                DrainOutcome::Drained(2)
            );
            for page in 0..4 {
                let state = el1_private_leaf_state(arena.leaf(VA + page * 4096));
                assert!(
                    !matches!(
                        state,
                        El1PrivateLeafState::Prepared | El1PrivateLeafState::Resident
                    ),
                    "page {page} still names the granted backing after its retirement: {state:?}"
                );
            }
            let grant_receipt = slots.take_receipt(6, grant.id).unwrap();
            assert!(matches!(
                grant_receipt.outcome,
                DescriptorOutcome::Applied(_)
            ));
            assert!(slots.take_receipt(2, retire.id).is_some());
        }

        /// Witness 5 (#3633, descriptor drain): `drain_mm_descriptor_txns`
        /// enters as a `Passing` editor, completes in-flight descriptor
        /// submissions while a fork-intent marker is set on the MM, and
        /// preserves the intent marker across the drain.
        #[test]
        fn drain_mm_descriptor_txns_passes_under_fork_intent_and_preserves_it() {
            let mm = 79;
            let arena = Arena::new();
            let mut grant = grant_txn(mm, ROOT, VA);
            grant.id.generation = nz(4);
            let slots = carrick_el1_abi::DescriptorTxnSlots::new();
            assert!(slots.submit(1, &grant));
            let spaces = published_space(mm, ROOT | ASID);
            let index = spaces.find(mm).unwrap();
            let forker = carrick_sched_core::RecordId::from_raw(5).unwrap();
            assert!(spaces.plant_fork_intent_for_test(index, mm, forker, 9));
            assert!(spaces.has_fork_intent(index));

            // Ordinary editor must defer to the set fork intent.
            assert!(
                spaces
                    .try_begin_edit(
                        index,
                        mm,
                        carrick_sched_core::EditorHolder::from_worker(2).unwrap(),
                    )
                    .is_none(),
                "ordinary editor must defer while fork intent is set"
            );

            // Descriptor drain uses Passing admission: must drain and keep intent.
            let mut applier = ArenaApplier::new(&arena);
            assert_eq!(
                drain_mm_descriptor_txns(
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                    &slots,
                    mm,
                    ROOT | ASID,
                    nz(1),
                    &mut applier,
                    false,
                ),
                DrainOutcome::Drained(1)
            );
            assert!(
                spaces.has_fork_intent(index),
                "passing descriptor drain must preserve the fork-intent marker"
            );
            assert_eq!(spaces.active_editor(index), None);
            let receipt = slots.take_receipt(1, grant.id).unwrap();
            assert!(matches!(receipt.outcome, DescriptorOutcome::Applied(_)));
            spaces.clear_fork_intent_for_test(index);
        }

        struct Frames {
            source: Vec<u8>,
            destination: Vec<u8>,
        }

        impl CowCopyWindow for Frames {
            fn frames(
                &mut self,
                _grant: &carrick_mmu_core::aarch64::descriptor_txn::CowCopyGrant,
            ) -> Option<(&[u8], &mut [u8])> {
                Some((&self.source, &mut self.destination))
            }
        }

        #[test]
        fn the_guest_cow_copy_runs_only_under_the_grant_mms_open_editor() {
            use carrick_mmu_core::aarch64::descriptor_txn::{CowCopyError, CowCopyGrant};
            let (arena, _) = armable();
            let byte_len = arena.words.len() * 8;
            unsafe {
                carrick_mmu_core::aarch64::arm_existing_el1_fork_pages(
                    arena.words.as_ptr().cast_mut(),
                    ROOT,
                    byte_len,
                    VA,
                    4096,
                )
            }
            .unwrap();
            let words = unsafe {
                PrimaryTableWords::new(arena.words.as_ptr().cast_mut(), ROOT, byte_len, &NoBarrier)
            }
            .unwrap();
            let grant = CowCopyGrant {
                mm_key: nz(77),
                root: SubstrateGpa(ROOT),
                va: VA,
                old_ipa: SubstrateGpa(IPA),
                new_ipa: SubstrateGpa(0x009d_0000_0000),
                old_backing: BackingIdentity {
                    frame_id: nz(1),
                    mapping_id: nz(2),
                    owner_generation: nz(3),
                    inventory_revision: nz(4),
                },
                new_backing: BackingIdentity {
                    frame_id: nz(5),
                    mapping_id: nz(6),
                    owner_generation: nz(7),
                    inventory_revision: nz(8),
                },
            };
            let mut frames = Frames {
                source: (0..4096).map(|i| (i % 253) as u8).collect(),
                destination: vec![0; 4096],
            };
            // Behind a closed gate (host pause) nothing is copied.
            let closed = AddressSpaces::new();
            closed.publish_closed(77, ROOT | ASID, ROOT | ASID).unwrap();
            assert!(matches!(
                copy_granted_cow_page(
                    &words,
                    grant,
                    carrick_sched_core::spaces::notification::SpaceAccess::source_free(&closed),
                    nz(1),
                    &mut frames
                ),
                Err(CowCopyError::Refused(DescriptorRefusal::Contended))
            ));
            assert!(frames.destination.iter().all(|&b| b == 0));
            let spaces = published_space(77, ROOT | ASID);
            let copy = copy_granted_cow_page(
                &words,
                grant,
                carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
                nz(1),
                &mut frames,
            )
            .unwrap();
            assert_eq!(frames.destination, frames.source);
            assert_eq!(copy.grant(), grant);
        }

        #[test]
        fn cow_repoint_descriptor_txn_retires_overlapping_residency_and_refuses_when_pinned() {
            use carrick_el1_abi::{FrameGrantResidencyIdentity, FrameGrantResidencyTable};
            use carrick_mmu_core::aarch64::descriptor_txn::{
                BackingIdentity, CowRepointAccess, DescriptorOp, DescriptorOutcome,
                DescriptorRefusal, DescriptorTxn, DescriptorTxnId, DescriptorTxnSlot,
                PrimaryTableWords, TableGrants, TableMaintenance,
            };

            struct NoBarrier;
            impl TableMaintenance for NoBarrier {
                fn publish_barrier(&self) {}
                fn invalidate_range(&self, _: u64, _: u64) {}
            }

            let mm = 77u64;
            let new_ipa = 0x009d_0000_0000u64;
            let (arena, arm) = armable();
            let byte_len = arena.words.len() * core::mem::size_of::<AtomicU64>();
            let words = unsafe {
                PrimaryTableWords::new(arena.words.as_ptr().cast_mut(), ROOT, byte_len, &NoBarrier)
            }
            .unwrap();
            // Arm COW on the resident writable page at VA (pointing to IPA).
            let slot = DescriptorTxnSlot::new();
            assert!(slot.submit(&arm));
            let residency = std::boxed::Box::new(FrameGrantResidencyTable::new());
            let arm_receipt = apply_descriptor_txn_slot(
                &slot,
                mm,
                SubstrateGpa(ROOT),
                &words,
                &residency,
                |_, _, _| Ok(()),
                || {},
            )
            .expect("arm receipt");
            assert!(matches!(arm_receipt.outcome, DescriptorOutcome::Applied(_)));
            assert!(slot.take_receipt(arm.id).is_some());

            // Publish the pre-COW residency row for (mm, VA -> IPA).
            let identity = FrameGrantResidencyIdentity {
                mm_key: mm,
                semantic_base: VA,
                physical_ipa: IPA,
                len: 4096,
                mapping_id: 11,
                frame_id: 22,
                owner_generation: 33,
                inventory_revision: 44,
            };
            assert!(residency.publish(identity).is_some());
            let row = residency.lookup(mm, VA).expect("live pre-COW row");
            assert!(residency.record_commit(row));

            let cow_txn = |generation: u64, expected_old_ipa: u64| DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: nz(mm),
                    generation: nz(generation),
                },
                root: SubstrateGpa(ROOT),
                op: DescriptorOp::CowRepoint {
                    access: CowRepointAccess::User { writable_pages: 1 },
                    va: VA,
                    len: 4096,
                    old_ipa: SubstrateGpa(expected_old_ipa),
                    new_ipa: SubstrateGpa(new_ipa),
                    backing: BackingIdentity {
                        frame_id: nz(55),
                        mapping_id: nz(66),
                        owner_generation: nz(77),
                        inventory_revision: nz(88),
                    },
                },
                tables: TableGrants::new(&[]).unwrap(),
            };

            // 1. While a transfer pin holds the overlapping residency row,
            // CowRepoint must refuse cleanly before touching descriptors.
            let pin = residency.pin_transfer(row).expect("transfer pin");
            let pinned_txn = cow_txn(10, IPA);
            assert!(slot.submit(&pinned_txn));
            let mut copied = 0usize;
            let pinned_receipt = apply_descriptor_txn_slot(
                &slot,
                mm,
                SubstrateGpa(ROOT),
                &words,
                &residency,
                |_, _, _| {
                    copied += 1;
                    Ok(())
                },
                || {},
            )
            .expect("pinned refusal receipt");
            assert_eq!(
                pinned_receipt.outcome,
                DescriptorOutcome::Refused(DescriptorRefusal::Contended)
            );
            assert_eq!(copied, 0, "pinned CowRepoint must not copy or mutate PTE");
            assert_eq!(arena.leaf(VA) & 0x0000_FFFF_FFFF_F000, IPA);
            assert!(slot.take_receipt(pinned_txn.id).is_some());
            drop(pin);

            // 2. A refused CowRepoint (wrong old_ipa) must reopen its residency
            // preclaim so the row remains live and pinnable.
            let wrong_txn = cow_txn(11, IPA + 0x2000);
            assert!(slot.submit(&wrong_txn));
            let wrong_receipt = apply_descriptor_txn_slot(
                &slot,
                mm,
                SubstrateGpa(ROOT),
                &words,
                &residency,
                |_, _, _| Ok(()),
                || {},
            )
            .expect("wrong-ipa receipt");
            assert!(matches!(
                wrong_receipt.outcome,
                DescriptorOutcome::Refused(_)
            ));
            assert!(slot.take_receipt(wrong_txn.id).is_some());
            let still_live = residency
                .lookup(mm, VA)
                .expect("refused CowRepoint must keep residency row live");
            drop(
                residency
                    .pin_transfer(still_live)
                    .expect("refused CowRepoint must reopen residency preclaim"),
            );

            // 3. An applied CowRepoint must atomically retire the overlapping
            // residency row so host split-inventory retirement never leaves a
            // stale_backing row in FrameGrantResidencyTable.
            let epoch_before = residency.retirement_epoch();
            let good_txn = cow_txn(12, IPA);
            assert!(slot.submit(&good_txn));
            let mut copied = 0usize;
            let mut invalidated = 0usize;
            let applied_receipt = apply_descriptor_txn_slot(
                &slot,
                mm,
                SubstrateGpa(ROOT),
                &words,
                &residency,
                |old, new, len| {
                    assert_eq!(old.raw(), IPA);
                    assert_eq!(new.raw(), new_ipa);
                    assert_eq!(len, 4096);
                    copied += 1;
                    Ok(())
                },
                || {
                    invalidated += 1;
                },
            )
            .expect("applied receipt");
            assert!(matches!(
                applied_receipt.outcome,
                DescriptorOutcome::Applied(_)
            ));
            assert_eq!(copied, 1);
            assert_eq!(invalidated, 1);
            assert_eq!(arena.leaf(VA) & 0x0000_FFFF_FFFF_F000, new_ipa);
            assert!(
                residency.lookup(mm, VA).is_none(),
                "applied CowRepoint must retire overlapping residency row"
            );
            assert!(
                residency.retirement_epoch() > epoch_before,
                "applied CowRepoint must advance retirement_epoch"
            );
        }
    }

    /// The production COW supply dispatch with an empty pool, its owner's
    /// portal bound (or not) to a carrier, and its CPU lane prepared by
    /// `lane` (#3398 P0-4).
    fn dispatch_unselected_cow_supply(
        bind_carrier: bool,
        lane: impl FnOnce(&carrick_el1_abi::PortalGrantSlot, u64),
    ) -> (Action, OwnerFaultSupplyOutcome) {
        use crate::cow::test_support::{Arena, OLD, ROOT, VA};
        use carrick_el1_abi::FrameGrantResidencyTable;
        const RW: u64 = 3 | (1 << 6) | (1 << 10) | (1 << 54);
        struct EmptyPool;
        impl CowResolver for EmptyPool {
            fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
                panic!("typed COW outcome must survive fault dispatch")
            }
            fn resolve_cow_outcome(&mut self, _: u64, _: u64, _: u64) -> CowResolution {
                CowResolution::NeedsSupply
            }
        }
        let mm = 77;
        let spaces = published_space(mm, ROOT);
        let roots = admitted_root(&spaces, mm, &[(VA, 4096, 3)]);
        let tables = Arena::new(false);
        tables.set_leaf(VA, OLD | RW | (3 << 6) | (1 << 55) | (1 << 56) | (1 << 57));
        let resident_ptr = unsafe {
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<FrameGrantResidencyTable>())
        };
        assert!(!resident_ptr.is_null());
        let residency =
            unsafe { std::boxed::Box::from_raw(resident_ptr.cast::<FrameGrantResidencyTable>()) };
        let ptr = unsafe {
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(!ptr.is_null());
        let slots =
            unsafe { std::boxed::Box::from_raw(ptr.cast::<carrick_el1_abi::MmPortalSlots>()) };
        if bind_carrier {
            assert!(slots.bind_carrier(NonZeroU64::new(9).unwrap()));
        }
        lane(slots.grant(0).unwrap(), mm);
        let supply = OwnerFaultSupply::new(&slots);
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let action = dispatch_classified_fault(
            0,
            VA + 3,
            FaultClass::WritePermission,
            &Counters::default(),
            Some(&task),
            SpaceAccess::source_free(&spaces),
            FaultSupply::Owner(&supply),
            Some(PreparedFaultPath::<_> {
                residency: &residency,
                resolver: &mut NoopPreparedResolver,
                roots: Some(&roots),
                file_slots: None,
            }),
            &mut EmptyPool,
        );
        (action, supply.outcome())
    }

    /// The idle-lane control: the same dispatch selects.
    #[test]
    fn unselected_cow_supply_control_selects_on_an_idle_lane() {
        let (action, outcome) = dispatch_unselected_cow_supply(true, |_, _| {});
        assert_eq!(action, Action::Forward);
        assert_eq!(outcome, OwnerFaultSupplyOutcome::CowSelected);
    }

    /// An occupied lane is a broken invariant, never a forwarded fault the
    /// host answers with `SIGSEGV` (#3398 P0-4; #3393's measured shape).
    #[test]
    #[should_panic(expected = "FaultSupplyLaneOccupied")]
    fn unselected_cow_supply_on_an_occupied_lane_is_a_broken_invariant() {
        dispatch_unselected_cow_supply(true, |lane, mm| {
            let held = carrick_el1_abi::PortalGrantWindow::decode([
                9, mm, 2, 3, 4, 0x6000, 0x7000, 3, 0x6000, 0, 0, 0, 0,
            ])
            .unwrap();
            assert!(lane.publish_fault_selection(3, held));
        });
    }

    /// An unbound portal is a broken invariant (#3398 P0-4).
    #[test]
    #[should_panic(expected = "FaultSupplyNoCarrier")]
    fn unselected_cow_supply_without_a_carrier_is_a_broken_invariant() {
        dispatch_unselected_cow_supply(false, |_, _| {});
    }

    /// Every unselected step's typed answer: the owner's wait is not now,
    /// the root's own refusal of the window is Linux's `SIGSEGV` with the
    /// root's cause, and the rest are broken invariants (#3398 P0-4).
    #[test]
    fn cow_supply_steps_answer_by_type() {
        use carrick_core_abi::service::refusal::{
            BrokenReason as B, GuestRefusal, ServiceRefusal as R,
        };
        let none = OwnerFaultSupplyOutcome::Unavailable;
        assert_eq!(
            CowSupplyStep::Window(WindowCause::Unmapped).refusal(none),
            R::Guest(GuestRefusal::Fault(SegvCause::Unmapped))
        );
        assert_eq!(
            CowSupplyStep::Window(WindowCause::Access).refusal(none),
            R::Guest(GuestRefusal::Fault(SegvCause::Access))
        );
        assert_eq!(
            WindowCause::of(carrick_core::mm::transaction::MmError::Fault, false),
            WindowCause::Unmapped
        );
        assert_eq!(
            WindowCause::of(carrick_core::mm::transaction::MmError::Fault, true),
            WindowCause::Access
        );
        for (step, reason) in [
            (CowSupplyStep::Roots, B::FaultSupplyNoRoots),
            (CowSupplyStep::RootWait, B::FaultSupplyNoWaitSource),
            (CowSupplyStep::RootNoWaitSource, B::FaultSupplyNoWaitSource),
            (CowSupplyStep::RootRefused, B::FaultSupplyRootRefused),
            (CowSupplyStep::Carrier, B::FaultSupplyNoCarrier),
            (CowSupplyStep::Sequence, B::FaultSupplySequenceExhausted),
            (
                CowSupplyStep::Window(WindowCause::ForkPending),
                B::FaultSupplyWindow,
            ),
            (
                CowSupplyStep::Window(WindowCause::Stale),
                B::FaultSupplyWindow,
            ),
            (
                CowSupplyStep::Window(WindowCause::Other),
                B::FaultSupplyWindow,
            ),
            (CowSupplyStep::Slot, B::FaultSupplyNoLane),
            (
                CowSupplyStep::Publish {
                    state: 4,
                    held_page: 0x6000,
                },
                B::FaultSupplyLaneOccupied,
            ),
        ] {
            assert_eq!(step.refusal(none), R::Broken(reason), "{step:?}");
        }
    }

    #[test]
    fn cow_supply_publish_code_packs_state_and_page() {
        assert_eq!(
            FaultVerdict::CowSupplyUnselected(Some(CowSupplyStep::Roots)).code(),
            0x0b | (1 << 8)
        );
        assert_eq!(
            FaultVerdict::CowSupplyUnselected(Some(CowSupplyStep::Publish {
                state: 4,
                held_page: 0x7f00_1234_5000,
            }))
            .code(),
            0x0b | ((8 | (4 << 8) | ((0x7f00_1234_5000u64 >> 12) << 16)) + 1) << 8
        );
        assert_eq!(FaultVerdict::CowSupplyUnselected(None).code(), 0x0b);
    }

    /// What the dispatcher answered an owner's fault, and why.
    type OwnerFaultAnswer = (Action, OwnerFaultSupplyOutcome, FaultVerdict);

    /// The ring served nothing and answered the owner with `expected`.
    fn assert_owner_answered(
        (action, outcome, verdict): OwnerFaultAnswer,
        expected: OwnerFaultSupplyOutcome,
        what: impl core::fmt::Debug,
    ) {
        assert_eq!(
            (action, outcome),
            (Action::Forward, expected),
            "{what:?}: {verdict:?}"
        );
    }

    /// The fault is Linux's `SEGV_ACCERR`, decided in ring.
    fn assert_declined_with_access(answer: OwnerFaultAnswer, what: impl core::fmt::Debug) {
        let access = OwnerFaultSupplyOutcome::PolicyDeclined(SegvCause::Access);
        assert_owner_answered(answer, access, what);
    }

    fn dispatch_owner_fault_for_test<P: PreparedPageResolver, C: CowResolver>(
        fault: FaultClass,
        bind_carrier: bool,
        with_root: bool,
        hold_editor: bool,
        resolver: P,
        cow_resolver: C,
    ) -> OwnerFaultAnswer {
        use crate::cow::test_support::VA;
        dispatch_owner_fault_with_root(
            fault,
            bind_carrier,
            |spaces, mm| with_root.then(|| admitted_root(spaces, mm, &[(VA, 4096, 3)])),
            hold_editor,
            resolver,
            cow_resolver,
        )
    }

    /// An owner fault on a `MAP_SHARED` page the host backs, as the host
    /// mirrors its row into the MM's reservation root.
    fn dispatch_host_backed_owner_fault<C: CowResolver>(
        fault: FaultClass,
        protection: carrick_el1_abi::ReservationProtection,
        cow_resolver: C,
    ) -> OwnerFaultAnswer {
        use crate::cow::test_support::VA;
        dispatch_owner_fault_with_root(
            fault,
            true,
            |spaces, mm| {
                let roots = admitted_root(spaces, mm, &[]);
                roots
                    .lock(
                        spaces.find(mm).unwrap().index(),
                        carrick_el1_abi::ReservationMm::new(mm).unwrap(),
                    )
                    .unwrap()
                    .insert_opaque(
                        carrick_el1_abi::ReservationRange::new(VA, VA + 4096).unwrap(),
                        protection,
                        carrick_el1_abi::ReservationNodeFlags::EMPTY,
                    )
                    .unwrap();
                Some(roots)
            },
            false,
            NoopPreparedResolver,
            cow_resolver,
        )
    }

    fn dispatch_owner_fault_with_root<P: PreparedPageResolver, C: CowResolver>(
        fault: FaultClass,
        bind_carrier: bool,
        root: impl FnOnce(
            &AddressSpaces,
            u64,
        )
            -> Option<std::boxed::Box<crate::memory::reservations::SharedReservations>>,
        hold_editor: bool,
        mut resolver: P,
        mut cow_resolver: C,
    ) -> OwnerFaultAnswer {
        use crate::cow::test_support::{ROOT, VA};
        use carrick_el1_abi::FrameGrantResidencyTable;
        let mm = 77;
        let spaces = published_space(mm, ROOT);
        let roots = root(&spaces, mm);
        let _held = if hold_editor {
            let idx = spaces.find(mm).unwrap();
            Some(
                spaces
                    .try_begin_edit_bounded(
                        idx,
                        mm,
                        carrick_sched_core::EditorHolder::from_worker(98).unwrap(),
                        1,
                    )
                    .unwrap(),
            )
        } else {
            None
        };
        let resident_ptr = unsafe {
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<FrameGrantResidencyTable>())
        };
        assert!(!resident_ptr.is_null());
        let residency =
            unsafe { std::boxed::Box::from_raw(resident_ptr.cast::<FrameGrantResidencyTable>()) };
        let ptr = unsafe {
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(!ptr.is_null());
        let slots =
            unsafe { std::boxed::Box::from_raw(ptr.cast::<carrick_el1_abi::MmPortalSlots>()) };
        if bind_carrier {
            assert!(slots.bind_carrier(NonZeroU64::new(9).unwrap()));
        }
        let supply = OwnerFaultSupply::new(&slots);
        let task = CurrentTask::new();
        task.mm.key.store(mm, Ordering::Release);
        let action = dispatch_classified_fault(
            0,
            VA + 3,
            fault,
            &Counters::default(),
            Some(&task),
            SpaceAccess::source_free(&spaces),
            FaultSupply::Owner(&supply),
            Some(PreparedFaultPath::<_> {
                residency: &residency,
                resolver: &mut resolver,
                roots: roots.as_deref(),
                file_slots: None,
            }),
            &mut cow_resolver,
        );
        (action, supply.outcome(), supply.verdict())
    }

    /// #4258 L7b.4: a resident root's fault on a page the host backs is
    /// decided in ring, from the protection its reservation record mirrors.
    /// A store to a shared page lowered to `PROT_READ`, and any touch of a
    /// `PROT_NONE` one, is Linux's `SEGV_ACCERR` (mmap(2), mprotect(2)). The
    /// leaf is not EL1-private and no plan covers a host mapping, so each
    /// ended the run as a broken fault supply.
    #[test]
    fn owner_fault_denied_by_a_host_backed_mapping_declines_with_access() {
        use carrick_el1_abi::ReservationProtection as Prot;
        let not_private = || {
            FixedCow(CowResolution::Refused(Some(
                carrick_el1_abi::CowDecline::NotEl1Private,
            )))
        };
        let touch = |access| FaultClass::Translation {
            access,
            grant_access: match access {
                LeafAccess::Write => 2,
                _ => 1,
            },
        };
        for (fault, protection) in [
            (FaultClass::WritePermission, Prot::READ),
            (FaultClass::WritePermission, Prot::READ_EXECUTE),
            (touch(LeafAccess::Write), Prot::READ),
            (touch(LeafAccess::Write), Prot::NONE),
            (touch(LeafAccess::Read), Prot::NONE),
        ] {
            assert_declined_with_access(
                dispatch_host_backed_owner_fault(fault, protection, not_private()),
                (fault, protection),
            );
        }
    }

    /// #4258 M4: the first touch of a page the host mapped from its own store
    /// (a root's `MAP_PRIVATE` file page on ARM) is the host's to supply. The
    /// ring holds no source of its bytes, so it selects nothing, and answered
    /// the touch as a broken fault supply.
    #[test]
    fn owner_first_touch_of_a_host_mapped_page_names_the_host() {
        use carrick_el1_abi::ReservationProtection as Prot;
        for (access, grant_access) in [(LeafAccess::Read, 1), (LeafAccess::Write, 2)] {
            let answer = dispatch_host_backed_owner_fault(
                FaultClass::Translation {
                    access,
                    grant_access,
                },
                Prot::READ_WRITE,
                FixedCow(CowResolution::Refused(None)),
            );
            assert_owner_answered(answer, OwnerFaultSupplyOutcome::HostOwned, access);
            let (_, outcome, verdict) = answer;
            assert_eq!(verdict, FaultVerdict::HostOwned, "{access:?}");
            assert_eq!(
                verdict.owner_refusal(outcome),
                None,
                "a host-owned page is no refusal"
            );
        }
    }

    /// The converse: a store the host's mapping permits is not a guest fault.
    /// The ring has no supply for the host's page, and says so.
    #[test]
    #[should_panic(expected = "FaultSupplyCowRefused")]
    fn owner_store_permitted_by_a_host_backed_mapping_is_no_guest_fault() {
        let _ = dispatch_host_backed_owner_fault(
            FaultClass::WritePermission,
            carrick_el1_abi::ReservationProtection::READ_WRITE,
            FixedCow(CowResolution::Refused(Some(
                carrick_el1_abi::CowDecline::NotEl1Private,
            ))),
        );
    }

    struct FixedCow(CowResolution);
    impl CowResolver for FixedCow {
        fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
            false
        }
        fn resolve_cow_outcome(&mut self, _: u64, _: u64, _: u64) -> CowResolution {
            self.0
        }
    }

    struct BadBackingWindow;
    impl PreparedPageResolver for BadBackingWindow {
        fn commit_prepared(
            &mut self,
            _: u64,
            _: u64,
            _: u64,
            _: LeafAccess,
        ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
            Err(GuestPreparedCommitError::NotPrepared)
        }
        fn select_backing_window(
            &mut self,
            _: u64,
            _: carrick_el1_abi::PortalGrantWindow,
        ) -> Result<
            carrick_el1_abi::PortalGrantWindow,
            carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
        > {
            Err(carrick_mmu_core::descriptor_refusal::DescriptorRefusal::BadRange)
        }
    }

    #[test]
    fn owner_cow_refused_access_declines_in_ring_instead_of_unselected_forward() {
        for decline in [
            carrick_el1_abi::CowDecline::NoWriteIntent,
            carrick_el1_abi::CowDecline::NotCowArmed,
        ] {
            assert_declined_with_access(
                dispatch_owner_fault_for_test(
                    FaultClass::WritePermission,
                    true,
                    true,
                    false,
                    NoopPreparedResolver,
                    FixedCow(CowResolution::Refused(Some(decline))),
                ),
                decline,
            );
        }
    }

    #[test]
    fn owner_cow_refused_unmapped_reruns_instead_of_unselected_forward() {
        let (action, outcome, _) = dispatch_owner_fault_for_test(
            FaultClass::WritePermission,
            true,
            true,
            false,
            NoopPreparedResolver,
            FixedCow(CowResolution::Refused(Some(
                carrick_el1_abi::CowDecline::Unmapped,
            ))),
        );
        assert_eq!(action, Action::Served);
        assert_eq!(outcome, OwnerFaultSupplyOutcome::Unavailable);
    }

    #[test]
    #[should_panic(expected = "FaultSupplyCowRefused")]
    fn owner_cow_refused_internal_is_a_broken_invariant() {
        let _ = dispatch_owner_fault_for_test(
            FaultClass::WritePermission,
            true,
            true,
            false,
            NoopPreparedResolver,
            FixedCow(CowResolution::Refused(Some(
                carrick_el1_abi::CowDecline::Refused,
            ))),
        );
    }

    #[test]
    fn owner_protection_fault_declines_with_access_instead_of_unselected_forward_or_rerun() {
        let (action, outcome, verdict) = dispatch_owner_fault_for_test(
            FaultClass::Protection(LeafAccess::Read),
            true,
            true,
            false,
            NoopPreparedResolver,
            NoopCowResolver,
        );
        assert_eq!(action, Action::Forward);
        assert_eq!(
            outcome,
            OwnerFaultSupplyOutcome::PolicyDeclined(SegvCause::Access)
        );
        assert_eq!(verdict, FaultVerdict::ProtectionForwarded);
    }

    #[test]
    #[should_panic(expected = "FaultSupplyWindow")]
    fn owner_prepared_commit_refused_is_a_broken_invariant() {
        use crate::cow::test_support::{ROOT, VA};
        use carrick_el1_abi::FrameGrantResidencyTable;
        struct RefusingPreparedResolver;
        impl PreparedPageResolver for RefusingPreparedResolver {
            fn commit_prepared(
                &mut self,
                _ttbr0: u64,
                _page_va: u64,
                _expected_ipa: u64,
                _access: LeafAccess,
            ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
                Err(GuestPreparedCommitError::WrongBacking)
            }
            fn select_backing_window(
                &mut self,
                _ttbr0: u64,
                window: carrick_el1_abi::PortalGrantWindow,
            ) -> Result<
                carrick_el1_abi::PortalGrantWindow,
                carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
            > {
                Ok(window)
            }
        }
        let mm = 77;
        let spaces = published_space(mm, ROOT);
        let roots = admitted_root(&spaces, mm, &[(VA, 4096, 3)]);
        let task = CurrentTask::default();
        task.mm.key.store(mm, Ordering::Release);
        let resident_ptr = unsafe {
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<FrameGrantResidencyTable>())
        };
        assert!(!resident_ptr.is_null());
        let residency = unsafe { Box::from_raw(resident_ptr.cast::<FrameGrantResidencyTable>()) };
        assert!(
            residency
                .publish(carrick_el1_abi::FrameGrantResidencyIdentity {
                    mm_key: mm,
                    semantic_base: VA,
                    physical_ipa: 0x5000_0000,
                    len: 4096,
                    mapping_id: 11,
                    frame_id: 22,
                    owner_generation: 33,
                    inventory_revision: 44,
                })
                .is_some()
        );
        let portal_ptr = unsafe {
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(!portal_ptr.is_null());
        let portal = unsafe { Box::from_raw(portal_ptr.cast::<carrick_el1_abi::MmPortalSlots>()) };
        portal.bind_carrier(NonZeroU64::MIN);
        let supply = OwnerFaultSupply::new(&portal);
        let mut resolver = RefusingPreparedResolver;
        let mut cow = NoopCowResolver;
        let _ = dispatch_classified_fault(
            0,
            VA,
            FaultClass::Translation {
                access: LeafAccess::Read,
                grant_access: 1,
            },
            &Counters::default(),
            Some(&task),
            SpaceAccess::source_free(&spaces),
            FaultSupply::Owner(&supply),
            Some(PreparedFaultPath {
                residency: &residency,
                resolver: &mut resolver,
                roots: Some(&*roots),
                file_slots: None,
            }),
            &mut cow,
        );
    }

    #[test]
    #[should_panic(expected = "FaultSupplyNoRoots")]
    fn owner_missing_task_on_translation_fault_is_a_broken_invariant() {
        let spaces = published_space(77, crate::cow::test_support::ROOT);
        let portal_ptr = unsafe {
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<carrick_el1_abi::MmPortalSlots>())
        };
        assert!(!portal_ptr.is_null());
        let portal = unsafe { Box::from_raw(portal_ptr.cast::<carrick_el1_abi::MmPortalSlots>()) };
        let supply = OwnerFaultSupply::new(&portal);
        let mut cow = NoopCowResolver;
        let _ = dispatch_classified_fault(
            0,
            0x2000_0000,
            FaultClass::Translation {
                access: LeafAccess::Read,
                grant_access: 1,
            },
            &Counters::default(),
            None,
            SpaceAccess::source_free(&spaces),
            FaultSupply::Owner(&supply),
            None::<PreparedFaultPath<'_, NoopPreparedResolver>>,
            &mut cow,
        );
    }

    #[test]
    #[should_panic(expected = "FaultSupplyRootRefused")]
    fn owner_root_unavailable_on_write_permission_is_a_broken_invariant() {
        let _ = dispatch_owner_fault_for_test(
            FaultClass::WritePermission,
            true,
            false,
            false,
            NoopPreparedResolver,
            NoopCowResolver,
        );
    }

    #[test]
    #[should_panic(expected = "FaultSupplyNoWaitSource")]
    fn owner_editor_busy_without_wait_is_a_broken_invariant() {
        let _ = dispatch_owner_fault_for_test(
            FaultClass::WritePermission,
            true,
            true,
            true,
            NoopPreparedResolver,
            NoopCowResolver,
        );
    }

    #[test]
    #[should_panic(expected = "FaultSupplyWindow")]
    fn owner_backing_window_refused_is_a_broken_invariant() {
        let _ = dispatch_owner_fault_for_test(
            FaultClass::Translation {
                access: LeafAccess::Write,
                grant_access: 3,
            },
            true,
            true,
            false,
            BadBackingWindow,
            NoopCowResolver,
        );
    }

    #[test]
    #[should_panic(expected = "FaultSupplyNoCarrier")]
    fn owner_selection_unavailable_carrier_is_a_broken_invariant() {
        let _ = dispatch_owner_fault_for_test(
            FaultClass::Translation {
                access: LeafAccess::Write,
                grant_access: 3,
            },
            false,
            true,
            false,
            NoopPreparedResolver,
            NoopCowResolver,
        );
    }
}
