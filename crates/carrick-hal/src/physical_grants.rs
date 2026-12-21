//! Shared staging of exact-MM physical grants. Backends retain bytes and
//! apply the owner's publication receipts; this module owns no VMA policy.
use crate::{
    FrameCowAuthority, FrameEventCapacity, FrameInventoryEvent, FrameLength, GuestFrameOwner,
    MappingGeneration, MemPerms, PhysicalFrameInventory, TrapError, UnpublishedFrameInventoryApply,
};
use carrick_guest_arch::FrameGpa;
use carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity;
use std::{num::NonZeroU64, sync::Arc};

/// COW stock must also support a later executable publication. Stage-1
/// descriptors retain access policy; physical supply cannot narrow it.
pub const COW_GRANT_PERMISSIONS: MemPerms = MemPerms {
    read: true,
    write: true,
    exec: true,
};

/// Failed unpublished rollback remains in carrier custody. Explicit abort
/// callers propagate the invariant failure before reopening admission;
/// destructors only retain custody, never decide terminal policy or discard
/// the issuing authority on refusal.
#[derive(Default)]
pub struct PhysicalGrantRollback {
    receipts: parking_lot::Mutex<Vec<FailedPhysicalGrant>>,
    retained: parking_lot::Mutex<Vec<Box<dyn Send>>>,
}
struct FailedPhysicalGrant {
    _receipt: Option<UnpublishedFrameInventoryApply<dyn FrameCowAuthority>>,
    _backing: Option<Box<dyn Send>>,
}
impl PhysicalGrantRollback {
    pub fn failed(&self) -> bool {
        !self.receipts.lock().is_empty()
    }
    /// Ordinary release contention retains allocation custody until this MM
    /// retires. It is not failed inventory undo and must not close admission.
    pub fn retain_until_mm_retirement<R: Send + 'static>(&self, backing: R) {
        self.retained.lock().push(Box::new(backing));
    }
    pub fn retained_count(&self) -> usize {
        self.retained.lock().len()
    }
    pub fn retain(&self, receipt: UnpublishedFrameInventoryApply<dyn FrameCowAuthority>) {
        self.receipts.lock().push(FailedPhysicalGrant {
            _receipt: Some(receipt),
            _backing: None,
        });
    }
    pub fn retain_allocation<R: Send + 'static>(&self, backing: R) {
        self.receipts.lock().push(FailedPhysicalGrant {
            _receipt: None,
            _backing: Some(Box::new(backing)),
        });
    }
    fn retain_backed<R: Send + 'static>(
        &self,
        receipt: UnpublishedFrameInventoryApply<dyn FrameCowAuthority>,
        backing: Option<R>,
    ) {
        self.receipts.lock().push(FailedPhysicalGrant {
            _receipt: Some(receipt),
            _backing: backing.map(|backing| Box::new(backing) as Box<dyn Send>),
        });
    }
}

/// Settlement of a release obligation, rather than a fabricated retirement
/// receipt. Contention transfers the unused bytes to their issuing MM owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhysicalGrantRelease {
    Released,
    RetainUntilMmRetirement,
}

impl PhysicalGrantRelease {
    /// Classify a stage-2 record retirement outcome for an unused native backing
    /// release. Absence (record already retired by VM teardown, unreplayed
    /// reconcile/drain, or an earlier release that advanced the owner or VM
    /// generation) means the caller's mapping is already unmapped at stage 2
    /// and needs no MM-lifetime retention or carrier failure. Contention
    /// (`DeferredActivePins` or `RetryPending`) transfers allocation custody to
    /// MM retirement. Only `OwnerIdentityMismatch` is a broken invariant.
    pub fn from_stage2_retire_outcome(
        outcome: carrick_core_abi::mm::custody::CarrierStage2RetireOutcome,
    ) -> Result<Self, TrapError> {
        use carrick_core_abi::mm::custody::CarrierStage2RetireOutcome;
        match outcome {
            CarrierStage2RetireOutcome::RetiredUnmapped
            | CarrierStage2RetireOutcome::TerminalizedByVmDestroy
            | CarrierStage2RetireOutcome::NotFound
            | CarrierStage2RetireOutcome::OwnerGenerationMismatch
            | CarrierStage2RetireOutcome::VmGenerationMismatch => Ok(Self::Released),
            CarrierStage2RetireOutcome::DeferredActivePins
            | CarrierStage2RetireOutcome::RetryPending(_) => Ok(Self::RetainUntilMmRetirement),
            CarrierStage2RetireOutcome::OwnerIdentityMismatch => Err(TrapError::Hypervisor(
                "stage-2 record owner identity mismatch".into(),
            )),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PhysicalFrameGrant {
    pub gpa: FrameGpa,
    pub identity: BackingIdentity,
}

/// An unapplied-to-descriptors inventory transaction. The receipt remains
/// bound to the authority that issued it through rollback or publication.
#[must_use = "retain rollback custody until the publication owner accepts these grants"]
pub struct StagedPhysicalGrants {
    owner: GuestFrameOwner,
    rollback: Arc<PhysicalGrantRollback>,
    authority: Arc<dyn FrameCowAuthority>,
    receipt: Option<UnpublishedFrameInventoryApply<dyn FrameCowAuthority>>,
    frames: Vec<(FrameGpa, BackingIdentity)>,
    length: FrameLength,
    permissions: MemPerms,
    grants: Vec<PhysicalFrameGrant>,
}
/// Publication owner custody, transferred before any descriptor can expose a
/// grant. The recipient must retain the exact receipt through commit/rollback.
pub struct PhysicalGrantCustody {
    pub authority: Arc<dyn FrameCowAuthority>,
    pub receipt: UnpublishedFrameInventoryApply<dyn FrameCowAuthority>,
    pub frames: Vec<(FrameGpa, BackingIdentity)>,
    pub length: FrameLength,
    pub grants: Vec<PhysicalFrameGrant>,
}
impl StagedPhysicalGrants {
    /// Couple allocation custody to an unpublished inventory apply. Keep this
    /// value until the publication owner accepts both obligations. It must
    /// never be used to undo a reply the ring could already have consumed.
    pub fn with_backing<R: Send + 'static>(self, backing: R) -> UnpublishedPhysicalGrant<R> {
        UnpublishedPhysicalGrant {
            staged: self,
            backing: Some(backing),
        }
    }
    pub fn authority(&self) -> &Arc<dyn FrameCowAuthority> {
        &self.authority
    }
    pub fn grants(&self) -> &[PhysicalFrameGrant] {
        &self.grants
    }
    /// Move the rollback obligation into the caller's publication transaction.
    pub fn handoff(mut self) -> Result<PhysicalGrantCustody, TrapError> {
        self.take_custody()
    }
    fn take_custody(&mut self) -> Result<PhysicalGrantCustody, TrapError> {
        let receipt = self
            .receipt
            .take()
            .ok_or_else(|| TrapError::Hypervisor("physical staging receipt absent".into()))?;
        Ok(PhysicalGrantCustody {
            authority: Arc::clone(&self.authority),
            receipt,
            frames: std::mem::take(&mut self.frames),
            length: self.length,
            grants: std::mem::take(&mut self.grants),
        })
    }
    pub fn stage(
        rollback: Arc<PhysicalGrantRollback>,
        source: Arc<dyn PhysicalFrameInventory>,
        gpas: impl IntoIterator<Item = FrameGpa>,
        table_grants: usize,
        frame_len: u64,
        owner: GuestFrameOwner,
    ) -> Result<Self, TrapError> {
        Self::stage_with_permissions(
            rollback,
            source,
            gpas,
            table_grants,
            frame_len,
            owner,
            MemPerms {
                read: true,
                write: true,
                exec: false,
            },
        )
    }
    pub fn stage_with_permissions(
        rollback: Arc<PhysicalGrantRollback>,
        source: Arc<dyn PhysicalFrameInventory>,
        gpas: impl IntoIterator<Item = FrameGpa>,
        table_grants: usize,
        frame_len: u64,
        owner: GuestFrameOwner,
        permissions: MemPerms,
    ) -> Result<Self, TrapError> {
        let fail = TrapError::Hypervisor;
        let authority = source.bind(owner);
        let gpas: Vec<_> = gpas.into_iter().collect();
        if table_grants >= gpas.len() {
            return Err(fail("initial inventory grant partition".into()));
        }
        let capacity = FrameEventCapacity::for_event_count(
            gpas.len()
                .checked_mul(2)
                .ok_or_else(|| fail("initial inventory capacity".into()))?,
        )
        .map_err(|error| fail(format!("initial inventory capacity: {error}")))?;
        let mut reservation = authority
            .reserve(gpas.len(), gpas.len(), capacity.get())
            .map_err(|error| fail(format!("initial inventory reserve: {error}")))?;
        let transaction = reservation.transaction();
        // These mapping IDs were just reserved. Their inventory generation
        // starts here, independently of the retained carrier extent's owner
        // generation. Backends cannot supply that other domain as this one.
        let owner_generation = NonZeroU64::MIN;
        let generation = MappingGeneration::from_backend_counter(owner_generation);
        let length = FrameLength::from_mapping_extent(
            NonZeroU64::new(frame_len).ok_or_else(|| fail("initial frame length".into()))?,
        );
        let mut rows = Vec::with_capacity(gpas.len());
        for (index, gpa) in gpas.into_iter().enumerate() {
            let frame = reservation
                .claim_frame()
                .map_err(|error| fail(format!("initial frame candidate: {error}")))?;
            let mapping = reservation
                .claim_mapping()
                .map_err(|error| fail(format!("initial mapping candidate: {error}")))?;
            if index >= table_grants {
                reservation
                    .push(FrameInventoryEvent::PrepareMapping {
                        transaction,
                        frame,
                        mapping,
                        generation,
                        gpa: carrick_guest_mem::Gpa::new(gpa.raw()),
                        length,
                        permissions,
                    })
                    .map_err(|error| fail(format!("initial inventory prepare: {error}")))?;
                reservation
                    .push(FrameInventoryEvent::PublishMapping {
                        transaction,
                        mapping,
                        generation,
                    })
                    .map_err(|error| fail(format!("initial inventory publish: {error}")))?;
            }
            rows.push((gpa, frame, mapping, index >= table_grants));
        }
        let receipt =
            UnpublishedFrameInventoryApply::apply(Arc::clone(&authority), reservation.commit(()))
                .map_err(|error| fail(format!("initial inventory apply: {error}")))?;
        let mut staged = Self {
            owner,
            rollback,
            authority,
            receipt: Some(receipt),
            frames: Vec::with_capacity(rows.len() - table_grants),
            length,
            permissions,
            grants: Vec::with_capacity(rows.len()),
        };
        let receipt = staged
            .receipt
            .as_ref()
            .ok_or_else(|| fail("physical staging receipt absent".into()))?;
        for (gpa, frame, mapping, is_data) in rows {
            if is_data && !receipt.authorizes(mapping, frame) {
                return Err(fail("initial inventory missing mapping".into()));
            }
            let identity = BackingIdentity {
                frame_id: NonZeroU64::new(frame.raw())
                    .ok_or_else(|| fail("initial frame identity".into()))?,
                mapping_id: NonZeroU64::new(mapping.raw())
                    .ok_or_else(|| fail("initial mapping identity".into()))?,
                owner_generation,
                inventory_revision: NonZeroU64::new(receipt.revision())
                    .ok_or_else(|| fail("initial inventory revision".into()))?,
            };
            if is_data {
                staged.frames.push((gpa, identity));
            }
            staged.grants.push(PhysicalFrameGrant { gpa, identity });
        }
        staged.frames.sort_unstable_by_key(|(gpa, _)| gpa.raw());
        Ok(staged)
    }
}

impl Drop for StagedPhysicalGrants {
    fn drop(&mut self) {
        if let Some(mut receipt) = self.receipt.take()
            && receipt.rollback().is_err()
        {
            self.rollback.retain(receipt);
        }
    }
}

/// Pre-offer custody only: an allocation lease survives a failed inventory
/// undo together with its issuing receipt. No descriptor has been offered or
/// published while this value owns rollback authority. Full reply settlement
/// additionally needs descriptor, residency, table and stage-2 journals.
#[must_use = "transfer to the publication owner or explicitly abort before offering a reply"]
pub struct UnpublishedPhysicalGrant<R: Send + 'static> {
    staged: StagedPhysicalGrants,
    backing: Option<R>,
}
impl<R: Send + 'static> UnpublishedPhysicalGrant<R> {
    pub fn grants(&self) -> &[PhysicalFrameGrant] {
        self.staged.grants()
    }
    /// Undo inventory before allocation retirement is requested by releasing
    /// its lease. An indeterminate undo retains the receipt AND lease in the
    /// issuing MM's failure custody. The caller must fail the carrier on Err;
    /// it must not report an ordinary supply refusal or reopen admission.
    pub fn abort_inventory(mut self) -> Result<(), TrapError> {
        self.rollback_inventory()
    }
    /// Native pre-offer cancellation settles the allocation release obligation,
    /// including ordinary retained custody. Preserve the receipt if undo or
    /// release is indeterminate.
    pub fn abort_with_release(
        mut self,
        release: impl FnOnce(&R) -> Result<PhysicalGrantRelease, TrapError>,
    ) -> Result<(), TrapError> {
        let mut receipt = self
            .staged
            .receipt
            .take()
            .ok_or_else(NativePhysicalGrants::<R>::reply_failure)?;
        let result = receipt
            .rollback()
            .map_err(|_| {
                TrapError::Hypervisor(
                    "unpublished physical grant inventory rollback indeterminate".into(),
                )
            })
            .and_then(|()| {
                release(
                    self.backing
                        .as_ref()
                        .ok_or_else(NativePhysicalGrants::<R>::reply_failure)?,
                )
            });
        match result {
            Ok(PhysicalGrantRelease::RetainUntilMmRetirement) => {
                if let Some(backing) = self.backing.take() {
                    self.staged.rollback.retain_until_mm_retirement(backing);
                }
                Ok(())
            }
            Ok(PhysicalGrantRelease::Released) => Ok(()),
            Err(error) => {
                self.staged
                    .rollback
                    .retain_backed(receipt, self.backing.take());
                Err(error)
            }
        }
    }
    fn rollback_inventory(&mut self) -> Result<(), TrapError> {
        if let Some(mut receipt) = self.staged.receipt.take()
            && receipt.rollback().is_err()
        {
            self.staged
                .rollback
                .retain_backed(receipt, self.backing.take());
            return Err(TrapError::Hypervisor(
                "unpublished physical grant inventory rollback indeterminate".into(),
            ));
        }
        Ok(())
    }
    fn handoff(mut self) -> Result<(PhysicalGrantCustody, R), TrapError> {
        let custody = self.staged.take_custody()?;
        let backing = self.backing.take().ok_or_else(|| {
            TrapError::Hypervisor("unpublished physical grant backing absent".into())
        })?;
        Ok((custody, backing))
    }
}
impl<R: Send + 'static> Drop for UnpublishedPhysicalGrant<R> {
    fn drop(&mut self) {
        // Drop retains failure custody, but never chooses terminal policy.
        // Native refusal paths use abort_inventory and propagate its result.
        let _ = self.rollback_inventory();
    }
}

/// Physical publications retained by one native MM. The neutral fork owner
/// drops this custody only after MM inventory retirement and slot absence.
pub struct NativePhysicalGrants<R> {
    owner: GuestFrameOwner,
    grants: std::collections::BTreeMap<u64, NativeGrant<R>>,
    replies: std::collections::BTreeMap<usize, PrivateSupplyTransaction<R>>,
    failed: bool,
}
/// Physical custody exposed to the neutral fork/table settlement owner.
/// Backends supply storage mechanics; they do not decide terminal outcomes.
pub trait NativeSupplyCustody {
    type Backing: Send + 'static;
    fn supplied(&mut self) -> Option<&mut NativePhysicalGrants<Self::Backing>>;
}
/// Backend storage hooks for publishing inherited backing. Exact MM/root
/// admission, reply construction and settlement belong to ForkStock.
pub trait NativePreparedSupplyCustody: NativeSupplyCustody {
    fn retained_prepared_frame(
        &self,
        address: carrick_guest_arch::UserVa,
    ) -> Option<carrick_el1_abi::PortalForkCustody>;
    fn prepared_supply(
        &mut self,
        owner: GuestFrameOwner,
    ) -> (
        &mut NativePhysicalGrants<Self::Backing>,
        Arc<PhysicalGrantRollback>,
    );
    /// Host byte sources retained by this child MM (inherited at fork or
    /// acquired by exec/private-file mapping).
    fn host_backing_sources(&mut self) -> Option<&mut crate::fork_stock::ForkHostBackingCustody> {
        None
    }
}
/// One exact-MM, exact-root backing publication. Offered custody is never
/// rolled back by Drop: only authenticated withdrawal or the ring's completed
/// undo receipt can authorize release. A failed transaction stays here intact.
pub struct PrivateSupplyTransaction<R> {
    txn: carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    window: carrick_el1_abi::PortalGrantWindow,
    physical: Option<NativeGrant<R>>,
    settlement: Option<BackingReplySettlement>,
    offered: bool,
    release: Option<PhysicalGrantRelease>,
    rollback: Arc<PhysicalGrantRollback>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackingReplySettlement {
    Receipt(carrick_mmu_core::aarch64::descriptor_txn::DescriptorReceipt),
    Withdrawn,
}
struct NativeGrant<R> {
    custody: PhysicalGrantCustody,
    _retained: R,
    published: Option<carrick_el1_abi::CowGrant>,
}
impl<R> core::fmt::Debug for NativePhysicalGrants<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NativePhysicalGrants")
            .field("owner", &self.owner)
            .field("grants", &self.grants.len())
            .finish()
    }
}
impl<R: Send + 'static> NativePhysicalGrants<R> {
    pub const REFILL_GRANTS: usize = 2;
    pub fn new(owner: GuestFrameOwner) -> Self {
        Self {
            owner,
            grants: Default::default(),
            replies: Default::default(),
            failed: false,
        }
    }
    pub fn owner(&self) -> GuestFrameOwner {
        self.owner
    }
    pub fn failed(&self) -> bool {
        self.failed
    }
    /// Bound outstanding journals, not historical heap addresses. The service
    /// ticket authenticates each request; completed lanes leave no tombstone.
    pub fn backing_reply_available(
        &self,
        slot: &carrick_el1_abi::PortalGrantSlot,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> bool {
        !self.failed
            && window.operation.mm.raw() == self.owner.native_mm.raw().get()
            && window.operation.incarnation == self.owner.root_generation.raw()
            && self.replies.len() < carrick_el1_abi::FRAME_GRANT_RESIDENCY_SLOTS
            && !self.replies.contains_key(&Self::reply_key(slot))
    }
    fn reply_key(slot: &carrick_el1_abi::PortalGrantSlot) -> usize {
        core::ptr::from_ref(slot).addr()
    }
    /// Retain a one-page publication of already-owned fork backing. The
    /// caller borrows `selected` from the exact MM's live physical retention;
    /// that retention outlives this reply through the existing MM retirement.
    /// No allocation, inventory change or writable permission is introduced.
    pub fn stage_prepared_reply(
        &mut self,
        slot: &carrick_el1_abi::PortalGrantSlot,
        window: carrick_el1_abi::PortalGrantWindow,
        root: carrick_guest_arch::RootGpa,
        selected: carrick_el1_abi::PortalForkCustody,
        rollback: Arc<PhysicalGrantRollback>,
    ) -> Result<carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn, TrapError> {
        use carrick_mmu_core::aarch64::descriptor_txn::{
            DescriptorOp, DescriptorTxn, DescriptorTxnId, PageSpan, TableGrants,
        };
        let carrick_el1_abi::PortalForkCustody::Frame {
            va,
            ipa,
            len,
            shared: false,
        } = selected
        else {
            return Err(Self::reply_failure());
        };
        let offset = window
            .fault_page
            .checked_sub(va)
            .filter(|offset| offset.checked_add(4096).is_some_and(|end| end <= len));
        let output = offset.and_then(|offset| ipa.checked_add(offset));
        if !window.valid()
            || self.failed
            || window.operation.mm.raw() != self.owner.native_mm.raw().get()
            || window.operation.incarnation != self.owner.root_generation.raw()
            || self.replies.contains_key(&Self::reply_key(slot))
            || window.range.start() != window.fault_page
            || window.range.len() != 4096
            || output.is_none_or(|output| !output.is_multiple_of(4096))
        {
            return Err(Self::reply_failure());
        }
        // Unlike fresh backing this uses no residency slot. Its journal is
        // bounded by live request-owned reply allocations, one per retained
        // native service, rather than by the fresh-grant residency capacity.
        let txn = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: NonZeroU64::new(self.owner.native_mm.raw().get())
                    .ok_or_else(Self::reply_failure)?,
                generation: window.operation.sequence,
            },
            root: carrick_mmu_core::aarch64::SubstrateGpa(root.address().raw()),
            op: DescriptorOp::Publish {
                span: PageSpan::new(window.fault_page, 4096),
                expected_ipa: carrick_mmu_core::aarch64::SubstrateGpa(
                    output.ok_or_else(Self::reply_failure)?,
                ),
                access: if window
                    .protection
                    .permits(carrick_core_abi::ReservationProtection::READ)
                    || window
                        .protection
                        .permits(carrick_core_abi::ReservationProtection::WRITE)
                {
                    carrick_mmu_core::aarch64::LeafAccess::Read
                } else {
                    carrick_mmu_core::aarch64::LeafAccess::Execute
                },
            },
            tables: TableGrants::NONE,
        };
        self.replies.insert(
            Self::reply_key(slot),
            PrivateSupplyTransaction {
                txn,
                window,
                physical: None,
                settlement: None,
                offered: false,
                release: None,
                rollback,
            },
        );
        Ok(txn)
    }
    /// Couple the exact transaction, inventory undo and allocation BEFORE
    /// submit makes it consumable. No wider reservation authority is created.
    pub fn stage_backing_reply(
        &mut self,
        slot: &carrick_el1_abi::PortalGrantSlot,
        window: carrick_el1_abi::PortalGrantWindow,
        txn: carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
        unpublished: UnpublishedPhysicalGrant<R>,
        release_unused: impl FnOnce(&R) -> Result<PhysicalGrantRelease, TrapError>,
    ) -> Result<(), TrapError>
    where
        R: Send + 'static,
    {
        use carrick_mmu_core::aarch64::descriptor_txn::{AliasAccess, DescriptorOp};
        let staged = &unpublished.staged;
        let valid = window.valid()
            && self.backing_reply_available(slot, window)
            && !self.replies.values().any(|prior| prior.txn.id == txn.id)
            && staged.owner == self.owner
            && staged.frames.len() == 1
            && staged.grants.len() == 1
            && staged.length.raw() <= carrick_el1_abi::EL1_FRAME_GRANT_TARGET_SIZE
            && txn.id.mm_key.get() == self.owner.native_mm.raw().get()
            && txn.id.generation == window.operation.sequence
            && match txn.op {
                DescriptorOp::Prepare {
                    publication,
                    resident,
                    backing,
                } => {
                    backing == staged.frames[0].1
                        && publication.ipa == staged.frames[0].0.raw()
                        && publication.va == window.range.start()
                        && publication.len > 0
                        && publication.len <= window.range.len()
                        && publication.len <= staged.length.raw()
                        && publication.writable == staged.permissions.write
                        && publication.executable == staged.permissions.exec
                        && resident.va == window.fault_page
                        && resident.len == 4096
                }
                DescriptorOp::MapAlias {
                    access,
                    span,
                    target_ipa,
                    backing,
                } => {
                    let offset = window.fault_page.checked_sub(window.range.start());
                    backing == staged.frames[0].1
                        && span.va == window.fault_page
                        && span.len == 4096
                        && offset.is_some_and(|off| {
                            off.checked_add(4096).is_some_and(|end| {
                                end <= window.range.len() && end <= staged.length.raw()
                            }) && target_ipa.raw() == staged.frames[0].0.raw().wrapping_add(off)
                        })
                        && access
                            == AliasAccess::User {
                                writable: staged.permissions.write,
                                executable: staged.permissions.exec,
                            }
                }
                _ => false,
            }
            && !self.grants.contains_key(&staged.frames[0].0.raw());
        if !valid {
            unpublished.abort_with_release(release_unused)?;
            return Err(TrapError::Hypervisor(
                "native backing transaction admission mismatch".into(),
            ));
        }
        let rollback = Arc::clone(&unpublished.staged.rollback);
        let (custody, retained) = unpublished.handoff()?;
        self.replies.insert(
            Self::reply_key(slot),
            PrivateSupplyTransaction {
                txn,
                window,
                physical: Some(NativeGrant {
                    custody,
                    _retained: retained,
                    published: None,
                }),
                settlement: None,
                offered: false,
                release: None,
                rollback,
            },
        );
        Ok(())
    }
    /// Publish only while the exact service ticket reserves delivery against
    /// cancellation. This bounded transfer cannot release or roll back bytes.
    pub fn offer_backing_reply(
        &mut self,
        slot: &carrick_el1_abi::PortalGrantSlot,
        txn: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    ) -> bool {
        if self.failed {
            return false;
        }
        let Some(pending) = self.replies.get_mut(&Self::reply_key(slot)) else {
            return false;
        };
        if pending.txn != *txn || pending.offered {
            return false;
        }
        pending.offered = slot.submit(pending.window, txn);
        pending.offered
    }
    pub fn pending_backing_reply(
        &self,
        slot: &carrick_el1_abi::PortalGrantSlot,
        generation: NonZeroU64,
    ) -> Option<carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn> {
        let pending = self.replies.get(&Self::reply_key(slot))?;
        (pending.txn.id.generation == generation).then_some(pending.txn)
    }
    /// Settle physical custody, retaining the exact receipt through table
    /// settlement and ACK. The adapter reports exact terminal release or
    /// transfers the unused allocation to issuing-MM retirement custody.
    /// Only unknown inventory undo and indeterminate release are fatal.
    /// A successful ring receipt already includes completed invalidation.
    pub fn settle_backing_reply(
        &mut self,
        slot: &carrick_el1_abi::PortalGrantSlot,
        txn: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
        release: impl FnOnce(&R) -> Result<PhysicalGrantRelease, TrapError>,
    ) -> Result<BackingReplySettlement, TrapError> {
        use carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome;
        let result = (|| {
            if self.failed {
                return Err(Self::reply_failure());
            }
            let pending = self
                .replies
                .get_mut(&Self::reply_key(slot))
                .ok_or_else(Self::reply_failure)?;
            if pending.txn != *txn {
                return Err(Self::reply_failure());
            }
            if let Some(settled) = pending.settlement {
                return Ok(settled);
            }
            let outcome = if !pending.offered {
                BackingReplySettlement::Withdrawn
            } else if let Some(receipt) = slot.inspect_receipt(pending.window, txn) {
                if receipt.id != txn.id || receipt.digest != txn.digest() {
                    return Err(Self::reply_failure());
                }
                match receipt.outcome {
                    DescriptorOutcome::Applied(_) => {
                        txn.verify_receipt(&receipt)
                            .map_err(|_| Self::reply_failure())?;
                    }
                    DescriptorOutcome::Refused(_) | DescriptorOutcome::RolledBack(_) => {}
                    DescriptorOutcome::Indeterminate(_) => return Err(Self::reply_failure()),
                }
                BackingReplySettlement::Receipt(receipt)
            } else if slot.withdraw(pending.window, txn) {
                BackingReplySettlement::Withdrawn
            } else {
                return Err(Self::reply_failure());
            };
            if !matches!(outcome, BackingReplySettlement::Receipt(receipt)
                if matches!(receipt.outcome, DescriptorOutcome::Applied(_)))
                && let Some(physical) = pending.physical.as_mut()
            {
                physical
                    .custody
                    .receipt
                    .rollback()
                    .map_err(|_| Self::reply_failure())?;
                pending.release = Some(release(&physical._retained)?);
            }
            pending.settlement = Some(outcome);
            Ok(outcome)
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    /// Called only after the table owner has settled the SAME outcome. Remove
    /// the completed journal so distinct reply allocations cannot exhaust it.
    /// No current-leaf query can overturn an earlier authenticated apply.
    pub fn acknowledge_backing_reply(
        &mut self,
        slot: &carrick_el1_abi::PortalGrantSlot,
        txn: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    ) -> Result<(), TrapError> {
        let result = (|| {
            if self.failed {
                return Err(Self::reply_failure());
            }
            let pending = self
                .replies
                .get_mut(&Self::reply_key(slot))
                .ok_or_else(Self::reply_failure)?;
            if pending.txn != *txn {
                return Err(Self::reply_failure());
            }
            let outcome = pending.settlement.ok_or_else(Self::reply_failure)?;
            if let BackingReplySettlement::Receipt(receipt) = outcome
                && slot.take_receipt(pending.window, txn) != Some(receipt)
            {
                return Err(Self::reply_failure());
            }
            let Some(physical) = pending.physical.take() else {
                // Existing fork custody remains with the MM on apply,
                // cancellation and refusal; there are no new bytes to undo.
                self.replies.remove(&Self::reply_key(slot));
                return Ok(());
            };
            if matches!(outcome, BackingReplySettlement::Receipt(receipt)
                if matches!(receipt.outcome, carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome::Applied(_)))
            {
                self.grants
                    .insert(physical.custody.frames[0].0.raw(), physical);
            } else if pending.release == Some(PhysicalGrantRelease::RetainUntilMmRetirement) {
                pending.rollback.retain_until_mm_retirement(physical);
            }
            // Refused bytes are released or transferred to issuing-MM custody
            // only after table settlement. Offered/unknown never drops.
            self.replies.remove(&Self::reply_key(slot));
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    pub fn fail_backing_reply(&mut self) {
        self.failed = true;
    }

    /// Consume this retired MM's grant table and hand every retained backing
    /// owner `R` (applied grants and any unsettled replies) to `release`.
    /// Carriers whose backing owners retire through a stage-2 borrow rather
    /// than a `Drop` impl drain them here during MM retirement or teardown.
    pub fn release_backings(self, mut release: impl FnMut(R)) {
        for grant in self.grants.into_values() {
            release(grant._retained);
        }
        for mut reply in self.replies.into_values() {
            if let Some(grant) = reply.physical.take() {
                release(grant._retained);
            }
        }
    }
    fn reply_failure() -> TrapError {
        TrapError::Hypervisor("native backing transaction settlement indeterminate".into())
    }
    /// How many guest COW grants to refill for `mm_raw` given `split_tables`
    /// needed for the faulting write (`0` when a suitable grant is already
    /// ready in `pool`, `REFILL_GRANTS` for a 4 KiB page write, `1` for a
    /// block-split write).
    pub fn cow_refill_count(
        pool: &carrick_el1_abi::CowGrantPool,
        mm_raw: u64,
        split_tables: usize,
    ) -> usize {
        if pool.ready(mm_raw).any(|grant| grant.serves(split_tables)) {
            0
        } else if split_tables == 0 {
            Self::REFILL_GRANTS
        } else {
            1
        }
    }
    /// Retain the inventory receipt and backing before publishing READY. The
    /// exclusion keeps the ring from observing a partly admitted batch.
    /// `tables` are the split tables the fork owner reserved for this grant
    /// (#2276), or none; only a block repoint claims a grant that has them.
    /// `_admission` is row 7's carrier-wide permission: a `HostOnly`
    /// carrier can never mint one, so it never issues a guest grant.
    pub fn publish_cow(
        &mut self,
        unpublished: UnpublishedPhysicalGrant<R>,
        pool: &carrick_el1_abi::CowGrantPool,
        admission: carrick_el1_abi::CowSupplyAdmission,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
        tables: carrick_el1_abi::CowSplitTables,
    ) -> Result<(), TrapError>
    where
        R: Send + 'static,
    {
        self.publish_cow_with_release(unpublished, pool, admission, excluded, tables, |_| {
            Ok(PhysicalGrantRelease::Released)
        })
    }
    /// [`Self::publish_cow`] for carriers whose backing owner `R` releases its
    /// stage-2 window linearly through `release_unused` rather than on `Drop`:
    /// any refusal before handoff aborts inventory AND calls `release_unused`.
    pub fn publish_cow_with_release(
        &mut self,
        unpublished: UnpublishedPhysicalGrant<R>,
        pool: &carrick_el1_abi::CowGrantPool,
        _admission: carrick_el1_abi::CowSupplyAdmission,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
        tables: carrick_el1_abi::CowSplitTables,
        release_unused: impl FnOnce(&R) -> Result<PhysicalGrantRelease, TrapError>,
    ) -> Result<(), TrapError>
    where
        R: Send + 'static,
    {
        let fail = || TrapError::Hypervisor("native physical grant admission mismatch".into());
        let staged = &unpublished.staged;
        if self.failed
            || excluded.key() != self.owner.native_mm.raw().get()
            || staged.owner != self.owner
            || staged.grants.len() != 1
            || staged.length.raw() != carrick_el1_abi::COW_GRANT_SIZE
            || staged.permissions != COW_GRANT_PERMISSIONS
            || pool
                .ready(excluded.key())
                .filter(|ready| ready.tables.is_empty() == tables.is_empty())
                .count()
                >= Self::REFILL_GRANTS
        {
            unpublished.abort_with_release(release_unused)?;
            return Err(fail());
        }
        let grant = staged.grants[0];
        if self.grants.contains_key(&grant.gpa.raw()) {
            unpublished.abort_with_release(release_unused)?;
            return Err(fail());
        }
        let (custody, retained) = unpublished.handoff()?;
        let entry = self.grants.entry(grant.gpa.raw()).or_insert(NativeGrant {
            custody,
            _retained: retained,
            published: None,
        });
        let published = pool
            .publish_with_tables(excluded.key(), grant.gpa.raw(), grant.identity, tables)
            .ok_or_else(fail)?;
        entry.published = Some(published);
        Ok(())
    }
    /// Settle exact USED receipts while the MM editor is excluded.
    ///
    /// USED authenticates a completed ring-owned publication, not the current
    /// descriptor: a later MAP_FIXED or unmap may already have replaced it.
    /// This owner authenticates retained physical custody and completes the
    /// pool record exactly once; no backend descriptor verdict is accepted.
    /// Returns the settled completions: the fork owner settles the split
    /// tables of any that carried them.
    pub fn settle(
        &mut self,
        pool: &carrick_el1_abi::CowGrantPool,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<Vec<carrick_el1_abi::CowGrantCompletion>, TrapError> {
        let fail = || TrapError::Hypervisor("native USED physical receipt mismatch".into());
        if self.failed
            || excluded.key() != self.owner.native_mm.raw().get()
            || pool.claimed_by(excluded)
        {
            return Err(fail());
        }
        let mut settled = Vec::new();
        for completion in pool.completions(excluded) {
            if !completion.is_well_formed() {
                return Err(fail());
            }
            let grant = completion.grant;
            let entry = self.grants.get_mut(&grant.physical_ipa).ok_or_else(fail)?;
            let identity = grant.backing;
            if entry.published != Some(grant)
                || !entry.custody.authority.mapping_is_live_exact_generation(
                    crate::MappingId::from_kernel_allocation(identity.mapping_id),
                    crate::FrameId::from_kernel_allocation(identity.frame_id),
                    MappingGeneration::from_backend_counter(identity.owner_generation),
                    carrick_guest_mem::Gpa::new(grant.physical_ipa),
                    entry.custody.length,
                )
                || !pool.finish(excluded, &grant)
            {
                return Err(fail());
            }
            entry.published = None;
            settled.push(completion);
        }
        Ok(settled)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod prepared_reply_tests {
    use super::*;
    use carrick_el1_abi::{PortalForkCustody, PortalGrantSlot, PortalGrantWindow};
    use carrick_guest_arch::{ContextGeneration, MmGeneration, RootGpa};

    fn fixture() -> (
        NativePhysicalGrants<()>,
        PortalGrantWindow,
        PortalForkCustody,
        RootGpa,
    ) {
        let owner = GuestFrameOwner {
            native_mm: MmGeneration::new(NonZeroU64::MIN),
            root_generation: ContextGeneration::new(NonZeroU64::MIN),
        };
        let window =
            PortalGrantWindow::decode([1, 1, 1, 1, 1, 0x5000, 0x6000, 3, 0x5000, 0, 0, 0, 0])
                .unwrap();
        let selected = PortalForkCustody::Frame {
            va: 0x4000,
            ipa: 0xa0000,
            len: 8192,
            shared: false,
        };
        let root = RootGpa::page_aligned(FrameGpa::new(0x10000)).unwrap();
        (NativePhysicalGrants::new(owner), window, selected, root)
    }

    #[test]
    fn prepared_reply_cancellation_and_refusal_never_release_inherited_bytes() {
        use carrick_mmu_core::aarch64::descriptor_txn::{
            DescriptorOp, DescriptorOutcome, DescriptorRefusal,
        };
        for phase in 0..3 {
            let (mut grants, window, selected, root) = fixture();
            let slot = PortalGrantSlot::new();
            let txn = grants
                .stage_prepared_reply(&slot, window, root, selected, Arc::default())
                .unwrap();
            assert!(
                matches!(txn.op, DescriptorOp::Publish { expected_ipa, .. } if expected_ipa.raw() == 0xa1000)
            );
            assert!(grants.grants.is_empty());
            if phase != 0 {
                assert!(grants.offer_backing_reply(&slot, &txn));
            }
            if phase == 2 {
                slot.descriptor().claim_for_mm(1).unwrap().complete(
                    DescriptorOutcome::Refused(DescriptorRefusal::WrongBacking),
                    || {},
                );
            }
            let outcome = grants
                .settle_backing_reply(&slot, &txn, |_| {
                    panic!("inherited bytes cannot be released")
                })
                .unwrap();
            assert!(if phase == 2 {
                matches!(outcome, BackingReplySettlement::Receipt(_))
            } else {
                outcome == BackingReplySettlement::Withdrawn
            });
            grants.acknowledge_backing_reply(&slot, &txn).unwrap();
            assert!(grants.replies.is_empty());
            assert!(grants.grants.is_empty());
            assert!(!grants.failed());
            assert!(
                grants
                    .stage_prepared_reply(&slot, window, root, selected, Arc::default())
                    .is_ok()
            );
        }
    }

    #[test]
    fn prepared_reply_rejects_foreign_mm_shared_or_uncovered_custody() {
        let (mut grants, window, selected, root) = fixture();
        let slot = PortalGrantSlot::new();
        let mut foreign = window;
        foreign.operation.incarnation = NonZeroU64::new(2).unwrap();
        assert!(
            grants
                .stage_prepared_reply(&slot, foreign, root, selected, Arc::default())
                .is_err()
        );
        for selected in [
            PortalForkCustody::Frame {
                va: 0x4000,
                ipa: 0xa0000,
                len: 4096,
                shared: false,
            },
            PortalForkCustody::Frame {
                va: 0x4000,
                ipa: 0xa0000,
                len: 8192,
                shared: true,
            },
        ] {
            assert!(
                grants
                    .stage_prepared_reply(&slot, window, root, selected, Arc::default())
                    .is_err()
            );
        }
        assert!(grants.replies.is_empty());
        assert!(!grants.failed());
    }
}
