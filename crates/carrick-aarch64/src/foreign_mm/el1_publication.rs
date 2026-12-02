//! Exact-target EL1 publication for a guest-owned foreign MM.
//!
//! When guest EL1 owns a target MM's live descriptors, the host may not edit
//! them; a foreign writer (process_vm_writev, ptrace POKE) instead submits an
//! owned descriptor transaction and has EL1 apply it. The target is paused,
//! so none of its own threads can pass EL1 to drain it: the runtime lends the
//! CALLER's vCPU for this mutation scope, and the host-driven drain call runs
//! on it with the target's TTBR0 installed for exactly the call (EL1's COW
//! copy window and ASID maintenance address the live graph that TTBR0 names).
//! EL1 still claims only a published MM (`AddressSpaces::find(mm_key)`), and
//! refuses a transaction whose root is not the drained root; the host
//! authenticates the target's binding against its own `Stage1Authority`
//! before submitting, and settles every receipt against that authority.

use core::marker::PhantomData;

use carrick_hal::TrapError;
use carrick_mmu_core::aarch64::descriptor_txn::{
    DescriptorReceipt, DescriptorTxn, VerifiedDescriptorReceipt,
};

use super::{CarrierForeignMmBinding, CarrierForeignMmSnapshot, ForeignMmBrand};
use crate::descriptor_drain::GuestPublishError;

const TTBR_BADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// Target MM surface required to authenticate and submit exact-target EL1
/// descriptor publication.
pub trait ForeignEl1Target {
    /// The target MM's live stage-1 authority.
    fn page_tables_authority(&self) -> crate::Stage1Authority;

    /// The EL1 region's descriptor-transaction slots for this target MM.
    fn descriptor_txn_slots(&self) -> Option<&'static carrick_el1_abi::DescriptorTxnSlots>;
}

/// A lent caller vCPU bound to one authenticated target MM.
///
/// Constructing or publishing through this type requires the owning carrier's
/// [`ForeignMmBrand::Seal`]:
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{ForeignEl1Publisher, ForeignMmBrand};
/// fn forge<'a, B: ForeignMmBrand>(
///     invalidator: &'a mut dyn carrick_hal::ForeignMmInvalidator,
///     target: &dyn carrick_aarch64::foreign_mm::ForeignEl1Target,
///     mm: carrick_hal::ForeignMmId,
///     binding: carrick_aarch64::foreign_mm::CarrierForeignMmBinding<B>,
/// ) -> Result<ForeignEl1Publisher<'a, B>, carrick_hal::ForeignMmTransportError> {
///     ForeignEl1Publisher::authenticate(invalidator, target, mm, binding)
/// }
/// ```
pub struct ForeignEl1Publisher<'a, B: ForeignMmBrand> {
    caller: &'a mut dyn carrick_guest_mem::CallerEl1Call,
    /// The target ASID generation's admission for the borrowed-TTBR0
    /// windows: it lives until this publisher drops, so the target cannot
    /// finish retiring (or recycle its ASID) while a window may be open.
    admission: Box<dyn carrick_guest_mem::BorrowedTtbr0Admission>,
    tables: crate::Stage1Authority,
    slots: Option<&'static carrick_el1_abi::DescriptorTxnSlots>,
    mm_key: std::num::NonZeroU64,
    root: u64,
    ttbr0: u64,
    _brand: PhantomData<fn() -> B>,
}

impl<'a, B: ForeignMmBrand> ForeignEl1Publisher<'a, B> {
    /// Bind the lent caller vCPU to the exact target before any mutation:
    /// the target is guest-owned, a vCPU with an EL1 slot was lent, and the
    /// requested binding's root is the target authority's own live root.
    pub fn authenticate<T: ForeignEl1Target + ?Sized>(
        _seal: &B::Seal,
        invalidator: &'a mut dyn carrick_hal::ForeignMmInvalidator,
        target: &T,
        mm: carrick_hal::ForeignMmId,
        binding: CarrierForeignMmBinding<B>,
    ) -> Result<Self, carrick_hal::ForeignMmTransportError> {
        use carrick_hal::ForeignMmTransportError as Error;
        let tables = target.page_tables_authority();
        if tables.live_descriptor_owner() != carrick_mmu_core::aarch64::LiveDescriptorOwner::Guest {
            return Err(Error::AuthorityUnavailable);
        }
        let mm_key = std::num::NonZeroU64::new(mm.raw_for_probe()).ok_or(Error::MissingBinding)?;
        let root = binding.stage1_root().raw();
        let live_root = tables
            .with_manager(|manager| manager.base())
            .ok_or(Error::AuthorityUnavailable)?;
        if root & !TTBR_BADDR_MASK != 0 || live_root != root {
            return Err(Error::MissingBinding);
        }
        // Refused (no mutation yet) when the target generation is retiring.
        let admission = invalidator.admit_borrowed_ttbr0(
            carrick_hal::ForeignMmBinding::for_aarch64(binding.asid(), binding.stage1_root()),
        )?;
        let caller = invalidator
            .caller_el1_call()
            .ok_or(Error::AuthorityUnavailable)?;
        if caller.slot().is_none() {
            return Err(Error::AuthorityUnavailable);
        }
        let ttbr0 = root | (u64::from(binding.asid().raw_for_probe()) << 48);
        Ok(Self {
            caller,
            admission,
            tables,
            slots: target.descriptor_txn_slots(),
            mm_key,
            root,
            ttbr0,
            _brand: PhantomData,
        })
    }

    /// Apply one prepared transaction of the bound target through EL1 and
    /// return its verified receipt. A transaction of another MM or root is
    /// refused before submission.
    pub fn publish(
        &mut self,
        _seal: &B::Seal,
        txn: &DescriptorTxn,
    ) -> Result<VerifiedDescriptorReceipt, GuestPublishError> {
        self.publish_inner(txn)
    }

    fn publish_inner(
        &mut self,
        txn: &DescriptorTxn,
    ) -> Result<VerifiedDescriptorReceipt, GuestPublishError> {
        if txn.id.mm_key != self.mm_key || txn.root.raw() != self.root {
            return Err(TrapError::Hypervisor(
                "foreign descriptor transaction names another target".to_owned(),
            )
            .into());
        }
        let slots = self
            .slots
            .ok_or_else(|| TrapError::Hypervisor("foreign descriptor slots absent".to_owned()))?;
        crate::descriptor_drain::apply_guest_descriptor_txns_now(self, slots, &[*txn])?
            .pop()
            .ok_or_else(|| {
                TrapError::Hypervisor("foreign descriptor receipt absent".to_owned()).into()
            })
    }
}

impl<B: ForeignMmBrand> crate::descriptor_drain::GuestDrainVenue for ForeignEl1Publisher<'_, B> {
    fn slot(&self) -> Option<usize> {
        self.caller.slot()
    }

    /// The TTBR0 the drain installs: the authenticated target's, never the
    /// caller vCPU's own.
    fn live_ttbr0(&mut self) -> Result<u64, TrapError> {
        Ok(self.ttbr0)
    }

    fn drain_call(
        &mut self,
        frame: carrick_el1_abi::TrapFrame,
    ) -> Result<carrick_el1_abi::TrapFrame, TrapError> {
        if frame.x[carrick_el1_abi::DESCRIPTOR_DRAIN_MM] != self.mm_key.get()
            || frame.x[carrick_el1_abi::DESCRIPTOR_DRAIN_TTBR0] != self.ttbr0
        {
            return Err(TrapError::Hypervisor(
                "foreign drain frame names another target".to_owned(),
            ));
        }
        let answer = self
            .caller
            .drain_foreign(self.mm_key.get(), self.ttbr0, &mut *self.admission)
            .map_err(|error| TrapError::Hypervisor(format!("foreign EL1 drain: {error}")))?;
        let mut answered = frame;
        answered.x[0] = answer;
        Ok(answered)
    }

    fn settle(
        &mut self,
        txn: &DescriptorTxn,
        receipt: &DescriptorReceipt,
    ) -> Result<VerifiedDescriptorReceipt, GuestPublishError> {
        self.tables
            .settle_guest_descriptor_receipt(txn, receipt)
            .map_err(|error| GuestPublishError::from_settle(error, "settle foreign descriptor"))
    }
}

enum ForeignStage1ServicesInner<'a, B: ForeignMmBrand> {
    Host {
        invalidator: &'a mut dyn carrick_hal::ForeignMmInvalidator,
        binding: carrick_hal::ForeignMmBinding,
        deadline: std::time::Instant,
    },
    Guest(ForeignEl1Publisher<'a, B>),
}

/// Stage-1 services for a foreign sparse publication: host edits flushed by
/// the exact-target invalidator, or EL1 publication through the lent vCPU.
///
/// The inner lane enum is private, and [`Self::for_target`] requires the
/// carrier's [`ForeignMmBrand::Seal`]:
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{
///     CarrierForeignMmSnapshot, ForeignEl1Target, ForeignMmBrand, ForeignStage1Services,
/// };
/// fn forge<'a, B: ForeignMmBrand>(
///     invalidator: &'a mut dyn carrick_hal::ForeignMmInvalidator,
///     target: &dyn ForeignEl1Target,
///     requested: &CarrierForeignMmSnapshot<B>,
///     deadline: std::time::Instant,
/// ) -> Result<ForeignStage1Services<'a, B>, carrick_hal::ForeignMmTransportError> {
///     ForeignStage1Services::for_target(invalidator, target, requested, deadline)
/// }
/// ```
///
/// No variant constructor is publicly reachable:
///
/// ```compile_fail,E0599
/// use carrick_aarch64::foreign_mm::{ForeignEl1Publisher, ForeignMmBrand, ForeignStage1Services};
/// fn forge<'a, B: ForeignMmBrand>(p: ForeignEl1Publisher<'a, B>) -> ForeignStage1Services<'a, B> {
///     ForeignStage1Services::Guest(p)
/// }
/// ```
pub struct ForeignStage1Services<'a, B: ForeignMmBrand>(ForeignStage1ServicesInner<'a, B>);

impl<'a, B: ForeignMmBrand> ForeignStage1Services<'a, B> {
    /// Select the target's lane; a guest-owned target without a lent vCPU
    /// (or with a binding that is not its own) refuses before any mutation.
    pub fn for_target<T: ForeignEl1Target + ?Sized>(
        seal: &B::Seal,
        invalidator: &'a mut dyn carrick_hal::ForeignMmInvalidator,
        target: &T,
        requested: &CarrierForeignMmSnapshot<B>,
        deadline: std::time::Instant,
    ) -> Result<Self, carrick_hal::ForeignMmTransportError> {
        if target.page_tables_authority().live_descriptor_owner()
            == carrick_mmu_core::aarch64::LiveDescriptorOwner::Guest
        {
            return ForeignEl1Publisher::authenticate(
                seal,
                invalidator,
                target,
                carrick_hal::ForeignMmSnapshot::mm(requested),
                requested.binding_coords(),
            )
            .map(ForeignStage1ServicesInner::Guest)
            .map(Self);
        }
        Ok(Self(ForeignStage1ServicesInner::Host {
            invalidator,
            binding: carrick_hal::ForeignMmSnapshot::binding(requested),
            deadline,
        }))
    }
}

impl<B: ForeignMmBrand> crate::vmm::Stage1Services for ForeignStage1Services<'_, B> {
    fn flush(&mut self) -> Result<(), TrapError> {
        match &mut self.0 {
            ForeignStage1ServicesInner::Host {
                invalidator,
                binding,
                deadline,
            } => invalidator
                .invalidate_exact_asid(*binding, *deadline)
                .map_err(|error| TrapError::Hypervisor(format!("foreign sparse TLBI: {error:?}"))),
            ForeignStage1ServicesInner::Guest(_) => Err(TrapError::Hypervisor(
                "guest-owned foreign publication has no host flush".to_owned(),
            )),
        }
    }

    fn guest_publication_available(&self) -> bool {
        matches!(self.0, ForeignStage1ServicesInner::Guest(_))
    }

    fn publish(
        &mut self,
        txn: &DescriptorTxn,
    ) -> Result<VerifiedDescriptorReceipt, GuestPublishError> {
        match &mut self.0 {
            ForeignStage1ServicesInner::Guest(publisher) => publisher.publish_inner(txn),
            ForeignStage1ServicesInner::Host { .. } => Err(TrapError::Hypervisor(
                "host-owned foreign MM has no guest publication".to_owned(),
            )
            .into()),
        }
    }
}
