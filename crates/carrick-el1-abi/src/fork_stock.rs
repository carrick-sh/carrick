//! Stopped-CPU physical table loans and root exit for owner-selected native fork.
//! The caller retains the supervisor stack record across the physical crossing.
//!
//! On x86, this crossing is driven by synchronous port I/O over [`FORK_STOCK_PORT`]
//! and [`carrick_core_abi::NATIVE_ROOT_EXIT_PORT`]. On AArch64, it is driven by `HVC #6` using
//! [`GRANT_OP_FORK_STOCK`] and [`GRANT_OP_ROOT_EXIT`].
//!
//! The record wire layouts and alignment are ISA-neutral and 100% byte-identical
//! across platforms.

use crate::{
    EntryTaskKey, ExecutionBinding, PortalForkRequest, PortalForkTableArena, PortalOperation,
    ReservationGeneration, ReservationMm,
};
use carrick_guest_arch::{AddressContext, Asid, KernelVa, RootGpa};
use core::num::NonZeroU64;

#[allow(unused_imports)]
pub use crate::{
    GRANT_OP_CHILD_RETIRE, GRANT_OP_EXEC_ADOPT, GRANT_OP_EXEC_CANCEL, GRANT_OP_EXEC_SETTLE,
    GRANT_OP_FORK_STOCK, GRANT_OP_ROOT_EXIT,
};

/// x86 synchronous I/O port for physical fork stock loans and settlements.
pub const FORK_STOCK_PORT: u16 = 0xd2;
/// x86 synchronous I/O port for native peer readiness notification.
pub const NATIVE_PEER_READY_PORT: u16 = 0xd4;
/// x86 synchronous I/O port for [`NativeChildRetire`], the twin of AArch64
/// `HVC #6` with [`GRANT_OP_CHILD_RETIRE`].
pub const NATIVE_CHILD_RETIRE_PORT: u16 = 0xd6;
/// x86 synchronous I/O port for a native exec's consuming crossings, the
/// twin of AArch64 `HVC #6` with [`GRANT_OP_EXEC_ADOPT`],
/// [`GRANT_OP_EXEC_CANCEL`] and [`GRANT_OP_EXEC_SETTLE`]: RDI names the
/// operation and RAX the operation's record on the stopped CPU's
/// supervisor stack ([`NativeExecAdoption`], [`NativeExecCancellation`] or
/// [`NativeExecSettlement`]).
pub const NATIVE_EXEC_PORT: u16 = 0xda;
/// x86 synchronous I/O port a CPU rings after its in-ring retired-space
/// drain retired at least one closed space's entry: the last guest step a
/// retired fork child's quarantined tables wait for (the carrier reclaims a
/// child only once no slot runs it and its entry is unpublished). It
/// carries no record. The carrier drains the fork quarantine (outside any MM
/// on the maintenance root, else excluding the stopped execution's MM) and
/// probes its parked execs, so every waiter on the stock's release hears the
/// return (#3030).
pub const NATIVE_SPACE_RETIRED_PORT: u16 = 0xdb;

/// What an exec's adoption does with the predecessor MM its caller owns
/// (#3799). The ring's vfork loan table decides it, once, under the graph
/// lock; the carrier's fork stock applies it and never derives it from its
/// own loan records, which trail the table's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecPredecessorCustody {
    /// No vfork borrower holds the predecessor: the commit replaces it and
    /// its settlement releases it.
    Replace,
    /// A vfork borrower may still run on the predecessor: the commit leaves
    /// it live and serviceable. Its last holder retires it through the
    /// ordinary child retirement.
    Retain,
}

impl ExecPredecessorCustody {
    const REPLACE: u64 = 0;
    const RETAIN: u64 = 1;

    const fn raw(self) -> u64 {
        match self {
            Self::Replace => Self::REPLACE,
            Self::Retain => Self::RETAIN,
        }
    }

    const fn from_raw(raw: u64) -> Option<Self> {
        match raw {
            Self::REPLACE => Some(Self::Replace),
            Self::RETAIN => Some(Self::Retain),
            _ => None,
        }
    }
}

/// One synchronous, consuming native-exec adoption request. The carrier
/// authenticates the manifest against the retained service identity and the
/// stopped execution before changing physical ownership. A receipt is only
/// selection; neither word is authority on its own. Word 4 carries the
/// ring's [`ExecPredecessorCustody`] decision; an unknown value is no
/// request.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct NativeExecAdoption {
    words: [u64; 8],
}

/// Host-owned reply authority for one already-validated adoption record.
///
/// The stopped CPU retains the underlying record for the whole synchronous
/// crossing. Claiming it once makes the final accepted/refused publication
/// infallible: no post-cutover code needs to re-parse guest-owned words.
pub struct NativeExecAdoptionRequest<'a> {
    record: &'a mut NativeExecAdoption,
    receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    manifest: KernelVa,
    predecessor: ExecPredecessorCustody,
}

impl NativeExecAdoptionRequest<'_> {
    pub fn receipt(&self) -> carrick_core_abi::service::ExecAdoptionReceipt {
        self.receipt
    }

    /// The ring's decision for the caller's predecessor MM.
    pub fn predecessor(&self) -> ExecPredecessorCustody {
        self.predecessor
    }

    pub fn manifest(&self) -> KernelVa {
        self.manifest
    }

    pub fn accept(self) {
        self.record.words[3] = NativeExecAdoption::ACCEPTED;
    }

    pub fn refuse(self) {
        self.record.words[3] = NativeExecAdoption::REFUSED;
    }
}

impl NativeExecAdoption {
    const MAGIC: u64 = 0x4352_4558_4144_4f50;
    const PENDING: u64 = 0;
    const ACCEPTED: u64 = 1;
    const REFUSED: u64 = 2;
    const CONSUMED: u64 = 3;

    pub fn new(
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
        manifest: KernelVa,
        predecessor: ExecPredecessorCustody,
    ) -> Option<Self> {
        (manifest.raw() != 0
            && manifest.raw().is_multiple_of(core::mem::align_of::<
                carrick_core_abi::service::ExecSuccessorManifest,
            >() as u64))
        .then_some(Self {
            words: [
                Self::MAGIC,
                receipt.raw().get(),
                manifest.raw(),
                Self::PENDING,
                predecessor.raw(),
                0,
                0,
                0,
            ],
        })
    }

    pub fn request(&self) -> Option<(carrick_core_abi::service::ExecAdoptionReceipt, KernelVa)> {
        if self.words[0] != Self::MAGIC || self.words[3] != Self::PENDING {
            return None;
        }
        ExecPredecessorCustody::from_raw(self.words[4])?;
        let receipt = carrick_core_abi::service::ExecAdoptionReceipt::checked(NonZeroU64::new(
            self.words[1],
        )?)?;
        Some((receipt, KernelVa::new(self.words[2])))
    }

    pub fn claim(&mut self) -> Option<NativeExecAdoptionRequest<'_>> {
        let (receipt, manifest) = self.request()?;
        let predecessor = ExecPredecessorCustody::from_raw(self.words[4])?;
        Some(NativeExecAdoptionRequest {
            record: self,
            receipt,
            manifest,
            predecessor,
        })
    }

    pub fn take(
        &mut self,
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
        manifest: KernelVa,
    ) -> Option<Result<(), ()>> {
        if self.words[0] != Self::MAGIC
            || self.words[1] != receipt.raw().get()
            || self.words[2] != manifest.raw()
        {
            return None;
        }
        let result = match self.words[3] {
            Self::ACCEPTED => Ok(()),
            Self::REFUSED => Err(()),
            _ => return None,
        };
        self.words[3] = Self::CONSUMED;
        Some(result)
    }
}

/// One synchronous, consuming cancellation of a prepared native exec. The
/// carrier authenticates the receipt against the stopped predecessor MM; a
/// stale or repeated receipt refuses.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct NativeExecCancellation {
    words: [u64; 8],
}

impl NativeExecCancellation {
    const MAGIC: u64 = 0x4352_4558_4341_4e43;
    const PENDING: u64 = 0;
    const ACCEPTED: u64 = 1;
    const REFUSED: u64 = 2;
    const CONSUMED: u64 = 3;

    pub fn new(receipt: carrick_core_abi::service::ExecAdoptionReceipt) -> Self {
        Self {
            words: [
                Self::MAGIC,
                receipt.raw().get(),
                Self::PENDING,
                0,
                0,
                0,
                0,
                0,
            ],
        }
    }

    pub fn request(&self) -> Option<carrick_core_abi::service::ExecAdoptionReceipt> {
        if self.words[0] != Self::MAGIC || self.words[2] != Self::PENDING {
            return None;
        }
        carrick_core_abi::service::ExecAdoptionReceipt::checked(NonZeroU64::new(self.words[1])?)
    }

    pub fn accept(&mut self) -> bool {
        self.reply(Self::ACCEPTED)
    }

    pub fn refuse(&mut self) -> bool {
        self.reply(Self::REFUSED)
    }

    fn reply(&mut self, status: u64) -> bool {
        if self.request().is_none() {
            return false;
        }
        self.words[2] = status;
        true
    }

    pub fn take(
        &mut self,
        receipt: carrick_core_abi::service::ExecAdoptionReceipt,
    ) -> Option<Result<(), ()>> {
        if self.words[0] != Self::MAGIC || self.words[1] != receipt.raw().get() {
            return None;
        }
        let result = match self.words[2] {
            Self::ACCEPTED => Ok(()),
            Self::REFUSED => Err(()),
            _ => return None,
        };
        self.words[2] = Self::CONSUMED;
        Some(result)
    }
}

/// What the ring's exec commit completed, carried to the carrier's
/// settlement: word 4 of [`NativeExecSettlement`] on x86, X4 of
/// [`GRANT_OP_EXEC_SETTLE`] on AArch64. The ring sets each bit from the
/// store it completed, after the commit returns and before the settlement
/// crossing; the carrier's exec owner discharges the adoption's owed signal
/// reset only on [`Self::COMPLETE`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExecCommitEffects(u64);

impl ExecCommitEffects {
    /// Caught dispositions reset to `SIG_DFL` (ignored ones kept).
    pub const SIGNALS_RESET: Self = Self(1 << 0);
    /// Pending signal deliveries of the old image dropped.
    pub const DELIVERIES_CLEARED: Self = Self(1 << 1);
    /// The alternate signal stack disabled.
    pub const ALTSTACK_DISABLED: Self = Self(1 << 2);
    /// The robust list and `clear_child_tid` cleared.
    pub const ROBUST_CLEARED: Self = Self(1 << 3);
    /// The caller promoted to the thread-group leader's identity.
    pub const LEADER_PROMOTED: Self = Self(1 << 4);
    /// Every exec obligation.
    pub const COMPLETE: Self = Self(0x1f);
    /// Not an obligation: the caller was the last holder of the predecessor
    /// MM its adoption retained for vfork borrowers (#3799), and its commit
    /// closed and retired that space as an owned one. The carrier's
    /// settlement returns the retained predecessor's fork stock. Decided by
    /// the ring's loan table; a settlement of any other commit that carries
    /// it is refused.
    pub const PREDECESSOR_RETIRED: Self = Self(1 << 5);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn is_complete(self) -> bool {
        self.contains(Self::COMPLETE)
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    /// The word a settlement carried; `None` for a bit no obligation names.
    pub const fn from_bits(bits: u64) -> Option<Self> {
        if bits & !(Self::COMPLETE.0 | Self::PREDECESSOR_RETIRED.0) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }
}

/// One synchronous settlement of an adopted exec's predecessor (the x86
/// transport of [`GRANT_OP_EXEC_SETTLE`]; AArch64 passes the same two MMs
/// and the commit effects in registers). The ring sends it once its slot
/// has switched to the successor, with the [`ExecCommitEffects`] its
/// commit completed in word 4; the carrier then releases the predecessor's
/// stock and physical custody, or defers that release to its next
/// quarantine drain.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct NativeExecSettlement {
    words: [u64; 8],
}

impl NativeExecSettlement {
    const MAGIC: u64 = 0x4352_4558_5345_544c;
    const PENDING: u64 = 0;
    const ACCEPTED: u64 = 1;
    const REFUSED: u64 = 2;
    const CONSUMED: u64 = 3;

    pub fn new(
        predecessor: ReservationMm,
        successor: ReservationMm,
        effects: ExecCommitEffects,
    ) -> Self {
        Self {
            words: [
                Self::MAGIC,
                predecessor.raw(),
                successor.raw(),
                Self::PENDING,
                effects.bits(),
                0,
                0,
                0,
            ],
        }
    }

    /// Carrier: the unanswered request's predecessor and successor MMs and
    /// the ring's commit effects.
    pub fn request(&self) -> Option<(ReservationMm, ReservationMm, ExecCommitEffects)> {
        if self.words[0] != Self::MAGIC || self.words[3] != Self::PENDING {
            return None;
        }
        Some((
            ReservationMm::new(self.words[1])?,
            ReservationMm::new(self.words[2])?,
            ExecCommitEffects::from_bits(self.words[4])?,
        ))
    }

    fn reply(&mut self, status: u64) -> bool {
        if self.request().is_none() {
            return false;
        }
        self.words[3] = status;
        true
    }

    pub fn accept(&mut self) -> bool {
        self.reply(Self::ACCEPTED)
    }

    pub fn refuse(&mut self) -> bool {
        self.reply(Self::REFUSED)
    }

    /// Ring: consume the carrier's answer to exactly this request.
    pub fn take(
        &mut self,
        predecessor: ReservationMm,
        successor: ReservationMm,
    ) -> Option<Result<(), ()>> {
        if self.words[0] != Self::MAGIC
            || self.words[1] != predecessor.raw()
            || self.words[2] != successor.raw()
        {
            return None;
        }
        let result = match self.words[3] {
            Self::ACCEPTED => Ok(()),
            Self::REFUSED => Err(()),
            _ => return None,
        };
        self.words[3] = Self::CONSUMED;
        Some(result)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForkStockKind {
    Loan,
    Reserve,
    Commit,
    Abort,
    Descriptor,
}

impl ForkStockKind {
    pub const fn word(self) -> u64 {
        match self {
            Self::Loan => 0x4352_464b_4c4f_414e,
            Self::Reserve => 0x4352_464b_5253_5256,
            Self::Commit => 0x4352_464b_434f_4d4d,
            Self::Abort => 0x4352_464b_4142_4f52,
            Self::Descriptor => 0x4352_464b_4453_4352,
        }
    }

    pub fn decode(word: u64) -> Option<Self> {
        [
            Self::Loan,
            Self::Reserve,
            Self::Commit,
            Self::Abort,
            Self::Descriptor,
        ]
        .into_iter()
        .find(|kind| kind.word() == word)
    }
}

/// Exact native backing-descriptor completion. The reply slot stays owned by
/// the guest until this synchronous crossing lets the carrier consume its
/// receipt or withdraw an unclaimed submission. No descriptor enum is read
/// from guest bytes.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct NativeDescriptorSettlement {
    words: [u64; 8],
}

impl NativeDescriptorSettlement {
    /// Inert caller-owned storage, not a published descriptor request.
    pub const EMPTY: Self = Self { words: [0; 8] };

    const PENDING: u64 = 0;
    const ACCEPTED: u64 = 1;
    const REFUSED: u64 = 2;
    const CONSUMED: u64 = 3;

    /// Fill the retained crossing record without an aligned aggregate return.
    pub fn initialize(
        &mut self,
        owner: crate::El1MmHandle,
        generation: NonZeroU64,
        reply: KernelVa,
    ) -> Option<()> {
        if reply.raw() == 0
            || !reply
                .raw()
                .is_multiple_of(core::mem::align_of::<crate::PortalGrantSlot>() as u64)
        {
            return None;
        }
        self.words = [
            ForkStockKind::Descriptor.word(),
            owner.carrier().get(),
            owner.mm().raw(),
            owner.incarnation().get(),
            generation.get(),
            reply.raw(),
            Self::PENDING,
            0,
        ];
        Some(())
    }

    pub fn request(&self) -> Option<(crate::El1MmHandle, NonZeroU64, KernelVa)> {
        if ForkStockKind::decode(self.words[0]) != Some(ForkStockKind::Descriptor)
            || self.words[6] != Self::PENDING
        {
            return None;
        }
        let carrier = NonZeroU64::new(self.words[1])?;
        let mm = ReservationMm::new(self.words[2])?;
        let incarnation = NonZeroU64::new(self.words[3])?;
        let generation = NonZeroU64::new(self.words[4])?;
        // SAFETY: this wire record grants no authority; the carrier verifies
        // the exact live child owner, stopped execution and root.
        let owner = unsafe { crate::El1MmHandle::from_admitted_owner(carrier, mm, incarnation) };
        Some((owner, generation, KernelVa::new(self.words[5])))
    }

    pub fn accept(&mut self) -> bool {
        self.reply(Self::ACCEPTED)
    }

    pub fn refuse(&mut self) -> bool {
        self.reply(Self::REFUSED)
    }

    fn reply(&mut self, state: u64) -> bool {
        if self.request().is_none() {
            return false;
        }
        self.words[6] = state;
        true
    }

    pub fn take(
        &mut self,
        owner: crate::El1MmHandle,
        generation: NonZeroU64,
        reply: KernelVa,
    ) -> Option<Result<(), ()>> {
        let state = self.words[6];
        if ForkStockKind::decode(self.words[0]) != Some(ForkStockKind::Descriptor)
            || self.words[1] != owner.carrier().get()
            || self.words[2] != owner.mm().raw()
            || self.words[3] != owner.incarnation().get()
            || self.words[4] != generation.get()
            || self.words[5] != reply.raw()
        {
            return None;
        }
        let result = match state {
            Self::ACCEPTED => Ok(()),
            Self::REFUSED => Err(()),
            _ => return None,
        };
        self.words[6] = Self::CONSUMED;
        Some(result)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkLifecycleLoan {
    pub page: KernelVa,
    pub controls: KernelVa,
}

impl ForkLifecycleLoan {
    pub const ARM_DEFAULT: Self = Self {
        page: KernelVa::new(crate::EL1_DYNAMIC_METADATA_BASE + 0x4000),
        controls: KernelVa::new(crate::EL1_DYNAMIC_METADATA_BASE + 0x5000),
    };

    pub const X86_DEFAULT: Self = Self {
        page: KernelVa::new(crate::X86_CPL0_DYNAMIC_METADATA_BASE + 0x4000),
        controls: KernelVa::new(crate::X86_CPL0_DYNAMIC_METADATA_BASE + 0x5000),
    };

    /// Validates and constructs a lifecycle loan within either the x86 or ARM
    /// dynamic metadata aperture.
    pub fn new(page: KernelVa, controls: KernelVa) -> Option<Self> {
        let is_valid_for = |base: u64| -> bool {
            let Some(limit) = base.checked_add(crate::EL1_DYNAMIC_METADATA_SIZE) else {
                return false;
            };
            let Some(page_end) = page
                .raw()
                .checked_add(core::mem::size_of::<crate::ThreadLifecyclePage>() as u64)
            else {
                return false;
            };
            let Some(controls_end) = controls.raw().checked_add(
                core::mem::size_of::<crate::ThreadControlSlot>() as u64
                    * (crate::THREAD_POOL_ENTRIES as u64 + 1),
            ) else {
                return false;
            };
            page.raw() >= base
                && page_end <= limit
                && page.raw().is_multiple_of(16384)
                && controls.raw() >= base
                && controls_end <= limit
                && controls
                    .raw()
                    .is_multiple_of(core::mem::align_of::<crate::ThreadControlSlot>() as u64)
                && (page_end <= controls.raw() || controls_end <= page.raw())
        };
        #[cfg(not(target_os = "none"))]
        let is_valid_host = || -> bool {
            let Some(page_end) = page
                .raw()
                .checked_add(core::mem::size_of::<crate::ThreadLifecyclePage>() as u64)
            else {
                return false;
            };
            let Some(controls_end) = controls.raw().checked_add(
                core::mem::size_of::<crate::ThreadControlSlot>() as u64
                    * (crate::THREAD_POOL_ENTRIES as u64 + 1),
            ) else {
                return false;
            };
            page.raw() >= 0x1_0000
                && page.raw().is_multiple_of(16384)
                && controls.raw() >= 0x1_0000
                && controls
                    .raw()
                    .is_multiple_of(core::mem::align_of::<crate::ThreadControlSlot>() as u64)
                && (page_end <= controls.raw() || controls_end <= page.raw())
        };
        #[allow(unused_mut)]
        let mut valid = is_valid_for(crate::X86_CPL0_DYNAMIC_METADATA_BASE)
            || is_valid_for(crate::EL1_DYNAMIC_METADATA_BASE);
        #[cfg(not(target_os = "none"))]
        {
            valid = valid || is_valid_host();
        }
        valid.then_some(Self { page, controls })
    }

    /// Explicit constructor checking bounds against a designated metadata base.
    pub fn new_for_base(base: u64, page: KernelVa, controls: KernelVa) -> Option<Self> {
        let limit = base.checked_add(crate::EL1_DYNAMIC_METADATA_SIZE)?;
        let page_end = page
            .raw()
            .checked_add(core::mem::size_of::<crate::ThreadLifecyclePage>() as u64)?;
        let controls_end = controls.raw().checked_add(
            core::mem::size_of::<crate::ThreadControlSlot>() as u64
                * (crate::THREAD_POOL_ENTRIES as u64 + 1),
        )?;
        (page.raw() >= base
            && page_end <= limit
            && page.raw().is_multiple_of(16384)
            && controls.raw() >= base
            && controls_end <= limit
            && controls
                .raw()
                .is_multiple_of(core::mem::align_of::<crate::ThreadControlSlot>() as u64)
            && (page_end <= controls.raw() || controls_end <= page.raw()))
        .then_some(Self { page, controls })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkStockRequest {
    pub binding: ExecutionBinding,
    pub context: AddressContext<RootGpa>,
    pub operation: PortalOperation,
    pub parent_generation: ReservationGeneration,
    pub child_mm: ReservationMm,
    pub child_bytes: u64,
    pub parent_bytes: u64,
}

impl ForkStockRequest {
    pub fn valid(self) -> bool {
        self.binding.issued()
            && self.binding.thread_generation.raw() != 0
            && self.binding.mm.raw() == self.operation.mm.raw()
            && self.context.mm.raw().get() == self.operation.mm.raw()
            && self.child_mm != self.operation.mm
            && self.child_bytes != 0
            && self.child_bytes.is_multiple_of(4096)
            && self.parent_bytes != 0
            && self.parent_bytes.is_multiple_of(4096)
            && self.child_bytes.checked_add(self.parent_bytes).is_some()
    }

    pub fn admit_loan(
        self,
        child_base: u64,
        parent_base: u64,
        kernel_control_ipa: u64,
        loan: NonZeroU64,
        lifecycle: ForkLifecycleLoan,
        asid: Option<Asid>,
    ) -> Option<ForkStockLoan> {
        if !self.valid() {
            return None;
        }
        let child_tables = PortalForkTableArena::new(child_base, self.child_bytes)?;
        let parent_tables = PortalForkTableArena::new(parent_base, self.parent_bytes)?;
        let request = PortalForkRequest {
            operation: self.operation,
            parent_generation: self.parent_generation,
            child_mm: self.child_mm,
            child_tables,
            parent_tables,
            kernel_control_ipa,
        };
        (request.valid()
            && !child_tables.contains(self.context.root.address().raw())
            && !parent_tables.contains(self.context.root.address().raw()))
        .then_some(ForkStockLoan {
            id: loan,
            request,
            lifecycle,
            asid,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkStockLoan {
    pub id: NonZeroU64,
    pub request: PortalForkRequest,
    pub lifecycle: ForkLifecycleLoan,
    pub asid: Option<Asid>,
}

/// The exact bounded resource that refused fork admission (#3012). A
/// [`ForkStockRefusal::Capacity`] always names one, so a fork that answers
/// EAGAIN says which stage refused it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u32)]
pub enum ForkCapacityResource {
    /// No cold lifecycle record is left.
    Lifecycle = 1,
    /// Too few contiguous page-table pages for the child and parent.
    Tables = 2,
    /// The loan id space is exhausted.
    LoanIdentity = 3,
    /// No child address tag (ASID or untagged root) is free.
    AddressTag = 4,
    /// The table ledger refused a page charge.
    Ledger = 5,
    /// No kernel control capacity is left.
    Control = 6,
}

impl ForkCapacityResource {
    pub const ALL: [Self; 6] = [
        Self::Lifecycle,
        Self::Tables,
        Self::LoanIdentity,
        Self::AddressTag,
        Self::Ledger,
        Self::Control,
    ];

    /// The stable variant name, as the census and run reports print it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lifecycle => "Lifecycle",
            Self::Tables => "Tables",
            Self::LoanIdentity => "LoanIdentity",
            Self::AddressTag => "AddressTag",
            Self::Ledger => "Ledger",
            Self::Control => "Control",
        }
    }

    /// The inverse of [`Self::name`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|resource| resource.name() == name)
    }

    /// The dense index of this resource in [`Self::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize - 1
    }

    fn from_wire(raw: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|resource| *resource as u64 == raw)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForkStockRefusal {
    Invalid,
    Stale,
    /// An admission limit refused the loan: the stock, ledger or a table
    /// is at its bound, and the resource names which. Linux `fork(2)`
    /// answers EAGAIN.
    Capacity(ForkCapacityResource),
    Inventory,
    /// The carrier could not allocate the kernel memory the fork needs
    /// (#3085), distinct from [`Self::Capacity`]'s admission limit. Linux
    /// `fork(2)` answers ENOMEM.
    NoMemory,
    /// The carrier's residency table cannot hold the rows this fork
    /// publishes. Not an error: the guest grows the table through its own
    /// metadata allocator, outside every MM editor, and reruns the fork.
    Residency,
}

impl ForkStockRefusal {
    /// The exchange word: the reason's code in the low byte, and a capacity
    /// refusal's resource above it.
    pub(crate) const fn wire(self) -> u64 {
        match self {
            Self::Invalid => 1,
            Self::Stale => 2,
            Self::Capacity(resource) => 3 | ((resource as u64) << 8),
            Self::Inventory => 4,
            Self::Residency => 5,
            Self::NoMemory => 6,
        }
    }

    /// The inverse of [`Self::wire`]; `None` for any other word.
    pub(crate) fn from_wire(word: u64) -> Option<Self> {
        Some(match word {
            1 => Self::Invalid,
            2 => Self::Stale,
            4 => Self::Inventory,
            5 => Self::Residency,
            6 => Self::NoMemory,
            word if word & 0xff == 3 => Self::Capacity(ForkCapacityResource::from_wire(word >> 8)?),
            _ => return None,
        })
    }
}

/// All words are checked before constructing nonzero semantic domains.
/// This stack record is exclusive to its stopped CPU; it is not a shared queue.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct ForkStockExchange {
    pub tag: u64,
    pub request: [u64; 15],
    pub response: [u64; 6],
    pub status: u64,
    pub _reserved: u64,
}

impl ForkStockExchange {
    pub fn new(request: ForkStockRequest) -> Option<Self> {
        request.valid().then_some(Self {
            tag: ForkStockKind::Loan.word(),
            _reserved: 0,
            request: [
                request.binding.task.raw(),
                request.binding.generation.raw(),
                request.binding.mm.raw(),
                request.binding.thread_generation.raw(),
                request.context.mm.raw().get(),
                request.context.root.address().raw(),
                request.context.generation.raw().get(),
                request.operation.carrier.get(),
                request.operation.mm.raw(),
                request.operation.incarnation.get(),
                request.operation.sequence.get(),
                request.parent_generation.raw(),
                request.child_mm.raw(),
                request.child_bytes,
                request.parent_bytes,
            ],
            response: [0; 6],
            status: 0,
        })
    }

    pub fn request(&self) -> Option<ForkStockRequest> {
        use crate::{EntryMmKey, EntryTaskKey, EntryThreadGeneration, SnapshotGeneration};
        use carrick_guest_arch::{ContextGeneration, FrameGpa, MmGeneration};
        if ForkStockKind::decode(self.tag) != Some(ForkStockKind::Loan) {
            return None;
        }
        if self.status == 0 && self._reserved != 0 {
            return None;
        }
        let w = self.request;
        let request = ForkStockRequest {
            binding: ExecutionBinding {
                task: EntryTaskKey::from_raw(w[0]),
                generation: SnapshotGeneration::from_raw(w[1]),
                mm: EntryMmKey::from_raw(w[2]),
                thread_generation: EntryThreadGeneration::from_raw(w[3]),
            },
            context: AddressContext {
                mm: MmGeneration::new(NonZeroU64::new(w[4])?),
                root: RootGpa::page_aligned(FrameGpa::new(w[5]))?,
                generation: ContextGeneration::new(NonZeroU64::new(w[6])?),
            },
            operation: PortalOperation {
                carrier: NonZeroU64::new(w[7])?,
                mm: ReservationMm::new(w[8])?,
                incarnation: NonZeroU64::new(w[9])?,
                sequence: NonZeroU64::new(w[10])?,
            },
            parent_generation: ReservationGeneration::new(w[11])?,
            child_mm: ReservationMm::new(w[12])?,
            child_bytes: w[13],
            parent_bytes: w[14],
        };
        request.valid().then_some(request)
    }

    pub fn grant(
        &mut self,
        child_base: u64,
        parent_base: u64,
        kernel_control_ipa: u64,
        id: NonZeroU64,
        lifecycle: ForkLifecycleLoan,
        asid: Option<Asid>,
    ) -> bool {
        if self.status != 0
            || self
                .request()
                .and_then(|request| {
                    request.admit_loan(
                        child_base,
                        parent_base,
                        kernel_control_ipa,
                        id,
                        lifecycle,
                        asid,
                    )
                })
                .is_none()
        {
            return false;
        }
        self.response = [
            child_base,
            parent_base,
            kernel_control_ipa,
            id.get(),
            lifecycle.page.raw(),
            lifecycle.controls.raw(),
        ];
        self._reserved = asid.map_or(0, |a| u64::from(a.raw()));
        self.status = 1;
        true
    }

    pub fn refuse(&mut self, refusal: ForkStockRefusal) -> bool {
        if self.status != 0 {
            return false;
        }
        self.response[0] = refusal.wire();
        self._reserved = 0;
        self.status = 2;
        true
    }

    pub fn take(
        &mut self,
        expected: ForkStockRequest,
    ) -> Option<Result<ForkStockLoan, ForkStockRefusal>> {
        if self.request()? != expected {
            return None;
        }
        let result = match self.status {
            1 => {
                let asid = if self._reserved == 0 {
                    None
                } else {
                    let raw = u16::try_from(self._reserved).ok()?;
                    let nonzero = core::num::NonZeroU16::new(raw)?;
                    Some(Asid::from_registry_allocation(nonzero))
                };
                Ok(expected.admit_loan(
                    self.response[0],
                    self.response[1],
                    self.response[2],
                    NonZeroU64::new(self.response[3])?,
                    ForkLifecycleLoan::new(
                        KernelVa::new(self.response[4]),
                        KernelVa::new(self.response[5]),
                    )?,
                    asid,
                )?)
            }
            2 => Err(ForkStockRefusal::from_wire(self.response[0])?),
            _ => return None,
        };
        self.status = 3;
        Some(result)
    }

    pub fn status(&self) -> u64 {
        self.status
    }

    pub fn raw_words(&self) -> [u64; 24] {
        let mut words = [0; 24];
        words[0] = self.tag;
        words[1..16].copy_from_slice(&self.request);
        words[16..22].copy_from_slice(&self.response);
        words[22] = self.status;
        words[23] = self._reserved;
        words
    }

    pub fn from_raw_words(words: [u64; 24]) -> Self {
        let mut request = [0; 15];
        request.copy_from_slice(&words[1..16]);
        let mut response = [0; 6];
        response.copy_from_slice(&words[16..22]);
        Self {
            tag: words[0],
            request,
            response,
            status: words[22],
            _reserved: words[23],
        }
    }
}

/// Why the carrier refused a child retirement. The guest fails the retiring
/// process cleanly; its stock stays charged rather than being reclaimed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildRetireRefusal {
    /// The record does not name the executing binding, root, or a live child.
    Stale,
    /// The carrier could not accept the record for any other reason.
    Invalid,
}

/// A child process has left the shared owner graph. Its physical table pages
/// enter quarantine until no live slot owns the MM and its ASID is flushed.
///
/// Word 7 is the carrier's typed reply: [`Self::PENDING`] on request,
/// [`Self::QUARANTINED`] or a refusal code, then [`Self::CONSUMED`] once the
/// guest took it. On AArch64 the `HVC #6` x0 status agrees with this word.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct NativeChildRetire {
    pub words: [u64; 8],
}

impl NativeChildRetire {
    pub const MAGIC: u64 = 0x4352_4348_5245_5449;
    pub const PENDING: u64 = 0;
    pub const QUARANTINED: u64 = 1;
    pub const REFUSED_STALE: u64 = 2;
    pub const REFUSED_INVALID: u64 = 3;
    pub const CONSUMED: u64 = 4;

    pub fn new(binding: ExecutionBinding, context: AddressContext<RootGpa>) -> Option<Self> {
        (binding.issued() && binding.mm.raw() == context.mm.raw().get()).then_some(Self {
            words: Self::identity(binding, context, Self::PENDING),
        })
    }

    fn identity(
        binding: ExecutionBinding,
        context: AddressContext<RootGpa>,
        status: u64,
    ) -> [u64; 8] {
        [
            Self::MAGIC,
            binding.task.raw(),
            binding.generation.raw(),
            binding.mm.raw(),
            binding.thread_generation.raw(),
            context.root.address().raw(),
            context.generation.raw().get(),
            status,
        ]
    }

    fn names(&self, binding: ExecutionBinding, context: AddressContext<RootGpa>) -> bool {
        self.words[..7] == Self::identity(binding, context, Self::PENDING)[..7]
    }

    /// Carrier: an unanswered request naming exactly this execution.
    pub fn request_matches(
        &self,
        binding: ExecutionBinding,
        context: AddressContext<RootGpa>,
    ) -> bool {
        self.words[7] == Self::PENDING && self.names(binding, context)
    }

    fn reply(&mut self, status: u64) -> bool {
        if self.words[0] != Self::MAGIC || self.words[7] != Self::PENDING {
            return false;
        }
        self.words[7] = status;
        true
    }

    /// Carrier: the child's stock entered quarantine.
    pub fn accept(&mut self) -> bool {
        self.reply(Self::QUARANTINED)
    }

    /// Carrier: refuse with a typed reason.
    pub fn refuse(&mut self, refusal: ChildRetireRefusal) -> bool {
        self.reply(match refusal {
            ChildRetireRefusal::Stale => Self::REFUSED_STALE,
            ChildRetireRefusal::Invalid => Self::REFUSED_INVALID,
        })
    }

    /// Guest: take the reply for exactly this execution, once.
    pub fn take(
        &mut self,
        binding: ExecutionBinding,
        context: AddressContext<RootGpa>,
    ) -> Option<Result<(), ChildRetireRefusal>> {
        if !self.names(binding, context) {
            return None;
        }
        let result = match self.words[7] {
            Self::QUARANTINED => Ok(()),
            Self::REFUSED_STALE => Err(ChildRetireRefusal::Stale),
            Self::REFUSED_INVALID => Err(ChildRetireRefusal::Invalid),
            _ => return None,
        };
        self.words[7] = Self::CONSUMED;
        Some(result)
    }
}

/// Exact stopped-CPU completion of a retained physical loan. Every word is
/// initialized; no Rust enum or nonzero representation is read from guest bytes.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct ForkStockSettlement {
    pub words: [u64; 16],
}

impl ForkStockSettlement {
    pub fn reserve(
        loan: ForkStockLoan,
        completion: crate::PortalForkCompletion,
        custody: KernelVa,
        count: u64,
    ) -> Option<Self> {
        Self::with_kind(
            ForkStockKind::Reserve,
            loan,
            completion,
            custody,
            count,
            0,
            0,
        )
    }

    pub fn commit_reserved(
        loan: ForkStockLoan,
        completion: crate::PortalForkCompletion,
    ) -> Option<Self> {
        Self::commit_reserved_with_child_identity(loan, completion, 0, 0)
    }

    pub fn commit_reserved_with_child_identity(
        loan: ForkStockLoan,
        completion: crate::PortalForkCompletion,
        child_task: u64,
        child_execution: u64,
    ) -> Option<Self> {
        Self::with_kind(
            ForkStockKind::Commit,
            loan,
            completion,
            KernelVa::new(0),
            0,
            child_task,
            child_execution,
        )
    }

    /// Publish the entry authority issued for the child by the shared fork owner.
    pub fn with_child_entry_task(mut self, task: EntryTaskKey) -> Option<Self> {
        if self.words[0] != ForkStockKind::Commit.word() || task.raw() == 0 {
            return None;
        }
        self.words[12] = task.raw();
        Some(self)
    }

    pub fn child_entry_task(&self) -> Option<EntryTaskKey> {
        (self.words[0] == ForkStockKind::Commit.word())
            .then(|| EntryTaskKey::from_raw(self.words[12]))
            .filter(|task| task.raw() != 0)
    }

    fn with_kind(
        kind: ForkStockKind,
        loan: ForkStockLoan,
        completion: crate::PortalForkCompletion,
        custody: KernelVa,
        count: u64,
        child_task: u64,
        child_execution: u64,
    ) -> Option<Self> {
        if !matches!(kind, ForkStockKind::Reserve | ForkStockKind::Commit)
            || completion.request.identity() != loan.request.identity()
            || count.checked_mul(32).is_none()
            || !custody.raw().is_multiple_of(8)
            || custody.raw().checked_add(count.checked_mul(32)?).is_none()
        {
            return None;
        }
        let mut words = [0; 16];
        words[..8].copy_from_slice(&[
            kind.word(),
            loan.id.get(),
            completion.child.incarnation().get(),
            completion.parent_generation.raw(),
            completion.child_tables_used,
            completion.parent_tables_used,
            custody.raw(),
            count,
        ]);
        words[10] = child_task;
        words[11] = child_execution;
        // The snapshot the owner prepared the child against: the loan's, or
        // the one it rebased to under the parent's held editor (#3079).
        words[13..15].copy_from_slice(&completion.request.snapshot().words());
        let result = Self { words };
        result.decode_completion(kind, loan)?;
        Some(result)
    }

    pub fn child_task_identity(&self) -> Option<(NonZeroU64, NonZeroU64)> {
        let task = NonZeroU64::new(self.words[10])?;
        let execution = NonZeroU64::new(self.words[11])?;
        Some((task, execution))
    }

    pub fn abort(loan: ForkStockLoan) -> Self {
        let mut words = [0; 16];
        words[0] = ForkStockKind::Abort.word();
        words[1] = loan.id.get();
        Self { words }
    }

    pub fn reservation(
        &self,
        loan: ForkStockLoan,
    ) -> Option<(crate::PortalForkCompletion, KernelVa, u64)> {
        self.decode_completion(ForkStockKind::Reserve, loan)
    }

    pub fn request(
        &self,
        loan: ForkStockLoan,
    ) -> Option<(crate::PortalForkCompletion, KernelVa, u64)> {
        self.decode_completion(ForkStockKind::Commit, loan)
    }

    fn decode_completion(
        &self,
        expected: ForkStockKind,
        loan: ForkStockLoan,
    ) -> Option<(crate::PortalForkCompletion, KernelVa, u64)> {
        let w = self.words;
        if ForkStockKind::decode(w[0]) != Some(expected) || w[1] != loan.id.get() {
            return None;
        }
        // The loan names the request; the record names only the snapshot
        // it was prepared against, so no other field can be substituted.
        // A valid rebase never moves the parent's generation or operation
        // sequence backward past the loan's own snapshot.
        let snapshot = crate::PortalForkSnapshot::from_words([w[13], w[14]])?;
        if snapshot.generation.raw() < loan.request.parent_generation.raw()
            || snapshot.sequence < loan.request.operation.sequence
        {
            return None;
        }
        let completion = crate::PortalForkCompletion {
            request: loan.request.rebased(snapshot),
            // SAFETY: this checked physical receipt names the exact retained
            // loan's admitted child; it never grants authority to select an MM.
            child: unsafe {
                crate::El1MmHandle::from_admitted_owner(
                    loan.request.operation.carrier,
                    loan.request.child_mm,
                    NonZeroU64::new(w[2])?,
                )
            },
            parent_generation: ReservationGeneration::new(w[3])?,
            child_tables_used: w[4],
            parent_tables_used: w[5],
        };
        if completion.child_tables_used == 0
            || !completion.child_tables_used.is_multiple_of(4096)
            || completion.child_tables_used > loan.request.child_tables.len
            || !completion.parent_tables_used.is_multiple_of(4096)
            || completion.parent_tables_used > loan.request.parent_tables.len
            || !w[6].is_multiple_of(8)
            || w[6].checked_add(w[7].checked_mul(32)?).is_none()
        {
            return None;
        }
        Some((completion, KernelVa::new(w[6]), w[7]))
    }

    pub fn abort_matches(&self, loan: ForkStockLoan) -> bool {
        self.words[0] == ForkStockKind::Abort.word()
            && self.words[1] == loan.id.get()
            && self.words[2..8] == [0; 6]
    }

    /// The record already carries an answer (accepted, refused or taken):
    /// settling it again is invalid.
    pub fn is_answered(&self) -> bool {
        self.words[8] != 0
    }

    pub fn accept(&mut self, loan: ForkStockLoan) -> bool {
        if self.is_answered()
            || (self.request(loan).is_none()
                && self.reservation(loan).is_none()
                && !self.abort_matches(loan))
        {
            return false;
        }
        self.words[8] = 1;
        true
    }

    pub fn refuse(&mut self, refusal: ForkStockRefusal) -> bool {
        if self.words[8] != 0 {
            return false;
        }
        self.words[8] = 2;
        self.words[9] = refusal.wire();
        true
    }

    pub fn take(&mut self, loan: ForkStockLoan) -> Option<Result<(), ForkStockRefusal>> {
        if self.request(loan).is_none()
            && self.reservation(loan).is_none()
            && !self.abort_matches(loan)
        {
            return None;
        }
        let result = match self.words[8] {
            1 => Ok(()),
            2 => Err(ForkStockRefusal::from_wire(self.words[9])?),
            _ => return None,
        };
        self.words[8] = 3;
        Some(result)
    }

    pub fn raw_words(&self) -> [u64; 16] {
        self.words
    }

    pub fn from_raw_words(words: [u64; 16]) -> Self {
        Self { words }
    }
}

const _: () = {
    // 1. Wire size constants (exact bytes matching origin/main x86 layout)
    assert!(core::mem::size_of::<ForkStockExchange>() == 24 * 8);
    assert!(core::mem::size_of::<ForkStockSettlement>() == 16 * 8);
    assert!(core::mem::size_of::<NativeDescriptorSettlement>() == 8 * 8);
    assert!(core::mem::size_of::<NativeChildRetire>() == 8 * 8);

    // 2. Wire alignment constants
    assert!(core::mem::align_of::<ForkStockExchange>() == 64);
    assert!(core::mem::align_of::<ForkStockSettlement>() == 64);
    assert!(core::mem::align_of::<NativeDescriptorSettlement>() == 64);
    assert!(core::mem::align_of::<NativeChildRetire>() == 64);

    // 3. Exact field byte offsets against the previous x86 layout (origin/main)
    assert!(core::mem::offset_of!(ForkStockExchange, tag) == 0);
    assert!(core::mem::offset_of!(ForkStockExchange, request) == 8);
    assert!(core::mem::offset_of!(ForkStockExchange, response) == 128);
    assert!(core::mem::offset_of!(ForkStockExchange, status) == 176);
    assert!(core::mem::offset_of!(ForkStockExchange, _reserved) == 184);

    assert!(core::mem::offset_of!(ForkStockSettlement, words) == 0);
    assert!(core::mem::offset_of!(NativeDescriptorSettlement, words) == 0);

    // 4. Magic words and port numbers
    assert!(ForkStockKind::Loan.word() == 0x4352_464b_4c4f_414e);
    assert!(ForkStockKind::Commit.word() == 0x4352_464b_434f_4d4d);
    assert!(ForkStockKind::Abort.word() == 0x4352_464b_4142_4f52);
    assert!(FORK_STOCK_PORT == 0xd2);
    assert!(NATIVE_PEER_READY_PORT == 0xd4);
    assert!(NATIVE_CHILD_RETIRE_PORT == 0xd6);
    assert!(NATIVE_SPACE_RETIRED_PORT == 0xdb);
    assert!(NativeChildRetire::MAGIC == 0x4352_4348_5245_5449);
    assert!(GRANT_OP_CHILD_RETIRE == 5);
    assert!(GRANT_OP_FORK_STOCK == 3);
    assert!(GRANT_OP_ROOT_EXIT == 4);
};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn native_descriptor_settlement_is_exact_and_consumed_once() {
        let owner = unsafe {
            crate::El1MmHandle::from_admitted_owner(
                NonZeroU64::new(7).unwrap(),
                ReservationMm::new(9).unwrap(),
                NonZeroU64::new(11).unwrap(),
            )
        };
        let generation = NonZeroU64::new(13).unwrap();
        let reply = KernelVa::new(0xffff_8000_0001_0000);
        let mut settlement = NativeDescriptorSettlement::EMPTY;
        assert_eq!(settlement.request(), None);
        for invalid in [KernelVa::new(0), KernelVa::new(reply.raw() + 1)] {
            assert_eq!(settlement.initialize(owner, generation, invalid), None);
            assert_eq!(settlement.request(), None);
        }
        settlement.initialize(owner, generation, reply).unwrap();
        assert_eq!(settlement.request(), Some((owner, generation, reply)));
        assert!(settlement.accept());
        assert_eq!(
            settlement.take(owner, NonZeroU64::new(14).unwrap(), reply),
            None
        );
        assert_eq!(settlement.take(owner, generation, reply), Some(Ok(())));
        assert_eq!(settlement.take(owner, generation, reply), None);
    }
    use crate::{EntryMmKey, EntryTaskKey, EntryThreadGeneration, SnapshotGeneration};
    use carrick_guest_arch::{ContextGeneration, FrameGpa, MmGeneration};

    #[test]
    fn neutral_root_exit_wire_layout_is_pinned() {
        use carrick_core_abi::{NATIVE_ROOT_EXIT_PORT, NativeRootExit};
        use carrick_sched_core::process::TerminationStatus;
        assert_eq!(NativeRootExit::MAGIC, 0x4352_5445_524d_5354);
        assert_eq!(NATIVE_ROOT_EXIT_PORT, 0xd3);
        assert_eq!(core::mem::size_of::<NativeRootExit>(), 64);
        assert_eq!(core::mem::align_of::<NativeRootExit>(), 64);
        assert_eq!(core::mem::offset_of!(NativeRootExit, words), 0);
        let binding = ExecutionBinding {
            task: EntryTaskKey::from_raw(41),
            generation: SnapshotGeneration::from_raw(11),
            mm: EntryMmKey::from_raw(301),
            thread_generation: EntryThreadGeneration::from_raw(101),
        };
        for (status, kind) in [
            (TerminationStatus::exited(0xdead_beef), 0),
            (TerminationStatus::signaled(9, false), 1),
            (TerminationStatus::signaled(9, true), 2),
        ] {
            let record = NativeRootExit::new(binding, status).unwrap();
            // SAFETY: this fully initialized record contains exactly eight u64 words.
            let bytes = unsafe {
                core::slice::from_raw_parts((&record as *const NativeRootExit).cast::<u8>(), 64)
            };
            for (offset, word) in [
                (0, NativeRootExit::MAGIC),
                (8, 41),
                (16, 11),
                (24, 301),
                (32, 101),
                (40, u64::from(status.code())),
                (48, kind),
                (56, 0),
            ] {
                assert_eq!(&bytes[offset..offset + 8], &word.to_ne_bytes());
            }
        }
    }

    fn lifecycle_x86() -> ForkLifecycleLoan {
        assert_eq!(
            ForkLifecycleLoan::new(
                ForkLifecycleLoan::X86_DEFAULT.page,
                ForkLifecycleLoan::X86_DEFAULT.controls
            ),
            Some(ForkLifecycleLoan::X86_DEFAULT)
        );
        ForkLifecycleLoan::X86_DEFAULT
    }

    fn lifecycle_arm() -> ForkLifecycleLoan {
        assert_eq!(
            ForkLifecycleLoan::new(
                ForkLifecycleLoan::ARM_DEFAULT.page,
                ForkLifecycleLoan::ARM_DEFAULT.controls
            ),
            Some(ForkLifecycleLoan::ARM_DEFAULT)
        );
        ForkLifecycleLoan::ARM_DEFAULT
    }

    fn request() -> ForkStockRequest {
        ForkStockRequest {
            binding: ExecutionBinding {
                task: EntryTaskKey::from_raw(41),
                generation: SnapshotGeneration::from_raw(11),
                mm: EntryMmKey::from_raw(301),
                thread_generation: EntryThreadGeneration::from_raw(101),
            },
            context: AddressContext {
                mm: MmGeneration::new(NonZeroU64::new(301).unwrap()),
                root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            },
            operation: PortalOperation {
                carrier: NonZeroU64::new(7).unwrap(),
                mm: ReservationMm::new(301).unwrap(),
                incarnation: NonZeroU64::MIN,
                sequence: NonZeroU64::new(2).unwrap(),
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_mm: ReservationMm::new(302).unwrap(),
            child_bytes: 4 * 4096,
            parent_bytes: 4096,
        }
    }

    #[test]
    fn lifecycle_loan_supports_both_x86_and_arm_metadata_bases() {
        assert!(lifecycle_x86().page.raw() >= crate::X86_CPL0_DYNAMIC_METADATA_BASE);
        assert!(lifecycle_arm().page.raw() >= crate::EL1_DYNAMIC_METADATA_BASE);
        // Misaligned or out of bounds is refused
        assert!(ForkLifecycleLoan::new(KernelVa::new(0x1000), KernelVa::new(0x2000)).is_none());
    }

    #[test]
    fn native_child_retire_carries_one_typed_status_reply() {
        let req = request();
        let (binding, context) = (req.binding, req.context);
        let mut refused = NativeChildRetire::new(binding, context).unwrap();
        assert!(refused.request_matches(binding, context));
        assert_eq!(refused.take(binding, context), None, "no reply yet");
        assert!(refused.refuse(ChildRetireRefusal::Stale));
        assert!(!refused.request_matches(binding, context));
        assert!(!refused.accept(), "one reply only");
        assert_eq!(
            refused.take(binding, context),
            Some(Err(ChildRetireRefusal::Stale))
        );
        assert_eq!(refused.take(binding, context), None, "consumed once");

        let mut accepted = NativeChildRetire::new(binding, context).unwrap();
        assert!(accepted.accept());
        let mut foreign = binding;
        foreign.task = crate::EntryTaskKey::from_raw(999);
        assert_eq!(accepted.take(foreign, context), None);
        assert_eq!(accepted.take(binding, context), Some(Ok(())));

        let mut garbage = NativeChildRetire::new(binding, context).unwrap();
        garbage.words[7] = 0x77;
        assert!(!garbage.request_matches(binding, context));
        assert_eq!(garbage.take(binding, context), None);
        assert!(!garbage.accept() && !garbage.refuse(ChildRetireRefusal::Invalid));
    }

    /// #3079 (B): a fork rebased under its parent's held editor keeps its
    /// loan. Its settlement binds the request by identity and carries the
    /// rebased snapshot, which the host decodes exactly; a forged identity,
    /// another loan's record, or a record without a snapshot is refused.
    #[test]
    fn rebased_fork_settlement_binds_the_request_by_identity() {
        let request = request();
        let loan = request
            .admit_loan(
                0x20000,
                0x30000,
                0x100000000,
                NonZeroU64::MIN,
                lifecycle_arm(),
                None,
            )
            .unwrap();
        // Asymmetric high-bit words: a truncated or swapped snapshot word
        // cannot decode to the same values.
        let snapshot = crate::PortalForkSnapshot {
            generation: ReservationGeneration::new(0x8000_0000_0000_0007).unwrap(),
            sequence: NonZeroU64::new(0xc000_0000_0000_0123).unwrap(),
        };
        assert_ne!(snapshot, loan.request.snapshot());
        let rebased = loan.request.rebased(snapshot);
        assert_eq!(rebased.identity(), loan.request.identity());
        assert_ne!(rebased, loan.request);
        let completion = |request| crate::PortalForkCompletion {
            request,
            child: unsafe {
                crate::El1MmHandle::from_admitted_owner(
                    request.operation.carrier,
                    request.child_mm,
                    NonZeroU64::MIN,
                )
            },
            parent_generation: ReservationGeneration::new(0x8000_0000_0000_0008).unwrap(),
            child_tables_used: 4096,
            parent_tables_used: 0,
        };
        let custody = KernelVa::new(0xffff_8000_0001_0000);

        // Accepted: both records decode to the rebased completion, on the
        // host's own loan.
        let rebased_done = completion(rebased);
        let mut reserve = ForkStockSettlement::reserve(loan, rebased_done, custody, 1)
            .expect("a rebased request of the same loan settles");
        assert_eq!(reserve.reservation(loan), Some((rebased_done, custody, 1)));
        assert!(reserve.accept(loan));
        assert_eq!(reserve.take(loan), Some(Ok(())));
        let commit = ForkStockSettlement::commit_reserved(loan, rebased_done).unwrap();
        assert_eq!(
            commit.request(loan),
            Some((rebased_done, KernelVa::new(0), 0))
        );

        // Forged identity: every identity field, one at a time.
        let with = |edit: fn(&mut crate::PortalForkRequest)| {
            let mut forged = rebased;
            edit(&mut forged);
            forged
        };
        let forged = [
            with(|r| r.child_mm = ReservationMm::new(r.child_mm.raw() + 0x1_0000).unwrap()),
            with(|r| r.operation.mm = ReservationMm::new(r.operation.mm.raw() + 0x1_0000).unwrap()),
            with(|r| {
                r.operation.incarnation =
                    NonZeroU64::new(r.operation.incarnation.get() + 1).unwrap()
            }),
            with(|r| r.operation.carrier = NonZeroU64::new(r.operation.carrier.get() + 1).unwrap()),
            with(|r| r.child_tables.base += 0x1000),
            with(|r| r.parent_tables.len += 0x1000),
            with(|r| r.kernel_control_ipa += 0x20_0000),
        ];
        for forged in forged {
            assert_ne!(forged.identity(), loan.request.identity());
            assert!(
                ForkStockSettlement::reserve(loan, completion(forged), custody, 1).is_none(),
                "{forged:?}"
            );
            assert!(ForkStockSettlement::commit_reserved(loan, completion(forged)).is_none());
        }

        // Stale: another loan's record, and a record whose snapshot words
        // were cleared, decode to nothing and cannot be answered.
        let other_loan = ForkStockLoan {
            id: NonZeroU64::new(2).unwrap(),
            ..loan
        };
        let mut stale = ForkStockSettlement::reserve(loan, rebased_done, custody, 1).unwrap();
        assert!(stale.reservation(other_loan).is_none());
        assert!(!stale.accept(other_loan));
        for word in [13, 14] {
            let mut cleared = ForkStockSettlement::reserve(loan, rebased_done, custody, 1).unwrap();
            cleared.words[word] = 0;
            assert!(cleared.reservation(loan).is_none(), "word {word}");
            assert!(!cleared.accept(loan), "word {word}");
        }
        // A stale snapshot older than the loan's own generation or sequence is
        // refused at both construction and host decode.
        let later_loan = ForkStockLoan {
            request: rebased,
            ..loan
        };
        let older_gen = rebased.rebased(crate::PortalForkSnapshot {
            generation: ReservationGeneration::new(snapshot.generation.raw() - 1).unwrap(),
            sequence: snapshot.sequence,
        });
        let older_seq = rebased.rebased(crate::PortalForkSnapshot {
            generation: snapshot.generation,
            sequence: NonZeroU64::new(snapshot.sequence.get() - 1).unwrap(),
        });
        for regressed in [older_gen, older_seq] {
            assert!(
                ForkStockSettlement::reserve(later_loan, completion(regressed), custody, 1)
                    .is_none()
            );
            assert!(
                ForkStockSettlement::commit_reserved(later_loan, completion(regressed)).is_none()
            );
            let mut tampered =
                ForkStockSettlement::reserve(later_loan, rebased_done, custody, 1).unwrap();
            tampered.words[13..15].copy_from_slice(&regressed.snapshot().words());
            assert!(tampered.reservation(later_loan).is_none());
            assert!(!tampered.accept(later_loan));
        }
        // The snapshot travels as written: generation in 13, sequence in 14.
        assert_eq!(
            stale.words[13..15],
            [0x8000_0000_0000_0007, 0xc000_0000_0000_0123]
        );
    }

    #[test]
    fn physical_fork_settlement_refuses_foreign_loan_and_reused_completion() {
        let request = request();
        let loan = request
            .admit_loan(
                0x20000,
                0x30000,
                0x100000000,
                NonZeroU64::MIN,
                lifecycle_arm(),
                None,
            )
            .unwrap();
        let completion = crate::PortalForkCompletion {
            request: loan.request,
            child: unsafe {
                crate::El1MmHandle::from_admitted_owner(
                    request.operation.carrier,
                    request.child_mm,
                    NonZeroU64::MIN,
                )
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_tables_used: 4096,
            parent_tables_used: 0,
        };
        let mut record = ForkStockSettlement::commit_reserved(loan, completion)
            .unwrap()
            .with_child_entry_task(EntryTaskKey::from_raw(21_954))
            .unwrap();
        assert_eq!(
            record.child_entry_task(),
            Some(EntryTaskKey::from_raw(21_954))
        );
        let foreign = ForkStockLoan {
            id: NonZeroU64::new(2).unwrap(),
            ..loan
        };
        assert!(record.request(foreign).is_none());
        assert!(record.accept(loan));
        assert_eq!(record.take(loan), Some(Ok(())));
        assert!(record.take(loan).is_none());
        let mut reserve =
            ForkStockSettlement::reserve(loan, completion, KernelVa::new(0xffff_8000_0001_0000), 1)
                .unwrap();
        assert!(reserve.reservation(foreign).is_none());
        assert!(reserve.request(loan).is_none());
        assert!(reserve.reservation(loan).is_some());
        assert!(reserve.accept(loan));
        assert_eq!(reserve.take(loan), Some(Ok(())));
        assert!(reserve.take(loan).is_none());
        let mut commit_reserved = ForkStockSettlement::commit_reserved(loan, completion).unwrap();
        assert!(commit_reserved.reservation(loan).is_none());
        assert_eq!(
            commit_reserved.request(loan),
            Some((completion, KernelVa::new(0), 0))
        );
        assert!(commit_reserved.accept(loan));
        assert_eq!(commit_reserved.take(loan), Some(Ok(())));
        let mut abort = ForkStockSettlement::abort(loan);
        assert!(!abort.abort_matches(foreign));
        assert!(abort.accept(loan));
        assert_eq!(abort.take(loan), Some(Ok(())));
    }

    #[test]
    fn physical_stock_tag_refuses_foreign_and_settlement_records() {
        assert_eq!(
            ForkStockKind::decode(ForkStockKind::Loan.word()),
            Some(ForkStockKind::Loan)
        );
        assert_eq!(
            ForkStockKind::decode(ForkStockKind::Reserve.word()),
            Some(ForkStockKind::Reserve)
        );
        assert!(ForkStockKind::decode(0).is_none());
        let mut exchange = ForkStockExchange::new(request()).unwrap();
        exchange.tag = ForkStockKind::Commit.word();
        assert!(exchange.request().is_none());
    }

    #[test]
    fn native_fork_table_loan_authenticates_mm_and_disjoint_exact_capacity() {
        let request = request();
        assert!(request.valid());
        let loan = request
            .admit_loan(
                0x20000,
                0x30000,
                0x100000000,
                NonZeroU64::MIN,
                lifecycle_arm(),
                None,
            )
            .unwrap();
        assert_eq!(loan.request.operation, request.operation);
        assert_eq!(loan.request.child_mm, request.child_mm);
        assert_eq!(loan.request.child_tables.len, request.child_bytes);
        assert_eq!(loan.request.parent_tables.len, request.parent_bytes);
        assert!(
            request
                .admit_loan(
                    0x20000,
                    0x21000,
                    0x100000000,
                    NonZeroU64::MIN,
                    lifecycle_arm(),
                    None,
                )
                .is_none()
        );
        assert!(
            request
                .admit_loan(
                    0x1000,
                    0x30000,
                    0x100000000,
                    NonZeroU64::MIN,
                    lifecycle_arm(),
                    None,
                )
                .is_none()
        );
        assert!(
            !ForkStockRequest {
                binding: ExecutionBinding {
                    mm: EntryMmKey::from_raw(302),
                    ..request.binding
                },
                ..request
            }
            .valid()
        );
        assert!(
            !ForkStockRequest {
                child_mm: request.operation.mm,
                ..request
            }
            .valid()
        );
        assert!(
            !ForkStockRequest {
                child_bytes: u64::MAX,
                ..request
            }
            .valid()
        );
    }

    #[test]
    fn native_fork_table_reply_retains_request_and_consumes_once() {
        let request = request();
        let mut exchange = ForkStockExchange::new(request).unwrap();
        assert!(exchange.take(request).is_none());
        assert!(exchange.grant(
            0x20000,
            0x30000,
            0x100000000,
            NonZeroU64::MIN,
            lifecycle_arm(),
            None,
        ));
        assert_eq!(exchange.request(), Some(request));
        let mut other = request;
        other.operation.sequence = NonZeroU64::new(3).unwrap();
        assert!(exchange.take(other).is_none());
        assert_eq!(
            exchange.take(request).unwrap().unwrap().request.child_mm,
            request.child_mm
        );
        assert!(exchange.take(request).is_none());
        assert!(!exchange.grant(
            0x40000,
            0x50000,
            0x100000000,
            NonZeroU64::MIN,
            lifecycle_arm(),
            None,
        ));
        let tables = ForkStockRefusal::Capacity(ForkCapacityResource::Tables);
        let mut refused = ForkStockExchange::new(request).unwrap();
        assert!(refused.refuse(tables));
        assert_eq!(refused.take(request), Some(Err(tables)));
        assert!(refused.take(request).is_none());
    }

    /// #3012: a capacity refusal carries the resource that refused it across
    /// both exchanges, and a capacity word naming no resource is malformed.
    #[test]
    fn capacity_refusal_round_trips_its_resource() {
        let request = request();
        for resource in ForkCapacityResource::ALL {
            let refusal = ForkStockRefusal::Capacity(resource);
            let mut refused = ForkStockExchange::new(request).unwrap();
            assert!(refused.refuse(refusal));
            assert_eq!(refused.take(request), Some(Err(refusal)), "{resource:?}");
            assert_eq!(
                ForkCapacityResource::from_name(resource.name()),
                Some(resource)
            );
            assert_eq!(ForkCapacityResource::ALL[resource.index()], resource);
        }
        assert_eq!(ForkStockRefusal::from_wire(3), None);
        assert_eq!(ForkStockRefusal::from_wire(3 | (7 << 8)), None);
        assert_eq!(ForkStockRefusal::from_wire(4 | (2 << 8)), None);
    }

    /// #2655: the residency refusal keeps its own wire code, so the guest
    /// can tell "grow the table and rerun" from a capacity `EAGAIN`.
    #[test]
    fn residency_refusal_round_trips_as_its_own_reply() {
        let request = request();
        let mut refused = ForkStockExchange::new(request).unwrap();
        assert!(refused.refuse(ForkStockRefusal::Residency));
        assert_eq!(
            refused.take(request),
            Some(Err(ForkStockRefusal::Residency))
        );
    }

    #[test]
    fn raw_words_round_trip_preserves_wire_layout() {
        let request = request();
        let exchange = ForkStockExchange::new(request).unwrap();
        let words = exchange.raw_words();
        let restored = ForkStockExchange::from_raw_words(words);
        assert_eq!(restored.request(), Some(request));
    }

    #[test]
    fn pre_change_x86_layout_wire_byte_identity() {
        use core::mem::{align_of, offset_of, size_of};

        // 1. Layout manifest matching pre-change X86ForkStockExchange, X86ForkStockSettlement
        assert_eq!(size_of::<ForkStockExchange>(), 24 * 8);
        assert_eq!(align_of::<ForkStockExchange>(), 64);
        assert_eq!(offset_of!(ForkStockExchange, tag), 0);
        assert_eq!(offset_of!(ForkStockExchange, request), 8);
        assert_eq!(offset_of!(ForkStockExchange, response), 128);
        assert_eq!(offset_of!(ForkStockExchange, status), 176);
        assert_eq!(offset_of!(ForkStockExchange, _reserved), 184);

        assert_eq!(size_of::<ForkStockSettlement>(), 16 * 8);
        assert_eq!(align_of::<ForkStockSettlement>(), 64);
        assert_eq!(offset_of!(ForkStockSettlement, words), 0);

        // 2. Wire word position verification: every field in ForkStockExchange
        // must land at the exact byte offset dictated by origin/main's x86 wire encoding
        let req = request();
        let mut exchange = ForkStockExchange::new(req).unwrap();
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&raw const exchange).cast::<u8>(),
                size_of::<ForkStockExchange>(),
            )
        };

        // tag: offset 0..8
        assert_eq!(
            u64::from_ne_bytes(bytes[0..8].try_into().unwrap()),
            ForkStockKind::Loan.word()
        );
        // request.binding.task: offset 8..16
        assert_eq!(
            u64::from_ne_bytes(bytes[8..16].try_into().unwrap()),
            req.binding.task.raw()
        );
        // request.binding.generation: offset 16..24
        assert_eq!(
            u64::from_ne_bytes(bytes[16..24].try_into().unwrap()),
            req.binding.generation.raw()
        );
        // request.binding.mm: offset 24..32
        assert_eq!(
            u64::from_ne_bytes(bytes[24..32].try_into().unwrap()),
            req.binding.mm.raw()
        );
        // request.binding.thread_generation: offset 32..40
        assert_eq!(
            u64::from_ne_bytes(bytes[32..40].try_into().unwrap()),
            req.binding.thread_generation.raw()
        );
        // request.context.mm: offset 40..48
        assert_eq!(
            u64::from_ne_bytes(bytes[40..48].try_into().unwrap()),
            req.context.mm.raw().get()
        );
        // request.context.root: offset 48..56
        assert_eq!(
            u64::from_ne_bytes(bytes[48..56].try_into().unwrap()),
            req.context.root.address().raw()
        );
        // request.context.generation: offset 56..64
        assert_eq!(
            u64::from_ne_bytes(bytes[56..64].try_into().unwrap()),
            req.context.generation.raw().get()
        );
        // request.operation.carrier: offset 64..72
        assert_eq!(
            u64::from_ne_bytes(bytes[64..72].try_into().unwrap()),
            req.operation.carrier.get()
        );
        // request.operation.mm: offset 72..80
        assert_eq!(
            u64::from_ne_bytes(bytes[72..80].try_into().unwrap()),
            req.operation.mm.raw()
        );
        // request.operation.incarnation: offset 80..88
        assert_eq!(
            u64::from_ne_bytes(bytes[80..88].try_into().unwrap()),
            req.operation.incarnation.get()
        );
        // request.operation.sequence: offset 88..96
        assert_eq!(
            u64::from_ne_bytes(bytes[88..96].try_into().unwrap()),
            req.operation.sequence.get()
        );
        // request.parent_generation: offset 96..104
        assert_eq!(
            u64::from_ne_bytes(bytes[96..104].try_into().unwrap()),
            req.parent_generation.raw()
        );
        // request.child_mm: offset 104..112
        assert_eq!(
            u64::from_ne_bytes(bytes[104..112].try_into().unwrap()),
            req.child_mm.raw()
        );
        // request.child_bytes: offset 112..120
        assert_eq!(
            u64::from_ne_bytes(bytes[112..120].try_into().unwrap()),
            req.child_bytes
        );
        // request.parent_bytes: offset 120..128
        assert_eq!(
            u64::from_ne_bytes(bytes[120..128].try_into().unwrap()),
            req.parent_bytes
        );

        // Grant response
        let lifecycle = lifecycle_x86();
        let loan_id = NonZeroU64::new(42).unwrap();
        assert!(exchange.grant(0x20000, 0x30000, 0x100000000, loan_id, lifecycle, None));
        let granted_bytes = unsafe {
            core::slice::from_raw_parts(
                (&raw const exchange).cast::<u8>(),
                size_of::<ForkStockExchange>(),
            )
        };
        // response.child_base: offset 128..136
        assert_eq!(
            u64::from_ne_bytes(granted_bytes[128..136].try_into().unwrap()),
            0x20000
        );
        // response.parent_base: offset 136..144
        assert_eq!(
            u64::from_ne_bytes(granted_bytes[136..144].try_into().unwrap()),
            0x30000
        );
        // response.kernel_control_ipa: offset 144..152
        assert_eq!(
            u64::from_ne_bytes(granted_bytes[144..152].try_into().unwrap()),
            0x100000000
        );
        // response.id: offset 152..160
        assert_eq!(
            u64::from_ne_bytes(granted_bytes[152..160].try_into().unwrap()),
            42
        );
        // response.lifecycle.page: offset 160..168
        assert_eq!(
            u64::from_ne_bytes(granted_bytes[160..168].try_into().unwrap()),
            lifecycle.page.raw()
        );
        // response.lifecycle.controls: offset 168..176
        assert_eq!(
            u64::from_ne_bytes(granted_bytes[168..176].try_into().unwrap()),
            lifecycle.controls.raw()
        );
        // status: offset 176..184 (1 = granted)
        assert_eq!(
            u64::from_ne_bytes(granted_bytes[176..184].try_into().unwrap()),
            1
        );
        // _reserved: offset 184..192 (0)
        assert_eq!(
            u64::from_ne_bytes(granted_bytes[184..192].try_into().unwrap()),
            0
        );

        // 3. Settlement wire layout
        let loan = req
            .admit_loan(0x20000, 0x30000, 0x100000000, loan_id, lifecycle, None)
            .unwrap();
        let completion = crate::PortalForkCompletion {
            request: loan.request,
            child: unsafe {
                crate::El1MmHandle::from_admitted_owner(
                    req.operation.carrier,
                    req.child_mm,
                    NonZeroU64::new(77).unwrap(),
                )
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_tables_used: 4096,
            parent_tables_used: 4096,
        };
        let settlement =
            ForkStockSettlement::reserve(loan, completion, KernelVa::new(0xffff_8000), 2).unwrap();
        let s_bytes = unsafe {
            core::slice::from_raw_parts(
                (&raw const settlement).cast::<u8>(),
                size_of::<ForkStockSettlement>(),
            )
        };
        assert_eq!(
            u64::from_ne_bytes(s_bytes[0..8].try_into().unwrap()),
            ForkStockKind::Reserve.word()
        );
        assert_eq!(
            u64::from_ne_bytes(s_bytes[8..16].try_into().unwrap()),
            loan_id.get()
        );
        assert_eq!(u64::from_ne_bytes(s_bytes[16..24].try_into().unwrap()), 77);
        assert_eq!(
            u64::from_ne_bytes(s_bytes[24..32].try_into().unwrap()),
            ReservationGeneration::INITIAL.raw()
        );
        assert_eq!(
            u64::from_ne_bytes(s_bytes[32..40].try_into().unwrap()),
            4096
        );
        assert_eq!(
            u64::from_ne_bytes(s_bytes[40..48].try_into().unwrap()),
            4096
        );
        assert_eq!(
            u64::from_ne_bytes(s_bytes[48..56].try_into().unwrap()),
            0xffff_8000
        );
        assert_eq!(u64::from_ne_bytes(s_bytes[56..64].try_into().unwrap()), 2);
    }

    #[test]
    fn asid_typed_round_trip_and_zero_unrepresentable() {
        use core::num::NonZeroU16;

        let request = request();
        let mut exchange = ForkStockExchange::new(request).unwrap();
        let asid = Asid::from_registry_allocation(NonZeroU16::new(42).unwrap());
        assert!(exchange.grant(
            0x20000,
            0x30000,
            0x100000000,
            NonZeroU64::new(1).unwrap(),
            lifecycle_arm(),
            Some(asid),
        ));
        assert_eq!(exchange._reserved, 42);
        let loan = exchange.take(request).unwrap().unwrap();
        assert_eq!(loan.asid, Some(asid));

        // When _reserved is 0, asid decodes to None (unrepresentable as 0-valued Asid)
        let mut exchange_zero = ForkStockExchange::new(request).unwrap();
        assert!(exchange_zero.grant(
            0x20000,
            0x30000,
            0x100000000,
            NonZeroU64::new(1).unwrap(),
            lifecycle_arm(),
            None,
        ));
        assert_eq!(exchange_zero._reserved, 0);
        let loan_zero = exchange_zero.take(request).unwrap().unwrap();
        assert_eq!(loan_zero.asid, None);
    }

    #[test]
    fn exec_adoption_receipt_is_consumed_once() {
        let receipt =
            carrick_core_abi::service::ExecAdoptionReceipt::checked(NonZeroU64::new(17).unwrap())
                .unwrap();
        let manifest = KernelVa::new(0x8000);
        let mut request =
            NativeExecAdoption::new(receipt, manifest, ExecPredecessorCustody::Replace).unwrap();
        let claimed = request.claim().unwrap();
        assert_eq!(claimed.receipt(), receipt);
        assert_eq!(claimed.manifest(), manifest);
        assert_eq!(claimed.predecessor(), ExecPredecessorCustody::Replace);
        claimed.accept();
        assert_eq!(request.take(receipt, manifest), Some(Ok(())));
        assert_eq!(request.take(receipt, manifest), None);
        assert_eq!(request.request(), None);
    }

    /// #3799: the ring's predecessor decision rides word 4 of the adoption
    /// record, at a pinned offset and encoding. A word naming neither
    /// decision is no request: the record stays pending and unclaimed.
    #[test]
    fn exec_adoption_carries_the_rings_predecessor_decision() {
        let receipt =
            carrick_core_abi::service::ExecAdoptionReceipt::checked(NonZeroU64::new(17).unwrap())
                .unwrap();
        let manifest = KernelVa::new(0x8000);
        assert_eq!(core::mem::size_of::<NativeExecAdoption>(), 64);
        assert_eq!(core::mem::align_of::<NativeExecAdoption>(), 64);
        for (custody, raw) in [
            (ExecPredecessorCustody::Replace, 0u64),
            (ExecPredecessorCustody::Retain, 1u64),
        ] {
            let mut request = NativeExecAdoption::new(receipt, manifest, custody).unwrap();
            assert_eq!(request.words[4], raw);
            assert_eq!(request.words[5..], [0, 0, 0]);
            assert_eq!(request.claim().unwrap().predecessor(), custody);
        }
        let mut forged =
            NativeExecAdoption::new(receipt, manifest, ExecPredecessorCustody::Retain).unwrap();
        forged.words[4] = 0x8000_0000_0000_0001;
        let before = forged.words;
        assert_eq!(forged.request(), None);
        assert!(forged.claim().is_none());
        assert_eq!(forged.words, before);
    }

    /// #3799: `PREDECESSOR_RETIRED` is bit 5 of the settlement's effects
    /// word, outside the obligations `COMPLETE` names (still `0x1f`): a
    /// settlement carries it or not without changing completeness, and no
    /// higher bit is a settlement word.
    #[test]
    fn predecessor_retired_rides_the_effects_word_outside_the_obligations() {
        assert_eq!(ExecCommitEffects::COMPLETE.bits(), 0x1f);
        assert_eq!(ExecCommitEffects::PREDECESSOR_RETIRED.bits(), 0x20);
        let retired = ExecCommitEffects::COMPLETE.with(ExecCommitEffects::PREDECESSOR_RETIRED);
        assert_eq!(ExecCommitEffects::from_bits(0x3f), Some(retired));
        assert!(retired.is_complete());
        assert!(!ExecCommitEffects::COMPLETE.contains(ExecCommitEffects::PREDECESSOR_RETIRED));
        assert!(!ExecCommitEffects::PREDECESSOR_RETIRED.is_complete());
        assert_eq!(ExecCommitEffects::from_bits(0x40), None);
        assert_eq!(ExecCommitEffects::from_bits(0x8000_0000_0000_0020), None);
        let predecessor = ReservationMm::new(0x8000_0041_0000_4100).unwrap();
        let successor = ReservationMm::new(0x8000_0051_0000_5100).unwrap();
        let record = NativeExecSettlement::new(predecessor, successor, retired);
        assert_eq!(record.words[4], 0x3f);
        assert_eq!(record.request(), Some((predecessor, successor, retired)));
    }

    #[test]
    fn exec_cancellation_receipt_is_consumed_once() {
        let receipt =
            carrick_core_abi::service::ExecAdoptionReceipt::checked(NonZeroU64::new(23).unwrap())
                .unwrap();
        let mut request = NativeExecCancellation::new(receipt);
        assert_eq!(request.request(), Some(receipt));
        assert!(request.accept());
        assert_eq!(request.take(receipt), Some(Ok(())));
        assert_eq!(request.take(receipt), None);
        assert_eq!(request.request(), None);
    }
}
