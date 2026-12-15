//! The AArch64 half of the shared fork-stock crossing (#3948 L6a-1, #4102).
//!
//! [`serve_fork_stock_crossing`](carrick_hal::fork_stock::crossing::serve_fork_stock_crossing)
//! owns the order and the authority checks of a fork-stock crossing, and a
//! carrier supplies its custody steps through
//! [`ForkStockCrossing`](carrick_hal::fork_stock::crossing::ForkStockCrossing).
//! On AArch64 the crossing's wire record lies on the stopped CPU's EL1
//! stack in the retained ABI region, its execution is the lane installed
//! under `TTBR0`, and its answer is the X0 `METADATA_GRANT_*` word. Those
//! are ISA mechanics every AArch64 carrier (HVF, soft) shares, so they live
//! here once:
//!
//! - [`StoppedForkCrossing`] authenticates the stopped lane, reads the
//!   record's tag and its typed wire records, and refuses a routed record
//!   that names no authenticated execution, with no custody step;
//! - [`ForkStockReply`] is the X0 answer;
//! - [`fork_custody_in_retained_region`] bounds a custody array in the
//!   retained bootstrap metadata and heap.
//!
//! A carrier keeps only its custody steps (loan, reserve, settle, the
//! descriptor settlement and the vfork lifecycle loan) over its own stage 2
//! and frame pool. Until #4102's L6a-1 moved them, these lived in
//! `carrick-vmm-hvf`'s `metadata_grant.rs`, where no other AArch64 carrier
//! could reach them.

use carrick_el1_abi::{
    ForkStockExchange, ForkStockRefusal, ForkStockSettlement, METADATA_GRANT_ERR_DENIED,
    METADATA_GRANT_ERR_INVALID, METADATA_GRANT_SUCCESS, NativeDescriptorSettlement,
    VforkLifecycleExchange,
};
use carrick_hal::fork_stock::GrantExecution;
use carrick_hal::fork_stock::crossing::{ForkStockRoute, ForkStockServed};

use crate::stopped_abi::{RetainedAbiRegion, abi_stack_ptr, abi_stack_record, stopped_execution};

/// The X0 answer of one AArch64 fork-stock crossing: `SUCCESS`, `DENIED`
/// or `INVALID`, and nothing else. No other crate can mint another word:
///
/// ```compile_fail,E0423
/// let _ = carrick_aarch64::fork_crossing::ForkStockReply(5);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkStockReply(u64);

impl ForkStockReply {
    /// The custody step served the record.
    pub const SUCCESS: Self = Self(METADATA_GRANT_SUCCESS);
    /// The record was answered with a typed refusal, or no live VM serves it.
    pub const DENIED: Self = Self(METADATA_GRANT_ERR_DENIED);
    /// No complete record, or a tag no route names: a malformed crossing.
    pub const INVALID: Self = Self(METADATA_GRANT_ERR_INVALID);

    /// `SUCCESS` for an accepted custody step, else `DENIED`.
    pub fn answered(accepted: bool) -> Self {
        if accepted {
            Self::SUCCESS
        } else {
            Self::DENIED
        }
    }

    /// The `METADATA_GRANT_*` word the carrier writes to X0.
    pub fn word(self) -> u64 {
        self.0
    }
}

impl ForkStockServed for ForkStockReply {
    fn settled(&self) -> bool {
        self.0 == METADATA_GRANT_SUCCESS
    }
}

/// Whether a custody array of `bytes` at `offset` in the retained EL1
/// region lies in the retained bootstrap metadata or the adjacent heap.
///
/// The EL1 allocator starts in retained bootstrap metadata, then uses the
/// adjacent heap. A fork before heap expansion may select either range; an
/// ABI stack or a fixed record below the bootstrap metadata never holds one.
pub fn fork_custody_in_retained_region(offset: usize, bytes: usize) -> bool {
    offset >= carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize
        && offset
            .checked_add(bytes)
            .is_some_and(|end| end <= carrick_el1_abi::EL1_REGION_SIZE as usize)
}

/// The wire records a fork-stock crossing names. Each is a `repr(C)` array
/// of words every bit pattern of which is valid, so a view of guest bytes
/// as one is sound. Sealed: no other type is read off a stopped stack here.
trait CrossingRecord: sealed::Sealed {}

mod sealed {
    pub trait Sealed {}
    impl Sealed for carrick_el1_abi::ForkStockExchange {}
    impl Sealed for carrick_el1_abi::ForkStockSettlement {}
    impl Sealed for carrick_el1_abi::NativeDescriptorSettlement {}
    impl Sealed for carrick_el1_abi::VforkLifecycleExchange {}
}

impl CrossingRecord for ForkStockExchange {}
impl CrossingRecord for ForkStockSettlement {}
impl CrossingRecord for NativeDescriptorSettlement {}
impl CrossingRecord for VforkLifecycleExchange {}

/// One stopped AArch64 CPU's fork-stock crossing: its record address on
/// that CPU's EL1 stack, the CPU the guest named, and the `TTBR0` it trapped
/// under.
///
/// Every view of the record borrows the crossing mutably, so one custody
/// step holds at most one live view of it. The views are the four wire
/// records a crossing names; no other type is read off the stopped stack:
///
/// ```compile_fail,E0624
/// fn read(crossing: &mut carrick_aarch64::fork_crossing::StoppedForkCrossing<'_>) {
///     let _ = crossing.record::<&'static str>();
/// }
/// ```
#[derive(Debug)]
pub struct StoppedForkCrossing<'a> {
    region: RetainedAbiRegion<'a>,
    cpu: carrick_guest_arch::CpuId,
    address: carrick_guest_arch::KernelVa,
    requested_cpu: u64,
    ttbr0: u64,
}

impl<'a> StoppedForkCrossing<'a> {
    /// The crossing `cpu` trapped with: the record at `address`, the CPU
    /// the guest named in its request (`requested_cpu`), and the CPU's
    /// `TTBR0`.
    ///
    /// Safe code cannot build one, so it cannot hold two crossings over one
    /// record and alias their views:
    ///
    /// ```compile_fail,E0133
    /// use carrick_aarch64::fork_crossing::StoppedForkCrossing;
    /// use carrick_aarch64::stopped_abi::RetainedAbiRegion;
    /// fn forge<'a>(
    ///     region: RetainedAbiRegion<'a>,
    ///     cpu: carrick_guest_arch::CpuId,
    ///     address: carrick_guest_arch::KernelVa,
    /// ) -> StoppedForkCrossing<'a> {
    ///     StoppedForkCrossing::new(region, cpu, address, u64::from(cpu.raw()), 0)
    /// }
    /// ```
    ///
    /// Nor can it take the region back out of a crossing to read the record
    /// beside a live view:
    ///
    /// ```compile_fail,E0599
    /// fn leak(crossing: &carrick_aarch64::fork_crossing::StoppedForkCrossing<'_>) {
    ///     let _ = crossing.region();
    /// }
    /// ```
    ///
    /// One crossing holds at most one live view of its record:
    ///
    /// ```compile_fail,E0499
    /// fn alias(crossing: &mut carrick_aarch64::fork_crossing::StoppedForkCrossing<'_>) {
    ///     let exchange = crossing.exchange();
    ///     let settlement = crossing.settlement();
    ///     drop((exchange, settlement));
    /// }
    /// ```
    ///
    /// # Safety
    ///
    /// `cpu` is synchronously stopped in this crossing for as long as the
    /// crossing lives, and `region` is the retained EL1 region its stack
    /// lies in. No other access to the wire record at `address` on `cpu`'s
    /// stack (another crossing, a stopped-stack reader, the guest) may
    /// overlap a view this crossing returns.
    pub unsafe fn new(
        region: RetainedAbiRegion<'a>,
        cpu: carrick_guest_arch::CpuId,
        address: carrick_guest_arch::KernelVa,
        requested_cpu: u64,
        ttbr0: u64,
    ) -> Self {
        Self {
            region,
            cpu,
            address,
            requested_cpu,
            ttbr0,
        }
    }

    /// The stopped CPU.
    pub fn cpu(&self) -> carrick_guest_arch::CpuId {
        self.cpu
    }

    /// The stopped CPU's authenticated execution: only when the guest named
    /// this CPU, and only for the issued lane whose installed MM's live
    /// root is `TTBR0`.
    pub fn execution(&self) -> Option<GrantExecution> {
        (self.requested_cpu == u64::from(self.cpu.raw()))
            .then(|| stopped_execution(self.region, self.cpu, self.ttbr0))
            .flatten()
    }

    /// The record's first word, if a complete aligned word lies on this
    /// CPU's own stack at the crossing's address.
    pub fn tag(&self) -> Option<u64> {
        abi_stack_record::<u64>(self.region, self.cpu, self.address).copied()
    }

    /// The answer to a crossing whose record is missing or whose tag no
    /// route names: a malformed crossing, with no record written.
    pub fn unrouted(&self) -> ForkStockReply {
        ForkStockReply::INVALID
    }

    /// The crossing's complete record of type `T`, exclusively retained on
    /// the stopped CPU's stack for the synchronous crossing.
    fn record<T: CrossingRecord>(&mut self) -> Option<&mut T> {
        let pointer = abi_stack_ptr::<T>(self.region, self.cpu, self.address)?;
        // SAFETY: `new`'s contract keeps `cpu` stopped and every other access
        // to this record off it while a view lives; `T` is a sealed all-words
        // wire record, and `&mut self` keeps this the crossing's only view.
        Some(unsafe { &mut *pointer })
    }

    /// The fork loan record.
    pub fn exchange(&mut self) -> Option<&mut ForkStockExchange> {
        self.record()
    }

    /// The reserve, commit or abort settlement record.
    pub fn settlement(&mut self) -> Option<&mut ForkStockSettlement> {
        self.record()
    }

    /// A native child's descriptor settlement record.
    pub fn descriptor_settlement(&mut self) -> Option<&mut NativeDescriptorSettlement> {
        self.record()
    }

    /// A borrowing vfork child's lifecycle loan record.
    pub fn vfork_exchange(&mut self) -> Option<&mut VforkLifecycleExchange> {
        self.record()
    }

    /// Refuse a routed record that names no authenticated execution, with
    /// no custody step: each record answers a typed `Stale` refusal (a
    /// descriptor settlement its own refusal), and the crossing `DENIED`.
    /// A route whose record is missing is `INVALID`.
    pub fn refuse_unauthenticated(&mut self, route: ForkStockRoute) -> ForkStockReply {
        match route {
            ForkStockRoute::Loan => {
                let Some(exchange) = self.exchange() else {
                    return ForkStockReply::INVALID;
                };
                carrick_hal::fork_stock::crossing::report_fork_stock_refusal(
                    exchange.request().map(|r| (r.binding, r.context)),
                    None,
                    "NoLiveExecution",
                );
                exchange.refuse(ForkStockRefusal::Stale);
            }
            ForkStockRoute::Descriptor => {
                let Some(settlement) = self.descriptor_settlement() else {
                    return ForkStockReply::INVALID;
                };
                settlement.refuse();
            }
            ForkStockRoute::Reserve | ForkStockRoute::Settle(_) => {
                let Some(settlement) = self.settlement() else {
                    return ForkStockReply::INVALID;
                };
                if route == ForkStockRoute::Reserve {
                    carrick_hal::fork_stock::crossing::report_fork_stock_refusal(
                        None,
                        None,
                        "Reserve: NoLiveExecution",
                    );
                }
                settlement.refuse(ForkStockRefusal::Stale);
            }
            ForkStockRoute::Vfork(_) => {
                let Some(record) = self.vfork_exchange() else {
                    return ForkStockReply::INVALID;
                };
                record.refuse(ForkStockRefusal::Stale);
            }
        }
        ForkStockReply::DENIED
    }
}

#[cfg(test)]
#[path = "fork_crossing_tests.rs"]
mod tests;
