//! The fork-stock crossing service, shared by every carrier (#3675 slice 2a).
//!
//! The ring's process venue asks its carrier for fork custody through one
//! crossing (`GRANT_OP_FORK_STOCK`): a typed record on the stopped CPU's own
//! kernel stack whose first word names the operation. Until this module each
//! carrier decoded that word and ordered the service itself (HVF in
//! `metadata_grant::service_native_fork_stock`, x86 in
//! `Cpl0AnonymousCustody::service_fork_stock`). Every carrier now runs this
//! one protocol and implements only its memory mechanics
//! ([`ForkStockCrossing`]):
//!
//! 1. **Authenticate, then decode.** The carrier names the stopped CPU's
//!    execution ([`ForkStockCrossing::execution`]) before it reads the
//!    record's tag, so no custody step ever runs on an unauthenticated
//!    request.
//! 2. **Route.** [`ForkStockRoute::decode`] is the venue's one tag table:
//!    the five fork-stock kinds and a borrowing vfork child's
//!    lifecycle-only kinds (#3799), which [`ForkStockKind::decode`] never
//!    accepts. A word neither table names is answered
//!    [`ForkStockCrossing::unrouted`] and touches no custody.
//! 3. **Refuse without authority.** A record that reached the venue with no
//!    authenticated execution is answered through
//!    [`ForkStockCrossing::unauthenticated`] (a typed `Stale` refusal in the
//!    record), and no custody step runs.
//! 4. **Serve.** Exactly one custody step runs for the route, on the
//!    authenticated execution.
//! 5. **Publish the settlement's release.** A served `Commit` or `Abort`
//!    ends the loan that named the parent. A settlement doorbell refused
//!    `ForkLoanPending` waits for exactly that release (#1369 slice 3, L1),
//!    so it is published after the custody step and only for a settled
//!    record ([`ForkStockServed::settled`]). A refused settlement publishes
//!    nothing: the loan still names the parent.
//!
//! The protocol is model-checked in `carrick-model`'s `fork_stock_crossing`
//! explorer step, with one seeded mutant per custody transition.

use std::num::NonZeroU64;

use carrick_el1_abi::{
    ForkLifecycleLoan, ForkStockExchange, ForkStockKind, ForkStockLoan, ForkStockRefusal,
    ForkStockSettlement, PortalForkRequest, VforkBorrower, VforkLifecycleExchange,
    VforkLifecycleKind,
};
use carrick_guest_arch::{KernelVa, RootGpa};

use super::frame_venue::{ForkFrameVenue, lifecycle_window, physical_ptr, tables_clean};
use super::{
    ForkCustodySink, ForkStockServiceError, GrantExecution, LentLifecycleGrant, LifecycleWindow,
};

/// How a fork loan's settlement ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettlementKind {
    Commit,
    Abort,
}

/// One routed fork-stock crossing record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForkStockRoute {
    /// A fork loan: tables, lifecycle record and control window.
    Loan,
    /// A descriptor settlement for a native child's table reply.
    Descriptor,
    /// Reserve the child's custody rows.
    Reserve,
    /// Commit or abort the loan.
    Settle(SettlementKind),
    /// A borrowing vfork child's lifecycle-only loan (#3799).
    Vfork(VforkLifecycleKind),
}

impl ForkStockRoute {
    /// The venue's tag table. `None` for a word neither record family names.
    pub fn decode(word: u64) -> Option<Self> {
        Some(match ForkStockKind::decode(word) {
            Some(ForkStockKind::Loan) => Self::Loan,
            Some(ForkStockKind::Descriptor) => Self::Descriptor,
            Some(ForkStockKind::Reserve) => Self::Reserve,
            Some(ForkStockKind::Commit) => Self::Settle(SettlementKind::Commit),
            Some(ForkStockKind::Abort) => Self::Settle(SettlementKind::Abort),
            None => Self::Vfork(VforkLifecycleKind::decode(word)?),
        })
    }
}

/// What one served record yields to its carrier.
pub trait ForkStockServed {
    /// The custody step settled the loan: its release is owed.
    fn settled(&self) -> bool;
}

/// A carrier's memory mechanics for the fork-stock crossing.
///
/// Each method is one custody step on the carrier's own stage 2 or EPT,
/// frame pool and stack-record access. The order, the authority checks and
/// the release are [`serve_fork_stock_crossing`]'s, never a carrier's.
pub trait ForkStockCrossing {
    /// A broken carrier invariant: fatal to the crossing, never a guest
    /// answer.
    type Error;
    /// What the crossing hands back to the carrier's trap loop.
    type Served: ForkStockServed;

    /// The stopped CPU's authenticated execution, or `None` when the
    /// crossing names none (a guest-visible `Stale` refusal).
    fn execution(&mut self) -> Result<Option<GrantExecution>, Self::Error>;
    /// The record's first word, or `None` when no complete record is
    /// retained at the crossing's address.
    fn tag(&mut self) -> Result<Option<u64>, Self::Error>;
    /// Answer a crossing whose record is missing or whose tag no route names.
    fn unrouted(&mut self, tag: Option<u64>) -> Result<Self::Served, Self::Error>;
    /// Refuse a routed record that names no authenticated execution, with
    /// no custody step.
    fn unauthenticated(&mut self, route: ForkStockRoute) -> Result<Self::Served, Self::Error>;
    /// Serve a fork loan.
    fn loan(&mut self, execution: GrantExecution) -> Result<Self::Served, Self::Error>;
    /// Settle a native child's descriptor reply.
    fn descriptor(&mut self, execution: GrantExecution) -> Result<Self::Served, Self::Error>;
    /// Reserve the child's custody rows.
    fn reserve(&mut self, execution: GrantExecution) -> Result<Self::Served, Self::Error>;
    /// Commit or abort the loan. The carrier re-reads the record and
    /// refuses one whose own settlement is not `kind` (a record that changed
    /// between the tag read and the custody step) as a malformed record.
    fn settle(
        &mut self,
        execution: GrantExecution,
        kind: SettlementKind,
    ) -> Result<Self::Served, Self::Error>;
    /// Lend or return a borrowing vfork child's lifecycle-only loan: the
    /// carrier copies the record in and out, and answers it with
    /// [`answer_vfork_lifecycle`].
    fn vfork_lifecycle(
        &mut self,
        execution: GrantExecution,
        kind: VforkLifecycleKind,
    ) -> Result<Self::Served, Self::Error>;
    /// Publish the release a settled loan owes its waiters (`PendingEdit`
    /// on the parent MM, and on the committed child where the carrier
    /// knows it).
    fn publish_settled(
        &mut self,
        execution: GrantExecution,
        served: &Self::Served,
    ) -> Result<(), Self::Error>;
}

/// Serve one fork-stock crossing on `carrier`, in the protocol's order.
pub fn serve_fork_stock_crossing<C: ForkStockCrossing + ?Sized>(
    carrier: &mut C,
) -> Result<C::Served, C::Error> {
    let execution = carrier.execution()?;
    let tag = carrier.tag()?;
    let Some(route) = tag.and_then(ForkStockRoute::decode) else {
        return carrier.unrouted(tag);
    };
    let Some(execution) = execution else {
        return carrier.unauthenticated(route);
    };
    let served = match route {
        ForkStockRoute::Loan => carrier.loan(execution)?,
        ForkStockRoute::Descriptor => carrier.descriptor(execution)?,
        ForkStockRoute::Reserve => carrier.reserve(execution)?,
        ForkStockRoute::Settle(kind) => carrier.settle(execution, kind)?,
        ForkStockRoute::Vfork(kind) => carrier.vfork_lifecycle(execution, kind)?,
    };
    if matches!(route, ForkStockRoute::Settle(_)) && served.settled() {
        carrier.publish_settled(execution, &served)?;
    }
    Ok(served)
}

/// How [`answer_vfork_lifecycle`] answered a record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VforkLifecycleAnswer {
    /// Lent (the grant is in the record) or returned.
    Served,
    /// A typed refusal is in the record; the stock is unchanged.
    Refused,
    /// The record is not a pending request of the routed kind, or no answer
    /// fits it: nothing was written and no custody step ran.
    Malformed,
}

/// A carrier's stock steps for a borrowing vfork child's lifecycle-only
/// loan (#3799). Only the lend's qualification is carrier mechanics (its
/// control capacity and the record's window); the dispatch, the binding to
/// the named borrower and the typed answer are [`answer_vfork_lifecycle`]'s.
pub trait VforkLifecycleStock {
    /// Lend a lifecycle record and control window to `borrower`, through
    /// [`super::ForkStock::lend_lifecycle`].
    fn lend(
        &mut self,
        execution: GrantExecution,
        borrower: VforkBorrower,
    ) -> Result<LentLifecycleGrant, ForkStockRefusal>;
    /// Return the loan the guest names `raw`, through
    /// [`super::ForkStock::return_lent_lifecycle_named`].
    fn give_back(
        &mut self,
        raw: NonZeroU64,
        execution: GrantExecution,
        borrower: VforkBorrower,
    ) -> Result<(), ForkStockServiceError>;
}

/// Answer one borrowing vfork child's lifecycle-only record of the routed
/// `kind` on the authenticated `execution`, in place. Every carrier serves
/// the record through this one function: a lend is granted or refused with
/// its typed refusal, and a return of a foreign, spent or unknown loan is
/// refused `Stale` (a record the carrier doesn't keep, `Inventory`), with
/// the loan as it was.
pub fn answer_vfork_lifecycle<S: VforkLifecycleStock + ?Sized>(
    stock: &mut S,
    execution: GrantExecution,
    kind: VforkLifecycleKind,
    record: &mut VforkLifecycleExchange,
) -> VforkLifecycleAnswer {
    // A served request always names an issued borrower: `kind` refuses a
    // record without one.
    let (Some(read), Some(borrower)) = (record.kind(), record.borrower()) else {
        return VforkLifecycleAnswer::Malformed;
    };
    if read != kind {
        return VforkLifecycleAnswer::Malformed;
    }
    let answered = match kind {
        VforkLifecycleKind::Lend => match stock.lend(execution, borrower) {
            Ok(grant) => record
                .grant(grant.id.raw(), grant.lifecycle, grant.control_base)
                .then_some(VforkLifecycleAnswer::Served),
            Err(refusal) => record
                .refuse(refusal)
                .then_some(VforkLifecycleAnswer::Refused),
        },
        VforkLifecycleKind::Return => {
            let returned = record
                .returned_id()
                .ok_or(ForkStockRefusal::Stale)
                .and_then(|raw| {
                    stock
                        .give_back(raw, execution, borrower)
                        .map_err(|error| match error {
                            ForkStockServiceError::ExposedDirtyTable => ForkStockRefusal::Inventory,
                            _ => ForkStockRefusal::Stale,
                        })
                });
            match returned {
                Ok(()) => record
                    .accept_return()
                    .then_some(VforkLifecycleAnswer::Served),
                Err(refusal) => record
                    .refuse(refusal)
                    .then_some(VforkLifecycleAnswer::Refused),
            }
        }
    };
    answered.unwrap_or(VforkLifecycleAnswer::Malformed)
}

/// The custody steps every carrier's fork-stock crossing runs on its own
/// stock, over its own frame venue (#4102 L6a-2 PR 3). Until this slice
/// they lived in HVF's crossing (`HvfForkStockCrossing`, and the cold
/// lifecycle qualification in `ForkStockHostCustody`), where soft A64 could
/// not reach them. A carrier keeps only the mechanics around a step: its
/// stock's lock, its table ledger, its control capacity and its quarantine
/// reclaim before a loan, and the parent's byte sources for a reserve.
impl<T: super::ChildAddressTags, C> super::ForkStock<T, C> {
    /// Lend a fork loan whose lifecycle record `resolve` qualifies cold, then
    /// publish the record's exact affinity aliases only once the stock has
    /// accepted the loan. A refused loan drops the unwritten qualification.
    /// The lifecycle window outlives this loan and its reclaim.
    pub fn loan_qualified(
        &mut self,
        ledger: &mut impl super::ForkTableLedger,
        execution: GrantExecution,
        exchange: &mut ForkStockExchange,
        resolve: impl FnOnce(ForkLifecycleLoan) -> Option<LifecycleWindow>,
    ) -> Result<ForkStockLoan, ForkStockRefusal> {
        let mut prepared = None;
        let result = self.loan(ledger, execution, exchange, |lifecycle| {
            prepared =
                resolve(lifecycle).and_then(|window| window.prepare_affinity_aliases(lifecycle));
            prepared.is_some()
        });
        if result.is_ok() {
            // An accepted loan consumed the successful cold qualification
            // above. A lost qualification refuses exposure and leaves the
            // pending loan retained by the stock until carrier teardown.
            let Some(prepared) = prepared else {
                let refusal = ForkStockRefusal::Inventory;
                exchange.refuse(refusal);
                return Err(refusal);
            };
            prepared.publish();
        }
        result
    }

    /// A borrowing vfork child's lifecycle-only loan (#3799), qualified
    /// exactly as [`Self::loan_qualified`] qualifies a fork loan's record:
    /// cold, with its affinity aliases prepared, and published only once
    /// lent.
    pub fn lend_lifecycle_qualified(
        &mut self,
        execution: GrantExecution,
        borrower: VforkBorrower,
        resolve: impl FnOnce(ForkLifecycleLoan) -> Option<LifecycleWindow>,
    ) -> Result<LentLifecycleGrant, ForkStockRefusal> {
        let mut prepared = None;
        let grant = self.lend_lifecycle(execution, borrower, |lifecycle| {
            prepared =
                resolve(lifecycle).and_then(|window| window.prepare_affinity_aliases(lifecycle));
            prepared.is_some()
        })?;
        // An accepted loan consumed the successful qualification above.
        match prepared {
            Some(prepared) => {
                prepared.publish();
                Ok(grant)
            }
            None => Err(ForkStockRefusal::Inventory),
        }
    }
}

/// Every page of `pages` resolves to host bytes through `venue`.
fn tables_resolvable(venue: &(impl ForkFrameVenue + ?Sized), pages: &[RootGpa]) -> bool {
    pages
        .iter()
        .all(|page| physical_ptr::<[u8; 4096]>(venue, page.address()).is_ok())
}

/// Serve a fork loan on `owner` (op 3, `Loan`): the cold-qualified loan over
/// the lifecycle window `venue` retains, with a refusal named on the
/// `el1-native-fork-stock-refusal` probe. `true` when the loan was granted.
///
/// # Safety
///
/// `venue` is the carrier `owner` serves: it retains, read-write and for the
/// carrier's life, the lifecycle extent the stock's records lie in and the
/// table arenas it loans, and the caller holds the stock's exclusion over
/// the loan's record for the whole call.
pub unsafe fn serve_loan<T: super::ChildAddressTags, C>(
    owner: &mut super::ForkStock<T, C>,
    ledger: &mut impl super::ForkTableLedger,
    venue: &(impl ForkFrameVenue + ?Sized),
    execution: GrantExecution,
    exchange: &mut ForkStockExchange,
) -> bool {
    let result = owner.loan_qualified(ledger, execution, exchange, |life| {
        // SAFETY: the caller's contract: `venue` retains the stock's
        // lifecycle extent read-write, under the stock's exclusion.
        unsafe { lifecycle_window(venue, life) }
    });
    if let Err(refusal) = result {
        report_fork_stock_refusal(
            exchange.request().map(|r| (r.binding, r.context)),
            Some(execution),
            &format!("{refusal:?}"),
        );
    }
    result.is_ok()
}

/// Reserve the child's custody on `owner` (op 3, `Reserve`): the loaned
/// tables must resolve and be clean in `venue`, and `retain` retains the
/// parent's custody rows. A custody retained and then refused goes to
/// `sink`. `true` when the stock admitted the custody.
///
/// # Safety
///
/// As [`serve_loan`]: `venue` retains the stock's loaned table arenas
/// read-write, and no published MM reaches the tables it checks.
pub unsafe fn serve_reserve<T: super::ChildAddressTags, C>(
    owner: &mut super::ForkStock<T, C>,
    venue: &(impl ForkFrameVenue + ?Sized),
    execution: GrantExecution,
    settlement: &mut ForkStockSettlement,
    retain: impl FnOnce(PortalForkRequest, KernelVa, u64) -> Result<C, ForkStockRefusal>,
    sink: &mut impl ForkCustodySink<C>,
) -> bool {
    let result = owner.reserve_custody(
        execution,
        settlement,
        |pages| tables_resolvable(venue, pages),
        // SAFETY: the stock checks only its own loaned tables, which the
        // caller's venue retains read-write before any published MM can
        // reach them.
        |pages| unsafe { tables_clean(venue, pages) },
        retain,
        sink,
    );
    if let Err(refusal) = &result {
        report_fork_stock_refusal(None, Some(execution), &format!("Reserve: {refusal:?}"));
    }
    result.is_ok()
}

/// Commit or abort a loan on `owner` (op 3, `Commit`/`Abort`). An abort's
/// admitted custody goes to `sink`. A refused settlement is answered in the
/// record: `Stale` for a stale execution, else `Invalid`. `true` when the
/// loan settled.
///
/// # Safety
///
/// As [`serve_loan`].
pub unsafe fn serve_settle<T: super::ChildAddressTags, C>(
    owner: &mut super::ForkStock<T, C>,
    ledger: &mut impl super::ForkTableLedger,
    venue: &(impl ForkFrameVenue + ?Sized),
    execution: GrantExecution,
    settlement: &mut ForkStockSettlement,
    sink: &mut impl ForkCustodySink<C>,
) -> bool {
    let window = owner.pending(execution).and_then(|pending| {
        // SAFETY: as in `serve_loan`; the carrier retains this extent.
        unsafe { lifecycle_window(venue, pending.lifecycle) }
    });
    let settled = owner.settle(
        ledger,
        execution,
        settlement,
        |pages| tables_resolvable(venue, pages),
        // SAFETY: as in `serve_reserve`.
        |pages| unsafe { tables_clean(venue, pages) },
        window,
        sink,
    );
    match settled {
        Ok(()) => true,
        Err(error) => {
            settlement.refuse(if error == ForkStockServiceError::StaleExecution {
                ForkStockRefusal::Stale
            } else {
                ForkStockRefusal::Invalid
            });
            false
        }
    }
}

/// Lend a borrowing vfork child's lifecycle-only loan on `owner` (op 3,
/// `VforkLend`, #3799), cold-qualified over the lifecycle window `venue`
/// retains, with a refusal named on the refusal probe. Records earlier vfork
/// children left referenced come back first (#4378). The carrier checks its
/// control capacity before the call.
///
/// # Safety
///
/// As [`serve_loan`].
pub unsafe fn serve_vfork_lend<T: super::ChildAddressTags, C>(
    owner: &mut super::ForkStock<T, C>,
    venue: &(impl ForkFrameVenue + ?Sized),
    execution: GrantExecution,
    borrower: VforkBorrower,
) -> Result<LentLifecycleGrant, ForkStockRefusal> {
    owner.settle_departed_lifecycles(|life| {
        // SAFETY: the caller's contract; the stock owns a departed record.
        unsafe { lifecycle_window(venue, life) }
            .is_some_and(|window| window.clear(life).is_cleared())
    });
    owner
        .lend_lifecycle_qualified(execution, borrower, |life| {
            // SAFETY: the caller's contract, as in `serve_loan`.
            unsafe { lifecycle_window(venue, life) }
        })
        .inspect_err(|refusal| {
            report_fork_stock_refusal(None, Some(execution), &format!("VforkLend: {refusal:?}"));
        })
}

/// Return the vfork lifecycle loan the guest names `raw` on `owner` (op 3,
/// `VforkReturn`): its record is cleared through the lifecycle window in
/// `venue` before it goes back to the stock, or departs while a CPU still
/// references it.
///
/// # Safety
///
/// As [`serve_loan`].
pub unsafe fn serve_vfork_return<T: super::ChildAddressTags, C>(
    owner: &mut super::ForkStock<T, C>,
    venue: &(impl ForkFrameVenue + ?Sized),
    raw: NonZeroU64,
    execution: GrantExecution,
    borrower: VforkBorrower,
) -> Result<(), ForkStockServiceError> {
    owner.return_lent_lifecycle_named(raw, execution, borrower, |life| {
        // SAFETY: as above.
        unsafe { lifecycle_window(venue, life) }
            .map_or(super::LifecycleClear::Foreign, |window| window.clear(life))
    })
}

/// Name a fork-stock refusal on the `el1-native-fork-stock-refusal` probe:
/// the record's own request beside the authenticated execution, if any.
pub fn report_fork_stock_refusal(
    request: Option<(
        carrick_core_abi::ExecutionBinding,
        carrick_guest_arch::AddressContext<carrick_guest_arch::RootGpa>,
    )>,
    execution: Option<super::GrantExecution>,
    reason: &str,
) {
    carrick_observability::probes::el1_native_fork_stock_refusal(
        reason,
        &format!("{:?}", request.map(|r| r.0)),
        &format!("{:?}", execution.map(|e| e.binding)),
        &format!("{:?}", request.map(|r| r.1)),
        &format!("{:?}", execution.map(|e| e.context)),
    );
}

#[cfg(test)]
mod tests;
