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

use carrick_el1_abi::{ForkStockKind, VforkLifecycleKind};

use super::GrantExecution;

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
    /// Commit or abort the loan.
    fn settle(
        &mut self,
        execution: GrantExecution,
        kind: SettlementKind,
    ) -> Result<Self::Served, Self::Error>;
    /// Lend or return a borrowing vfork child's lifecycle-only loan.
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

#[cfg(test)]
mod tests;
