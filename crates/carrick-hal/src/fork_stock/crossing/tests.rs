//! The shared fork-stock crossing protocol, driven through a test-only
//! carrier (`cfg(test)`: no fake backend in production). Each case names
//! the protocol step it witnesses; the carriers' own production entries
//! (HVF `service_native_fork_stock`, x86 `service_fork_stock`) are
//! witnessed in their crates.

use std::vec::Vec;

use carrick_el1_abi::{ForkStockKind, VforkLifecycleKind};

use super::{
    ForkStockCrossing, ForkStockRoute, ForkStockServed, SettlementKind, serve_fork_stock_crossing,
};
use crate::fork_stock::GrantExecution;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Execution,
    Tag,
    Unrouted(Option<u64>),
    Unauthenticated(ForkStockRoute),
    Loan,
    Descriptor,
    Reserve,
    Settle(SettlementKind),
    Vfork(VforkLifecycleKind),
    Publish(bool),
}

#[derive(Debug, Eq, PartialEq)]
struct Served(bool);

impl ForkStockServed for Served {
    fn settled(&self) -> bool {
        self.0
    }
}

struct Carrier {
    execution: Option<GrantExecution>,
    tag: Option<u64>,
    /// Whether the custody step accepts its record.
    accepts: bool,
    steps: Vec<Step>,
}

impl Carrier {
    fn new(execution: Option<GrantExecution>, tag: Option<u64>, accepts: bool) -> Self {
        Self {
            execution,
            tag,
            accepts,
            steps: Vec::new(),
        }
    }

    fn custody(&mut self, step: Step) -> Result<Served, ()> {
        self.steps.push(step);
        Ok(Served(self.accepts))
    }
}

impl ForkStockCrossing for Carrier {
    type Error = ();
    type Served = Served;

    fn execution(&mut self) -> Result<Option<GrantExecution>, ()> {
        self.steps.push(Step::Execution);
        Ok(self.execution)
    }
    fn tag(&mut self) -> Result<Option<u64>, ()> {
        self.steps.push(Step::Tag);
        Ok(self.tag)
    }
    fn unrouted(&mut self, tag: Option<u64>) -> Result<Served, ()> {
        self.steps.push(Step::Unrouted(tag));
        Ok(Served(false))
    }
    fn unauthenticated(&mut self, route: ForkStockRoute) -> Result<Served, ()> {
        self.steps.push(Step::Unauthenticated(route));
        Ok(Served(false))
    }
    fn loan(&mut self, execution: GrantExecution) -> Result<Served, ()> {
        assert_eq!(Some(execution), self.execution);
        self.custody(Step::Loan)
    }
    fn descriptor(&mut self, execution: GrantExecution) -> Result<Served, ()> {
        assert_eq!(Some(execution), self.execution);
        self.custody(Step::Descriptor)
    }
    fn reserve(&mut self, execution: GrantExecution) -> Result<Served, ()> {
        assert_eq!(Some(execution), self.execution);
        self.custody(Step::Reserve)
    }
    fn settle(&mut self, execution: GrantExecution, kind: SettlementKind) -> Result<Served, ()> {
        assert_eq!(Some(execution), self.execution);
        self.custody(Step::Settle(kind))
    }
    fn vfork_lifecycle(
        &mut self,
        execution: GrantExecution,
        kind: VforkLifecycleKind,
    ) -> Result<Served, ()> {
        assert_eq!(Some(execution), self.execution);
        self.custody(Step::Vfork(kind))
    }
    fn publish_settled(&mut self, execution: GrantExecution, served: &Served) -> Result<(), ()> {
        assert_eq!(Some(execution), self.execution);
        self.steps.push(Step::Publish(served.0));
        Ok(())
    }
}

/// An execution with asymmetric high-bit identity words, so a truncated or
/// swapped field cannot compare equal.
fn execution() -> GrantExecution {
    crate::fork_stock::tests::execution(
        0x8000_0000_0000_7a5c,
        3,
        0x8000_0000_0000_0a11,
        0x0000_7f00_0040_3000,
    )
}

const ROUTES: [(u64, ForkStockRoute, Step); 7] = [
    (ForkStockKind::Loan.word(), ForkStockRoute::Loan, Step::Loan),
    (
        ForkStockKind::Descriptor.word(),
        ForkStockRoute::Descriptor,
        Step::Descriptor,
    ),
    (
        ForkStockKind::Reserve.word(),
        ForkStockRoute::Reserve,
        Step::Reserve,
    ),
    (
        ForkStockKind::Commit.word(),
        ForkStockRoute::Settle(SettlementKind::Commit),
        Step::Settle(SettlementKind::Commit),
    ),
    (
        ForkStockKind::Abort.word(),
        ForkStockRoute::Settle(SettlementKind::Abort),
        Step::Settle(SettlementKind::Abort),
    ),
    (
        VforkLifecycleKind::Lend.word(),
        ForkStockRoute::Vfork(VforkLifecycleKind::Lend),
        Step::Vfork(VforkLifecycleKind::Lend),
    ),
    (
        VforkLifecycleKind::Return.word(),
        ForkStockRoute::Vfork(VforkLifecycleKind::Return),
        Step::Vfork(VforkLifecycleKind::Return),
    ),
];

/// Every tag routes to exactly its own custody step, on the authenticated
/// execution, after authentication and decode.
#[test]
fn each_tag_routes_to_its_one_custody_step_after_authentication() {
    for (word, route, step) in ROUTES {
        assert_eq!(ForkStockRoute::decode(word), Some(route), "{word:#x}");
        let mut carrier = Carrier::new(Some(execution()), Some(word), true);
        let served = serve_fork_stock_crossing(&mut carrier).expect("served");
        assert_eq!(served, Served(true));
        let mut expected = std::vec![Step::Execution, Step::Tag, step];
        if matches!(route, ForkStockRoute::Settle(_)) {
            expected.push(Step::Publish(true));
        }
        assert_eq!(carrier.steps, expected, "{route:?}");
    }
}

/// Refusal: a routed record with no authenticated execution runs no
/// custody step and publishes no release.
#[test]
fn an_unauthenticated_record_is_refused_with_no_custody_step() {
    for (word, route, _) in ROUTES {
        let mut carrier = Carrier::new(None, Some(word), true);
        let served = serve_fork_stock_crossing(&mut carrier).expect("answered");
        assert_eq!(served, Served(false));
        assert_eq!(
            carrier.steps,
            [Step::Execution, Step::Tag, Step::Unauthenticated(route)],
            "{route:?}"
        );
    }
}

/// Refusal: a word neither record family names, and a missing record, are
/// answered unrouted, authenticated or not, with no custody step.
#[test]
fn an_unknown_or_missing_record_is_unrouted_with_no_custody_step() {
    // One bit off the loan's word, and the top bit flipped on the vfork
    // lend's: near misses, not zero.
    let unknown = [
        ForkStockKind::Loan.word() ^ 1,
        VforkLifecycleKind::Lend.word() ^ (1 << 63),
        0,
    ];
    for execution in [Some(execution()), None] {
        for tag in unknown.iter().copied().map(Some).chain([None]) {
            assert_eq!(tag.and_then(ForkStockRoute::decode), None);
            let mut carrier = Carrier::new(execution, tag, true);
            let served = serve_fork_stock_crossing(&mut carrier).expect("answered");
            assert_eq!(served, Served(false));
            assert_eq!(
                carrier.steps,
                [Step::Execution, Step::Tag, Step::Unrouted(tag)],
                "{tag:?}"
            );
        }
    }
}

/// Release: only a settled `Commit` or `Abort` publishes, after its custody
/// step; a refused settlement and every other route publish nothing.
#[test]
fn only_a_settled_commit_or_abort_publishes_its_release() {
    for (word, route, step) in ROUTES {
        let mut carrier = Carrier::new(Some(execution()), Some(word), false);
        let served = serve_fork_stock_crossing(&mut carrier).expect("served");
        assert_eq!(served, Served(false));
        assert_eq!(
            carrier.steps,
            [Step::Execution, Step::Tag, step],
            "a refused {route:?} publishes nothing"
        );
    }
}

/// A stock double for [`super::answer_vfork_lifecycle`]: it records each
/// step it is asked for and answers with the configured result.
struct VforkStock {
    lend: Result<(), carrick_el1_abi::ForkStockRefusal>,
    give_back: Result<(), crate::fork_stock::ForkStockServiceError>,
    asked: Vec<&'static str>,
}

impl super::VforkLifecycleStock for VforkStock {
    fn lend(
        &mut self,
        _: GrantExecution,
        _: carrick_el1_abi::VforkBorrower,
    ) -> Result<crate::fork_stock::LentLifecycleGrant, carrick_el1_abi::ForkStockRefusal> {
        self.asked.push("lend");
        // Only the stock issues a grant; the double only refuses.
        Err(self.lend.expect_err("the double only refuses a lend"))
    }

    fn give_back(
        &mut self,
        _: core::num::NonZeroU64,
        _: GrantExecution,
        _: carrick_el1_abi::VforkBorrower,
    ) -> Result<(), crate::fork_stock::ForkStockServiceError> {
        self.asked.push("give_back");
        core::mem::replace(&mut self.give_back, Ok(()))
    }
}

fn vfork_stock(
    lend: carrick_el1_abi::ForkStockRefusal,
    give_back: Result<(), crate::fork_stock::ForkStockServiceError>,
) -> VforkStock {
    VforkStock {
        lend: Err(lend),
        give_back,
        asked: Vec::new(),
    }
}

/// A record that is not a pending request of the routed kind (it changed
/// after its tag was routed) is malformed: unchanged, and the stock is
/// never asked.
#[test]
fn a_vfork_record_not_of_its_routed_kind_is_malformed_and_untouched() {
    use super::{VforkLifecycleAnswer, answer_vfork_lifecycle};
    use carrick_el1_abi::{ForkStockRefusal, VforkBorrower, VforkLifecycleExchange};
    let borrower = VforkBorrower::from_wire(0x8000_0003_7fff_fff1).unwrap();
    let id = core::num::NonZeroU64::new(0x5eed_0000_0000_0003).unwrap();
    for (record, routed) in [
        (
            VforkLifecycleExchange::lend(borrower),
            VforkLifecycleKind::Return,
        ),
        (
            VforkLifecycleExchange::return_loan(id, borrower),
            VforkLifecycleKind::Lend,
        ),
    ] {
        let mut stock = vfork_stock(ForkStockRefusal::Stale, Ok(()));
        let mut answered = record;
        assert_eq!(
            answer_vfork_lifecycle(&mut stock, execution(), routed, &mut answered),
            VforkLifecycleAnswer::Malformed
        );
        assert_eq!(answered, record, "a malformed record is never written");
        assert!(stock.asked.is_empty(), "no stock step: {:?}", stock.asked);
    }
}

/// Each stock refusal is typed in the record: a lend's own refusal, a
/// return's dirty record as `Inventory`, and any other return failure
/// (a foreign or unknown loan) as `Stale`.
#[test]
fn a_vfork_refusal_is_typed_in_the_record() {
    use super::{VforkLifecycleAnswer, answer_vfork_lifecycle};
    use crate::fork_stock::ForkStockServiceError;
    use carrick_el1_abi::{
        ForkCapacityResource, ForkStockRefusal, VforkBorrower, VforkLifecycleExchange,
    };
    let borrower = VforkBorrower::from_wire(0x8000_0003_7fff_fff1).unwrap();
    let id = core::num::NonZeroU64::new(0x5eed_0000_0000_0003).unwrap();
    let capacity = ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle);
    let mut stock = vfork_stock(capacity, Ok(()));
    let mut record = VforkLifecycleExchange::lend(borrower);
    assert_eq!(
        answer_vfork_lifecycle(
            &mut stock,
            execution(),
            VforkLifecycleKind::Lend,
            &mut record
        ),
        VforkLifecycleAnswer::Refused
    );
    assert_eq!(record.take_lend(), Some(Err(capacity)));
    assert_eq!(stock.asked, ["lend"]);
    for (error, refusal) in [
        (
            ForkStockServiceError::ExposedDirtyTable,
            ForkStockRefusal::Inventory,
        ),
        (ForkStockServiceError::LoanMismatch, ForkStockRefusal::Stale),
    ] {
        let label = format!("{error:?}");
        let mut stock = vfork_stock(ForkStockRefusal::Stale, Err(error));
        let mut record = VforkLifecycleExchange::return_loan(id, borrower);
        assert_eq!(
            answer_vfork_lifecycle(
                &mut stock,
                execution(),
                VforkLifecycleKind::Return,
                &mut record
            ),
            VforkLifecycleAnswer::Refused
        );
        assert_eq!(record.take_return(id), Some(Err(refusal)), "{label}");
        assert_eq!(stock.asked, ["give_back"]);
    }
    let mut stock = vfork_stock(ForkStockRefusal::Stale, Ok(()));
    let mut record = VforkLifecycleExchange::return_loan(id, borrower);
    assert_eq!(
        answer_vfork_lifecycle(
            &mut stock,
            execution(),
            VforkLifecycleKind::Return,
            &mut record
        ),
        VforkLifecycleAnswer::Served
    );
    assert_eq!(record.take_return(id), Some(Ok(())));
}
