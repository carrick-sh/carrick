#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The lifecycle-only loan (#3799): a borrowing vfork child draws a
//! lifecycle record and a control window, and nothing a fork loan carries
//! besides them. Each "only" and "refuses" claim has a negative witness
//! here that leaves the stock unchanged.

use super::super::tests::{execution, loan, parent, stock};
use super::*;
use crate::fork_stock::UntaggedRoots;

/// A child running on the parent's MM: another task and CPU, same MM.
fn borrower() -> GrantExecution {
    let parent = parent();
    execution(42, 1, parent.context.mm.raw().get(), 0x1000)
}

/// A process on another MM.
fn foreign() -> GrantExecution {
    execution(43, 2, 999, 0x9000)
}

#[test]
fn a_vfork_lifecycle_loan_draws_no_tables_and_no_fork_loan() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    let tables = stock.table_stock().len();
    let grant = stock.lend_lifecycle(parent(), |_| true).unwrap();
    let counters = stock.counters();
    assert_eq!(counters.lifecycle_loans, 1);
    assert_eq!(counters.loans, 0, "a vfork must not take a fork loan");
    assert_eq!(stock.table_stock().len(), tables, "a vfork draws no tables");
    assert_eq!(stock.lifecycle_stock().len(), 1);
    assert_eq!(stock.lent_lifecycles(), 1);
    assert!(stock.pending(parent()).is_none(), "no fork loan is pending");
    // The lender can still fork while its vfork child holds the record.
    loan(&mut stock, parent(), 302, 2, 1).unwrap();
    assert_ne!(
        stock.pending(parent()).unwrap().lifecycle,
        grant.lifecycle,
        "the fork loan got a distinct record"
    );
}

#[test]
fn the_borrowing_child_returns_its_cleared_record_once() {
    let mut stock = stock(UntaggedRoots, 8, 1);
    let grant = stock.lend_lifecycle(parent(), |_| true).unwrap();
    assert!(stock.lifecycle_stock().is_empty());
    let mut cleared = None;
    stock
        .return_lent_lifecycle(grant.id, borrower(), |record| {
            cleared = Some(record);
            true
        })
        .unwrap();
    assert_eq!(cleared, Some(grant.lifecycle));
    assert_eq!(stock.lifecycle_stock(), &[grant.lifecycle]);
    assert_eq!(stock.lent_lifecycles(), 0);
    assert_eq!(stock.counters().lifecycle_loan_returns, 1);
    // A second return of the same loan is refused and changes nothing.
    assert_eq!(
        stock.return_lent_lifecycle(grant.id, borrower(), |_| true),
        Err(ForkStockServiceError::LoanMismatch)
    );
    assert_eq!(stock.lifecycle_stock(), &[grant.lifecycle]);
    assert_eq!(stock.counters().lifecycle_loan_returns, 1);
    // The returned record and window are reissued.
    let again = stock.lend_lifecycle(parent(), |_| true).unwrap();
    assert_eq!(again.lifecycle, grant.lifecycle);
    assert_eq!(again.control_base, grant.control_base);
    assert_ne!(again.id, grant.id);
}

#[test]
fn only_an_execution_on_the_lenders_mm_returns_the_loan() {
    let mut stock = stock(UntaggedRoots, 8, 1);
    let grant = stock.lend_lifecycle(parent(), |_| true).unwrap();
    let mut cleared = false;
    assert_eq!(
        stock.return_lent_lifecycle(grant.id, foreign(), |_| {
            cleared = true;
            true
        }),
        Err(ForkStockServiceError::LoanMismatch)
    );
    assert!(!cleared, "a foreign MM never clears the lent record");
    assert_eq!(stock.lent_lifecycles(), 1);
    assert!(stock.lifecycle_stock().is_empty());
    assert_eq!(stock.counters().lifecycle_loan_returns, 0);
    // The lender itself (aborting an unpublished child) may return it.
    stock
        .return_lent_lifecycle(grant.id, parent(), |_| true)
        .unwrap();
    assert_eq!(stock.lent_lifecycles(), 0);
}

#[test]
fn an_unknown_loan_id_is_refused_without_change() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    let grant = stock.lend_lifecycle(parent(), |_| true).unwrap();
    let unknown = LifecycleLoanId(grant.id.raw().checked_add(17).unwrap());
    assert_eq!(
        stock.return_lent_lifecycle(unknown, borrower(), |_| true),
        Err(ForkStockServiceError::LoanMismatch)
    );
    assert_eq!(stock.lent_lifecycles(), 1);
    assert_eq!(stock.lifecycle_stock().len(), 1);
}

#[test]
fn a_record_that_cannot_be_cleared_stays_lent() {
    let mut stock = stock(UntaggedRoots, 8, 1);
    let grant = stock.lend_lifecycle(parent(), |_| true).unwrap();
    assert_eq!(
        stock.return_lent_lifecycle(grant.id, borrower(), |_| false),
        Err(ForkStockServiceError::ExposedDirtyTable)
    );
    assert_eq!(stock.lent_lifecycles(), 1);
    assert!(
        stock.lifecycle_stock().is_empty(),
        "a dirty record is never reissued"
    );
    stock
        .return_lent_lifecycle(grant.id, borrower(), |_| true)
        .unwrap();
    assert_eq!(stock.lifecycle_stock(), &[grant.lifecycle]);
}

#[test]
fn exhausted_lifecycle_records_refuse_a_vfork_as_counted_capacity() {
    let mut stock = stock(UntaggedRoots, 8, 1);
    stock.lend_lifecycle(parent(), |_| true).unwrap();
    assert_eq!(
        stock.lend_lifecycle(parent(), |_| true),
        Err(ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle))
    );
    let counters = stock.counters();
    assert_eq!(counters.capacity_refusals, 1);
    assert_eq!(
        counters
            .capacity_by_resource
            .get(ForkCapacityResource::Lifecycle),
        1
    );
    assert_eq!(counters.lifecycle_loans, 1);
}

#[test]
fn a_dirty_record_is_withdrawn_and_the_vfork_refused_as_inventory() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    let controls = stock.controls.len();
    assert_eq!(
        stock.lend_lifecycle(parent(), |_| false),
        Err(ForkStockRefusal::Inventory)
    );
    assert_eq!(
        stock.lifecycle_stock().len(),
        1,
        "the dirty record is withdrawn"
    );
    assert_eq!(stock.controls.len(), controls, "its control window returns");
    assert_eq!(stock.lent_lifecycles(), 0);
    let counters = stock.counters();
    assert_eq!(counters.withdrawn_lifecycles, 1);
    assert_eq!(counters.inventory_refusals, 1);
    assert_eq!(counters.lifecycle_loans, 0);
}

#[test]
fn a_wire_id_names_only_a_live_loan() {
    let mut stock = stock(UntaggedRoots, 8, 1);
    let grant = stock.lend_lifecycle(parent(), |_| true).unwrap();
    assert_eq!(stock.lent_lifecycle_id(grant.id.raw()), Some(grant.id));
    let unknown = grant.id.raw().checked_add(1).unwrap();
    assert_eq!(stock.lent_lifecycle_id(unknown), None);
    stock
        .return_lent_lifecycle(grant.id, borrower(), |_| true)
        .unwrap();
    assert_eq!(stock.lent_lifecycle_id(grant.id.raw()), None, "returned");
}

/// The ARM carriers' stock tags every fork child with an ASID: a vfork
/// child runs under its lender's ASID and must take none.
#[test]
fn an_asid_tagged_vfork_loan_takes_no_address_tag() {
    use crate::asid::AsidAllocator;
    let asids = AsidAllocator::with_limit_for_tests(1);
    let mut stock = stock(asids.clone(), 8, 2);
    let grant = stock.lend_lifecycle(parent(), |_| true).unwrap();
    // The one ASID is still free for a real fork.
    loan(&mut stock, parent(), 302, 2, 1).unwrap();
    assert!(stock.tags().allocate().is_err(), "the fork took the only ASID");
    stock
        .return_lent_lifecycle(grant.id, borrower(), |_| true)
        .unwrap();
    assert_eq!(stock.counters().lifecycle_loan_returns, 1);
}
