#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The lifecycle-only loan (#3799): a borrowing vfork child draws a
//! lifecycle record and a control window, and nothing a fork loan carries
//! besides them. Each "only" and "refuses" claim has a negative witness
//! here that leaves the stock unchanged.

use std::cell::RefCell;

use carrick_el1_abi::El1MmHandle;
use carrick_guest_arch::ContextGeneration;

use super::super::tests::{
    CARRIER, MetadataBytes, child_of, commit, execution, loan, mm, page, parent, reclaim, retire,
    stock, x86_lifecycles,
};
use super::*;
use crate::fork_stock::{ExecCommit, ExecPredecessorForm, UntaggedRoots};

/// The borrowing child's task word: task 0x7fff_fff1, serial 0x8000_0003,
/// high bits in both halves.
fn child() -> VforkBorrower {
    VforkBorrower::from_wire(0x8000_0003_7fff_fff1).unwrap()
}

/// Another vfork child (a sibling thread's), or another incarnation.
fn other_child() -> VforkBorrower {
    VforkBorrower::from_wire(0x8000_0004_7fff_fff1).unwrap()
}

/// A child running on the parent's MM: another task and CPU, same MM.
fn borrower() -> GrantExecution {
    let parent = parent();
    execution(42, 1, parent.context.mm.raw().get(), 0x1000)
}

/// The run root's MM.
fn parent_mm() -> carrick_el1_abi::ReservationMm {
    mm(parent().context.mm.raw().get())
}

/// A process on another MM.
fn foreign() -> GrantExecution {
    execution(43, 2, 999, 0x9000)
}

#[test]
fn a_vfork_lifecycle_loan_draws_no_tables_and_no_fork_loan() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    let tables = stock.table_stock().len();
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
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
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    assert!(stock.lifecycle_stock().is_empty());
    let mut cleared = None;
    stock
        .return_lent_lifecycle(grant.id, borrower(), child(), |record| {
            cleared = Some(record);
            LifecycleClear::Cleared
        })
        .unwrap();
    assert_eq!(cleared, Some(grant.lifecycle));
    assert_eq!(stock.lifecycle_stock(), &[grant.lifecycle]);
    assert_eq!(stock.lent_lifecycles(), 0);
    assert_eq!(stock.counters().lifecycle_loan_returns, 1);
    // A second return of the same loan is refused and changes nothing.
    assert_eq!(
        stock.return_lent_lifecycle(grant.id, borrower(), child(), |_| LifecycleClear::Cleared),
        Err(ForkStockServiceError::LoanMismatch)
    );
    assert_eq!(stock.lifecycle_stock(), &[grant.lifecycle]);
    assert_eq!(stock.counters().lifecycle_loan_returns, 1);
    // The returned record and window are reissued.
    let again = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    assert_eq!(again.lifecycle, grant.lifecycle);
    assert_eq!(again.control_base, grant.control_base);
    assert_ne!(again.id, grant.id);
}

#[test]
fn only_an_execution_on_the_lenders_mm_returns_the_loan() {
    let mut stock = stock(UntaggedRoots, 8, 1);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    let mut cleared = false;
    assert_eq!(
        stock.return_lent_lifecycle(grant.id, foreign(), child(), |_| {
            cleared = true;
            LifecycleClear::Cleared
        }),
        Err(ForkStockServiceError::LoanMismatch)
    );
    assert!(!cleared, "a foreign MM never clears the lent record");
    assert_eq!(stock.lent_lifecycles(), 1);
    assert!(stock.lifecycle_stock().is_empty());
    assert_eq!(stock.counters().lifecycle_loan_returns, 0);
    // The lender itself (aborting an unpublished child) may return it.
    stock
        .return_lent_lifecycle(grant.id, parent(), child(), |_| LifecycleClear::Cleared)
        .unwrap();
    assert_eq!(stock.lent_lifecycles(), 0);
}

#[test]
fn an_unknown_loan_id_is_refused_without_change() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    let unknown = LifecycleLoanId(grant.id.raw().checked_add(17).unwrap());
    assert_eq!(
        stock.return_lent_lifecycle(unknown, borrower(), child(), |_| LifecycleClear::Cleared),
        Err(ForkStockServiceError::LoanMismatch)
    );
    assert_eq!(stock.lent_lifecycles(), 1);
    assert_eq!(stock.lifecycle_stock().len(), 1);
}

#[test]
fn a_record_that_cannot_be_cleared_stays_lent() {
    let mut stock = stock(UntaggedRoots, 8, 1);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    assert_eq!(
        stock.return_lent_lifecycle(grant.id, borrower(), child(), |_| LifecycleClear::Foreign),
        Err(ForkStockServiceError::ExposedDirtyTable)
    );
    assert_eq!(stock.lent_lifecycles(), 1);
    assert!(
        stock.lifecycle_stock().is_empty(),
        "a dirty record is never reissued"
    );
    stock
        .return_lent_lifecycle(grant.id, borrower(), child(), |_| LifecycleClear::Cleared)
        .unwrap();
    assert_eq!(stock.lifecycle_stock(), &[grant.lifecycle]);
}

/// The child's control slot in its lent record.
fn lent_slot<'a>(
    window: crate::fork_stock::LifecycleWindow,
    record: ForkLifecycleLoan,
) -> &'a carrick_el1_abi::ThreadControlSlot {
    let ranges = window.ranges(record).unwrap();
    // SAFETY: in-window test bytes, aligned for the slot, whose fields are
    // all atomic; every caller keeps the bytes past its last use.
    unsafe { &*ranges[1].0.cast::<carrick_el1_abi::ThreadControlSlot>() }
}

/// #4378: a vfork child exits while another CPU still holds its control
/// slot. Its return is accepted, as `exit` is on Linux while another holder
/// keeps the task struct; the record itself waits, untouched and never lent
/// again, until that reference drops, and the drain that reclaims an
/// ordinary child's record then returns it cleared. On main the return was
/// refused, which the ring treats as a broken loan and ends the run.
#[test]
fn a_returned_record_another_cpu_still_references_waits_for_the_drain() {
    let mut bytes = MetadataBytes::new();
    let window = bytes.window();
    let mut stock = ForkStock::new(
        CARRIER,
        super::super::ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            vec![page(0x20_0000)],
            crate::fork_stock::TableReserve::EMPTY,
            x86_lifecycles(1),
        )
        .unwrap();
    let drain = |stock: &mut ForkStock<UntaggedRoots>| {
        stock
            .reclaim(
                &mut crate::fork_stock::NoTableLedger,
                parent_mm(),
                |_| None,
                |_| true,
                |life| window.clear(life).is_cleared(),
                |_| unreachable!("no child MM is quarantined"),
                &mut crate::fork_stock::DropReleases::new(CARRIER),
            )
            .unwrap()
    };
    let grant = stock
        .lend_lifecycle(parent(), child(), |life| window.is_zero(life))
        .unwrap();
    let slot = lent_slot(window, grant.lifecycle);
    assert!(slot.publish_visible_tid(42));
    let elsewhere = carrick_el1_abi::MemberControlCustody::retain(slot).unwrap();
    elsewhere.commit_registration();

    assert_eq!(
        stock.return_lent_lifecycle(grant.id, borrower(), child(), |life| window.clear(life)),
        Ok(()),
        "a child's exit does not depend on another CPU's reference to its slot"
    );
    assert_eq!(stock.lent_lifecycles(), 0, "the loan ended with the child");
    assert_eq!(stock.counters().lifecycle_loan_returns, 1);
    assert_eq!(
        stock.return_lent_lifecycle(grant.id, borrower(), child(), |life| window.clear(life)),
        Err(ForkStockServiceError::LoanMismatch),
        "the ended loan can't be returned again"
    );
    // While the reference lives the record is neither written nor reissued.
    assert_eq!(drain(&mut stock), 0);
    assert_eq!(
        slot.visible_tid(),
        Some(42),
        "a referenced slot is not scrubbed"
    );
    assert!(stock.has_quarantine(), "the record still waits for a drain");
    assert_eq!(
        stock.set_carrier(NonZeroU64::new(CARRIER.get() + 1).unwrap()),
        Err(ForkStockServiceError::CustodyHeld),
        "a departed record is still this carrier's"
    );
    assert_eq!(
        stock.lend_lifecycle(parent(), other_child(), |_| {
            unreachable!("a referenced record is never offered")
        }),
        Err(ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle))
    );
    drop(elsewhere);
    assert_eq!(drain(&mut stock), 1, "the drain returns the record");
    assert!(!stock.has_quarantine());
    assert!(window.is_zero(grant.lifecycle));
    assert_eq!(stock.lifecycle_stock(), &[grant.lifecycle]);
    let again = stock
        .lend_lifecycle(parent(), other_child(), |life| window.is_zero(life))
        .unwrap();
    assert_eq!(again.lifecycle, grant.lifecycle);
    assert_eq!(again.control_base, grant.control_base);
}

/// A record outside the carrier's window is no record it can clear, however
/// often it asks: the return stays refused, and the loan as it was.
#[test]
fn a_returned_record_outside_the_window_is_refused_not_deferred() {
    let mut bytes = MetadataBytes::new();
    let mut elsewhere = MetadataBytes::new();
    let window = bytes.window();
    let foreign = elsewhere.window_at(0x7000_0000_0000);
    let mut stock: ForkStock<UntaggedRoots> = ForkStock::new(
        CARRIER,
        super::super::ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            vec![page(0x20_0000)],
            crate::fork_stock::TableReserve::EMPTY,
            x86_lifecycles(1),
        )
        .unwrap();
    let grant = stock
        .lend_lifecycle(parent(), child(), |life| window.is_zero(life))
        .unwrap();
    assert_eq!(
        stock.return_lent_lifecycle(grant.id, borrower(), child(), |life| foreign.clear(life)),
        Err(ForkStockServiceError::ExposedDirtyTable)
    );
    assert_eq!(stock.lent_lifecycles(), 1);
    assert!(!stock.has_quarantine());
    assert_eq!(stock.counters().lifecycle_loan_returns, 0);
}

#[test]
fn exhausted_lifecycle_records_refuse_a_vfork_as_counted_capacity() {
    let mut stock = stock(UntaggedRoots, 8, 1);
    stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    assert_eq!(
        stock.lend_lifecycle(parent(), other_child(), |_| true),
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
        stock.lend_lifecycle(parent(), child(), |_| false),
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
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    assert_eq!(stock.lent_lifecycle_id(grant.id.raw()), Some(grant.id));
    let unknown = grant.id.raw().checked_add(1).unwrap();
    assert_eq!(stock.lent_lifecycle_id(unknown), None);
    stock
        .return_lent_lifecycle(grant.id, borrower(), child(), |_| LifecycleClear::Cleared)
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
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    // The one ASID is still free for a real fork.
    loan(&mut stock, parent(), 302, 2, 1).unwrap();
    assert!(
        stock.tags().allocate().is_err(),
        "the fork took the only ASID"
    );
    stock
        .return_lent_lifecycle(grant.id, borrower(), child(), |_| LifecycleClear::Cleared)
        .unwrap();
    assert_eq!(stock.counters().lifecycle_loan_returns, 1);
}

// --- #3804 review P0-1: the loan binds the lender's exact context and the
// borrower, never a numeric MM alone ---

/// `exec` on the same numeric MM under another root incarnation: a later
/// owner that reused the number.
fn reincarnated(exec: GrantExecution) -> GrantExecution {
    let mut context = exec.context;
    context.generation = ContextGeneration::new(NonZeroU64::new(0x8000_0000_0000_0002).unwrap());
    GrantExecution::new(exec.cpu, exec.binding, context)
}

/// `exec` on the same numeric MM but another root.
fn rerooted(exec: GrantExecution) -> GrantExecution {
    let mut context = exec.context;
    context.root = page(0x8000_0000_0010_0000);
    GrantExecution::new(exec.cpu, exec.binding, context)
}

/// `exec` with an unissued binding (no task), or one issued for another MM.
fn unbound(exec: GrantExecution) -> GrantExecution {
    let mut binding = exec.binding;
    binding.task = carrick_el1_abi::EntryTaskKey::from_raw(0);
    GrantExecution::new(exec.cpu, binding, exec.context)
}

fn misbound(exec: GrantExecution) -> GrantExecution {
    let mut binding = exec.binding;
    binding.mm = carrick_el1_abi::EntryMmKey::from_raw(0x8000_0000_0000_0999);
    GrantExecution::new(exec.cpu, binding, exec.context)
}

#[test]
fn only_the_lenders_exact_context_and_borrower_return_the_loan() {
    let mut stock = stock(UntaggedRoots, 8, 1);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    let before = stock.counters();
    for (why, on, named) in [
        (
            "another root incarnation",
            reincarnated(borrower()),
            child(),
        ),
        ("another root", rerooted(borrower()), child()),
        ("an unissued binding", unbound(borrower()), child()),
        ("a binding of another MM", misbound(borrower()), child()),
        ("another borrower", borrower(), other_child()),
    ] {
        let mut cleared = false;
        assert_eq!(
            stock.return_lent_lifecycle(grant.id, on, named, |_| {
                cleared = true;
                LifecycleClear::Cleared
            }),
            Err(ForkStockServiceError::LoanMismatch),
            "{why}"
        );
        assert!(!cleared, "{why}: the record was touched");
        assert_eq!(stock.lent_lifecycles(), 1, "{why}");
        assert!(stock.lifecycle_stock().is_empty(), "{why}");
        assert_eq!(stock.counters(), before, "{why}");
    }
    stock
        .return_lent_lifecycle(grant.id, borrower(), child(), |_| LifecycleClear::Cleared)
        .unwrap();
    assert_eq!(stock.lent_lifecycles(), 0);
}

#[test]
fn a_lend_from_an_unbound_or_mismatched_execution_is_refused_stale() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    let tables = stock.table_stock().len();
    for (why, on) in [
        ("an unissued binding", unbound(parent())),
        ("a binding of another MM", misbound(parent())),
    ] {
        assert_eq!(
            stock.lend_lifecycle(on, child(), |_| true),
            Err(ForkStockRefusal::Stale),
            "{why}"
        );
    }
    assert_eq!(stock.lent_lifecycles(), 0);
    assert_eq!(stock.lifecycle_stock().len(), 2, "no record left the stock");
    assert_eq!(stock.table_stock().len(), tables);
    assert_eq!(stock.counters().lifecycle_loans, 0);
    stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
}

#[test]
fn one_borrower_holds_at_most_one_loan() {
    let mut stock = stock(UntaggedRoots, 8, 3);
    stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    assert_eq!(
        stock.lend_lifecycle(parent(), child(), |_| true),
        Err(ForkStockRefusal::Stale)
    );
    assert_eq!(stock.lent_lifecycles(), 1);
    assert_eq!(stock.lifecycle_stock().len(), 2);
    // Two sibling threads' vfork children each hold their own.
    stock
        .lend_lifecycle(parent(), other_child(), |_| true)
        .unwrap();
    assert_eq!(stock.lent_lifecycles(), 2);
}

const LENDER_MM: u64 = 302;

fn admitted(raw: u64) -> El1MmHandle {
    // SAFETY: this fixture owns the closed successor incarnation.
    unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm(raw), NonZeroU64::MIN) }
}

/// A stock whose lender is a committed fork child with its own tables, as
/// a forked process that later vforks is, and the borrowing child's
/// execution: another task and CPU on the lender's MM and root.
fn lender_stock() -> (ForkStock<UntaggedRoots>, GrantExecution, GrantExecution) {
    let mut stock = stock(UntaggedRoots, 12, 3);
    let granted = loan(&mut stock, parent(), LENDER_MM, 2, 1).unwrap();
    commit(&mut stock, parent(), granted, 2, 1).unwrap();
    let lender = child_of(granted, 43);
    let borrower = execution(44, 2, LENDER_MM, lender.context.root.address().raw());
    (stock, lender, borrower)
}

#[test]
fn a_child_lender_must_match_its_stock_row() {
    let (mut stock, lender, _) = lender_stock();
    for (why, on) in [
        ("another root incarnation", reincarnated(lender)),
        ("another root", rerooted(lender)),
    ] {
        assert_eq!(
            stock.lend_lifecycle(on, child(), |_| true),
            Err(ForkStockRefusal::Stale),
            "{why}"
        );
    }
    assert_eq!(stock.lent_lifecycles(), 0);
    stock.lend_lifecycle(lender, child(), |_| true).unwrap();
}

#[test]
fn a_retired_or_exec_replaced_mm_lends_nothing() {
    // Retired: quarantined, waiting for reclaim.
    let (mut stock, lender, _) = lender_stock();
    retire(&mut stock, lender).unwrap();
    let records = stock.lifecycle_stock().len();
    assert_eq!(
        stock.lend_lifecycle(lender, child(), |_| true),
        Err(ForkStockRefusal::Stale)
    );
    assert_eq!(stock.lent_lifecycles(), 0);
    assert_eq!(stock.lifecycle_stock().len(), records);
    // Replaced by an exec whose predecessor is still unsettled.
    let (mut stock, lender, _) = lender_stock();
    let _ = stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Child,
            lender,
            admitted(0x5_0000_0501),
            page(0xb0_0000),
            (),
            Vec::new(),
        )
        .map_err(|(error, ())| error)
        .unwrap();
    assert_eq!(
        stock.lend_lifecycle(lender, child(), |_| true),
        Err(ForkStockRefusal::Stale)
    );
    assert_eq!(stock.lent_lifecycles(), 0);
}

// --- #3804 review P0-2: a live loan pins its lender's MM ---

/// A lender that retires while its vfork child still borrows its MM (a
/// fatal signal, a sibling's exit_group) keeps its MM until the loan ends,
/// even with no slot holding it installed: the child is parked off CPU,
/// not gone. The borrower's return (its exit before exec) still lands on
/// the retired lender, and the next drain then reclaims it.
#[test]
fn a_lenders_reclaim_waits_for_its_borrowers_return() {
    let (mut stock, lender, borrower) = lender_stock();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    retire(&mut stock, lender).unwrap();
    let cleared = RefCell::new(Vec::new());
    assert_eq!(
        reclaim(&mut stock, |_| true, &cleared),
        0,
        "the borrower still runs on it"
    );
    assert!(stock.is_quarantined(mm(LENDER_MM)));
    assert!(cleared.borrow().is_empty(), "no lender table was cleared");
    assert!(stock.child_owner(mm(LENDER_MM)).is_some());
    assert_eq!(stock.counters().lender_reclaim_deferrals, 1);
    stock
        .return_lent_lifecycle(grant.id, borrower, child(), |_| LifecycleClear::Cleared)
        .unwrap();
    assert!(!stock.is_lent_lender(mm(LENDER_MM)));
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
    assert!(!stock.is_quarantined(mm(LENDER_MM)));
    assert!(
        !cleared.borrow().is_empty(),
        "the lender's tables were cleared"
    );
    assert!(stock.lifecycle_stock().contains(&grant.lifecycle));
    assert_eq!(stock.counters().lender_reclaim_deferrals, 1);
}

/// A sibling thread of the lender execs while the vfork child still runs
/// on the lender's MM (#3860 review round 3, P0-1). The ring's loan table
/// decided `Retain`: the successor takes the lender's process custody, and
/// the old MM stays a live, serviceable stock child. It is never
/// quarantined while its borrower runs on it, so the borrower's faults are
/// served. Its last holder, the borrower, retires it through the ordinary
/// child retirement, and the drain returns every row: the stock's child
/// count and lifecycle stock come back to their baseline.
///
/// The stock applies the ring's decision and never makes it: a replacing
/// form for an MM it still lends is refused, with the stock unchanged.
#[test]
fn a_lent_child_lender_execs_without_reclaiming_its_old_mm() {
    use carrick_el1_abi::ExecPredecessorCustody::{Replace, Retain};
    let (mut stock, lender, borrower) = lender_stock();
    let baseline_lifecycles = stock.lifecycle_stock().len();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let owner = stock.child_owner(mm(LENDER_MM));
    let successor = 0x8000_0005_0000_0501;
    let exec = |stock: &mut ForkStock<UntaggedRoots>, custody| {
        stock
            .replace_child_for_exec_with_tag(
                lender,
                admitted(successor),
                page(0xb0_0000),
                (),
                (),
                custody,
            )
            .map_err(|(error, ())| error)
    };
    // The refusal: the ring said no loan holds it, the stock still lends.
    assert_eq!(
        exec(&mut stock, Replace),
        Err(ForkStockServiceError::StaleExecution)
    );
    assert_eq!(stock.child_owner(mm(LENDER_MM)), owner);
    assert!(stock.child_owner(mm(successor)).is_none());
    assert!(!stock.is_quarantined(mm(LENDER_MM)));
    assert!(stock.is_lent_lender(mm(LENDER_MM)));

    assert!(matches!(
        exec(&mut stock, Retain),
        Ok(ExecCommit::Borrowed(_))
    ));
    assert_eq!(stock.child_owner(mm(LENDER_MM)), owner, "the lender stays");
    assert!(stock.child_owner(mm(successor)).is_some());
    assert!(
        !stock.is_quarantined(mm(LENDER_MM)),
        "a borrower still faults on the retained MM"
    );
    let cleared = RefCell::new(Vec::new());
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 0);
    assert!(stock.child_owner(mm(LENDER_MM)).is_some());

    // The borrower leaves last: its record goes back, and its retirement
    // of the MM it ran on is the ordinary child retirement.
    stock
        .return_lent_lifecycle(grant.id, borrower, child(), |_| LifecycleClear::Cleared)
        .unwrap();
    retire(&mut stock, borrower).unwrap();
    assert!(stock.is_quarantined(mm(LENDER_MM)));
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
    assert!(!stock.is_quarantined(mm(LENDER_MM)));
    assert!(
        stock.child_owner(mm(LENDER_MM)).is_none(),
        "the old MM's stock came back"
    );
    assert!(stock.child_owner(mm(successor)).is_some());
    assert_eq!(
        stock.lifecycle_stock().len(),
        baseline_lifecycles,
        "the lent record is stock again; the lender's own moved to its successor"
    );
}

/// #3860 review round 3, P0-2: the borrower returned its record before the
/// lender's adoption arrived, so the stock's own loan records no longer
/// lend the MM. The ring decided `Retain` when a loan still held it, and
/// that form stays right: the stock retains without consulting its records.
/// The ring's loan table then finds the exec's caller is the last holder,
/// and its settlement carries `PREDECESSOR_RETIRED`: the stock quarantines
/// the retained child and the next drain returns it.
///
/// A settlement without the effect changes nothing: the MM is its
/// borrowers'.
#[test]
fn a_retained_predecessor_whose_borrower_already_left_returns_at_its_exec_settlement() {
    use carrick_el1_abi::ExecCommitEffects;
    use carrick_el1_abi::ExecPredecessorCustody::Retain;
    let retired = ExecCommitEffects::COMPLETE.with(ExecCommitEffects::PREDECESSOR_RETIRED);
    let (mut stock, lender, borrower) = lender_stock();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    stock
        .return_lent_lifecycle(grant.id, borrower, child(), |_| LifecycleClear::Cleared)
        .unwrap();
    assert!(!stock.is_lent_lender(mm(LENDER_MM)));
    let successor = 0x8000_0005_0000_0511;
    let ExecCommit::Borrowed(commit) = stock
        .replace_child_for_exec_with_tag(
            lender,
            admitted(successor),
            page(0xb0_0000),
            (),
            (),
            Retain,
        )
        .map_err(|(error, ())| error)
        .unwrap()
    else {
        panic!("a retained form owes no predecessor receipt");
    };
    assert_eq!(commit.lender(), mm(LENDER_MM));
    assert_eq!(commit.successor(), mm(successor));
    assert!(stock.child_owner(mm(LENDER_MM)).is_some());
    assert!(!stock.is_quarantined(mm(LENDER_MM)));
    let cleared = RefCell::new(Vec::new());
    // Left to its holders: nothing is quarantined, nothing reclaimed, no drain owed.
    let kept = stock
        .settle_borrowed_exec(commit, ExecCommitEffects::COMPLETE)
        .unwrap();
    assert!(!kept.is_drain_owed());
    let mut ran_kept = false;
    kept.finish_drain::<()>(|| {
        ran_kept = true;
        Ok(())
    })
    .unwrap();
    assert!(!ran_kept);
    assert!(!stock.is_quarantined(mm(LENDER_MM)));
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 0);
    assert!(stock.child_owner(mm(LENDER_MM)).is_some());
    // The last holder's settlement returns it and owes a quarantine drain.
    let owed = stock.settle_borrowed_exec(commit, retired).unwrap();
    assert!(owed.is_drain_owed());
    assert!(stock.is_quarantined(mm(LENDER_MM)));
    owed.finish_drain::<()>(|| {
        assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
        Ok(())
    })
    .unwrap();
    assert!(stock.child_owner(mm(LENDER_MM)).is_none());
    assert!(stock.child_owner(mm(successor)).is_some());
    // A repeated settlement finds no child: refused.
    let refusals = stock.counters().retire_refusals;
    assert_eq!(
        stock.settle_borrowed_exec(commit, retired).unwrap_err(),
        ForkStockServiceError::StaleExecution
    );
    assert_eq!(stock.counters().retire_refusals, refusals + 1);
}

/// The stock verifies the ring's `PREDECESSOR_RETIRED` and never decides
/// it. Each refusal leaves the stock unchanged: an MM its records still
/// lend (a borrower runs on it), a retained boot root (never fork stock),
/// and a borrowing child's own exec commit (its predecessor is its
/// lender's live MM).
#[test]
fn a_predecessor_retired_settlement_is_refused_for_a_held_or_foreign_mm_unchanged() {
    use carrick_el1_abi::ExecCommitEffects;
    use carrick_el1_abi::ExecPredecessorCustody::Retain;
    let retired = ExecCommitEffects::COMPLETE.with(ExecCommitEffects::PREDECESSOR_RETIRED);
    let stale = ForkStockServiceError::StaleExecution;

    // Still lent: the borrower holds its record and runs on the MM.
    let (mut stock, lender, borrower) = lender_stock();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let ExecCommit::Borrowed(commit) = stock
        .replace_child_for_exec_with_tag(
            lender,
            admitted(0x8000_0005_0000_0521),
            page(0xb0_0000),
            (),
            (),
            Retain,
        )
        .map_err(|(error, ())| error)
        .unwrap()
    else {
        panic!("a retained form owes no predecessor receipt");
    };
    let owner = stock.child_owner(mm(LENDER_MM));
    assert_eq!(
        stock.settle_borrowed_exec(commit, retired).unwrap_err(),
        stale
    );
    assert_eq!(stock.child_owner(mm(LENDER_MM)), owner);
    assert!(!stock.is_quarantined(mm(LENDER_MM)));
    assert_eq!(stock.lent_lifecycles(), 1);
    stock
        .return_lent_lifecycle(grant.id, borrower, child(), |_| LifecycleClear::Cleared)
        .unwrap();

    // A retained boot root holds no stock child.
    let mut stock = self::stock(UntaggedRoots, 8, 2);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    let ExecCommit::Borrowed(commit) = stock
        .replace_root_for_exec_with_tag(
            parent(),
            admitted(0x8000_0005_0000_0621),
            page(0xc0_0000),
            (),
            (),
            Retain,
        )
        .map_err(|(error, ())| error)
        .unwrap()
    else {
        panic!("a retained form owes no predecessor receipt");
    };
    stock
        .return_lent_lifecycle(grant.id, self::borrower(), child(), |_| {
            LifecycleClear::Cleared
        })
        .unwrap();
    assert_eq!(
        stock.settle_borrowed_exec(commit, retired).unwrap_err(),
        stale
    );
    assert!(!stock.is_quarantined(parent_mm()));

    // A borrowing child's exec commit on a boot root holds no stock child:
    // refused, unchanged.
    let mut stock = self::stock(UntaggedRoots, 8, 2);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    let commit = stock
        .replace_borrowed_for_exec_with_tag(
            grant.id,
            child(),
            self::borrower(),
            admitted(0x8000_0005_0000_0631),
            page(0xd0_0000),
            (),
            (),
        )
        .map_err(|(error, ())| error)
        .unwrap();
    assert_eq!(
        stock.settle_borrowed_exec(commit, retired).unwrap_err(),
        stale
    );
    assert!(!stock.is_quarantined(parent_mm()));

    // A borrowing child's exec commit while a sibling borrower still holds a
    // loan on the child lender's MM: refused, unchanged.
    let (mut stock, lender, borrower) = lender_stock();
    let grant_a = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let grant_b = stock
        .lend_lifecycle(lender, other_child(), |_| true)
        .unwrap();
    let commit = stock
        .replace_borrowed_for_exec_with_tag(
            grant_a.id,
            child(),
            borrower,
            admitted(0x8000_0005_0000_0531),
            page(0xb0_0000),
            (),
            (),
        )
        .map_err(|(error, ())| error)
        .unwrap();
    let owner = stock.child_owner(mm(LENDER_MM));
    assert_eq!(
        stock.settle_borrowed_exec(commit, retired).unwrap_err(),
        stale
    );
    assert_eq!(
        stock.child_owner(mm(LENDER_MM)),
        owner,
        "another borrower still holds the lender's MM"
    );
    assert!(!stock.is_quarantined(mm(LENDER_MM)));
    assert_eq!(stock.lent_lifecycles(), 1);
    stock
        .return_lent_lifecycle(grant_b.id, borrower, other_child(), |_| {
            LifecycleClear::Cleared
        })
        .unwrap();
}

/// #3861: a last borrower leaving an orphaned stock child MM by its own exec
/// commit inherits that MM's retirement via `PREDECESSOR_RETIRED`. Both lender
/// exit (lender lifecycle still on the child row) and lender exec (lender
/// lifecycle moved to its successor) reclaim back to baseline.
#[test]
fn a_last_borrowers_exec_settlement_retires_an_orphaned_child_mm() {
    use carrick_el1_abi::ExecCommitEffects;
    use carrick_el1_abi::ExecPredecessorCustody::Retain;
    let retired = ExecCommitEffects::COMPLETE.with(ExecCommitEffects::PREDECESSOR_RETIRED);
    for lender_execed in [false, true] {
        let (mut stock, lender, borrower) = lender_stock();
        let baseline_lifecycles = stock.lifecycle_stock().len();
        let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
        if lender_execed {
            let _ = stock
                .replace_child_for_exec_with_tag(
                    lender,
                    admitted(0x8000_0005_0000_0541),
                    page(0xb0_0000),
                    (),
                    (),
                    Retain,
                )
                .map_err(|(error, ())| error)
                .unwrap();
        }
        let commit = stock
            .replace_borrowed_for_exec_with_tag(
                grant.id,
                child(),
                borrower,
                admitted(0x8000_0005_0000_0551),
                page(0xc0_0000),
                (),
                (),
            )
            .map_err(|(error, ())| error)
            .unwrap();
        assert!(stock.child_owner(mm(LENDER_MM)).is_some());
        assert!(!stock.is_quarantined(mm(LENDER_MM)));
        let settlement = stock.settle_borrowed_exec(commit, retired).unwrap();
        assert!(settlement.is_drain_owed());
        assert!(stock.is_quarantined(mm(LENDER_MM)));
        let cleared = RefCell::new(Vec::new());
        settlement
            .finish_drain::<()>(|| {
                assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
                Ok(())
            })
            .unwrap();
        assert!(stock.child_owner(mm(LENDER_MM)).is_none());
        // Lender exited: lender's own lifecycle also returned to stock (+1 over
        // baseline, since baseline already held the lender child); borrower's
        // lent lifecycle moved to borrower's successor (-1), so net baseline.
        // Lender exec'd: lender's lifecycle moved to lender's successor and
        // borrower's moved to borrower's successor (-1 from baseline).
        let expected_lifecycles = if lender_execed {
            baseline_lifecycles - 1
        } else {
            baseline_lifecycles
        };
        assert_eq!(
            stock.lifecycle_stock().len(),
            expected_lifecycles,
            "lender_execed={lender_execed}"
        );
    }
}

/// #3799 / #3860 P0 (neutral drain obligation): dropping a `DrainOwed` token
/// from `ForkStock::settle_borrowed_exec` without consuming it through
/// `finish_drain` / `drain` must abort via `carrick_fatal!`, so no backend can
/// silently skip its quarantine drain.
#[cfg(test)]
#[test]
fn dropping_a_borrowed_exec_drain_owed_token_is_fatal() {
    const CHILD: &str = "CARRICK_TEST_BORROWED_EXEC_DRAIN_DROP_FATAL";
    if std::env::var_os(CHILD).is_some() {
        use carrick_el1_abi::ExecCommitEffects;
        let retired = ExecCommitEffects::COMPLETE.with(ExecCommitEffects::PREDECESSOR_RETIRED);
        let (mut stock, lender, borrower) = lender_stock();
        let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
        let commit = stock
            .replace_borrowed_for_exec_with_tag(
                grant.id,
                child(),
                borrower,
                admitted(0x8000_0005_0000_0561),
                page(0xd0_0000),
                (),
                (),
            )
            .map_err(|(error, ())| error)
            .unwrap();
        let settlement = stock.settle_borrowed_exec(commit, retired).unwrap();
        assert!(settlement.is_drain_owed());
        drop(settlement);
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "fork_stock::lifecycle_loan::tests::dropping_a_borrowed_exec_drain_owed_token_is_fatal",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env_remove("CARRICK_FATAL_HOLD_SECS")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGABRT),
            "undrained BorrowedExecDrain drop must abort via carrick_fatal!: status={:?} stderr={stderr}",
            output.status
        );
    }
    #[cfg(not(unix))]
    assert!(!output.status.success(), "stderr={stderr}");
    let expected = format!(
        "carrick fatal [hal::fork_stock]: borrowed exec settlement quarantined mm {} without running its owed quarantine drain",
        mm(LENDER_MM).raw()
    );
    assert!(
        stderr.contains(&expected),
        "expected {expected:?} in stderr, got: {stderr}"
    );
}

/// #3799 / #3860 P0 (neutral error policy): `finish_drain` runs the venue's
/// drain closure when `DrainOwed` and propagates its error verbatim instead of
/// discarding it; when `Kept`, it skips the closure.
#[test]
fn borrowed_exec_finish_drain_propagates_venue_errors_and_skips_when_kept() {
    use carrick_el1_abi::ExecCommitEffects;
    let retired = ExecCommitEffects::COMPLETE.with(ExecCommitEffects::PREDECESSOR_RETIRED);
    let (mut stock, lender, borrower) = lender_stock();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let commit = stock
        .replace_borrowed_for_exec_with_tag(
            grant.id,
            child(),
            borrower,
            admitted(0x8000_0005_0000_0571),
            page(0xe0_0000),
            (),
            (),
        )
        .map_err(|(error, ())| error)
        .unwrap();
    // Kept: closure does not run.
    let kept = stock
        .settle_borrowed_exec(commit, ExecCommitEffects::COMPLETE)
        .unwrap();
    let mut ran = false;
    assert_eq!(
        kept.finish_drain::<&'static str>(|| {
            ran = true;
            Err("must not run")
        }),
        Ok(())
    );
    assert!(!ran);
    // DrainOwed: closure runs and error propagates verbatim without drop fatal.
    let owed = stock.settle_borrowed_exec(commit, retired).unwrap();
    match owed {
        crate::fork_stock::BorrowedExecSettlement::DrainOwed(token) => {
            assert_eq!(token.quarantined(), mm(LENDER_MM));
            assert_eq!(
                token.drain(|| {
                    ran = true;
                    Err("venue drain failed")
                }),
                Err("venue drain failed")
            );
        }
        crate::fork_stock::BorrowedExecSettlement::Kept => {
            panic!("PREDECESSOR_RETIRED must return DrainOwed");
        }
    }
    assert!(ran);
}

/// The same for a run root lender: its boot-built predecessor remains outside
/// child stock while the fresh successor is admitted. A replacing form for
/// the lent root is refused, the stock unchanged.
#[test]
fn a_lent_root_lender_execs_without_reclaiming_its_old_mm() {
    use carrick_el1_abi::ExecPredecessorCustody::{Replace, Retain};
    let mut stock = stock(UntaggedRoots, 8, 2);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    let successor = 0x8000_0005_0000_0601;
    let exec = |stock: &mut ForkStock<UntaggedRoots>, custody| {
        stock
            .replace_root_for_exec_with_tag(
                parent(),
                admitted(successor),
                page(0xc0_0000),
                (),
                (),
                custody,
            )
            .map_err(|(error, ())| error)
    };
    assert_eq!(
        exec(&mut stock, Replace),
        Err(ForkStockServiceError::StaleExecution)
    );
    assert!(stock.child_owner(mm(successor)).is_none());
    assert_eq!(stock.lent_lifecycles(), 1);
    assert!(matches!(
        exec(&mut stock, Retain),
        Ok(ExecCommit::Borrowed(_))
    ));
    assert!(stock.child_owner(mm(successor)).is_some());
    stock
        .return_lent_lifecycle(grant.id, borrower(), child(), |_| LifecycleClear::Cleared)
        .unwrap();
}

// --- #3804 review P0-3: a lent control window and record stay accounted ---

#[test]
fn a_lent_control_window_is_never_admitted_again() {
    use crate::asid::AsidAllocator;
    let mut stock = stock(AsidAllocator::with_limit_for_tests(4), 8, 1);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    let controls = stock.controls.len();
    assert_eq!(
        stock.provide_arm_control_capacity(grant.control_base),
        Err(ForkStockServiceError::InvalidRecord)
    );
    assert_eq!(stock.controls.len(), controls, "no duplicate window");
    stock
        .return_lent_lifecycle(grant.id, borrower(), child(), |_| LifecycleClear::Cleared)
        .unwrap();
    // Returned, it is stock again: still never admitted twice.
    assert_eq!(
        stock.provide_arm_control_capacity(grant.control_base),
        Err(ForkStockServiceError::InvalidRecord)
    );
    // A fresh window is admitted.
    stock
        .provide_arm_control_capacity(grant.control_base + 0x40_0000)
        .unwrap();
}

#[test]
fn no_stock_is_installed_under_a_live_lifecycle_loan() {
    let reserve = || {
        crate::fork_stock::LifecycleReserve::new(
            carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE,
            carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE + 0x10_0000,
            1,
        )
        .unwrap()
    };
    let windows = || vec![ForkControlCapacity::exclusive(0x2_0000_0000).unwrap()];
    // Control: each install is accepted on a stock that never lent.
    let mut fresh: ForkStock<UntaggedRoots> = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    fresh.install_control_capacity(windows()).unwrap();
    fresh
        .install(
            Vec::new(),
            crate::fork_stock::TableReserve::EMPTY,
            Vec::new(),
        )
        .unwrap();
    fresh.install_lifecycle_reserve(reserve()).unwrap();

    let mut stock = stock(UntaggedRoots, 0, 1);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    assert!(stock.lifecycle_stock().is_empty());
    assert_eq!(
        stock.install_control_capacity(windows()),
        Err(ForkStockServiceError::InvalidRecord)
    );
    assert_eq!(
        stock.install(
            Vec::new(),
            crate::fork_stock::TableReserve::EMPTY,
            Vec::new()
        ),
        Err(ForkStockServiceError::InvalidRecord)
    );
    assert_eq!(
        stock.install_lifecycle_reserve(reserve()),
        Err(ForkStockServiceError::InvalidRecord)
    );
    assert_eq!(stock.lent_lifecycles(), 1);
    // Even once returned, a stock that has lent takes no late reserve.
    stock
        .return_lent_lifecycle(grant.id, borrower(), child(), |_| LifecycleClear::Cleared)
        .unwrap();
    assert_eq!(
        stock.install_lifecycle_reserve(reserve()),
        Err(ForkStockServiceError::InvalidRecord)
    );
}

// --- Step 2: the borrowed exec commit ---

const SUCCESSOR_MM: u64 = 0x5_0000_0501;

fn borrowed_exec(
    stock: &mut ForkStock<UntaggedRoots>,
    id: LifecycleLoanId,
    on: GrantExecution,
) -> Result<ExecCommit<()>, ForkStockServiceError> {
    stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Borrowed(id, child()),
            on,
            admitted(SUCCESSOR_MM),
            page(0xb0_0000),
            (),
            Vec::new(),
        )
        .map_err(|(error, ())| error)
}

#[test]
fn a_borrowed_exec_commit_moves_only_the_lent_record_and_leaves_the_lender() {
    let (mut stock, lender, borrower) = lender_stock();
    let lender_owner = stock.child_owner(mm(LENDER_MM));
    let lender_record = stock.child_lifecycle(mm(LENDER_MM));
    let lender_root = stock.child_root(mm(LENDER_MM));
    let tables = stock.table_stock().len();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();

    let committed = borrowed_exec(&mut stock, grant.id, borrower).unwrap();
    let ExecCommit::Borrowed(borrowed) = committed else {
        panic!("a borrowed exec replaced its lender: {committed:?}");
    };
    assert_eq!(
        committed.owed_settlement(),
        None,
        "no predecessor to settle"
    );
    assert_eq!(borrowed.lender(), mm(LENDER_MM));
    assert_eq!(borrowed.successor(), mm(SUCCESSOR_MM));
    // The lent record and window are now the successor's process custody.
    assert_eq!(
        stock.child_lifecycle(mm(SUCCESSOR_MM)),
        Some(grant.lifecycle)
    );
    assert_eq!(
        stock.child_owner(mm(SUCCESSOR_MM)),
        Some(admitted(SUCCESSOR_MM))
    );
    assert_eq!(stock.lent_lifecycles(), 0);
    assert_eq!(stock.counters().lifecycle_loan_exec_commits, 1);
    assert_eq!(stock.counters().lifecycle_loan_returns, 0);
    // The lender's MM keeps every row it had.
    assert_eq!(stock.child_owner(mm(LENDER_MM)), lender_owner);
    assert_eq!(stock.child_lifecycle(mm(LENDER_MM)), lender_record);
    assert_eq!(stock.child_root(mm(LENDER_MM)), lender_root);
    assert_eq!(stock.table_stock().len(), tables, "no table moved");
    // The loan is spent: it can't be returned or committed again.
    assert_eq!(
        stock.return_lent_lifecycle(grant.id, borrower, child(), |_| LifecycleClear::Cleared),
        Err(ForkStockServiceError::LoanMismatch)
    );
    // The lender owes no predecessor settlement, so it can exec itself.
    let own = stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Child,
            lender,
            admitted(SUCCESSOR_MM + 1),
            page(0xc0_0000),
            (),
            Vec::new(),
        )
        .unwrap();
    assert_eq!(
        own.owed_settlement().map(|r| r.predecessor()),
        Some(mm(LENDER_MM))
    );
}

#[test]
fn a_borrowed_exec_commit_refuses_a_foreign_mm_or_id_without_change() {
    let (mut stock, lender, borrower) = lender_stock();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let before = stock.counters();
    let tables = stock.table_stock().len();
    // An execution on another MM can't spend the loan.
    assert_eq!(
        borrowed_exec(&mut stock, grant.id, foreign()),
        Err(ForkStockServiceError::LoanMismatch)
    );
    // Nor can an id the stock never issued.
    let unknown = LifecycleLoanId(grant.id.raw().checked_add(9).unwrap());
    assert_eq!(
        borrowed_exec(&mut stock, unknown, borrower),
        Err(ForkStockServiceError::LoanMismatch)
    );
    // Nor can a successor that names the lender's own MM.
    assert_eq!(
        stock
            .replace_for_exec_with_tables(
                ExecPredecessorForm::Borrowed(grant.id, child()),
                borrower,
                admitted(LENDER_MM),
                page(0xb0_0000),
                (),
                Vec::new(),
            )
            .map_err(|(error, ())| error)
            .map(|_| ()),
        Err(ForkStockServiceError::StaleExecution)
    );
    assert_eq!(stock.lent_lifecycles(), 1, "the loan is still live");
    assert_eq!(stock.child_owner(mm(SUCCESSOR_MM)), None);
    assert_eq!(stock.counters(), before);
    assert_eq!(stock.table_stock().len(), tables);
    // The rightful borrower still commits it.
    let _ = borrowed_exec(&mut stock, grant.id, borrower).unwrap();
}

/// AArch64 commits with the tag its successor preparation already took: a
/// refused borrowed commit gives that tag back, as a refused child commit
/// does.
#[test]
fn a_refused_borrowed_exec_commit_releases_the_successor_tag() {
    use crate::asid::AsidAllocator;
    let asids = AsidAllocator::with_limit_for_tests(1);
    let mut stock = stock(asids.clone(), 8, 2);
    let grant = stock.lend_lifecycle(parent(), child(), |_| true).unwrap();
    let tag = stock.tags().allocate().unwrap();
    assert!(
        stock.tags().allocate().is_err(),
        "the successor holds the only tag"
    );
    let refused = stock.replace_borrowed_for_exec_with_tag(
        grant.id,
        child(),
        foreign(),
        admitted(SUCCESSOR_MM),
        page(0xb0_0000),
        tag,
        (),
    );
    assert_eq!(
        refused.map_err(|(error, ())| error).map(|_| ()),
        Err(ForkStockServiceError::LoanMismatch)
    );
    let tag = stock
        .tags()
        .allocate()
        .expect("the refusal released the tag");
    // A run root lender is no stock child, so only the borrowed form's own
    // check refuses a successor that names the lender's MM.
    let lender_mm = parent().context.mm.raw().get();
    let refused = stock.replace_borrowed_for_exec_with_tag(
        grant.id,
        child(),
        borrower(),
        admitted(lender_mm),
        page(0xb0_0000),
        tag,
        (),
    );
    assert_eq!(
        refused.map_err(|(error, ())| error).map(|_| ()),
        Err(ForkStockServiceError::StaleExecution)
    );
    assert_eq!(stock.lent_lifecycles(), 1);
    let tag = stock
        .tags()
        .allocate()
        .expect("the second refusal released the tag");
    let committed = stock
        .replace_borrowed_for_exec_with_tag(
            grant.id,
            child(),
            borrower(),
            admitted(SUCCESSOR_MM),
            page(0xb0_0000),
            tag,
            (),
        )
        .unwrap();
    assert_eq!(committed.successor_tag(), tag);
    assert_eq!(committed.lender(), mm(parent().context.mm.raw().get()));
}

/// #3799 (3): a lender that retires while its vfork child still borrows its
/// MM (a fatal signal, a sibling's exit_group) keeps its MM until the loan
/// ends, even with no slot holding it installed: the child is parked off
/// CPU, not gone. The loan's end (here, the child's exec commit) lets the
/// next drain reclaim it.
#[test]
fn a_lenders_reclaim_waits_for_its_borrowers_exec_commit() {
    let (mut stock, lender, borrower) = lender_stock();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    retire(&mut stock, lender).unwrap();
    let cleared = RefCell::new(Vec::new());
    assert_eq!(
        reclaim(&mut stock, |_| true, &cleared),
        0,
        "the borrower still runs on it"
    );
    assert!(stock.is_quarantined(mm(LENDER_MM)));
    assert!(cleared.borrow().is_empty(), "no lender table was cleared");
    assert_eq!(stock.counters().lender_reclaim_deferrals, 1);
    let _ = borrowed_exec(&mut stock, grant.id, borrower).unwrap();
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
    assert!(!stock.is_quarantined(mm(LENDER_MM)));
    assert_eq!(stock.counters().lender_reclaim_deferrals, 1);
}

/// The borrowed commit binds exactly as the return does: another borrower,
/// another root incarnation on the same numeric MM, or a binding that is
/// unissued or names another MM can't spend the loan.
#[test]
fn a_borrowed_exec_commit_binds_the_lenders_context_and_the_borrower() {
    let (mut stock, lender, borrower) = lender_stock();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let before = stock.counters();
    let commit_as = |stock: &mut ForkStock<UntaggedRoots>, named, on| {
        stock
            .replace_for_exec_with_tables(
                ExecPredecessorForm::Borrowed(grant.id, named),
                on,
                admitted(SUCCESSOR_MM),
                page(0xb0_0000),
                (),
                Vec::new(),
            )
            .map(|_| ())
            .map_err(|(error, ())| error)
    };
    for (why, named, on) in [
        ("another borrower", other_child(), borrower),
        ("another root incarnation", child(), reincarnated(borrower)),
        ("another root", child(), rerooted(borrower)),
        ("an unissued binding", child(), unbound(borrower)),
    ] {
        assert_eq!(
            commit_as(&mut stock, named, on),
            Err(ForkStockServiceError::LoanMismatch),
            "{why}"
        );
        assert_eq!(stock.lent_lifecycles(), 1, "{why}");
        assert_eq!(stock.child_owner(mm(SUCCESSOR_MM)), None, "{why}");
        assert_eq!(stock.counters(), before, "{why}");
    }
    commit_as(&mut stock, child(), borrower).unwrap();
    assert_eq!(stock.lent_lifecycles(), 0);
}

/// Director ruling 1 on #3812: a borrowed exec commit records no exec
/// predecessor. Two sibling threads of one lender each vfork, and both
/// children exec. If a borrowed commit recorded the lender as its
/// predecessor, the predecessor-uniqueness check would refuse the second
/// child's commit, and the lender's own later exec.
#[test]
fn two_sibling_threads_vfork_children_both_exec() {
    let (mut stock, lender, _) = lender_stock();
    let root = lender.context.root.address().raw();
    // Two threads of the lender process: one MM and root, two tasks.
    let sibling = execution(45, 3, LENDER_MM, root);
    let first = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let second = stock
        .lend_lifecycle(sibling, other_child(), |_| true)
        .unwrap();
    assert_ne!(first.lifecycle, second.lifecycle);
    assert_ne!(first.control_base, second.control_base);
    let lender_owner = stock.child_owner(mm(LENDER_MM));
    // Each child runs on the lender's MM under its own task and CPU.
    let children = [
        (
            first,
            child(),
            execution(46, 4, LENDER_MM, root),
            SUCCESSOR_MM,
        ),
        (
            second,
            other_child(),
            execution(47, 5, LENDER_MM, root),
            SUCCESSOR_MM + 1,
        ),
    ];
    for (grant, named, on, successor) in children {
        let committed = stock
            .replace_for_exec_with_tables(
                ExecPredecessorForm::Borrowed(grant.id, named),
                on,
                admitted(successor),
                page(0xb0_0000 + (successor - SUCCESSOR_MM) * 0x1000),
                (),
                Vec::new(),
            )
            .map_err(|(error, ())| error)
            .unwrap();
        assert_eq!(committed.owed_settlement(), None, "no predecessor recorded");
        assert_eq!(
            stock.child_lifecycle(mm(successor)),
            Some(grant.lifecycle),
            "the record follows its own child's successor"
        );
    }
    assert_eq!(stock.lent_lifecycles(), 0);
    assert_eq!(stock.counters().lifecycle_loan_exec_commits, 2);
    assert_eq!(stock.child_owner(mm(LENDER_MM)), lender_owner);
    // The lender owes nothing and can exec itself: its own commit is the
    // only predecessor recorded for its MM.
    let own = stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Child,
            lender,
            admitted(SUCCESSOR_MM + 2),
            page(0xc0_0000),
            (),
            Vec::new(),
        )
        .map_err(|(error, ())| error)
        .unwrap();
    assert_eq!(
        own.owed_settlement().map(|receipt| receipt.predecessor()),
        Some(mm(LENDER_MM))
    );
}

// --- Step 7: the carrier's own view of a borrowed exec ---

/// A borrower's execution whose entry task key is the borrowing child's
/// task id: the low half of [`child`]'s wire word.
fn borrowing_task(borrower: GrantExecution) -> GrantExecution {
    let mut binding = borrower.binding;
    binding.task = carrick_el1_abi::EntryTaskKey::from_raw(0x7fff_fff1);
    GrantExecution::new(borrower.cpu, binding, borrower.context)
}

/// The carrier picks an exec's borrowed form from its own loan record: only
/// the borrowing task, stopped on the lender's exact context, has one.
#[test]
fn only_the_borrowing_task_on_the_lenders_context_has_a_lifecycle_loan() {
    let (mut stock, lender, borrower) = lender_stock();
    let on = borrowing_task(borrower);
    assert_eq!(stock.lifecycle_loan_of(on), None, "nothing lent yet");
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let before = stock.counters();
    assert_eq!(stock.lifecycle_loan_of(on), Some((grant.id, child())));
    for (why, other) in [
        ("the lender's own task", lender),
        ("another task on the lender's MM", borrower),
        ("another root incarnation", reincarnated(on)),
        ("another root", rerooted(on)),
        ("an unissued binding", unbound(on)),
        ("a binding issued for another MM", misbound(on)),
        ("another MM", foreign()),
    ] {
        assert_eq!(stock.lifecycle_loan_of(other), None, "{why}");
    }
    assert_eq!(stock.lent_lifecycles(), 1, "a lookup spends nothing");
    assert_eq!(stock.counters(), before);
    // A returned loan is no longer anyone's.
    stock
        .return_lent_lifecycle(grant.id, borrower, child(), |_| LifecycleClear::Cleared)
        .unwrap();
    assert_eq!(stock.lifecycle_loan_of(on), None);
}

/// Two live loans naming one task on one context are a broken invariant:
/// the lookup answers neither, so the exec takes the owner's form and is
/// refused instead of spending a guessed loan.
#[test]
fn two_loans_naming_one_task_answer_no_lifecycle_loan() {
    let (mut stock, lender, borrower) = lender_stock();
    let on = borrowing_task(borrower);
    let first = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    assert_eq!(stock.lifecycle_loan_of(on), Some((first.id, child())));
    // Same task id, another serial.
    stock
        .lend_lifecycle(lender, other_child(), |_| true)
        .unwrap();
    assert_eq!(stock.lifecycle_loan_of(on), None);
    assert_eq!(stock.lent_lifecycles(), 2);
}

/// An execution on the lender's context whose task id equals the
/// borrower's serial (the word's high half) is not the borrower: task ids
/// and serials share one small range (#3860 review P0-2).
#[test]
fn a_task_whose_id_is_the_borrowers_serial_has_no_lifecycle_loan() {
    let (mut stock, lender, borrower) = lender_stock();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let mut binding = borrower.binding;
    binding.task = carrick_el1_abi::EntryTaskKey::from_raw(child().wire() >> 32);
    let serial_named = GrantExecution::new(borrower.cpu, binding, borrower.context);
    let before = stock.counters();
    assert_eq!(stock.lifecycle_loan_of(serial_named), None);
    assert_eq!(
        stock.lifecycle_loan_of(borrowing_task(borrower)),
        Some((grant.id, child()))
    );
    assert_eq!(stock.lent_lifecycles(), 1);
    assert_eq!(stock.counters(), before);
}

/// Two live loans on one MM (sibling threads' vforks, or a nested vfork)
/// where one borrower's serial is the other's task id: each borrower's
/// exec still resolves its own loan.
#[test]
fn a_loan_whose_serial_is_a_sibling_loans_task_id_resolves_each_borrower() {
    let (mut stock, lender, borrower) = lender_stock();
    // First: task 0x7fff_fff1, serial 0x7fff_fff2. Second: task
    // 0x7fff_fff2 (the first's serial), serial 0x8000_0005.
    let first_child = VforkBorrower::from_wire(0x7fff_fff2_7fff_fff1).unwrap();
    let second_child = VforkBorrower::from_wire(0x8000_0005_7fff_fff2).unwrap();
    let first = stock.lend_lifecycle(lender, first_child, |_| true).unwrap();
    let second = stock
        .lend_lifecycle(lender, second_child, |_| true)
        .unwrap();
    let on = |task: u64| {
        let mut binding = borrower.binding;
        binding.task = carrick_el1_abi::EntryTaskKey::from_raw(task);
        GrantExecution::new(borrower.cpu, binding, borrower.context)
    };
    assert_eq!(
        stock.lifecycle_loan_of(on(0x7fff_fff1)),
        Some((first.id, first_child))
    );
    assert_eq!(
        stock.lifecycle_loan_of(on(0x7fff_fff2)),
        Some((second.id, second_child))
    );
    assert_eq!(stock.lifecycle_loan_of(on(0x8000_0005)), None);
    assert_eq!(stock.lent_lifecycles(), 2);
}

/// The shared settlement ledger spends a borrowed exec once, and only for
/// the exact adoption key, lender and successor its commit recorded.
#[test]
fn a_borrowed_exec_settles_once_for_its_exact_key_lender_and_successor() {
    let (mut stock, lender, borrower) = lender_stock();
    let grant = stock.lend_lifecycle(lender, child(), |_| true).unwrap();
    let ExecCommit::Borrowed(commit) = borrowed_exec(&mut stock, grant.id, borrower).unwrap()
    else {
        panic!("a borrowed exec replaced its lender");
    };
    // Asymmetric high-bit keys: a truncated compare would confuse them.
    const KEY: u64 = 0x8000_0000_0000_0007;
    const OTHER_KEY: u64 = 0x0000_0000_0000_0007;
    let mut owed = BorrowedExecSettlements::<u64, ()>::default();
    assert!(owed.is_empty());
    owed.adopt(KEY, commit);
    for (why, key, from, to) in [
        (
            "another adoption",
            OTHER_KEY,
            mm(LENDER_MM),
            mm(SUCCESSOR_MM),
        ),
        ("another lender", KEY, mm(SUCCESSOR_MM), mm(SUCCESSOR_MM)),
        ("another successor", KEY, mm(LENDER_MM), mm(LENDER_MM)),
        (
            "lender and successor swapped",
            KEY,
            mm(SUCCESSOR_MM),
            mm(LENDER_MM),
        ),
    ] {
        assert!(!owed.owes(&key, from, to), "{why}");
        assert_eq!(owed.settle(&key, from, to), None, "{why}");
        assert_eq!(owed.len(), 1, "{why}: a refusal leaves the row");
    }
    assert!(owed.owes(&KEY, mm(LENDER_MM), mm(SUCCESSOR_MM)));
    assert_eq!(owed.len(), 1, "owes only reads");
    assert_eq!(
        owed.settle(&KEY, mm(LENDER_MM), mm(SUCCESSOR_MM)),
        Some(commit)
    );
    assert!(owed.is_empty());
    assert_eq!(
        owed.settle(&KEY, mm(LENDER_MM), mm(SUCCESSOR_MM)),
        None,
        "spent once"
    );
}

/// A root registered with an explicit execution `ContextGeneration` (a soft
/// A64 run after the first in one process: notification incarnation 1, while
/// `CurrentTask.root_generation` is the root MM) authenticates exactly that
/// generation. The matching execution lends a vfork lifecycle record and
/// passes `is_live_registered_root_execution`; the notification incarnation
/// used as a generation is refused and the refusal draws nothing.
#[test]
fn a_root_registered_with_its_context_generation_authenticates_only_that_generation() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    // SAFETY: the test admits its own carrier's root handles.
    let root_handle =
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, parent_mm(), NonZeroU64::MIN) };
    let gen45_handle = unsafe {
        El1MmHandle::from_admitted_owner(CARRIER, parent_mm(), NonZeroU64::new(45).unwrap())
    };
    stock
        .register_root_with_context_generation(
            root_handle,
            parent().context.root,
            ContextGeneration::new(NonZeroU64::new(45).unwrap()),
        )
        .unwrap();
    let notification_gen_exec = parent(); // ContextGeneration(1): the handle's incarnation
    let right_gen_exec = super::super::tests::incarnation_of(parent(), 45);
    let lifecycles = stock.lifecycle_stock().len();
    assert_eq!(
        stock.lend_lifecycle(notification_gen_exec, child(), |_| true),
        Err(ForkStockRefusal::Stale),
        "the notification incarnation is not the root's execution generation"
    );
    assert_eq!(
        stock.lifecycle_stock().len(),
        lifecycles,
        "a refused lend draws nothing"
    );
    assert_eq!(stock.lent_lifecycles(), 0);
    assert!(
        !stock.is_live_registered_root_execution(root_handle, notification_gen_exec),
        "a mismatched ContextGeneration must refuse"
    );
    assert!(
        !stock.is_live_registered_root_execution(gen45_handle, right_gen_exec),
        "the generation must not stand in for the notification incarnation"
    );
    assert!(
        stock.is_live_registered_root_execution(root_handle, right_gen_exec),
        "the exact (owner, root, context_generation) authenticates"
    );
    stock
        .lend_lifecycle(right_gen_exec, child(), |_| true)
        .expect("the registered ContextGeneration lends a lifecycle record");
    assert_eq!(stock.lent_lifecycles(), 1);
}

/// `register_root_with_context_generation` validates before it writes: a
/// foreign carrier's handle, or a second registration of a live root under
/// another generation, is refused and leaves the stock's root rows exactly as
/// they were.
#[test]
fn registering_a_root_context_generation_refuses_without_mutation() {
    let generation = |raw| ContextGeneration::new(NonZeroU64::new(raw).unwrap());
    // SAFETY: the test admits its own carrier's root handles.
    let root_handle =
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, parent_mm(), NonZeroU64::MIN) };
    let foreign = unsafe {
        El1MmHandle::from_admitted_owner(
            NonZeroU64::new(CARRIER.get() + 1).unwrap(),
            parent_mm(),
            NonZeroU64::MIN,
        )
    };
    let root = parent().context.root;
    let exec = |raw| super::super::tests::incarnation_of(parent(), raw);

    // A foreign carrier's handle on a fresh stock: refused, nothing written,
    // and this carrier's own registration still succeeds afterwards.
    let mut fresh = stock(UntaggedRoots, 8, 2);
    assert!(matches!(
        fresh.register_root_with_context_generation(foreign, root, generation(45)),
        Err(crate::fork_stock::ForkStockServiceError::StaleExecution)
    ));
    assert!(!fresh.is_live_registered_root_execution(foreign, exec(45)));
    fresh
        .register_root_with_context_generation(root_handle, root, generation(45))
        .expect("a refused foreign registration wrote nothing");
    assert!(fresh.is_live_registered_root_execution(root_handle, exec(45)));

    // A live root cannot be registered again under another generation.
    let mut stock = stock(UntaggedRoots, 8, 2);
    stock
        .register_root_with_context_generation(root_handle, root, generation(45))
        .unwrap();
    for (why, refused) in [
        (
            "a second generation",
            stock.register_root_with_context_generation(root_handle, root, generation(46)),
        ),
        (
            "the default generation",
            stock.register_root(root_handle, root),
        ),
    ] {
        assert!(
            matches!(
                refused,
                Err(crate::fork_stock::ForkStockServiceError::StaleExecution)
            ),
            "{why}: a live root's re-registration must refuse"
        );
    }
    assert!(
        stock.is_live_registered_root_execution(root_handle, exec(45)),
        "the first registration is intact"
    );
    for raw in [46, 1] {
        assert!(
            !stock.is_live_registered_root_execution(root_handle, exec(raw)),
            "generation {raw} never replaced the registered one"
        );
    }
}
