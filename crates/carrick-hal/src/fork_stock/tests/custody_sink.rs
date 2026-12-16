//! The neutral stock hands every custody it retires to the backend's sink,
//! exactly once, keyed by the owner it served and the cause, and never drops
//! one. Each row drives the production `ForkStock` entries every backend
//! calls (`reserve_custody`, `settle`, `reclaim`, `settle_exec_predecessor`,
//! `drain_custody`) with a linear test custody that, like soft A64's frame
//! pins, records a leak if anything but the sink ends it.

use super::*;
use std::cell::Cell;
use std::rc::Rc;

const OTHER_CARRIER: NonZeroU64 = NonZeroU64::new(0x8000_0000_0000_0007).unwrap();

type Row = (u8, El1MmHandle, CustodyRetirement);

#[derive(Debug, Default)]
struct Ledger {
    released: Vec<Row>,
    leaked: Vec<u8>,
}

/// A linear test custody: only the sink may end it. Dropping it anywhere
/// else records a leak.
#[derive(Debug)]
struct Lease {
    id: u8,
    ledger: Rc<RefCell<Ledger>>,
    released: bool,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.released {
            self.ledger.borrow_mut().leaked.push(self.id);
        }
    }
}

/// The backend's side: it applies each release and records its key.
struct Recorder {
    carrier: NonZeroU64,
    ledger: Rc<RefCell<Ledger>>,
}

impl ForkCustodySink<Lease> for Recorder {
    fn carrier(&self) -> NonZeroU64 {
        self.carrier
    }

    fn release(&mut self, retired: RetiredCustody<Lease>) {
        let (owner, cause) = (retired.owner(), retired.cause());
        let mut lease = retired.into_custody();
        lease.released = true;
        self.ledger
            .borrow_mut()
            .released
            .push((lease.id, owner, cause));
    }
}

/// One carrier's stock over the linear custody, with either ISA's child
/// address tags: x86's untagged roots or ARM's carrier ASIDs.
struct Fixture<T: ChildAddressTags> {
    stock: ForkStock<T, Lease>,
    ledger: Rc<RefCell<Ledger>>,
}

/// Run `row` once per ISA's tag configuration.
macro_rules! on_both_isas {
    ($row:ident) => {
        $row(Fixture::new(UntaggedRoots));
        $row(Fixture::new(AsidAllocator::with_limit_for_tests(8)));
    };
}

impl<T: ChildAddressTags> Fixture<T> {
    fn new(tags: T) -> Self {
        Self {
            stock: stock_of(tags, 16, 4),
            ledger: Rc::default(),
        }
    }

    fn sink(&self) -> Recorder {
        Recorder {
            carrier: CARRIER,
            ledger: Rc::clone(&self.ledger),
        }
    }

    fn foreign(&self) -> Recorder {
        Recorder {
            carrier: OTHER_CARRIER,
            ledger: Rc::clone(&self.ledger),
        }
    }

    fn lease(&self, id: u8) -> Lease {
        Lease {
            id,
            ledger: Rc::clone(&self.ledger),
            released: false,
        }
    }

    fn released(&self) -> Vec<Row> {
        self.ledger.borrow().released.clone()
    }

    fn leaked(&self) -> Vec<u8> {
        self.ledger.borrow().leaked.clone()
    }

    /// End the stock, as a carrier drop does, and report every custody
    /// that was dropped instead of released.
    fn finish(self) -> Vec<u8> {
        let Self { stock, ledger } = self;
        drop(stock);
        ledger.borrow().leaked.clone()
    }

    /// End the carrier: drain the stock into `sink`. Returns how many
    /// custodies it released, every release recorded, and every custody
    /// dropped instead of released.
    fn teardown(self, sink: &mut Recorder) -> (usize, Vec<Row>, Vec<u8>) {
        let Self { stock, ledger } = self;
        let drained = stock
            .drain_custody(sink)
            .map_err(|refused| refused.error)
            .expect("teardown drains the stock");
        let ledger = ledger.borrow();
        (drained, ledger.released.clone(), ledger.leaked.clone())
    }

    /// Loan `child_mm` to the parent and reserve its custody `id`.
    fn admit(&mut self, child_mm: u64, id: u8) -> (ForkStockLoan, PortalForkCompletion) {
        let granted = loan(&mut self.stock, parent(), child_mm, 1, 1).unwrap();
        let completion = completion(granted);
        let mut reserve = reservation(granted, completion);
        let lease = self.lease(id);
        let mut sink = self.sink();
        self.stock
            .reserve_custody(
                parent(),
                &mut reserve,
                |_| true,
                |_| true,
                |_, _, _| Ok(lease),
                &mut sink,
            )
            .unwrap();
        (granted, completion)
    }

    fn commit(&mut self, granted: ForkStockLoan, completion: PortalForkCompletion) {
        let mut settlement = ForkStockSettlement::commit_reserved(granted, completion).unwrap();
        let mut sink = self.sink();
        self.stock
            .settle(
                &mut NoTableLedger,
                parent(),
                &mut settlement,
                |_| true,
                |_| true,
                |_| true,
                &mut sink,
            )
            .unwrap();
    }

    fn abort(
        &mut self,
        granted: ForkStockLoan,
        sink: &mut Recorder,
    ) -> Result<(), ForkStockServiceError> {
        let mut abort = ForkStockSettlement::abort(granted);
        self.stock.settle(
            &mut NoTableLedger,
            parent(),
            &mut abort,
            |_| true,
            |_| true,
            |_| true,
            sink,
        )
    }

    fn reclaim(
        &mut self,
        released: bool,
        sink: &mut Recorder,
    ) -> Result<usize, ForkStockServiceError> {
        self.stock.reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |_| true,
            |_| done(released),
            sink,
        )
    }

    fn settle_predecessor(
        &mut self,
        receipt: ExecPredecessorReceipt<T::Tag>,
        released: bool,
        sink: &mut Recorder,
    ) -> Result<(), ForkStockServiceError> {
        self.stock.settle_exec_predecessor(
            &mut NoTableLedger,
            receipt,
            absent(receipt.predecessor()).unwrap(),
            |_| true,
            |_, _| done(released),
            sink,
        )
    }
}

fn completion(granted: ForkStockLoan) -> PortalForkCompletion {
    PortalForkCompletion {
        request: granted.request,
        // SAFETY: test receipt for the exact admitted loan.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, granted.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 0,
    }
}

fn reservation(granted: ForkStockLoan, completion: PortalForkCompletion) -> ForkStockSettlement {
    ForkStockSettlement::reserve(granted, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
        .unwrap()
}

/// An exec successor's owner, with an incarnation no fork child has.
fn successor(raw: u64) -> El1MmHandle {
    // SAFETY: this fixture owns the closed successor MM and incarnation.
    unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm(raw), NonZeroU64::new(0x9a).unwrap()) }
}

#[test]
fn an_abort_hands_the_admitted_custody_to_the_sink_once() {
    on_both_isas!(an_abort_hands_the_admitted_custody_to_the_sink_once_on);
}

fn an_abort_hands_the_admitted_custody_to_the_sink_once_on<T: ChildAddressTags>(mut f: Fixture<T>) {
    let (granted, completion) = f.admit(302, 1);
    let mut sink = f.sink();
    f.abort(granted, &mut sink).unwrap();
    assert_eq!(
        f.released(),
        [(1, completion.child, CustodyRetirement::Aborted)],
        "an abort releases the admitted custody through the sink, keyed by its owner"
    );
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new(), "an abort dropped a custody");
}

#[test]
fn a_reclaim_hands_the_child_custody_to_the_sink_once() {
    on_both_isas!(a_reclaim_hands_the_child_custody_to_the_sink_once_on);
}

fn a_reclaim_hands_the_child_custody_to_the_sink_once_on<T: ChildAddressTags>(mut f: Fixture<T>) {
    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);
    retire(&mut f.stock, child_of(granted, 43)).unwrap();
    let mut sink = f.sink();
    // A release that answers "not now" defers the child: it keeps its custody.
    assert_eq!(f.reclaim(false, &mut sink), Ok(0));
    assert_eq!(f.released(), [], "a deferred reclaim released a custody");
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    assert_eq!(
        f.released(),
        [(1, completion.child, CustodyRetirement::Reclaimed)]
    );
    // The next drain finds nothing more to release.
    assert_eq!(f.reclaim(true, &mut sink), Ok(0));
    assert_eq!(
        f.released().len(),
        1,
        "a reclaim released one custody twice"
    );
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new(), "a reclaim dropped a custody");
}

#[test]
fn a_settled_exec_predecessor_hands_its_custody_to_the_sink_once() {
    on_both_isas!(a_settled_exec_predecessor_hands_its_custody_to_the_sink_once_on);
}

fn a_settled_exec_predecessor_hands_its_custody_to_the_sink_once_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);
    let successor = successor(310);
    let lease = f.lease(2);
    let receipt = f
        .stock
        .replace_child_for_exec(child_of(granted, 43), successor, page(0x90_0000), lease)
        .unwrap();
    let mut sink = f.sink();
    // "Not now" keeps the predecessor owed, custody and all.
    assert_eq!(
        f.settle_predecessor(receipt, false, &mut sink),
        Err(ForkStockServiceError::ReleaseNotNow(ReleaseWait::NextDrain))
    );
    assert_eq!(f.released(), []);
    f.settle_predecessor(receipt, true, &mut sink).unwrap();
    assert_eq!(
        f.released(),
        [(1, completion.child, CustodyRetirement::ExecPredecessor)]
    );
    assert_eq!(
        f.settle_predecessor(receipt, true, &mut sink),
        Err(ForkStockServiceError::StaleExecution)
    );
    // The successor's custody stays with the stock until its own retirement.
    let (drained, released, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 1);
    assert_eq!(
        released,
        [
            (1, completion.child, CustodyRetirement::ExecPredecessor),
            (2, successor, CustodyRetirement::Teardown),
        ]
    );
    assert_eq!(leaked, Vec::<u8>::new(), "an exec settle dropped a custody");
}

#[test]
fn teardown_drains_every_held_custody_to_the_sink_once() {
    on_both_isas!(teardown_drains_every_held_custody_to_the_sink_once_on);
}

fn teardown_drains_every_held_custody_to_the_sink_once_on<T: ChildAddressTags>(mut f: Fixture<T>) {
    // Child 302 execs: its predecessor stays owed, successor 310 is live.
    let (exec, exec_done) = f.admit(302, 1);
    f.commit(exec, exec_done);
    let successor = successor(310);
    let lease = f.lease(2);
    f.stock
        .replace_child_for_exec(child_of(exec, 43), successor, page(0x90_0000), lease)
        .unwrap();
    // Child 303 exits and waits in quarantine.
    let (exited, exited_done) = f.admit(303, 3);
    f.commit(exited, exited_done);
    retire(&mut f.stock, child_of(exited, 44)).unwrap();
    // Child 304's admission is pending, never settled.
    let (_, pending_done) = f.admit(304, 4);
    assert_eq!(f.released(), []);

    let mut sink = f.sink();
    let (drained, mut released, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 4);
    released.sort_by_key(|row| row.0);
    assert_eq!(
        released,
        [
            (1, exec_done.child, CustodyRetirement::Teardown),
            (2, successor, CustodyRetirement::Teardown),
            (3, exited_done.child, CustodyRetirement::Teardown),
            (4, pending_done.child, CustodyRetirement::Teardown),
        ]
    );
    assert_eq!(leaked, Vec::<u8>::new(), "teardown dropped a custody");
}

#[test]
fn a_foreign_carriers_sink_is_refused_before_anything_moves() {
    on_both_isas!(a_foreign_carriers_sink_is_refused_before_anything_moves_on);
}

fn a_foreign_carriers_sink_is_refused_before_anything_moves_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    let mut foreign = f.foreign();
    let mut sink = f.sink();

    // Reserve: refused before the custody is retained.
    let granted = loan(&mut f.stock, parent(), 302, 1, 1).unwrap();
    let mut reserve = reservation(granted, completion(granted));
    let retained = Cell::new(0);
    let ledger = Rc::clone(&f.ledger);
    let refused = f.stock.reserve_custody(
        parent(),
        &mut reserve,
        |_| true,
        |_| true,
        |_, _, _| {
            retained.set(retained.get() + 1);
            Ok(Lease {
                id: 9,
                ledger,
                released: false,
            })
        },
        &mut foreign,
    );
    assert_eq!(refused.map(|_| ()), Err(ForkStockRefusal::Invalid));
    assert_eq!(
        retained.get(),
        0,
        "a foreign sink's reserve retained custody"
    );
    f.abort(granted, &mut sink).unwrap();
    assert_eq!(f.released(), []);

    // Abort: refused with the loan and its admitted custody in place.
    let (granted, completion) = f.admit(303, 1);
    assert_eq!(
        f.abort(granted, &mut foreign),
        Err(ForkStockServiceError::ForeignCustodySink)
    );
    assert!(
        f.stock
            .pending(parent())
            .and_then(PendingForkLoan::admitted_custody)
            .is_some()
    );
    assert_eq!(f.released(), []);
    f.abort(granted, &mut sink).unwrap();
    assert_eq!(
        f.released(),
        [(1, completion.child, CustodyRetirement::Aborted)]
    );

    // Reclaim: refused with the child still quarantined.
    let (granted, completion) = f.admit(304, 2);
    f.commit(granted, completion);
    retire(&mut f.stock, child_of(granted, 43)).unwrap();
    assert_eq!(
        f.reclaim(true, &mut foreign),
        Err(ForkStockServiceError::ForeignCustodySink)
    );
    assert!(f.stock.is_quarantined(granted.request.child_mm));
    assert_eq!(f.released().len(), 1);
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    assert_eq!(
        f.released()[1],
        (2, completion.child, CustodyRetirement::Reclaimed)
    );

    // Exec predecessor: refused with the receipt still owed.
    let (granted, completion) = f.admit(305, 3);
    f.commit(granted, completion);
    let lease = f.lease(4);
    let receipt = f
        .stock
        .replace_child_for_exec(
            child_of(granted, 45),
            successor(311),
            page(0x90_0000),
            lease,
        )
        .unwrap();
    assert_eq!(
        f.settle_predecessor(receipt, true, &mut foreign),
        Err(ForkStockServiceError::ForeignCustodySink)
    );
    assert_eq!(f.released().len(), 2);
    f.settle_predecessor(receipt, true, &mut sink).unwrap();
    assert_eq!(
        f.released()[2],
        (3, completion.child, CustodyRetirement::ExecPredecessor)
    );

    // Teardown: refused, and the stock handed back with every custody held.
    let Fixture { stock, ledger } = f;
    let refused = stock
        .drain_custody(&mut foreign)
        .expect_err("a foreign sink drained the stock");
    assert_eq!(refused.error, ForkStockServiceError::ForeignCustodySink);
    let f = Fixture {
        stock: refused.stock,
        ledger,
    };
    assert_eq!(f.stock.live_children(), 1);
    assert_eq!(f.released().len(), 3);
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 1);
    assert_eq!(leaked, Vec::<u8>::new());
}

#[test]
fn an_answered_reservation_is_refused_before_retention() {
    on_both_isas!(an_answered_reservation_is_refused_before_retention_on);
}

fn an_answered_reservation_is_refused_before_retention_on<T: ChildAddressTags>(mut f: Fixture<T>) {
    let granted = loan(&mut f.stock, parent(), 302, 1, 1).unwrap();
    let mut reserve = reservation(granted, completion(granted));
    assert!(reserve.refuse(ForkStockRefusal::Inventory));
    let retained = Cell::new(0);
    let ledger = Rc::clone(&f.ledger);
    let mut sink = f.sink();
    let refused = f.stock.reserve_custody(
        parent(),
        &mut reserve,
        |_| true,
        |_| true,
        |_, _, _| {
            retained.set(retained.get() + 1);
            Ok(Lease {
                id: 9,
                ledger,
                released: false,
            })
        },
        &mut sink,
    );
    assert_eq!(refused.map(|_| ()), Err(ForkStockRefusal::Invalid));
    assert_eq!(retained.get(), 0, "an answered record retained custody");
    assert_eq!(f.released(), []);
    assert_eq!(f.finish(), Vec::<u8>::new());
}

/// Two parents each fork a child naming one MM, and both reserve before
/// either commits. The second commit is refused with nothing moved: it never
/// overwrites the first child, whose custody would otherwise be dropped.
#[test]
fn a_commit_never_overwrites_a_live_childs_custody() {
    on_both_isas!(a_commit_never_overwrites_a_live_childs_custody_on);
}

fn a_commit_never_overwrites_a_live_childs_custody_on<T: ChildAddressTags>(mut f: Fixture<T>) {
    let first_parent = parent();
    let second_parent = execution(42, 1, 401, 0x2000);
    let first = loan(&mut f.stock, first_parent, 302, 1, 1).unwrap();
    let second = loan(&mut f.stock, second_parent, 302, 1, 1).unwrap();
    let first_done = completion(first);
    let second_done = PortalForkCompletion {
        // SAFETY: test receipt for the exact admitted loan, a later incarnation.
        child: unsafe {
            El1MmHandle::from_admitted_owner(
                CARRIER,
                second.request.child_mm,
                NonZeroU64::new(2).unwrap(),
            )
        },
        ..completion(second)
    };
    let mut sink = f.sink();
    for (execution, granted, done, id) in [
        (first_parent, first, first_done, 1),
        (second_parent, second, second_done, 2),
    ] {
        let mut reserve = reservation(granted, done);
        let lease = f.lease(id);
        f.stock
            .reserve_custody(
                execution,
                &mut reserve,
                |_| true,
                |_| true,
                |_, _, _| Ok(lease),
                &mut sink,
            )
            .unwrap();
    }
    let commit =
        |stock: &mut ForkStock<T, Lease>, execution, granted, done, sink: &mut Recorder| {
            let mut settlement = ForkStockSettlement::commit_reserved(granted, done).unwrap();
            stock.settle(
                &mut NoTableLedger,
                execution,
                &mut settlement,
                |_| true,
                |_| true,
                |_| true,
                sink,
            )
        };
    commit(&mut f.stock, first_parent, first, first_done, &mut sink).unwrap();
    assert_eq!(
        commit(&mut f.stock, second_parent, second, second_done, &mut sink),
        Err(ForkStockServiceError::InvalidRecord)
    );
    assert_eq!(f.stock.child_owner(mm(302)), Some(first_done.child));
    assert_eq!(
        f.leaked(),
        Vec::<u8>::new(),
        "a commit dropped a live child's custody"
    );
    // The refused loan is still pending, its custody admitted: it aborts.
    let mut abort = ForkStockSettlement::abort(second);
    f.stock
        .settle(
            &mut NoTableLedger,
            second_parent,
            &mut abort,
            |_| true,
            |_| true,
            |_| true,
            &mut sink,
        )
        .unwrap();
    let (drained, released, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 1);
    assert_eq!(
        released,
        [
            (2, second_done.child, CustodyRetirement::Aborted),
            (1, first_done.child, CustodyRetirement::Teardown),
        ]
    );
    assert_eq!(leaked, Vec::<u8>::new());
}

/// A child retire whose execution names another incarnation of the child's
/// MM than the committed one (a stale generation on a recycled MM and root)
/// is refused `Stale`. The live child is neither quarantined nor reclaimed,
/// and its custody stays with it; the live incarnation's own retire then
/// reclaims it, once (#4137 review P0).
#[test]
fn a_stale_incarnation_cannot_retire_a_live_childs_custody() {
    on_both_isas!(a_stale_incarnation_cannot_retire_a_live_childs_custody_on);
}

fn a_stale_incarnation_cannot_retire_a_live_childs_custody_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);
    let live = child_of(granted, 43);
    let stale = incarnation_of(live, 2);

    assert_eq!(
        retire(&mut f.stock, stale),
        Err(ForkStockServiceError::StaleExecution),
        "a stale incarnation retired the live child"
    );
    let mut sink = f.sink();
    assert_eq!(
        f.reclaim(true, &mut sink),
        Ok(0),
        "a stale retire quarantined the live child"
    );
    assert_eq!(f.released(), [], "a stale retire released the live custody");

    retire(&mut f.stock, live).unwrap();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    assert_eq!(
        f.released(),
        [(1, completion.child, CustodyRetirement::Reclaimed)]
    );
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// A stock that holds custody keeps its carrier: rebinding it is refused and
/// changes nothing, so its custody still reaches only its own carrier's sink
/// and another carrier's sink is still refused (#4137 review P1).
#[test]
fn a_stock_holding_custody_refuses_a_new_carrier() {
    on_both_isas!(a_stock_holding_custody_refuses_a_new_carrier_on);
}

fn a_stock_holding_custody_refuses_a_new_carrier_on<T: ChildAddressTags>(mut f: Fixture<T>) {
    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);

    let rebound = f.stock.set_carrier(OTHER_CARRIER);

    assert_eq!(
        f.stock.carrier(),
        CARRIER,
        "a stock holding custody took a new carrier"
    );
    assert_eq!(rebound, Err(ForkStockServiceError::CustodyHeld));
    let Fixture { stock, ledger } = f;
    let mut foreign = Recorder {
        carrier: OTHER_CARRIER,
        ledger: Rc::clone(&ledger),
    };
    let refused = match stock.drain_custody(&mut foreign) {
        Ok(drained) => panic!("another carrier's sink drained {drained} custodies"),
        Err(refused) => refused,
    };
    assert_eq!(refused.error, ForkStockServiceError::ForeignCustodySink);
    let f = Fixture {
        stock: refused.stock,
        ledger,
    };
    assert_eq!(
        f.released(),
        [],
        "another carrier's sink received the custody"
    );
    let mut sink = f.sink();
    let (drained, released, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 1);
    assert_eq!(
        released,
        [(1, completion.child, CustodyRetirement::Teardown)]
    );
    assert_eq!(leaked, Vec::<u8>::new());
}

/// `admit` with the child admitted under owner incarnation `incarnation`.
fn admit_incarnation<T: ChildAddressTags>(
    f: &mut Fixture<T>,
    child_mm: u64,
    id: u8,
    incarnation: u64,
) -> (ForkStockLoan, PortalForkCompletion) {
    let granted = loan(&mut f.stock, parent(), child_mm, 1, 1).unwrap();
    let mut completion = completion(granted);
    // SAFETY: test receipt for the exact admitted loan, under its own
    // incarnation.
    completion.child = unsafe {
        El1MmHandle::from_admitted_owner(
            CARRIER,
            granted.request.child_mm,
            NonZeroU64::new(incarnation).unwrap(),
        )
    };
    let mut reserve = reservation(granted, completion);
    let lease = f.lease(id);
    let mut sink = f.sink();
    f.stock
        .reserve_custody(
            parent(),
            &mut reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(lease),
            &mut sink,
        )
        .unwrap();
    (granted, completion)
}

/// A retained-child exec commit names the exact child incarnation it
/// retained. Its `PREDECESSOR_RETIRED` settlement, arriving after that child
/// was retired and reclaimed and a newer child took the same MM, is refused
/// `Stale` and changes nothing: the newer child is neither quarantined nor
/// reclaimed, and its custody stays with it until teardown (#4137 confirming
/// review P0-1).
#[test]
fn a_stale_borrowed_exec_commit_cannot_retire_a_newer_child() {
    on_both_isas!(a_stale_borrowed_exec_commit_cannot_retire_a_newer_child_on);
}

fn a_stale_borrowed_exec_commit_cannot_retire_a_newer_child_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    use carrick_el1_abi::ExecCommitEffects;
    let retired = ExecCommitEffects::COMPLETE.with(ExecCommitEffects::PREDECESSOR_RETIRED);
    let (granted, first) = admit_incarnation(&mut f, 302, 1, 1);
    f.commit(granted, first);
    let lender = child_of(granted, 43);
    let successor = successor(310);
    let lease = f.lease(2);
    let ExecCommit::Borrowed(commit) = f
        .stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::RetainedChild,
            lender,
            successor,
            page(0x90_0000),
            lease,
            Vec::new(),
        )
        .map_err(|(error, _)| error)
        .unwrap()
    else {
        panic!("a retained child's exec owes no predecessor receipt");
    };
    retire(&mut f.stock, lender).unwrap();
    let mut sink = f.sink();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    let (granted, second) = admit_incarnation(&mut f, 302, 3, 2);
    f.commit(granted, second);
    let refusals = f.stock.counters().retire_refusals;

    let stale = f.stock.settle_borrowed_exec(commit, retired);

    if let Ok(settlement) = stale {
        // Spend the owed drain so the refusal below reports, not the token.
        let _ = settlement.finish_drain::<()>(|| Ok(()));
        panic!("a stale borrowed exec commit retired the newer child");
    }
    assert_eq!(
        stale.err(),
        Some(ForkStockServiceError::StaleExecution),
        "a stale borrowed exec commit retired the newer child"
    );
    assert!(
        !f.stock.is_quarantined(mm(302)),
        "a stale borrowed exec commit quarantined the newer child"
    );
    assert_eq!(f.stock.counters().retire_refusals, refusals + 1);
    assert_eq!(f.reclaim(true, &mut sink), Ok(0));
    assert_eq!(
        f.released(),
        [(1, first.child, CustodyRetirement::Reclaimed)],
        "the newer child's custody was released"
    );
    let (drained, released, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 2);
    assert_eq!(
        released,
        [
            (1, first.child, CustodyRetirement::Reclaimed),
            (3, second.child, CustodyRetirement::Teardown),
            (2, successor, CustodyRetirement::Teardown),
        ]
    );
    assert_eq!(leaked, Vec::<u8>::new());
}

/// `exec` whose address context names another MM than its binding.
fn foreign_context(exec: GrantExecution) -> GrantExecution {
    GrantExecution::new(
        exec.cpu,
        exec.binding,
        AddressContext {
            mm: MmGeneration::new(NonZeroU64::new(999).unwrap()),
            ..exec.context
        },
    )
}

/// `exec` whose binding names another MM than the address context it runs.
fn foreign_binding(exec: GrantExecution) -> GrantExecution {
    let mut binding = exec.binding;
    binding.mm = EntryMmKey::from_raw(999);
    GrantExecution::new(exec.cpu, binding, exec.context)
}

/// `exec` with no issued binding: the task key is zero.
fn unissued(exec: GrantExecution) -> GrantExecution {
    let mut binding = exec.binding;
    binding.task = EntryTaskKey::from_raw(0);
    GrantExecution::new(exec.cpu, binding, exec.context)
}

/// A child's retire is authority over its custody only from an issued
/// binding of the child's MM whose address context runs that same MM, at
/// the child's root and incarnation. A retire whose context names another
/// MM, whose binding names another MM than its context, or whose binding is
/// not issued, is refused `Stale` and changes
/// nothing; the live child's own retire then reclaims it once (#4137
/// confirming review P0-2).
#[test]
fn a_retire_from_a_foreign_context_or_unissued_binding_is_refused() {
    on_both_isas!(a_retire_from_a_foreign_context_or_unissued_binding_is_refused_on);
}

fn a_retire_from_a_foreign_context_or_unissued_binding_is_refused_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);
    let live = child_of(granted, 43);
    let mut sink = f.sink();
    for (why, wrong) in [
        ("a foreign address context", foreign_context(live)),
        ("a binding of another MM", foreign_binding(live)),
        ("an unissued binding", unissued(live)),
    ] {
        // The guest writes the wire words itself; the carrier never builds
        // this record, so it carries whatever the guest names.
        let mut record = NativeChildRetire {
            words: [
                NativeChildRetire::MAGIC,
                wrong.binding.task.raw(),
                wrong.binding.generation.raw(),
                wrong.binding.mm.raw(),
                wrong.binding.thread_generation.raw(),
                wrong.context.root.address().raw(),
                wrong.context.generation.raw().get(),
                NativeChildRetire::PENDING,
            ],
        };
        assert_eq!(
            f.stock.retire_child(wrong, &mut record),
            Err(ForkStockServiceError::StaleExecution),
            "{why} retired the live child"
        );
        assert!(!f.stock.is_quarantined(mm(302)), "{why} quarantined it");
        assert_eq!(f.reclaim(true, &mut sink), Ok(0), "{why}");
        assert_eq!(f.released(), [], "{why} released the live custody");
    }
    retire(&mut f.stock, live).unwrap();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    assert_eq!(
        f.released(),
        [(1, completion.child, CustodyRetirement::Reclaimed)]
    );
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// A child's exec predecessor authority is the same: an exec whose context
/// names another MM, or whose binding is not issued, is refused and the
/// child keeps its custody, its row and its MM; the live exec is then
/// served (#4137 confirming review P0-2).
#[test]
fn an_exec_from_a_foreign_context_or_unissued_binding_is_refused() {
    on_both_isas!(an_exec_from_a_foreign_context_or_unissued_binding_is_refused_on);
}

fn an_exec_from_a_foreign_context_or_unissued_binding_is_refused_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);
    let live = child_of(granted, 43);
    let successor = successor(310);
    for (id, why, wrong) in [
        (2, "a foreign address context", foreign_context(live)),
        (5, "a binding of another MM", foreign_binding(live)),
        (3, "an unissued binding", unissued(live)),
    ] {
        let lease = f.lease(id);
        let refused = f
            .stock
            .replace_child_for_exec(wrong, successor, page(0x90_0000), lease);
        let Err((error, mut lease)) = refused else {
            panic!("{why} exec'd the live child");
        };
        lease.released = true;
        assert_eq!(error, ForkStockServiceError::StaleExecution, "{why}");
        assert_eq!(
            f.stock.child_owner(mm(302)),
            Some(completion.child),
            "{why} moved the child"
        );
        assert_eq!(f.stock.child_owner(mm(310)), None, "{why} admitted it");
    }
    let lease = f.lease(4);
    f.stock
        .replace_child_for_exec(live, successor, page(0x90_0000), lease)
        .map_err(|(error, _)| error)
        .unwrap();
    let mut sink = f.sink();
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 2);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// A stock that holds any custody keeps its carrier, arm by arm, each built
/// through the production entries:
/// - naturally alone (no child committed): a pending fork loan (unreserved and
///   admitted), a lent lifecycle record, a registered root, committed parent
///   tables after the child was reclaimed, and reserved exec successor tables;
/// - each refusal leaves the carrier unchanged, and an empty stock still
///   rebinds (#4137 confirming review P0-3).
#[test]
fn each_held_custody_alone_refuses_a_new_carrier() {
    each_held_custody_alone_refuses_a_new_carrier_on(|| UntaggedRoots);
    each_held_custody_alone_refuses_a_new_carrier_on(|| AsidAllocator::with_limit_for_tests(8));
}

fn each_held_custody_alone_refuses_a_new_carrier_on<T: ChildAddressTags>(tags: impl Fn() -> T) {
    let fresh = || Fixture::new(tags());
    let mut pending_unreserved = fresh();
    let unreserved_loan = loan(&mut pending_unreserved.stock, parent(), 302, 1, 1).unwrap();
    let mut pending_admitted = fresh();
    let (admitted_loan, _) = pending_admitted.admit(303, 1);
    let mut lent = fresh();
    let lent_grant = lent
        .stock
        .lend_lifecycle(
            parent(),
            carrick_el1_abi::VforkBorrower::from_wire(0x8000_0003_7fff_fff1).unwrap(),
            |_| true,
        )
        .unwrap();
    let mut rooted = fresh();
    // SAFETY: this fixture owns the issued root MM and its incarnation.
    let root = unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm(401), NonZeroU64::MIN) };
    rooted.stock.register_root(root, page(0x70_0000)).unwrap();
    // Boot-root parent tables persist in `committed_tables` alone once the
    // child exits and is reclaimed: every other map is empty naturally.
    let mut parent_tabled = fresh();
    let mut p_sink = parent_tabled.sink();
    let p_loan = loan(&mut parent_tabled.stock, parent(), 304, 1, 1).unwrap();
    let mut p_done = completion(p_loan);
    p_done.parent_tables_used = 4096;
    let mut p_reserve = reservation(p_loan, p_done);
    let p_lease = parent_tabled.lease(2);
    parent_tabled
        .stock
        .reserve_custody(
            parent(),
            &mut p_reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(p_lease),
            &mut p_sink,
        )
        .unwrap();
    parent_tabled.commit(p_loan, p_done);
    retire(&mut parent_tabled.stock, child_of(p_loan, 43)).unwrap();
    assert_eq!(parent_tabled.reclaim(true, &mut p_sink), Ok(1));
    assert!(parent_tabled.stock.children.is_empty());
    assert!(parent_tabled.stock.roots.is_empty());
    assert!(parent_tabled.stock.quarantine.is_empty());
    assert!(
        !parent_tabled.stock.committed_tables.is_empty(),
        "reclaiming the child must leave the boot root's committed parent table alone"
    );
    let mut successor_tabled = fresh();
    let reserved_successor = successor_tabled.stock.reserve_successor_tables(1).unwrap();

    for (why, held) in [
        ("an unreserved pending loan", &mut pending_unreserved),
        ("an admitted pending loan", &mut pending_admitted),
        ("a lent lifecycle record", &mut lent),
        ("a registered root", &mut rooted),
        ("committed parent tables", &mut parent_tabled),
        ("reserved successor tables", &mut successor_tabled),
    ] {
        assert_eq!(held.stock.live_children(), 0, "{why}");
        assert_eq!(
            held.stock.set_carrier(OTHER_CARRIER),
            Err(ForkStockServiceError::CustodyHeld),
            "{why} let the stock take a new carrier"
        );
        assert_eq!(held.stock.carrier(), CARRIER, "{why} changed the carrier");
    }

    // Drain/clean every linear custody cleanly and confirm an empty stock rebinds.
    let mut s = pending_unreserved.sink();
    pending_unreserved.abort(unreserved_loan, &mut s).unwrap();
    assert_eq!(pending_unreserved.stock.set_carrier(OTHER_CARRIER), Ok(()));
    assert_eq!(pending_unreserved.finish(), Vec::<u8>::new());

    let mut s = pending_admitted.sink();
    pending_admitted.abort(admitted_loan, &mut s).unwrap();
    assert_eq!(pending_admitted.stock.set_carrier(OTHER_CARRIER), Ok(()));
    assert_eq!(pending_admitted.finish(), Vec::<u8>::new());

    lent.stock
        .return_lent_lifecycle(
            lent_grant.id,
            parent(),
            carrick_el1_abi::VforkBorrower::from_wire(0x8000_0003_7fff_fff1).unwrap(),
            |_| true,
        )
        .unwrap();
    assert_eq!(lent.stock.set_carrier(OTHER_CARRIER), Ok(()));
    assert_eq!(lent.finish(), Vec::<u8>::new());

    rooted
        .stock
        .retire_exited_execution(root, page(0x70_0000))
        .unwrap();
    let mut s = rooted.sink();
    assert_eq!(rooted.reclaim(true, &mut s), Ok(1));
    assert_eq!(rooted.stock.set_carrier(OTHER_CARRIER), Ok(()));
    assert_eq!(rooted.finish(), Vec::<u8>::new());

    // SAFETY: fixture owns the boot root MM and its initial incarnation.
    let parent_owner = unsafe {
        El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), parent().context.generation.raw())
    };
    // SAFETY: distinct incarnation on the same boot root MM/root.
    let stale_parent = unsafe {
        El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::new(9).unwrap())
    };
    assert_eq!(
        parent_tabled
            .stock
            .retire_exited_root(stale_parent, parent().context.root),
        Err(ForkStockServiceError::StaleExecution)
    );
    assert!(!parent_tabled.stock.is_quarantined(mm(PARENT_MM)));
    assert_eq!(
        parent_tabled
            .stock
            .retire_exited_root(parent_owner, parent().context.root),
        Ok(true)
    );
    assert_eq!(
        parent_tabled.stock.reclaim(
            &mut NoTableLedger,
            mm(999),
            absent,
            |_| true,
            |_| true,
            |_| done(true),
            &mut p_sink,
        ),
        Ok(1)
    );
    assert_eq!(parent_tabled.stock.set_carrier(OTHER_CARRIER), Ok(()));
    assert_eq!(parent_tabled.finish(), Vec::<u8>::new());

    successor_tabled
        .stock
        .return_successor_tables(reserved_successor);
    assert_eq!(successor_tabled.stock.set_carrier(OTHER_CARRIER), Ok(()));
    assert_eq!(successor_tabled.finish(), Vec::<u8>::new());

    let mut empty = fresh();
    assert_eq!(empty.stock.set_carrier(OTHER_CARRIER), Ok(()));
    assert_eq!(empty.stock.carrier(), OTHER_CARRIER);
}

/// Every owner-keyed path to a live child (inherited custody for a birth, a
/// stopped lane's settlement match, the descriptor table reservation and the
/// native-supply quarantine) answers only the child's exact identity: its
/// carrier, MM, root and owner incarnation. A stale incarnation, a foreign
/// carrier or another root is refused with nothing changed; the exact owner
/// is served (#4137 round 2 inventory rows 8–11).
#[test]
fn owner_keyed_paths_answer_only_the_exact_child() {
    on_both_isas!(owner_keyed_paths_answer_only_the_exact_child_on);
}

fn owner_keyed_paths_answer_only_the_exact_child_on<T: ChildAddressTags>(mut f: Fixture<T>) {
    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);
    let live = child_of(granted, 43);
    let owner = completion.child;
    let root = live.context.root;
    let other_root = page(0x7f_0000);
    let stale = NonZeroU64::new(2).unwrap();
    let operation = |carrier, incarnation| PortalOperation {
        carrier,
        mm: mm(302),
        incarnation,
        sequence: NonZeroU64::MIN,
    };
    // SAFETY: test handles naming the child's MM under another identity.
    let (stale_owner, foreign_owner) = unsafe {
        (
            El1MmHandle::from_admitted_owner(CARRIER, mm(302), stale),
            El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(302), NonZeroU64::MIN),
        )
    };

    for (why, named, at) in [
        ("a stale incarnation", operation(CARRIER, stale), root),
        (
            "a foreign carrier",
            operation(OTHER_CARRIER, NonZeroU64::MIN),
            root,
        ),
        (
            "another root",
            operation(CARRIER, NonZeroU64::MIN),
            other_root,
        ),
    ] {
        assert!(
            f.stock.child_custody(named, at).is_none(),
            "{why} borrowed the child's custody"
        );
    }
    assert_eq!(
        f.stock
            .child_custody(operation(CARRIER, NonZeroU64::MIN), root)
            .map(|lease| lease.id),
        Some(1)
    );

    for (why, lane, named) in [
        ("a stale lane", incarnation_of(live, 2), owner),
        ("a stale owner", live, stale_owner),
        ("a foreign carrier's owner", live, foreign_owner),
        ("an unissued lane", unissued(live), owner),
    ] {
        assert!(
            !f.stock.child_execution_matches(lane, named),
            "{why} matched the live child"
        );
    }
    assert!(f.stock.child_execution_matches(live, owner));

    for (why, named, at) in [
        ("a stale incarnation", stale_owner, root),
        ("a foreign carrier", foreign_owner, root),
        ("another root", owner, other_root),
    ] {
        assert_eq!(
            f.stock
                .reserve_native_descriptor_tables(&mut NoTableLedger, named, at, 0)
                .err(),
            Some(ForkStockServiceError::StaleExecution),
            "{why} reserved the child's descriptor tables"
        );
        assert_eq!(
            f.stock.quarantine_native_supply(named, at),
            Err(ForkStockServiceError::StaleExecution),
            "{why} quarantined the child's supply"
        );
        assert!(!f.stock.is_quarantined(mm(302)), "{why} quarantined it");
    }
    assert_eq!(f.stock.quarantine_native_supply(owner, root), Ok(()));
    assert!(f.stock.is_quarantined(mm(302)));
    let mut sink = f.sink();
    let (drained, released, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 1);
    assert_eq!(released, [(1, owner, CustodyRetirement::Teardown)]);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// Whether `set_carrier` refuses while only `keep` of the stock's
/// carrier-keyed maps holds anything: every other one is set aside for the
/// call and put back after it, with the carrier, so the stock ends as it
/// began.
fn refuses_with_only<T: ChildAddressTags, C>(stock: &mut ForkStock<T, C>, keep: &str) -> bool {
    let carrier = stock.carrier;
    let pending = (keep != "pending").then(|| core::mem::take(&mut stock.pending));
    let lent = (keep != "lent").then(|| core::mem::take(&mut stock.lent_lifecycles));
    let children = (keep != "children").then(|| core::mem::take(&mut stock.children));
    let roots = (keep != "roots").then(|| core::mem::take(&mut stock.roots));
    let execs = (keep != "exec").then(|| core::mem::take(&mut stock.exec_predecessors));
    let tables = (keep != "tables").then(|| core::mem::take(&mut stock.committed_tables));
    let descriptors =
        (keep != "descriptors").then(|| core::mem::take(&mut stock.pending_descriptor_tables));
    let cows = (keep != "cows").then(|| core::mem::take(&mut stock.pending_cow_tables));
    let quarantine = (keep != "quarantine").then(|| core::mem::take(&mut stock.quarantine));
    let successors =
        (keep != "successors").then(|| core::mem::take(&mut stock.reserved_successor_tables));
    let refused = stock.set_carrier(OTHER_CARRIER) == Err(ForkStockServiceError::CustodyHeld)
        && stock.carrier == carrier;
    stock.carrier = carrier;
    if let Some(v) = pending {
        stock.pending = v;
    }
    if let Some(v) = lent {
        stock.lent_lifecycles = v;
    }
    if let Some(v) = children {
        stock.children = v;
    }
    if let Some(v) = roots {
        stock.roots = v;
    }
    if let Some(v) = execs {
        stock.exec_predecessors = v;
    }
    if let Some(v) = tables {
        stock.committed_tables = v;
    }
    if let Some(v) = descriptors {
        stock.pending_descriptor_tables = v;
    }
    if let Some(v) = cows {
        stock.pending_cow_tables = v;
    }
    if let Some(v) = quarantine {
        stock.quarantine = v;
    }
    if let Some(v) = successors {
        stock.reserved_successor_tables = v;
    }
    refused
}

/// The three carrier-keyed maps that only ever exist beside another one,
/// each built through the production entries and then left alone for the
/// call: a committed child's row, an owed exec predecessor, and a child's
/// pending descriptor tables. Each alone refuses a new carrier (#4137
/// round 2, one witness per `set_carrier` arm).
#[test]
fn a_child_an_exec_predecessor_or_descriptor_tables_alone_refuse_a_new_carrier() {
    on_both_isas!(a_child_an_exec_predecessor_or_descriptor_tables_alone_refuse_a_new_carrier_on);
}

fn a_child_an_exec_predecessor_or_descriptor_tables_alone_refuse_a_new_carrier_on<
    T: ChildAddressTags,
>(
    mut f: Fixture<T>,
) {
    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);
    let live = child_of(granted, 43);
    assert!(!f.stock.children.is_empty(), "the commit left no child row");
    assert!(
        refuses_with_only(&mut f.stock, "children"),
        "a committed child alone let the stock take a new carrier"
    );

    let reservation = f
        .stock
        .reserve_native_descriptor_tables(
            &mut NoTableLedger,
            completion.child,
            live.context.root,
            1,
        )
        .unwrap();
    let txn = backing_txn(
        completion.child,
        live.context.root,
        1,
        reservation.descriptor_tables(),
    );
    f.stock
        .track_native_descriptor_tables(&mut NoTableLedger, reservation, txn)
        .unwrap();
    assert!(
        !f.stock.pending_descriptor_tables.is_empty(),
        "the tracked submission left no pending descriptor tables"
    );
    assert!(
        refuses_with_only(&mut f.stock, "descriptors"),
        "pending descriptor tables alone let the stock take a new carrier"
    );
    f.stock
        .cancel_submitted_native_descriptor_tables(
            &mut NoTableLedger,
            completion.child,
            live.context.root,
            NonZeroU64::MIN,
        )
        .unwrap();

    let lease = f.lease(2);
    let receipt = f
        .stock
        .replace_child_for_exec(live, successor(310), page(0x90_0000), lease)
        .map_err(|(error, _)| error)
        .unwrap();
    assert!(
        !f.stock.exec_predecessors.is_empty(),
        "the exec left no predecessor owed"
    );
    assert!(
        refuses_with_only(&mut f.stock, "exec"),
        "an owed exec predecessor alone let the stock take a new carrier"
    );
    let mut sink = f.sink();
    f.settle_predecessor(receipt, true, &mut sink).unwrap();

    // Pending COW split tables and quarantine also coexist with a committed
    // child in production; build each through its real entry and isolate it.
    let (cow_loan, cow_done) = f.admit(303, 3);
    f.commit(cow_loan, cow_done);
    let cow_live = child_of(cow_loan, 44);
    f.stock
        .reserve_native_cow_split_tables(
            &mut NoTableLedger,
            cow_done.child,
            cow_live.context.root,
            0x4_8000_5000,
            1,
        )
        .unwrap();
    assert!(
        !f.stock.pending_cow_tables.is_empty(),
        "reserve_native_cow_split_tables left no pending COW tables"
    );
    assert!(
        refuses_with_only(&mut f.stock, "cows"),
        "pending COW tables alone let the stock take a new carrier"
    );
    f.stock
        .cancel_native_cow_split_tables(&mut NoTableLedger, cow_done.child, 0x4_8000_5000)
        .unwrap();

    retire(&mut f.stock, cow_live).unwrap();
    assert!(
        !f.stock.quarantine.is_empty(),
        "retire_child left no quarantine entry"
    );
    assert!(
        refuses_with_only(&mut f.stock, "quarantine"),
        "a quarantined MM alone let the stock take a new carrier"
    );
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));

    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 1);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// A borrowed-form vfork exec commit (`ExecPredecessorForm::Borrowed` through
/// `commit_borrowed_exec`) captures the exact lender child incarnation. Both:
/// - a stale commit arriving after the lender child was reclaimed and a newer
///   child recycled its MM and root, and
/// - a replay of an already-settled `Copy` commit (while quarantined or after
///   reclaim + recycle)
///
/// are refused `StaleExecution` with nothing changed (#4137 round 2 P0-1).
#[test]
fn a_stale_borrowed_exec_commit_from_vfork_loan_and_replay_cannot_retire_a_newer_child() {
    on_both_isas!(
        a_stale_borrowed_exec_commit_from_vfork_loan_and_replay_cannot_retire_a_newer_child_on
    );
}

fn a_stale_borrowed_exec_commit_from_vfork_loan_and_replay_cannot_retire_a_newer_child_on<
    T: ChildAddressTags,
>(
    mut f: Fixture<T>,
) {
    use carrick_el1_abi::{ExecCommitEffects, VforkBorrower};

    let retired = ExecCommitEffects::COMPLETE.with(ExecCommitEffects::PREDECESSOR_RETIRED);
    let borrower_id = VforkBorrower::from_wire(0x8000_0003_7fff_fff1).unwrap();
    let (granted1, first) = admit_incarnation(&mut f, 302, 1, 1);
    f.commit(granted1, first);
    let lender1 = child_of(granted1, 43);
    let borrower1 = GrantExecution::new(
        CpuId::new(1),
        ExecutionBinding {
            task: EntryTaskKey::from_raw(u64::from(borrower_id.task_id())),
            ..lender1.binding
        },
        lender1.context,
    );
    let grant1 = f
        .stock
        .lend_lifecycle(lender1, borrower_id, |_| true)
        .unwrap();
    let succ1 = successor(310);
    let lease2 = f.lease(2);
    let ExecCommit::Borrowed(commit1) = f
        .stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Borrowed(grant1.id, borrower_id),
            borrower1,
            succ1,
            page(0x90_0000),
            lease2,
            Vec::new(),
        )
        .map_err(|(error, _)| error)
        .unwrap()
    else {
        panic!("a borrowed vfork exec must return ExecCommit::Borrowed");
    };
    retire(&mut f.stock, lender1).unwrap();
    let mut sink = f.sink();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));

    // Newer child 2 recycles MM 302 under incarnation 2.
    let (granted2, second) = admit_incarnation(&mut f, 302, 3, 2);
    f.commit(granted2, second);
    let refusals = f.stock.counters().retire_refusals;
    let stale = f.stock.settle_borrowed_exec(commit1, retired);
    if let Ok(settlement) = stale {
        let _ = settlement.finish_drain::<()>(|| Ok(()));
        panic!("a stale Borrowed-form commit retired the newer child");
    }
    assert_eq!(stale.err(), Some(ForkStockServiceError::StaleExecution));
    assert!(!f.stock.is_quarantined(mm(302)));
    assert_eq!(f.stock.counters().retire_refusals, refusals + 1);
    assert_eq!(f.reclaim(true, &mut sink), Ok(0));

    // Replay check: settle commit3 once (quarantines Child 3), then replay both
    // while Child 3 is quarantined and after Child 4 recycles MM 303.
    let (granted3, third) = admit_incarnation(&mut f, 303, 4, 1);
    f.commit(granted3, third);
    let lender3 = child_of(granted3, 44);
    let borrower3_id = VforkBorrower::from_wire(0x8000_0004_7fff_fff2).unwrap();
    let borrower3 = GrantExecution::new(
        CpuId::new(2),
        ExecutionBinding {
            task: EntryTaskKey::from_raw(u64::from(borrower3_id.task_id())),
            ..lender3.binding
        },
        lender3.context,
    );
    let grant3 = f
        .stock
        .lend_lifecycle(lender3, borrower3_id, |_| true)
        .unwrap();
    let succ3 = successor(311);
    let lease5 = f.lease(5);
    let ExecCommit::Borrowed(commit3) = f
        .stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Borrowed(grant3.id, borrower3_id),
            borrower3,
            succ3,
            page(0x91_0000),
            lease5,
            Vec::new(),
        )
        .map_err(|(error, _)| error)
        .unwrap()
    else {
        panic!("a borrowed vfork exec must return ExecCommit::Borrowed");
    };
    let owed = f.stock.settle_borrowed_exec(commit3, retired).unwrap();
    assert!(owed.is_drain_owed());
    assert!(f.stock.is_quarantined(mm(303)));
    // Replay while quarantined is refused.
    let replay_quarantined = f.stock.settle_borrowed_exec(commit3, retired);
    if let Ok(settlement) = replay_quarantined {
        let _ = settlement.finish_drain::<()>(|| Ok(()));
        panic!("replaying a settled borrowed commit succeeded while quarantined");
    }
    assert_eq!(
        replay_quarantined.err(),
        Some(ForkStockServiceError::StaleExecution)
    );
    owed.finish_drain::<()>(|| {
        assert_eq!(f.reclaim(true, &mut sink), Ok(1));
        Ok(())
    })
    .unwrap();
    let (granted4, fourth) = admit_incarnation(&mut f, 303, 6, 2);
    f.commit(granted4, fourth);
    // Replay after reclaim + recycle is refused.
    let replay_recycled = f.stock.settle_borrowed_exec(commit3, retired);
    if let Ok(settlement) = replay_recycled {
        let _ = settlement.finish_drain::<()>(|| Ok(()));
        panic!("replaying a settled borrowed commit retired the recycled child");
    }
    assert_eq!(
        replay_recycled.err(),
        Some(ForkStockServiceError::StaleExecution)
    );
    assert!(!f.stock.is_quarantined(mm(303)));

    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 4);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// `lend_lifecycle` authenticates a child lender through the one live-child
/// entry: a stale incarnation on a recycled MM and root, a foreign address
/// context, a foreign binding, an unissued binding, another root, or a
/// quarantined child is refused `Stale` without taking a lifecycle record;
/// the exact live child is served (#4137 round 2 inventory row 4).
#[test]
fn lend_lifecycle_refuses_stale_foreign_unissued_and_quarantined_child() {
    on_both_isas!(lend_lifecycle_refuses_stale_foreign_unissued_and_quarantined_child_on);
}

fn lend_lifecycle_refuses_stale_foreign_unissued_and_quarantined_child_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    let borrower = carrick_el1_abi::VforkBorrower::from_wire(0x8000_0005_7fff_fff3).unwrap();
    let (granted1, first) = admit_incarnation(&mut f, 302, 1, 1);
    f.commit(granted1, first);
    let old_live = child_of(granted1, 43);
    retire(&mut f.stock, old_live).unwrap();
    let mut sink = f.sink();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));

    let (granted2, second) = admit_incarnation(&mut f, 302, 2, 2);
    f.commit(granted2, second);
    let live = incarnation_of(child_of(granted2, 43), 2);
    let stale_on_recycled = incarnation_of(live, 1);
    let wrong_root = GrantExecution::new(
        live.cpu,
        live.binding,
        AddressContext {
            root: page(0x7f_0000),
            ..live.context
        },
    );
    let lifecycles_before = f.stock.lifecycle_stock().len();
    for (why, wrong) in [
        ("a stale incarnation on a recycled MM", stale_on_recycled),
        ("a foreign address context", foreign_context(live)),
        ("a binding of another MM", foreign_binding(live)),
        ("an unissued binding", unissued(live)),
        ("another root", wrong_root),
    ] {
        assert_eq!(
            f.stock.lend_lifecycle(wrong, borrower, |_| true),
            Err(ForkStockRefusal::Stale),
            "{why} lent a lifecycle record"
        );
        assert_eq!(
            f.stock.lent_lifecycles(),
            0,
            "{why} mutated lent_lifecycles"
        );
        assert_eq!(
            f.stock.lifecycle_stock().len(),
            lifecycles_before,
            "{why} consumed a lifecycle record"
        );
    }
    let grant = f.stock.lend_lifecycle(live, borrower, |_| true).unwrap();
    assert_eq!(f.stock.lent_lifecycles(), 1);
    f.stock
        .return_lent_lifecycle(grant.id, live, borrower, |_| true)
        .unwrap();
    assert_eq!(f.stock.lent_lifecycles(), 0);

    // Once retired, the quarantined child may no longer lend.
    retire(&mut f.stock, live).unwrap();
    assert_eq!(
        f.stock.lend_lifecycle(live, borrower, |_| true),
        Err(ForkStockRefusal::Stale),
        "a quarantined child lent a lifecycle record"
    );
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// `retire_exited_execution` routes a child through the exact-identity child
/// entry (refusing stale incarnation, foreign carrier, and wrong root), and
/// absorbs pending descriptor and COW split tables into committed custody so
/// reclaim clears and returns every page without leaking pending map entries
/// (#4137 round 2 inventory row 15).
#[test]
fn retire_exited_execution_absorbs_pending_tables_and_refuses_stale_identities() {
    on_both_isas!(retire_exited_execution_absorbs_pending_tables_and_refuses_stale_identities_on);
}

fn retire_exited_execution_absorbs_pending_tables_and_refuses_stale_identities_on<
    T: ChildAddressTags,
>(
    mut f: Fixture<T>,
) {
    let tables_initial = f.stock.table_stock().len();
    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);
    let owner = completion.child;
    let root = child_of(granted, 43).context.root;
    let other_root = page(0x7f_0000);
    // SAFETY: test handles naming another incarnation / carrier of the same MM.
    let (stale_owner, foreign_owner) = unsafe {
        (
            El1MmHandle::from_admitted_owner(CARRIER, mm(302), NonZeroU64::new(2).unwrap()),
            El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(302), NonZeroU64::MIN),
        )
    };

    // Attach both a pending descriptor table and a pending COW split table.
    let desc = f
        .stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root, 1)
        .unwrap();
    let desc_txn = backing_txn(owner, root, 1, desc.descriptor_tables());
    f.stock
        .track_native_descriptor_tables(&mut NoTableLedger, desc, desc_txn)
        .unwrap();
    f.stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, owner, root, 0x4_8000_6000, 1)
        .unwrap();

    let mut sink = f.sink();
    for (why, named, at) in [
        ("a stale incarnation", stale_owner, root),
        ("a foreign carrier", foreign_owner, root),
        ("another root", owner, other_root),
    ] {
        assert_eq!(
            f.stock.retire_exited_execution(named, at),
            Err(ForkStockServiceError::StaleExecution),
            "{why} retired the live child"
        );
        assert!(!f.stock.is_quarantined(mm(302)), "{why} quarantined it");
        assert_eq!(f.reclaim(true, &mut sink), Ok(0), "{why}");
    }

    f.stock.retire_exited_execution(owner, root).unwrap();
    assert!(f.stock.is_quarantined(mm(302)));
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    assert_eq!(
        f.released(),
        [(1, owner, CustodyRetirement::Reclaimed)],
        "reclaim must release the child custody once"
    );
    assert_eq!(
        f.stock.table_stock().len(),
        tables_initial,
        "retire_exited_execution leaked pending descriptor or COW split tables"
    );
    assert_eq!(
        f.stock.set_carrier(OTHER_CARRIER),
        Ok(()),
        "retire_exited_execution left orphaned pending table entries after reclaim"
    );
    assert_eq!(f.finish(), Vec::<u8>::new());
}

/// Every descriptor-table and COW-split-table path (`pending_native_descriptor_transaction`,
/// `settle_native_descriptor_tables`, `cancel_submitted_native_descriptor_tables`,
/// `reserve_native_cow_split_tables`, `settle_native_cow_split_tables`,
/// `cancel_native_cow_split_tables`) answers only the child's exact identity
/// and leaves pending reservations intact on refusal (#4137 round 2 inventory
/// rows 13–14).
#[test]
fn cow_split_and_descriptor_table_paths_answer_only_the_exact_child() {
    on_both_isas!(cow_split_and_descriptor_table_paths_answer_only_the_exact_child_on);
}

fn cow_split_and_descriptor_table_paths_answer_only_the_exact_child_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    use carrick_el1_abi::{CowGrant, CowGrantCompletion, CowGrantPurpose};
    use carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity;

    let (granted, completion) = f.admit(302, 1);
    f.commit(granted, completion);
    let live = child_of(granted, 43);
    let owner = completion.child;
    let root = live.context.root;
    let other_root = page(0x7f_0000);
    // SAFETY: test handles naming another incarnation / carrier of the same MM.
    let (stale_owner, foreign_owner) = unsafe {
        (
            El1MmHandle::from_admitted_owner(CARRIER, mm(302), NonZeroU64::new(2).unwrap()),
            El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(302), NonZeroU64::MIN),
        )
    };

    // Pending descriptor table: pending lookup, settle, and cancel all refuse stale/foreign/wrong-root.
    let desc1 = f
        .stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root, 1)
        .unwrap();
    let txn1 = backing_txn(owner, root, 1, desc1.descriptor_tables());
    f.stock
        .track_native_descriptor_tables(&mut NoTableLedger, desc1, txn1)
        .unwrap();
    let receipt1 = applied_backing_receipt(&txn1, 1);
    for (why, named, at) in [
        ("a stale incarnation", stale_owner, root),
        ("a foreign carrier", foreign_owner, root),
        ("another root", owner, other_root),
    ] {
        assert_eq!(
            f.stock
                .pending_native_descriptor_transaction(named, at, txn1.id.generation),
            None,
            "{why} read a pending descriptor transaction"
        );
        assert_eq!(
            f.stock
                .settle_native_descriptor_tables(&mut NoTableLedger, named, at, &receipt1),
            Err(ForkStockServiceError::StaleExecution),
            "{why} settled descriptor tables"
        );
        assert_eq!(
            f.stock.cancel_submitted_native_descriptor_tables(
                &mut NoTableLedger,
                named,
                at,
                txn1.id.generation,
            ),
            Err(ForkStockServiceError::StaleExecution),
            "{why} canceled descriptor tables"
        );
    }
    assert_eq!(
        f.stock
            .pending_native_descriptor_transaction(owner, root, txn1.id.generation),
        Some(txn1)
    );
    f.stock
        .settle_native_descriptor_tables(&mut NoTableLedger, owner, root, &receipt1)
        .unwrap();

    // Separate tracked descriptor table to exercise valid cancel too.
    let desc2 = f
        .stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root, 1)
        .unwrap();
    let txn2 = backing_txn(owner, root, 2, desc2.descriptor_tables());
    f.stock
        .track_native_descriptor_tables(&mut NoTableLedger, desc2, txn2)
        .unwrap();
    f.stock
        .cancel_submitted_native_descriptor_tables(
            &mut NoTableLedger,
            owner,
            root,
            txn2.id.generation,
        )
        .unwrap();

    // COW split tables: reserve, settle, and cancel refuse stale/foreign/wrong-root.
    for (why, named, at) in [
        ("a stale incarnation", stale_owner, root),
        ("a foreign carrier", foreign_owner, root),
        ("another root", owner, other_root),
    ] {
        assert_eq!(
            f.stock
                .reserve_native_cow_split_tables(&mut NoTableLedger, named, at, 0x8_0000, 1,),
            Err(ForkStockServiceError::StaleExecution),
            "{why} reserved COW split tables"
        );
    }
    let cow_tables = f
        .stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, owner, root, 0x8_0000, 1)
        .unwrap();
    let one = NonZeroU64::MIN;
    let cow_completion = CowGrantCompletion {
        purpose: CowGrantPurpose::UserWrite,
        grant: CowGrant {
            slot: 0,
            epoch: 1,
            mm_key: mm(302).raw(),
            physical_ipa: 0x8_0000,
            backing: BackingIdentity {
                frame_id: one,
                mapping_id: one,
                owner_generation: one,
                inventory_revision: one,
            },
            tables: cow_tables,
        },
        span_va: 0x40_0000,
        span_len: 0x4000,
        old_ipa: 0x1_0000,
        new_ipa: 0x8_0000,
        tables_linked: 1,
    };
    for (why, named) in [
        ("a stale incarnation", stale_owner),
        ("a foreign carrier", foreign_owner),
    ] {
        assert_eq!(
            f.stock
                .settle_native_cow_split_tables(&mut NoTableLedger, named, &cow_completion),
            Err(ForkStockServiceError::StaleExecution),
            "{why} settled COW split tables"
        );
        assert_eq!(
            f.stock
                .cancel_native_cow_split_tables(&mut NoTableLedger, named, 0x8_0000),
            Err(ForkStockServiceError::StaleExecution),
            "{why} canceled COW split tables"
        );
    }
    f.stock
        .settle_native_cow_split_tables(&mut NoTableLedger, owner, &cow_completion)
        .unwrap();

    // Quarantined child may no longer reserve descriptor or COW split tables.
    retire(&mut f.stock, live).unwrap();
    assert_eq!(
        f.stock
            .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root, 1)
            .err(),
        Some(ForkStockServiceError::StaleExecution)
    );
    assert_eq!(
        f.stock
            .reserve_native_cow_split_tables(&mut NoTableLedger, owner, root, 0x9_0000, 1),
        Err(ForkStockServiceError::StaleExecution)
    );
    let mut sink = f.sink();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// Linear custody wrapper that also serves `stage_native_prepared_reply` and
/// `settle_native_backing_reply` without dropping its inner `Lease`.
struct PreparedLease {
    lease: Lease,
    frame: carrick_el1_abi::PortalForkCustody,
    supplied: Option<crate::physical_grants::NativePhysicalGrants<()>>,
}

impl crate::physical_grants::NativeSupplyCustody for PreparedLease {
    type Backing = ();

    fn supplied(&mut self) -> Option<&mut crate::physical_grants::NativePhysicalGrants<()>> {
        self.supplied.as_mut()
    }
}

impl crate::physical_grants::NativePreparedSupplyCustody for PreparedLease {
    fn retained_prepared_frame(
        &self,
        address: carrick_guest_arch::UserVa,
    ) -> Option<carrick_el1_abi::PortalForkCustody> {
        match self.frame {
            carrick_el1_abi::PortalForkCustody::Frame {
                va,
                len,
                shared: false,
                ..
            } if address.raw() >= va && address.raw() + 4096 <= va + len => Some(self.frame),
            _ => None,
        }
    }

    fn prepared_supply(
        &mut self,
        owner: crate::GuestFrameOwner,
    ) -> (
        &mut crate::physical_grants::NativePhysicalGrants<()>,
        std::sync::Arc<crate::physical_grants::PhysicalGrantRollback>,
    ) {
        (
            self.supplied
                .get_or_insert_with(|| crate::physical_grants::NativePhysicalGrants::new(owner)),
            std::sync::Arc::default(),
        )
    }
}

struct PreparedRecorder {
    carrier: NonZeroU64,
    ledger: Rc<RefCell<Ledger>>,
}

impl ForkCustodySink<PreparedLease> for PreparedRecorder {
    fn carrier(&self) -> NonZeroU64 {
        self.carrier
    }

    fn release(&mut self, retired: RetiredCustody<PreparedLease>) {
        let (owner, cause) = (retired.owner(), retired.cause());
        let mut prepared = retired.into_custody();
        prepared.lease.released = true;
        self.ledger
            .borrow_mut()
            .released
            .push((prepared.lease.id, owner, cause));
    }
}

/// `stage_native_prepared_reply` and `settle_native_backing_reply` resolve
/// their child through the one exact-identity entry: stale incarnation,
/// foreign carrier, wrong root, mismatched `window.operation`, and (for
/// staging) a quarantined child are all refused with nothing mutated; the
/// exact owner stages and settles cleanly (#4137 round 2 inventory rows 10–11).
#[test]
fn stage_prepared_and_settle_backing_reply_answer_only_the_exact_child() {
    stage_prepared_and_settle_backing_reply_answer_only_the_exact_child_on(UntaggedRoots);
    stage_prepared_and_settle_backing_reply_answer_only_the_exact_child_on(
        AsidAllocator::with_limit_for_tests(8),
    );
}

fn stage_prepared_and_settle_backing_reply_answer_only_the_exact_child_on<T: ChildAddressTags>(
    tags: T,
) {
    use carrick_el1_abi::{
        PortalForkCustody, PortalGrantSlot, PortalGrantWindow, ReservationIncarnation,
        ReservationProtection, ReservationRange,
    };

    let ledger = Rc::new(RefCell::new(Ledger::default()));
    let mut stock: ForkStock<T, PreparedLease> = stock_of(tags, 16, 4);
    let mut sink = PreparedRecorder {
        carrier: CARRIER,
        ledger: Rc::clone(&ledger),
    };
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    let done_fork = completion(granted);
    let mut reserve = reservation(granted, done_fork);
    let prepared = PreparedLease {
        lease: Lease {
            id: 1,
            ledger: Rc::clone(&ledger),
            released: false,
        },
        frame: PortalForkCustody::Frame {
            va: 0x40_0000,
            ipa: 0x8_0000,
            len: 4096,
            shared: false,
        },
        supplied: None,
    };
    stock
        .reserve_custody(
            parent(),
            &mut reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(prepared),
            &mut sink,
        )
        .unwrap();
    let mut commit_settlement = ForkStockSettlement::commit_reserved(granted, done_fork).unwrap();
    stock
        .settle(
            &mut NoTableLedger,
            parent(),
            &mut commit_settlement,
            |_| true,
            |_| true,
            |_| true,
            &mut sink,
        )
        .unwrap();

    let live = child_of(granted, 43);
    let owner = done_fork.child;
    let root = live.context.root;
    let other_root = page(0x7f_0000);
    // SAFETY: test handles naming another incarnation / carrier of the same MM.
    let (stale_owner, foreign_owner) = unsafe {
        (
            El1MmHandle::from_admitted_owner(CARRIER, mm(302), NonZeroU64::new(2).unwrap()),
            El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(302), NonZeroU64::MIN),
        )
    };
    let make_window = |carrier, mm_val, incarnation| PortalGrantWindow {
        operation: PortalOperation {
            carrier,
            mm: mm_val,
            incarnation,
            sequence: NonZeroU64::MIN,
        },
        mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
        range: ReservationRange::new(0x40_0000, 0x40_1000).unwrap(),
        protection: ReservationProtection::READ,
        fault_page: 0x40_0000,
        host_backing: None,
        fork_sequence: None,
    };
    let exact_window = make_window(CARRIER, mm(302), NonZeroU64::MIN);
    let reply = PortalGrantSlot::new();

    for (why, named, at, window) in [
        ("a stale owner", stale_owner, root, exact_window),
        ("a foreign owner", foreign_owner, root, exact_window),
        ("another root", owner, other_root, exact_window),
        (
            "a stale window operation",
            owner,
            root,
            make_window(CARRIER, mm(302), NonZeroU64::new(2).unwrap()),
        ),
        (
            "a foreign window carrier",
            owner,
            root,
            make_window(OTHER_CARRIER, mm(302), NonZeroU64::MIN),
        ),
    ] {
        assert_eq!(
            stock
                .stage_native_prepared_reply(&mut NoTableLedger, named, at, &reply, window)
                .unwrap(),
            None,
            "{why} staged a prepared reply"
        );
    }

    let txn = stock
        .stage_native_prepared_reply(&mut NoTableLedger, owner, root, &reply, exact_window)
        .unwrap()
        .expect("exact owner must stage the inherited prepared reply");
    assert_eq!(
        stock.pending_native_descriptor_transaction(owner, root, txn.id.generation),
        Some(txn)
    );

    // `settle_native_backing_reply` refuses stale/foreign/wrong-root unchanged.
    for (why, named, at) in [
        ("a stale owner", stale_owner, root),
        ("a foreign owner", foreign_owner, root),
        ("another root", owner, other_root),
    ] {
        assert!(
            !stock
                .settle_native_backing_reply(&mut NoTableLedger, named, at, &reply, &txn, |_| {
                    panic!("{why} invoked backing release")
                })
                .unwrap(),
            "{why} settled the backing reply"
        );
        assert_eq!(
            stock.pending_native_descriptor_transaction(owner, root, txn.id.generation),
            Some(txn),
            "{why} removed the pending descriptor transaction"
        );
    }

    assert!(
        stock
            .settle_native_backing_reply(&mut NoTableLedger, owner, root, &reply, &txn, |_| {
                Ok(crate::physical_grants::PhysicalGrantRelease::Released)
            })
            .unwrap(),
        "exact owner must settle the staged backing reply"
    );
    assert_eq!(
        stock.pending_native_descriptor_transaction(owner, root, txn.id.generation),
        None
    );

    // A quarantined child refuses staging a new prepared reply.
    retire(&mut stock, live).unwrap();
    assert_eq!(
        stock
            .stage_native_prepared_reply(&mut NoTableLedger, owner, root, &reply, exact_window)
            .unwrap(),
        None,
        "a quarantined child staged a prepared reply"
    );

    assert_eq!(
        stock
            .reclaim(
                &mut NoTableLedger,
                mm(PARENT_MM),
                absent,
                |_| true,
                |_| true,
                |_| done(true),
                &mut sink,
            )
            .unwrap(),
        1
    );
    assert_eq!(
        ledger.borrow().released,
        [(1, owner, CustodyRetirement::Reclaimed)]
    );
    assert_eq!(
        stock
            .drain_custody(&mut sink)
            .map_err(|refused| refused.error)
            .unwrap(),
        0
    );
    assert_eq!(ledger.borrow().leaked, Vec::<u8>::new());
}

/// Run a two-stock row on both ISAs' tag configurations, giving both stocks
/// the same `CARRIER` and identical address layouts.
macro_rules! on_both_isas_pair {
    ($row:ident) => {
        $row(Fixture::new(UntaggedRoots), Fixture::new(UntaggedRoots));
        $row(
            Fixture::new(AsidAllocator::with_limit_for_tests(8)),
            Fixture::new(AsidAllocator::with_limit_for_tests(8)),
        );
    };
}

/// Daybreak #4137 review P0: a `BorrowedExecCommit` minted by stock A (both
/// `RetainedChild` and `Borrowed` forms, with or without `PREDECESSOR_RETIRED`)
/// is refused `StaleExecution` by stock B even when both stocks share the
/// exact same `(carrier, mm, root, incarnation)`, leaving stock B's live
/// child unquarantined and untouched.
#[test]
fn foreign_stock_borrowed_exec_commit_refuses_to_retire_live_child_and_changes_nothing() {
    on_both_isas_pair!(
        foreign_stock_borrowed_exec_commit_refuses_to_retire_live_child_and_changes_nothing_on
    );
}

fn foreign_stock_borrowed_exec_commit_refuses_to_retire_live_child_and_changes_nothing_on<
    T: ChildAddressTags,
>(
    mut a: Fixture<T>,
    mut b: Fixture<T>,
) {
    use carrick_el1_abi::{ExecCommitEffects, VforkBorrower};

    let retired = ExecCommitEffects::COMPLETE.with(ExecCommitEffects::PREDECESSOR_RETIRED);
    let kept = ExecCommitEffects::COMPLETE;

    // 1. RetainedChild form: stock A and stock B hold identical (carrier, mm 302, root, inc 1).
    let (granted_a, done_a) = admit_incarnation(&mut a, 302, 1, 1);
    a.commit(granted_a, done_a);
    let (granted_b, done_b) = admit_incarnation(&mut b, 302, 2, 1);
    b.commit(granted_b, done_b);
    let live_a = child_of(granted_a, 43);
    let live_b = child_of(granted_b, 43);
    assert_eq!(live_a.context.root, live_b.context.root);
    assert_eq!(done_a.child, done_b.child);

    let lease_a_succ = a.lease(3);
    let ExecCommit::Borrowed(commit_retained_a) = a
        .stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::RetainedChild,
            live_a,
            successor(310),
            page(0x90_0000),
            lease_a_succ,
            Vec::new(),
        )
        .map_err(|(error, _)| error)
        .unwrap()
    else {
        panic!("RetainedChild exec must return ExecCommit::Borrowed");
    };

    // Stock B refuses stock A's RetainedChild commit both WITH and WITHOUT PREDECESSOR_RETIRED.
    let refusals_before = b.stock.counters().retire_refusals;
    let foreign_retired = b.stock.settle_borrowed_exec(commit_retained_a, retired);
    if let Ok(settlement) = foreign_retired {
        let _ = settlement.finish_drain::<()>(|| Ok(()));
        panic!("foreign stock commit retired live child");
    }
    assert_eq!(
        foreign_retired.err(),
        Some(ForkStockServiceError::StaleExecution)
    );
    assert!(
        !b.stock.is_quarantined(mm(302)),
        "foreign stock commit quarantined stock B's live child"
    );
    assert_eq!(b.stock.child_owner(mm(302)), Some(done_b.child));
    assert_eq!(b.stock.counters().retire_refusals, refusals_before + 1);
    let mut sink_b = b.sink();
    assert_eq!(b.reclaim(true, &mut sink_b), Ok(0));
    assert_eq!(b.released(), []);

    let foreign_kept = b.stock.settle_borrowed_exec(commit_retained_a, kept);
    if let Ok(settlement) = foreign_kept {
        let _ = settlement.finish_drain::<()>(|| Ok(()));
        panic!("foreign stock commit succeeded without PREDECESSOR_RETIRED");
    }
    assert_eq!(
        foreign_kept.err(),
        Some(ForkStockServiceError::StaleExecution)
    );
    assert_eq!(b.stock.counters().retire_refusals, refusals_before + 2);

    // 2. Borrowed (vfork-loan) form: stock A and stock B hold identical (carrier, mm 303, root, inc 1).
    let (granted_a2, done_a2) = admit_incarnation(&mut a, 303, 4, 1);
    a.commit(granted_a2, done_a2);
    let (granted_b2, done_b2) = admit_incarnation(&mut b, 303, 5, 1);
    b.commit(granted_b2, done_b2);
    let lender_a = child_of(granted_a2, 44);
    let borrower_id = VforkBorrower::from_wire(0x8000_0005_7fff_fff3).unwrap();
    let borrower_a = GrantExecution::new(
        CpuId::new(1),
        ExecutionBinding {
            task: EntryTaskKey::from_raw(u64::from(borrower_id.task_id())),
            ..lender_a.binding
        },
        lender_a.context,
    );
    let grant_a = a
        .stock
        .lend_lifecycle(lender_a, borrower_id, |_| true)
        .unwrap();
    let lease_a2_succ = a.lease(6);
    let ExecCommit::Borrowed(commit_borrowed_a) = a
        .stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Borrowed(grant_a.id, borrower_id),
            borrower_a,
            successor(311),
            page(0x91_0000),
            lease_a2_succ,
            Vec::new(),
        )
        .map_err(|(error, _)| error)
        .unwrap()
    else {
        panic!("Borrowed vfork exec must return ExecCommit::Borrowed");
    };

    let foreign_borrowed = b.stock.settle_borrowed_exec(commit_borrowed_a, retired);
    if let Ok(settlement) = foreign_borrowed {
        let _ = settlement.finish_drain::<()>(|| Ok(()));
        panic!("foreign stock Borrowed-form commit retired live child");
    }
    assert_eq!(
        foreign_borrowed.err(),
        Some(ForkStockServiceError::StaleExecution)
    );
    assert!(
        !b.stock.is_quarantined(mm(303)),
        "foreign stock Borrowed-form commit quarantined stock B's live child"
    );

    // Stock B's own child 302 still retires and reclaims cleanly; both stocks drain leak-free.
    retire(&mut b.stock, live_b).unwrap();
    assert_eq!(b.reclaim(true, &mut sink_b), Ok(1));
    assert_eq!(
        b.released(),
        [(2, done_b.child, CustodyRetirement::Reclaimed)]
    );
    let (drained_b, _, leaked_b) = b.teardown(&mut sink_b);
    assert_eq!(drained_b, 1);
    assert_eq!(leaked_b, Vec::<u8>::new());

    let mut sink_a = a.sink();
    let (drained_a, _, leaked_a) = a.teardown(&mut sink_a);
    assert_eq!(drained_a, 4);
    assert_eq!(leaked_a, Vec::<u8>::new());
}

/// Direct witness for `ChildIncarnation::matches` stock binding: a sealed
/// `ChildIncarnation` minted by stock A is refused by stock B's
/// `child_custody_entry`, `child_custody_entry_mut`, `quarantine_live_child`,
/// and `remove_live_child`, even when both stocks hold identical
/// `(carrier, mm, root, incarnation)`.
#[test]
fn foreign_stock_child_incarnation_is_refused_by_child_custody_entry() {
    on_both_isas_pair!(foreign_stock_child_incarnation_is_refused_by_child_custody_entry_on);
}

fn foreign_stock_child_incarnation_is_refused_by_child_custody_entry_on<T: ChildAddressTags>(
    mut a: Fixture<T>,
    mut b: Fixture<T>,
) {
    let (granted_a, done_a) = admit_incarnation(&mut a, 302, 1, 1);
    a.commit(granted_a, done_a);
    let (granted_b, done_b) = admit_incarnation(&mut b, 302, 2, 1);
    b.commit(granted_b, done_b);
    let root = child_of(granted_a, 43).context.root;
    assert_eq!(root, child_of(granted_b, 43).context.root);
    assert_eq!(done_a.child, done_b.child);

    let key_a = a
        .stock
        .authenticate_child_owner(done_a.child, root, ChildCustodyAccess::Live)
        .expect("stock A mints key for its own live child");
    assert!(
        b.stock
            .child_custody_entry(key_a, ChildCustodyAccess::Live)
            .is_none(),
        "stock B accepted stock A's ChildIncarnation in Live entry"
    );
    assert!(
        b.stock
            .child_custody_entry(key_a, ChildCustodyAccess::Committed)
            .is_none(),
        "stock B accepted stock A's ChildIncarnation in Committed entry"
    );
    assert!(
        b.stock
            .child_custody_entry_mut(key_a, ChildCustodyAccess::Live)
            .is_none(),
        "stock B accepted stock A's ChildIncarnation in mutable entry"
    );
    assert!(
        !b.stock.quarantine_live_child(key_a),
        "stock B quarantined its live child using stock A's ChildIncarnation"
    );
    assert!(
        !b.stock.quarantine_committed_child(key_a),
        "stock B quarantined its committed child using stock A's ChildIncarnation"
    );
    assert!(
        b.stock.remove_live_child(key_a).is_none(),
        "stock B removed its live child using stock A's ChildIncarnation"
    );
    assert!(!b.stock.is_quarantined(mm(302)));
    assert_eq!(b.stock.child_owner(mm(302)), Some(done_b.child));

    let mut sink_a = a.sink();
    let (drained_a, _, leaked_a) = a.teardown(&mut sink_a);
    assert_eq!(drained_a, 1);
    assert_eq!(leaked_a, Vec::<u8>::new());
    let mut sink_b = b.sink();
    let (drained_b, _, leaked_b) = b.teardown(&mut sink_b);
    assert_eq!(drained_b, 1);
    assert_eq!(leaked_b, Vec::<u8>::new());
}

/// An `ExecPredecessorReceipt` minted by stock A (at sequence 1 for the same
/// `(carrier, predecessor, successor, tag)`) is refused `StaleExecution` by
/// stock B's `settle_exec_predecessor` with nothing invoked or released,
/// leaving stock B's own predecessor pending until stock B's own receipt
/// settles it once.
#[test]
fn foreign_stock_exec_predecessor_receipt_refuses_to_settle_other_stocks_predecessor() {
    on_both_isas_pair!(
        foreign_stock_exec_predecessor_receipt_refuses_to_settle_other_stocks_predecessor_on
    );
}

fn foreign_stock_exec_predecessor_receipt_refuses_to_settle_other_stocks_predecessor_on<
    T: ChildAddressTags,
>(
    mut a: Fixture<T>,
    mut b: Fixture<T>,
) {
    let (granted_a, done_a) = admit_incarnation(&mut a, 302, 1, 1);
    a.commit(granted_a, done_a);
    let (granted_b, done_b) = admit_incarnation(&mut b, 302, 2, 1);
    b.commit(granted_b, done_b);

    let lease_a_succ = a.lease(3);
    let receipt_a = a
        .stock
        .replace_child_for_exec(
            child_of(granted_a, 43),
            successor(310),
            page(0x90_0000),
            lease_a_succ,
        )
        .map_err(|(error, _)| error)
        .unwrap();
    let lease_b_succ = b.lease(4);
    let receipt_b = b
        .stock
        .replace_child_for_exec(
            child_of(granted_b, 43),
            successor(310),
            page(0x90_0000),
            lease_b_succ,
        )
        .map_err(|(error, _)| error)
        .unwrap();
    assert_eq!(receipt_a.predecessor(), receipt_b.predecessor());
    assert_eq!(receipt_a.successor(), receipt_b.successor());
    assert_eq!(receipt_a.successor_tag(), receipt_b.successor_tag());

    let mut sink_b = b.sink();
    let mut cleared = false;
    let mut released_cb = false;
    assert_eq!(
        b.stock.settle_exec_predecessor(
            &mut NoTableLedger,
            receipt_a,
            absent(receipt_a.predecessor()).unwrap(),
            |_| {
                cleared = true;
                true
            },
            |_, _| {
                released_cb = true;
                done(true)
            },
            &mut sink_b,
        ),
        Err(ForkStockServiceError::StaleExecution),
        "stock B settled its predecessor using stock A's receipt"
    );
    assert!(!cleared, "foreign receipt ran clear_tables");
    assert!(!released_cb, "foreign receipt ran release callback");
    assert_eq!(b.released(), [], "foreign receipt released to sink B");

    // Stock B's own receipt still settles its predecessor cleanly once.
    b.settle_predecessor(receipt_b, true, &mut sink_b).unwrap();
    assert_eq!(
        b.released(),
        [(2, done_b.child, CustodyRetirement::ExecPredecessor)]
    );

    let mut sink_a = a.sink();
    a.settle_predecessor(receipt_a, true, &mut sink_a).unwrap();
    let (drained_a, _, leaked_a) = a.teardown(&mut sink_a);
    assert_eq!(drained_a, 1);
    assert_eq!(leaked_a, Vec::<u8>::new());
    let (drained_b, _, leaked_b) = b.teardown(&mut sink_b);
    assert_eq!(drained_b, 1);
    assert_eq!(leaked_b, Vec::<u8>::new());
}

/// #4149 acceptance witness (dual-ISA): `retire_exited_root` routes committed
/// children through `child_custody_entry` under the stock-minted
/// `ChildIncarnation` (and its `StockId`), refusing a stale incarnation on a
/// recycled `(mm, root)`, a mismatched root, or a foreign carrier without
/// mutating state or releasing live custody.
#[test]
fn retire_exited_root_refuses_stale_incarnation_on_recycled_mm_and_root() {
    on_both_isas!(retire_exited_root_refuses_stale_incarnation_on_recycled_mm_and_root_on);
}

fn retire_exited_root_refuses_stale_incarnation_on_recycled_mm_and_root_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    let mut sink = f.sink();
    let (loan1, done1) = admit_incarnation(&mut f, 302, 1, 1);
    let root1 = page(loan1.request.child_tables.base);
    f.commit(loan1, done1);
    retire(&mut f.stock, child_of(loan1, 43)).unwrap();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    assert_eq!(
        f.released(),
        [(1, done1.child, CustodyRetirement::Reclaimed)]
    );

    let (loan2, done2) = admit_incarnation(&mut f, 302, 2, 2);
    let root2 = page(loan2.request.child_tables.base);
    assert_eq!(root2, root1, "recycled root page");
    f.commit(loan2, done2);

    // Stage pending descriptor and COW split tables on live child 2 so we
    // verify refused calls leave pending tables untouched and the exact
    // owner's call absorbs and returns every page cleanly.
    let tables_before_pending = f.stock.table_stock().len();
    let desc_res = f
        .stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, done2.child, root2, 1)
        .unwrap();
    let txn = backing_txn(done2.child, root2, 1, desc_res.descriptor_tables());
    f.stock
        .track_native_descriptor_tables(&mut NoTableLedger, desc_res, txn)
        .unwrap();
    f.stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, done2.child, root2, 0x8000_0000, 1)
        .unwrap();
    assert_eq!(f.stock.table_stock().len(), tables_before_pending - 2);

    let wrong_root = page(root2.address().raw() + 0x1_0000);
    // SAFETY: synthetic foreign-carrier handles matching numeric MM/incarnation.
    let (foreign_child, foreign_absent, own_absent) = unsafe {
        (
            El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(302), done2.child.incarnation()),
            El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(399), NonZeroU64::MIN),
            El1MmHandle::from_admitted_owner(CARRIER, mm(399), NonZeroU64::MIN),
        )
    };

    for (why, named, at) in [
        (
            "stale incarnation on recycled MM and root",
            done1.child,
            root2,
        ),
        ("mismatched root on live child", done2.child, wrong_root),
        ("foreign carrier on live child", foreign_child, root2),
        ("foreign carrier on absent MM", foreign_absent, root2),
    ] {
        assert_eq!(
            f.stock.retire_exited_root(named, at),
            Err(ForkStockServiceError::StaleExecution),
            "{why} must be refused by retire_exited_root"
        );
        assert!(
            !f.stock.is_quarantined(mm(302)),
            "{why} quarantined live child 2"
        );
        assert!(
            !f.stock.is_quarantined(mm(399)),
            "{why} quarantined absent MM"
        );
        assert_eq!(
            f.reclaim(true, &mut sink),
            Ok(0),
            "{why} let reclaim release live child 2"
        );
        assert_eq!(
            f.released(),
            [(1, done1.child, CustodyRetirement::Reclaimed)],
            "{why} released live child 2's custody"
        );
        assert!(
            !f.stock.pending_descriptor_tables.is_empty() && !f.stock.pending_cow_tables.is_empty(),
            "{why} mutated pending tables"
        );
    }

    // Own carrier on an absent MM is a no-op returning Ok(false).
    assert_eq!(f.stock.retire_exited_root(own_absent, root2), Ok(false));
    assert!(!f.stock.is_quarantined(mm(399)));
    assert!(!f.stock.is_quarantined(mm(302)));

    // Exact live child 2 authenticates through child_custody_entry, absorbs
    // pending tables, quarantines idempotently, and reclaims lease 2 once.
    assert_eq!(f.stock.retire_exited_root(done2.child, root2), Ok(true));
    assert_eq!(
        f.stock.retire_exited_root(done2.child, root2),
        Ok(true),
        "retire_exited_root must be idempotent for an already quarantined child"
    );
    assert!(f.stock.is_quarantined(mm(302)));
    assert!(
        f.stock.pending_descriptor_tables.is_empty() && f.stock.pending_cow_tables.is_empty(),
        "retire_exited_root must absorb pending tables on authenticated child"
    );
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    assert_eq!(
        f.released(),
        [
            (1, done1.child, CustodyRetirement::Reclaimed),
            (2, done2.child, CustodyRetirement::Reclaimed),
        ]
    );

    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// #4149 acceptance witness (dual-ISA): `retire_exited_root` also refuses a
/// stale incarnation, mismatched root, or foreign carrier for both registered
/// roots (`self.roots`) and unregistered boot roots holding borrowed parent
/// tables (`self.committed_tables`).
#[test]
fn retire_exited_root_refuses_stale_incarnation_on_registered_and_boot_roots() {
    on_both_isas!(retire_exited_root_refuses_stale_incarnation_on_registered_and_boot_roots_on);
}

fn retire_exited_root_refuses_stale_incarnation_on_registered_and_boot_roots_on<
    T: ChildAddressTags,
>(
    mut f: Fixture<T>,
) {
    let mut sink = f.sink();

    // 1. Registered root recycled on the same (mm, root) with incarnation 1 -> 2.
    let root_gpa = page(0x70_0000);
    let wrong_root = page(0x71_0000);
    // SAFETY: fixture owns carrier and issued root incarnations.
    let (root1, root2, foreign_root2) = unsafe {
        (
            El1MmHandle::from_admitted_owner(CARRIER, mm(401), NonZeroU64::MIN),
            El1MmHandle::from_admitted_owner(CARRIER, mm(401), NonZeroU64::new(2).unwrap()),
            El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(401), NonZeroU64::new(2).unwrap()),
        )
    };
    f.stock.register_root(root1, root_gpa).unwrap();
    assert_eq!(f.stock.retire_exited_root(root1, root_gpa), Ok(true));
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));

    f.stock.register_root(root2, root_gpa).unwrap();
    for (why, named, at) in [
        ("stale registered root incarnation", root1, root_gpa),
        ("mismatched registered root GPA", root2, wrong_root),
        (
            "foreign carrier on registered root",
            foreign_root2,
            root_gpa,
        ),
    ] {
        assert_eq!(
            f.stock.retire_exited_root(named, at),
            Err(ForkStockServiceError::StaleExecution),
            "{why} must be refused"
        );
        assert!(!f.stock.is_quarantined(mm(401)), "{why} quarantined root2");
        assert_eq!(f.reclaim(true, &mut sink), Ok(0));
    }
    assert_eq!(f.stock.retire_exited_root(root2, root_gpa), Ok(true));
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));

    // 2. Unregistered boot root holding borrowed parent tables in
    // `committed_tables` (not in `children` or `roots`).
    let mut boot_parent = parent();
    boot_parent.context.generation =
        carrick_guest_arch::ContextGeneration::new(NonZeroU64::new(2).unwrap());
    let p_loan = loan(&mut f.stock, boot_parent, 304, 1, 1).unwrap();
    let mut p_done = completion(p_loan);
    p_done.parent_tables_used = 4096;
    let mut p_reserve = reservation(p_loan, p_done);
    let lease = f.lease(3);
    f.stock
        .reserve_custody(
            boot_parent,
            &mut p_reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(lease),
            &mut sink,
        )
        .unwrap();
    let mut p_commit = ForkStockSettlement::commit_reserved(p_loan, p_done).unwrap();
    f.stock
        .settle(
            &mut NoTableLedger,
            boot_parent,
            &mut p_commit,
            |_| true,
            |_| true,
            |_| true,
            &mut sink,
        )
        .unwrap();
    retire(&mut f.stock, child_of(p_loan, 43)).unwrap();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    assert!(f.stock.children.is_empty());
    assert!(f.stock.roots.is_empty());
    assert!(!f.stock.committed_tables.is_empty());

    // SAFETY: fixture owns the boot root MM and incarnations.
    let (stale_boot, live_boot, foreign_boot) = unsafe {
        (
            El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::MIN),
            El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::new(2).unwrap()),
            El1MmHandle::from_admitted_owner(
                OTHER_CARRIER,
                mm(PARENT_MM),
                NonZeroU64::new(2).unwrap(),
            ),
        )
    };
    let boot_root = boot_parent.context.root;
    let bad_boot_root = page(boot_root.address().raw() + 0x2_0000);
    for (why, named, at) in [
        ("stale boot-root incarnation", stale_boot, boot_root),
        ("mismatched boot-root GPA", live_boot, bad_boot_root),
        ("foreign carrier on boot root", foreign_boot, boot_root),
    ] {
        assert_eq!(
            f.stock.retire_exited_root(named, at),
            Err(ForkStockServiceError::StaleExecution),
            "{why} must be refused"
        );
        assert!(
            !f.stock.is_quarantined(mm(PARENT_MM)),
            "{why} quarantined live boot root"
        );
        assert_eq!(f.reclaim(true, &mut sink), Ok(0));
    }
    assert_eq!(f.stock.retire_exited_root(live_boot, boot_root), Ok(true));
    assert_eq!(
        f.stock.reclaim(
            &mut NoTableLedger,
            mm(999),
            absent,
            |_| true,
            |_| true,
            |_| done(true),
            &mut sink,
        ),
        Ok(1)
    );
    assert!(f.stock.committed_tables.is_empty());

    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// #4149 acceptance witness (dual-ISA): `child_physical_mut` routes through
/// `child_custody_entry_mut` (`Live`) with the stock-minted `ChildIncarnation`
/// (and its `StockId`), refusing a stale incarnation on a recycled `(mm, root)`,
/// a mismatched root, a foreign carrier, and a quarantined child; while
/// `committed_child_physical` grants read-only committed access only to the
/// exact owner and root.
#[test]
fn child_physical_mut_refuses_stale_incarnation_and_quarantined_child() {
    on_both_isas!(child_physical_mut_refuses_stale_incarnation_and_quarantined_child_on);
}

fn child_physical_mut_refuses_stale_incarnation_and_quarantined_child_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    let mut sink = f.sink();
    let (loan1, done1) = admit_incarnation(&mut f, 302, 1, 1);
    let root1 = page(loan1.request.child_tables.base);
    f.commit(loan1, done1);
    retire(&mut f.stock, child_of(loan1, 43)).unwrap();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));

    let (loan2, done2) = admit_incarnation(&mut f, 302, 2, 2);
    let root2 = page(loan2.request.child_tables.base);
    assert_eq!(root2, root1, "recycled root page");
    f.commit(loan2, done2);

    let wrong_root = page(root2.address().raw() + 0x1_0000);
    // SAFETY: synthetic foreign-carrier / absent handles for negative checks.
    let (foreign_child, absent_child) = unsafe {
        (
            El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(302), done2.child.incarnation()),
            El1MmHandle::from_admitted_owner(CARRIER, mm(399), NonZeroU64::MIN),
        )
    };

    for (why, named, at) in [
        (
            "stale incarnation on recycled MM and root",
            done1.child,
            root2,
        ),
        ("mismatched root", done2.child, wrong_root),
        ("foreign carrier", foreign_child, root2),
        ("absent MM", absent_child, root2),
    ] {
        assert!(
            f.stock.child_physical_mut(named, at).is_none(),
            "child_physical_mut accepted {why}"
        );
        assert!(
            f.stock.committed_child_physical(named, at).is_none(),
            "committed_child_physical accepted {why}"
        );
    }

    assert_eq!(
        f.stock.child_physical_mut(done2.child, root2).map(|l| l.id),
        Some(2),
        "exact live owner and root must borrow mutable physical custody"
    );
    assert_eq!(
        f.stock
            .committed_child_physical(done2.child, root2)
            .map(|l| l.id),
        Some(2),
    );

    // Once quarantined, mutable physical access is refused while read-only
    // committed inspection still authenticates only the exact owner and root.
    let mut exec2 = child_of(loan2, 44);
    exec2.context.generation =
        carrick_guest_arch::ContextGeneration::new(done2.child.incarnation());
    retire(&mut f.stock, exec2).unwrap();
    assert!(
        f.stock.child_physical_mut(done2.child, root2).is_none(),
        "child_physical_mut must refuse a quarantined child"
    );
    assert!(
        f.stock
            .committed_child_physical(done1.child, root2)
            .is_none(),
        "committed_child_physical must still refuse a stale incarnation after quarantine"
    );
    assert_eq!(
        f.stock
            .committed_child_physical(done2.child, root2)
            .map(|l| l.id),
        Some(2),
        "committed_child_physical must still authenticate the quarantined exact owner"
    );

    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    assert_eq!(
        f.released(),
        [
            (1, done1.child, CustodyRetirement::Reclaimed),
            (2, done2.child, CustodyRetirement::Reclaimed),
        ]
    );
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new());
}

/// Dual-ISA witness: `settle_child_descriptor_reply` authenticates the stopped
/// child execution and owner through `child_custody_entry_mut` (`Committed`),
/// refusing stale incarnations, mismatched roots, and foreign owners without
/// touching the pending reply, while settling an exact (even quarantined)
/// child once.
#[test]
fn settle_child_descriptor_reply_authenticates_exact_child_including_quarantined() {
    settle_child_descriptor_reply_authenticates_exact_child_including_quarantined_on(UntaggedRoots);
    settle_child_descriptor_reply_authenticates_exact_child_including_quarantined_on(
        AsidAllocator::with_limit_for_tests(8),
    );
}

fn settle_child_descriptor_reply_authenticates_exact_child_including_quarantined_on<
    T: ChildAddressTags,
>(
    tags: T,
) {
    use carrick_el1_abi::{
        PortalForkCustody, PortalGrantSlot, PortalGrantWindow, ReservationIncarnation,
        ReservationProtection, ReservationRange,
    };

    let ledger = Rc::new(RefCell::new(Ledger::default()));
    let mut stock: ForkStock<T, PreparedLease> = stock_of(tags, 16, 4);
    let mut sink = PreparedRecorder {
        carrier: CARRIER,
        ledger: Rc::clone(&ledger),
    };
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    let done_fork = completion(granted);
    let mut reserve = reservation(granted, done_fork);
    let prepared = PreparedLease {
        lease: Lease {
            id: 1,
            ledger: Rc::clone(&ledger),
            released: false,
        },
        frame: PortalForkCustody::Frame {
            va: 0x40_0000,
            ipa: 0x8_0000,
            len: 4096,
            shared: false,
        },
        supplied: None,
    };
    stock
        .reserve_custody(
            parent(),
            &mut reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(prepared),
            &mut sink,
        )
        .unwrap();
    let mut commit_settlement = ForkStockSettlement::commit_reserved(granted, done_fork).unwrap();
    stock
        .settle(
            &mut NoTableLedger,
            parent(),
            &mut commit_settlement,
            |_| true,
            |_| true,
            |_| true,
            &mut sink,
        )
        .unwrap();

    let live = child_of(granted, 43);
    let owner = done_fork.child;
    let root = live.context.root;
    let seq = NonZeroU64::new(7).unwrap();
    let reply = PortalGrantSlot::new();
    let window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: CARRIER,
            mm: mm(302),
            incarnation: owner.incarnation(),
            sequence: seq,
        },
        mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
        range: ReservationRange::new(0x40_0000, 0x40_1000).unwrap(),
        protection: ReservationProtection::READ,
        fault_page: 0x40_0000,
        host_backing: None,
        fork_sequence: None,
    };
    let txn = stock
        .stage_native_prepared_reply(&mut NoTableLedger, owner, root, &reply, window)
        .unwrap()
        .expect("staged prepared reply");
    assert!(
        stock
            .child_physical_mut(owner, root)
            .unwrap()
            .supplied
            .as_mut()
            .unwrap()
            .offer_backing_reply(&reply, &txn)
    );
    // Quarantine the child via indeterminate supply (preserving its pending
    // descriptor journal) before terminal descriptor settlement: `Live` access
    // (`child_physical_mut`) is refused, while `Committed` access inside
    // `settle_child_descriptor_reply` still settles the exact offered receipt
    // and refuses stale incarnations, wrong roots, or foreign owners.
    stock.quarantine_native_supply(owner, root).unwrap();
    assert!(stock.is_quarantined(mm(302)));
    assert!(stock.child_physical_mut(owner, root).is_none());

    let mut stale_exec = live;
    stale_exec.context.generation =
        carrick_guest_arch::ContextGeneration::new(NonZeroU64::new(2).unwrap());
    let mut wrong_root_exec = live;
    wrong_root_exec.context.root = page(0x7f_0000);
    // SAFETY: distinct incarnation / foreign carrier handles for negative checks.
    let (stale_owner, foreign_owner) = unsafe {
        (
            El1MmHandle::from_admitted_owner(CARRIER, mm(302), NonZeroU64::new(2).unwrap()),
            El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(302), owner.incarnation()),
        )
    };
    for (why, exec, handle) in [
        ("stale execution generation", stale_exec, owner),
        ("mismatched execution root", wrong_root_exec, owner),
        ("stale owner handle", live, stale_owner),
        ("foreign carrier owner handle", live, foreign_owner),
    ] {
        assert!(
            !stock
                .settle_child_descriptor_reply(
                    &mut NoTableLedger,
                    exec,
                    handle,
                    seq,
                    &reply,
                    |_| Ok(crate::physical_grants::PhysicalGrantRelease::Released),
                )
                .unwrap(),
            "settle_child_descriptor_reply accepted {why}"
        );
    }

    // Exact quarantined child settles its withdrawn receipt cleanly once.
    assert!(
        stock
            .settle_child_descriptor_reply(&mut NoTableLedger, live, owner, seq, &reply, |_| Ok(
                crate::physical_grants::PhysicalGrantRelease::Released
            ),)
            .unwrap(),
        "exact quarantined child must settle its pending descriptor reply"
    );
    let mut drain_sink = PreparedRecorder {
        carrier: CARRIER,
        ledger: Rc::clone(&ledger),
    };
    assert_eq!(stock.drain_custody(&mut drain_sink).ok(), Some(1));
    assert_eq!(ledger.borrow().leaked, Vec::<u8>::new());
}

/// Dual-ISA witness: `settle_child_cow_with` routes physical custody through
/// `child_custody_entry_mut` (`Committed`), refusing stale incarnations on a
/// recycled `(mm, root)`, wrong roots, foreign carriers, and mismatched
/// exclusion keys without invoking the callback, while settling both live and
/// already-quarantined exact children (including their split tables).
#[test]
fn settle_child_cow_with_authenticates_exact_child_including_quarantined() {
    on_both_isas!(settle_child_cow_with_authenticates_exact_child_including_quarantined_on);
}

fn settle_child_cow_with_authenticates_exact_child_including_quarantined_on<T: ChildAddressTags>(
    mut f: Fixture<T>,
) {
    use carrick_el1_abi::{CowGrant, CowGrantCompletion, CowGrantPurpose};

    let mut sink = f.sink();

    // Child 1 on MM 302 -> retire -> reclaim -> Child 2 recycles MM 302 and
    // the exact same root GPA under a new incarnation.
    let (loan1, done1) = admit_incarnation(&mut f, 302, 1, 1);
    let root1 = page(loan1.request.child_tables.base);
    f.commit(loan1, done1);
    retire(&mut f.stock, child_of(loan1, 43)).unwrap();
    assert_eq!(f.reclaim(true, &mut sink), Ok(1));

    let (loan2, done2) = admit_incarnation(&mut f, 302, 2, 2);
    let root2 = page(loan2.request.child_tables.base);
    assert_eq!(root1, root2);
    assert_ne!(done1.child.incarnation(), done2.child.incarnation());
    f.commit(loan2, done2);

    let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
    let excluded_302 = spaces.unpublished(302).unwrap();
    let excluded_other = spaces.unpublished(999).unwrap();
    let wrong_root = page(root2.address().raw() + 0x1_0000);
    // SAFETY: synthetic foreign-carrier handle for negative checks.
    let foreign_child = unsafe {
        El1MmHandle::from_admitted_owner(OTHER_CARRIER, mm(302), done2.child.incarnation())
    };

    for (why, named, at, excluded) in [
        (
            "stale incarnation on recycled MM and root",
            done1.child,
            root2,
            &excluded_302,
        ),
        ("mismatched root", done2.child, wrong_root, &excluded_302),
        ("foreign carrier", foreign_child, root2, &excluded_302),
        (
            "mismatched excluded MM key",
            done2.child,
            root2,
            &excluded_other,
        ),
    ] {
        let mut called = false;
        let result: Result<Option<usize>, ()> = f.stock.settle_child_cow_with(
            &mut NoTableLedger,
            named,
            at,
            excluded,
            |_| {
                called = true;
                Ok(Vec::new())
            },
            |_| (),
        );
        assert_eq!(result, Ok(None), "settle_child_cow_with accepted {why}");
        assert!(
            !called,
            "settle_child_cow_with must not invoke callback on {why}"
        );
    }

    // Reserve 2 split tables for grant 0x80_0000 on live child 2, then settle
    // with 1 linked and 1 unused returned to stock.
    let one = NonZeroU64::MIN;
    let split_live = f
        .stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, done2.child, root2, 0x80_0000, 2)
        .unwrap();
    let capacity_after_reserve = f.stock.table_capacity();
    let live_completion = CowGrantCompletion {
        purpose: CowGrantPurpose::UserWrite,
        grant: CowGrant {
            slot: 0,
            epoch: 8,
            mm_key: 302,
            physical_ipa: 0x80_0000,
            backing: carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                frame_id: one,
                mapping_id: one,
                owner_generation: one,
                inventory_revision: one,
            },
            tables: split_live,
        },
        span_va: 0x40_0000,
        span_len: 0x4000,
        old_ipa: 0x1_0000,
        new_ipa: 0x80_0000,
        tables_linked: 1,
    };
    let mut seen_id = None;
    let settled: Result<Option<usize>, ForkStockServiceError> = f.stock.settle_child_cow_with(
        &mut NoTableLedger,
        done2.child,
        root2,
        &excluded_302,
        |lease| {
            seen_id = Some(lease.id);
            Ok(vec![live_completion])
        },
        |err| err,
    );
    assert_eq!(settled, Ok(Some(1)));
    assert_eq!(seen_id, Some(2));
    assert_eq!(
        f.stock.table_capacity(),
        capacity_after_reserve + 1,
        "unused split table must return to stock during settle_child_cow_with"
    );

    // Reserve another split table grant, then quarantine child 2 via
    // indeterminate supply (mirroring a child that dies with unsettled COW
    // completions). Live access (`child_physical_mut`) is refused, stale
    // incarnation is still refused, and exact quarantined child 2 still
    // settles its completion and returns unused split tables.
    let split_q = f
        .stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, done2.child, root2, 0x90_0000, 2)
        .unwrap();
    let capacity_before_q = f.stock.table_capacity();
    f.stock
        .quarantine_native_supply(done2.child, root2)
        .unwrap();
    assert!(f.stock.child_physical_mut(done2.child, root2).is_none());
    assert_eq!(
        f.stock.settle_child_cow_with(
            &mut NoTableLedger,
            done1.child,
            root2,
            &excluded_302,
            |_| -> Result<Vec<CowGrantCompletion>, ()> { panic!("stale must not run") },
            |_| (),
        ),
        Ok(None),
        "stale incarnation must remain refused after quarantine"
    );
    let q_completion = CowGrantCompletion {
        purpose: CowGrantPurpose::UserWrite,
        grant: CowGrant {
            slot: 1,
            epoch: 9,
            mm_key: 302,
            physical_ipa: 0x90_0000,
            backing: carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                frame_id: one,
                mapping_id: one,
                owner_generation: one,
                inventory_revision: one,
            },
            tables: split_q,
        },
        span_va: 0x40_1000,
        span_len: 0x4000,
        old_ipa: 0x2_0000,
        new_ipa: 0x90_0000,
        tables_linked: 0,
    };
    let settled_q: Result<Option<usize>, ForkStockServiceError> = f.stock.settle_child_cow_with(
        &mut NoTableLedger,
        done2.child,
        root2,
        &excluded_302,
        |lease| {
            assert_eq!(lease.id, 2);
            Ok(vec![q_completion])
        },
        |err| err,
    );
    assert_eq!(settled_q, Ok(Some(1)));
    assert_eq!(
        f.stock.table_capacity(),
        capacity_before_q + 2,
        "quarantined child must still settle and return unused split tables"
    );

    assert_eq!(f.reclaim(true, &mut sink), Ok(1));
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 0);
    assert_eq!(leaked, Vec::<u8>::new());
}
