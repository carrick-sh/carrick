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

/// A stock that holds any custody keeps its carrier, arm by arm, each with
/// no child committed: a pending loan, a lent lifecycle record, and a
/// registered root. Each refusal changes nothing, and an empty stock still
/// rebinds (#4137 confirming review P0-3).
#[test]
fn each_held_custody_alone_refuses_a_new_carrier() {
    each_held_custody_alone_refuses_a_new_carrier_on(|| UntaggedRoots);
    each_held_custody_alone_refuses_a_new_carrier_on(|| AsidAllocator::with_limit_for_tests(8));
}

fn each_held_custody_alone_refuses_a_new_carrier_on<T: ChildAddressTags>(tags: impl Fn() -> T) {
    let fresh = || Fixture::new(tags());
    let mut pending = fresh();
    loan(&mut pending.stock, parent(), 302, 1, 1).unwrap();
    let mut lent = fresh();
    lent.stock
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
    for (why, mut held) in [
        ("a pending loan", pending),
        ("a lent lifecycle record", lent),
        ("a registered root", rooted),
    ] {
        assert_eq!(held.stock.live_children(), 0, "{why}");
        assert_eq!(
            held.stock.set_carrier(OTHER_CARRIER),
            Err(ForkStockServiceError::CustodyHeld),
            "{why} let the stock take a new carrier"
        );
        assert_eq!(held.stock.carrier(), CARRIER, "{why} changed the carrier");
    }
    // The table and quarantine maps only ever exist beside a child or root
    // row through the production entries; each is set alone here, inside
    // the stock's own module, so each refusal arm is witnessed by itself.
    let key = MmKey::of(mm(402)).unwrap();
    let mut quarantined = fresh();
    quarantined
        .stock
        .quarantine
        .insert(key, QuarantinedChild::default());
    let mut tabled = fresh();
    tabled
        .stock
        .committed_tables
        .insert(key, vec![page(0x71_0000)]);
    let mut cow_tabled = fresh();
    cow_tabled.stock.pending_cow_tables.insert(
        (key, 0x4_8000_5000),
        PendingNativeCowTables {
            mm: mm(402),
            pages: vec![page(0x72_0000)],
        },
    );
    let mut successor_tabled = fresh();
    successor_tabled.stock.reserved_successor_tables = 1;
    for (why, mut held) in [
        ("a quarantined MM", quarantined),
        ("committed tables", tabled),
        ("pending COW tables", cow_tabled),
        ("reserved successor tables", successor_tabled),
    ] {
        assert_eq!(
            held.stock.set_carrier(OTHER_CARRIER),
            Err(ForkStockServiceError::CustodyHeld),
            "{why} let the stock take a new carrier"
        );
        assert_eq!(held.stock.carrier(), CARRIER, "{why} changed the carrier");
        // Hand the injected state back so the stock ends empty.
        held.stock.quarantine.clear();
        held.stock.committed_tables.clear();
        held.stock.pending_cow_tables.clear();
        held.stock.reserved_successor_tables = 0;
    }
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
    let (drained, _, leaked) = f.teardown(&mut sink);
    assert_eq!(drained, 1);
    assert_eq!(leaked, Vec::<u8>::new());
}
