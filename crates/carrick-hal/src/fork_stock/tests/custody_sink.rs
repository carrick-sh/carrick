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
    let stale = GrantExecution::new(
        live.cpu,
        live.binding,
        AddressContext {
            generation: ContextGeneration::new(NonZeroU64::new(2).unwrap()),
            ..live.context
        },
    );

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

    let _ = f.stock.set_carrier(OTHER_CARRIER);

    assert_eq!(
        f.stock.carrier(),
        CARRIER,
        "a stock holding custody took a new carrier"
    );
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
