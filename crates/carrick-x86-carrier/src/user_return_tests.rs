//! The return-to-user tail against a model of one CPU (#4223): its owed
//! shootdowns, its drained-shootdown cell, the reservation-pool waiters a
//! drain wakes, its host-work doorbell word and the host's completion chain.
//! A wake hands its thread to the chain and marks the word, as
//! `deliver_host_completion` does on x86; only a ring (a host boundary)
//! drains the chain and clears the word.

use super::settle_user_return;
use std::cell::{Cell, RefCell};

#[derive(Default)]
struct Cpu {
    /// Shootdowns posted to this CPU that its next invalidation check drains.
    owed: Cell<u32>,
    /// The drained-shootdown cell the check sets and the notification takes.
    drained: Cell<bool>,
    /// Threads parked on the reservation pool, each woken by one drain.
    pool_waiters: Cell<u32>,
    /// This CPU's host-work doorbell word.
    host_work: Cell<bool>,
    /// The host's completion chain.
    chain: RefCell<Vec<u32>>,
    /// Shootdowns the host posts while this CPU is stopped at a ring.
    posted_at_ring: Cell<u32>,
    validations: Cell<u32>,
    rings: Cell<u32>,
    /// Threads the host drained from the chain and resumed.
    resumed: RefCell<Vec<u32>>,
    /// A host whose ring leaves the doorbell word set.
    host_keeps_work: Cell<bool>,
}

impl Cpu {
    fn settle(&self) -> Result<(), ()> {
        settle_user_return(
            || {
                self.validations.set(self.validations.get() + 1);
                if self.owed.get() != 0 {
                    self.owed.set(0);
                    self.drained.set(true);
                }
                Ok(())
            },
            || self.drained.get(),
            || {
                self.drained.set(false);
                let waiters = self.pool_waiters.get();
                if waiters != 0 {
                    self.pool_waiters.set(waiters - 1);
                    self.chain.borrow_mut().push(waiters);
                    self.host_work.set(true);
                }
            },
            || self.host_work.get(),
            || {
                self.rings.set(self.rings.get() + 1);
                self.resumed
                    .borrow_mut()
                    .extend(self.chain.borrow_mut().drain(..));
                if !self.host_keeps_work.get() {
                    self.host_work.set(false);
                }
                self.owed.set(self.owed.get() + self.posted_at_ring.take());
            },
        )
    }
}

/// #4223: the return's invalidation check drains a shootdown, and its
/// notification wakes the fault parked on the reservation pool. That wake
/// reaches the host before the CPU returns to user code; before the fix the
/// mark stayed on this CPU's word with the thread on the chain, and no host
/// boundary ever came while the CPU spun in user mode.
#[test]
fn a_drain_in_the_return_check_rings_the_wake_it_publishes() {
    let cpu = Cpu::default();
    cpu.owed.set(1);
    cpu.pool_waiters.set(1);
    cpu.settle().unwrap();
    assert!(!cpu.host_work.get(), "host work left unrung on user return");
    assert!(
        cpu.chain.borrow().is_empty(),
        "handback stranded on the chain"
    );
    assert_eq!(*cpu.resumed.borrow(), [1]);
    assert_eq!(cpu.rings.get(), 1);
}

/// The ring is a host exit, and the host may post this CPU another
/// shootdown meanwhile: the invalidation check runs again before user mode,
/// and the wake that second drain publishes is rung too.
#[test]
fn a_drain_after_the_ring_is_checked_and_rung_again() {
    let cpu = Cpu::default();
    cpu.owed.set(1);
    cpu.pool_waiters.set(2);
    cpu.posted_at_ring.set(1);
    cpu.settle().unwrap();
    assert!(!cpu.host_work.get());
    assert!(cpu.chain.borrow().is_empty());
    assert_eq!(*cpu.resumed.borrow(), [2, 1]);
    assert_eq!(cpu.rings.get(), 2);
    assert_eq!(cpu.validations.get(), 3);
}

/// #4223 as the population found it: a served page fault's entry notified
/// the drained shootdowns, so its wake is already on the chain and on this
/// CPU's word, and the return itself drains nothing. That work is rung
/// before user mode; before the fix only a drain seen by the return was.
#[test]
fn work_marked_before_the_return_is_rung_without_a_new_drain() {
    let cpu = Cpu::default();
    cpu.chain.borrow_mut().push(9);
    cpu.host_work.set(true);
    cpu.settle().unwrap();
    assert!(!cpu.host_work.get(), "host work left unrung on user return");
    assert!(
        cpu.chain.borrow().is_empty(),
        "handback stranded on the chain"
    );
    assert_eq!(*cpu.resumed.borrow(), [9]);
    assert_eq!(cpu.rings.get(), 1);
    // The ring is a host exit: the return's check runs again after it.
    assert_eq!(cpu.validations.get(), 2);
}

/// A host that leaves the word set after a ring gets one ring per drain,
/// never a ring loop on user return.
#[test]
fn a_word_the_host_leaves_set_is_rung_once() {
    let cpu = Cpu::default();
    cpu.host_work.set(true);
    cpu.host_keeps_work.set(true);
    cpu.settle().unwrap();
    assert_eq!(cpu.rings.get(), 1);
    assert_eq!(cpu.validations.get(), 2);
}

/// Without a drain the tail is the invalidation check alone.
#[test]
fn no_drain_rings_nothing() {
    let cpu = Cpu::default();
    cpu.pool_waiters.set(1);
    cpu.settle().unwrap();
    assert_eq!(cpu.rings.get(), 0);
    assert_eq!(cpu.validations.get(), 1);
    assert_eq!(cpu.pool_waiters.get(), 1);
}

/// A drain nobody waits on publishes nothing, so nothing is rung.
#[test]
fn a_drain_without_waiters_rings_nothing() {
    let cpu = Cpu::default();
    cpu.owed.set(1);
    cpu.settle().unwrap();
    assert_eq!(cpu.rings.get(), 0);
    assert!(!cpu.drained.get(), "the drained cell was notified");
    assert_eq!(cpu.validations.get(), 1);
}

/// A failed invalidation check is the caller's fatal report: no notification
/// runs after it.
#[test]
fn a_failed_check_notifies_nothing() {
    let notified = Cell::new(false);
    let result = settle_user_return(
        || Err::<(), u8>(7),
        || true,
        || notified.set(true),
        || true,
        || panic!("rang after a failed check"),
    );
    assert_eq!(result, Err(7));
    assert!(!notified.get());
}
