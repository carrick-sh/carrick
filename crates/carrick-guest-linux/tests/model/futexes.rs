//! What futex(2) does beside the core's own table of sleepers: a thread dies with a lock (`SLICE4.md` 4.6).
//!
//! The table is the kernel's own, and its other scenarios are there: `carrick-kernel/src/model/by_key.rs`.
use super::{
    platform::{Loom, World, cpu, join, top, whole},
    wrong,
};
use carrick_kernel::{GATES, HowMany, Secret, SleepGate, Sleepers, Whom};
use carrick_linux_abi::RobustList;
use carrick_sync::Until;
use core::ptr;
use loom::sync::atomic::{
    AtomicU32,
    Ordering::{AcqRel, Acquire, Relaxed},
};
use std::{boxed::Box, sync::Arc};

carrick_kernel::scenarios! {
    two_at_a_word_that_dies = two_at_a_word_that_dies::<SHIPS>, Some(3);
}

const HERE: Whom<u32> = Whom { key: 1, mark: () };

/// The shipping table, and a number in a program's memory.
struct Memory<const SHIPS: bool> {
    table: Sleepers<u32, (), Loom<SHIPS>>,
    /// Of the table, and dropped after it.
    _gates: Box<[SleepGate<u32, (), Loom<SHIPS>>]>,
    number: AtomicU32,
    world: Arc<World<SHIPS>>,
}
/// How a sleep has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slept {
    Woken,
    AnotherNumber,
}
/// Why nobody slept.
struct AnotherNumber;
impl<const SHIPS: bool> Memory<SHIPS> {
    fn new(number: u32) -> Arc<Self> {
        let gates: Box<[_]> = (0..GATES).map(|_| SleepGate::empty()).collect();
        // SAFETY: they live as long as the table.
        let all: &'static [_] = unsafe { &*ptr::from_ref(&*gates) };
        let table = Sleepers::new(Secret::new([1, 2]), all);
        Arc::new(Memory {
            table,
            _gates: gates,
            number: AtomicU32::new(number),
            world: World::new(),
        })
    }
    fn is_still(&self, expected: u32) -> Result<(), AnotherNumber> {
        match self.number.load(Relaxed) {
            now if now == expected => Ok(()),
            _ => Err(AnotherNumber),
        }
    }
    /// As thread `who`.
    fn wakes_one(&self, who: usize) -> usize {
        let me = self.world.me(who);
        let HowMany(woken) = self.table.wake(&mut top(), &me, HERE, HowMany::ONE);
        woken as usize
    }
}
/// Clones the memory, and runs this on another CPU.
macro_rules! go {
    ($it:ident, $body:expr) => {{
        let $it = $it.clone();
        loom::thread::spawn(move || cpu(|| $body))
    }};
}

/// Row 18 of `SLICE4.md` section 5: the owner of a robust mutex dies and marks its word
/// `FUTEX_OWNER_DIED` (preserving `FUTEX_WAITERS`, matching `farewell.rs::handle_futex_death`)
/// before waking a waiter that has just looked at the word and is about to wait. In every order
/// the waiter either sees the death mark or sleeps and is woken.
fn two_at_a_word_that_dies<const SHIPS: bool>() {
    const OWNER: u32 = 2;
    let initial = OWNER | RobustList::FUTEX_WAITERS;
    let it = Memory::<SHIPS>::new(initial);
    let waiter = go!(it, {
        let me = it.world.me(0);
        let forever = Until::default();
        let slept = (it.table).sleep(&mut top(), &me, HERE, forever, || it.is_still(initial));
        match slept {
            Ok(Ok(())) => Slept::Woken,
            Ok(Err(why)) => panic!("{why:?}"),
            Err(AnotherNumber) => Slept::AnotherNumber,
        }
    });
    let mark_after = wrong!(MarkAfterWake);
    let mut woken = 0;
    let mut uval = it.number.load(Relaxed);
    loop {
        if (uval & RobustList::FUTEX_TID_MASK) == OWNER {
            let waiters = uval & RobustList::FUTEX_WAITERS;
            let nval = waiters | RobustList::FUTEX_OWNER_DIED;
            if mark_after && waiters != 0 {
                woken = it.wakes_one(1);
            }
            if let Err(was) = it.number.compare_exchange(uval, nval, AcqRel, Acquire) {
                uval = was;
                continue;
            }
            if !mark_after && waiters != 0 {
                woken = it.wakes_one(1);
            }
        }
        break;
    }
    let slept = join(waiter);
    let final_word = it.number.load(Acquire);
    assert_ne!(
        final_word & RobustList::FUTEX_OWNER_DIED,
        0,
        "owner death mark must be set: {final_word:#x}"
    );
    let want = [Slept::AnotherNumber, Slept::Woken][woken];
    assert_eq!(slept, want, "{woken} woken, word {final_word:#x}");
}
