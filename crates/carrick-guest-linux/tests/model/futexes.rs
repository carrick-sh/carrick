//! What futex(2) does beside the core's own table of sleepers: a call that looks again after the wall clock was set, and a thread that dies
//! with a lock (`SLICE4.md` 4.5 and 4.6).
//!
//! The table is the kernel's own, and its scenarios are there: `carrick-kernel/src/model/by_key.rs`. This runs the library's own
//! `futex/retry.rs`, compiled in here by its path.
use super::{
    platform::{Loom, World, cpu, join, top, whole},
    wrong,
};
use carrick_kernel::{HowMany, RACKS, Rack, Secret, Sleepers, WALL_CLOCK_ALERT, Whom};
use carrick_linux_abi::RobustList;
use carrick_sync::{Alerts, Ended, Until};
use core::{
    convert::Infallible,
    ops::ControlFlow::{Break, Continue},
};
use loom::sync::atomic::{
    AtomicU32,
    Ordering::{AcqRel, Acquire, Relaxed},
};
use retry::{RetryLook, WaitEnd, finish_plain, finish_rearm};
use std::{boxed::Box, sync::Arc, vec::Vec};

#[path = "../../src/futex/retry.rs"]
mod retry;

carrick_kernel::scenarios! {
    a_wall_alert_before_queue_reads_the_number_again = a_wall_alert_before_queue_reads_the_number_again::<SHIPS>, Some(2);
    two_at_a_word_that_dies = two_at_a_word_that_dies::<SHIPS>, Some(3);
}

const HERE: Whom<u32> = Whom { key: 1, mark: () };

/// The shipping table, and a number in a program's memory.
struct Memory<const SHIPS: bool> {
    table: Sleepers<u32, (), Loom<SHIPS>>,
    /// Of the table, and dropped after it.
    _racks: Box<[Rack<u32, (), Loom<SHIPS>>]>,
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
        let racks: Vec<_> = (0..RACKS).map(|_| Rack::empty()).collect();
        let racks = racks.into_boxed_slice();
        let mut next = racks.as_ptr();
        let Ok(table) = Sleepers::new(Secret::new([1, 2]), || {
            // SAFETY: it asks for as many as there are, and they live as long as the table.
            let rack: &'static Rack<u32, (), Loom<SHIPS>> = unsafe { &*next };
            next = next.wrapping_add(1);
            Ok::<_, Infallible>(rack)
        });
        Arc::new(Memory {
            table,
            _racks: racks,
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

/// An alert of the wall clock arrives before the sleeper enters the queue, while another thread stores a new number and wakes. The retry must
/// read the number again (EAGAIN) instead of sleeping forever.
fn a_wall_alert_before_queue_reads_the_number_again<const SHIPS: bool>() {
    let it = Memory::<SHIPS>::new(0);
    let sleeper =
        go!(it, {
            let me = it.world.me(0);
            let mut retry = RetryLook::Read;
            loop {
                let prev_look = core::mem::replace(&mut retry, RetryLook::Read);
                let look = || match prev_look {
                    RetryLook::Skip => Ok(()),
                    RetryLook::Read => it.is_still(0),
                };
                let until = Until {
                    deadline: None,
                    accept: Alerts::NONE.with(WALL_CLOCK_ALERT),
                };
                let slept =
                    (it.table).sleep_rearm(&mut top(), &me, HERE, until, look, |_, ended| {
                        match ended {
                            Ended::Attention(a)
                                if a.alerts().has(WALL_CLOCK_ALERT)
                                    && a.alerts().without(WALL_CLOCK_ALERT) == Alerts::NONE =>
                            {
                                let _ = me.word().take_alert(WALL_CLOCK_ALERT);
                                Continue(None)
                            }
                            other @ (Ended::Killed(_) | Ended::Attention(_) | Ended::TimedOut) => {
                                Break(other)
                            }
                        }
                    });
                match slept.map(|slept| finish_rearm(slept, prev_look)) {
                    Ok(WaitEnd::Woken) => return Slept::Woken,
                    Ok(WaitEnd::Ended {
                        why: Ended::Attention(_),
                        retry: next,
                    }) => {
                        let _ = me.word().take_attention();
                        retry = next;
                    }
                    Ok(other) => panic!("{other:?}"),
                    Err(AnotherNumber) => return Slept::AnotherNumber,
                }
            }
        });
    let wall = go!(it, it.world.word[0].post(&mut top(), WALL_CLOCK_ALERT));
    it.number.store(1, Relaxed);
    it.wakes_one(2);
    join(wall);
    // It has ended, so it was woken or has seen the new number.
    join(sleeper);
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
        match slept.map(|slept| finish_plain(slept, RetryLook::Read)) {
            Ok(WaitEnd::Woken) => Slept::Woken,
            Ok(other) => panic!("{other:?}"),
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
