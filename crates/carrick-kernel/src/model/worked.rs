//! Who hears how long a process has worked: `worked.rs` and the run queue themselves, between threads that leave their CPUs and one that
//! asks. Each loom thread is a CPU. The clock goes on by one at each look, so no two looks are the same.
//!
//! **What it can't see:** a word of a thread's program that is read late. It isn't loom's. `worked::tests` has that.
use crate::{
    model::platform::Atom,
    sched::{Joins, RunQueue, Seat},
    worked::{Account, Leaves, Share, Shown, Used},
};
use carrick_wire::{CpuId, Ticks};
use loom::{
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    thread::spawn,
};
use std::{ptr::NonNull, sync::Arc};

carrick_model::scenarios! {
    a_look_beside_two_that_leave = look_beside_two, Some(2);
    two_answers_at_one_moment = two_answers, None;
}

struct Machine {
    queue: Mutex<RunQueue>,
    clock: AtomicU64,
    account: Account,
    threads: [(Seat, Share<core::sync::atomic::AtomicU64>); 2],
}
impl Machine {
    fn now(&self) -> Ticks {
        Ticks(self.clock.fetch_add(1, SeqCst) + 1)
    }
    /// The thread has a turn on its own CPU. Says how long that was.
    fn turn(&self, n: usize) -> u64 {
        let (seat, share) = &self.threads[n];
        let (from, to) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
        let look = |at: &std::cell::Cell<u64>| {
            let now = self.now();
            at.set(now.0);
            now
        };
        // As a CPU does it: before it waits for the lock.
        let before = look(&from);
        {
            let mut queue = self.queue.lock().unwrap();
            // SAFETY: the machine keeps its threads.
            unsafe { queue.put_at(NonNull::from(seat), Joins::AtTheEnd, || Ticks(0)) };
            let taken = queue.take(CpuId(n as u32), before);
            assert_eq!(taken, Some(NonNull::from(seat)))
        }
        share.goes_in(self.now());
        share.comes_out(self.now());
        self.queue
            .lock()
            .unwrap()
            .lets_go(seat, Leaves::ToSleep, || look(&to));
        to.get() - from.get()
    }
}
/// Both end while a third CPU asks twice. Nothing goes back, nobody hears of time that hasn't been, and in the end each turn counts once.
fn look_beside_two() {
    let machine = Arc::new(Machine {
        queue: Mutex::new(RunQueue::new(2)),
        clock: AtomicU64::new(0),
        account: Account::new(),
        threads: [0b01, 0b10].map(|only| (Seat::saved(only), Share::new())),
    });
    for (seat, share) in &machine.threads {
        // SAFETY: the machine keeps all of them until its last thread has gone.
        unsafe { seat.worked().is_for(&machine.account, share) }
    }
    let turns = [0, 1].map(|n| {
        let machine = machine.clone();
        spawn(move || machine.turn(n))
    });
    let ask = || {
        (machine.queue.lock().unwrap())
            .usage(&machine.account, || machine.now())
            .time
    };
    let first = ask();
    let second = ask();
    assert!(
        first.program <= second.program,
        "the program's half went back"
    );
    assert!(first.kernel <= second.kernel, "the kernel's half went back");
    let had: u64 = turns.map(|turn| turn.join().unwrap()).iter().sum();
    let last = ask();
    assert_eq!(last.all(), Ticks(had), "all that both have had");
    assert!(
        second.all() <= last.all(),
        "a thread left, and took time with it"
    );
}
/// A thread asks for its own time without a lock. At the same moment another CPU says it to somebody else, and that one is behind, or ahead.
/// Whoever asks after both hears no less than either.
fn two_answers() {
    let used = |all: u64| Used {
        program: Ticks(1),
        kernel: Ticks(all - 1),
    };
    let shown = Arc::new(Shown::<Atom>::new());
    let asks = [2, 3].map(|all| {
        let shown = shown.clone();
        spawn(move || shown.no_less(used(all)).all())
    });
    let heard = asks.map(|one| one.join().unwrap());
    let last = shown.no_less(used(1)).all();
    assert!(heard.iter().all(|one| *one <= last), "the sum went back");
    assert_eq!(last, Ticks(3), "nobody hears of more than there was")
}
