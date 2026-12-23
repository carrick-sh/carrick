//! [`Everyone`](crate::Everyone) in every order of its threads. This compiles `everyone.rs` once more, with
//! loom's locks and numbers in place of `std`'s. `src/mistakes.rs` says which mistakes each scenario must notice.
//!
//! What it leaves out: a CPU that looks more than once before it sleeps, and more than three CPUs.
use loom::{cell::UnsafeCell, sync::Arc, sync::atomic::AtomicBool, thread};

mod sync {
    pub use loom::sync::{
        Condvar, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering, fence},
    };
    /// Once, because that look has no fence of its own before it. The next one is the sleeper's, and has.
    pub const LOOKS: usize = 1;
    pub fn look_again() {}
}
#[path = "everyone.rs"]
#[expect(
    clippy::duplicate_mod,
    dead_code,
    reason = "this one has loom's locks, and the models don't ask before each block"
)]
mod everyone;
use everyone::Everyone;
use sync::Ordering::{Acquire, Release};

mod holds {
    carrick_model::scenarios! {
        a_cpu_comes_in_as_another_stops_it = super::a_cpu_comes_in_as_another_stops_it, Some(5);
        two_want_to_be_alone = super::two_want_to_be_alone, Some(4);
        three_want_to_be_alone = super::three_want_to_be_alone, Some(2);
        a_sleeper_is_stopped_meanwhile = super::a_sleeper_is_stopped_meanwhile, Some(4);
        two_want_something_of_each_other = super::two_want_something_of_each_other, Some(3);
    }
}

/// The CPUs, and what each may touch only while it is in, or alone. If two do so at once, loom says that.
struct All {
    everyone: Everyone,
    /// Every CPU that is in reads it. Whoever is alone writes.
    memory: UnsafeCell<u32>,
    flags: [AtomicBool; 2],
}
fn all() -> Arc<All> {
    Arc::new(All {
        everyone: Everyone::default(),
        memory: UnsafeCell::new(0),
        flags: [AtomicBool::new(false), AtomicBool::new(false)],
    })
}
impl All {
    fn runs(&self, cpu: usize) {
        self.everyone.come_in(cpu);
        self.memory.with(|_| ());
        self.everyone.go_out(cpu);
    }
    /// What the engine does for a locked access: out, alone, in, and the access.
    fn locks(&self, cpu: usize) {
        let alone = self.everyone.stop(cpu);
        self.everyone.come_in(cpu);
        self.memory.with_mut(|_| ());
        self.everyone.go(alone);
        self.everyone.go_out(cpu);
    }
    /// Waits for the other CPU, and is out meanwhile.
    fn waits_for(&self, flag: usize) {
        self.everyone.wait_until(|| self.flags[flag].load(Acquire));
    }
    fn sets(&self, flag: usize) {
        self.flags[flag].store(true, Release);
        self.everyone.wake();
    }
}
fn beside(all: &Arc<All>, f: impl FnOnce(&All) + 'static) -> thread::JoinHandle<()> {
    let all = all.clone();
    thread::spawn(move || f(&all))
}

fn a_cpu_comes_in_as_another_stops_it() {
    let all = all();
    let other = beside(&all, |all| {
        all.runs(1);
        all.runs(1);
    });
    all.locks(0);
    other.join().unwrap();
}
fn two_want_to_be_alone() {
    let all = all();
    let other = beside(&all, |all| {
        all.runs(1);
        all.locks(1);
    });
    all.locks(0);
    other.join().unwrap();
}
fn three_want_to_be_alone() {
    let all = all();
    let others = [1, 2].map(|cpu| beside(&all, move |all| all.locks(cpu)));
    all.locks(0);
    for other in others {
        other.join().unwrap();
    }
}
/// CPU 1 waits for something that CPU 0 does only after it was alone.
fn a_sleeper_is_stopped_meanwhile() {
    let all = all();
    let other = beside(&all, |all| {
        all.runs(1);
        all.waits_for(0);
        all.runs(1);
    });
    all.locks(0);
    all.sets(0);
    other.join().unwrap();
}
/// Each waits for a flag that the other sets only when it comes out, and one of them wants to be alone too.
fn two_want_something_of_each_other() {
    let all = all();
    let other = beside(&all, |all| {
        all.everyone.come_in(1);
        all.memory.with(|_| ());
        all.everyone.go_out(1);
        all.sets(0);
        all.waits_for(1);
        all.runs(1);
    });
    all.everyone.come_in(0);
    all.memory.with(|_| ());
    all.everyone.go_out(0);
    all.sets(1);
    all.locks(0);
    all.waits_for(0);
    other.join().unwrap();
}
