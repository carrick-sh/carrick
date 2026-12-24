//! Which CPUs are in translated code, how one stops them all, and how one waits for another.
//!
//! A CPU is **in** while it may use an address that it has looked up: in translated code, and in what that calls.
//! It is **out** in between, and whenever it waits. Two rules follow.
//!
//! - **Nobody waits for a CPU that is out.** So two CPUs that each want something of the other don't wait for ever.
//! - **A CPU that has been out looks up every address again.** What it knew may have gone meanwhile.
//!
//! Nothing else in the engine waits. A CPU looks for some microseconds, because the others come out after a few
//! hundred blocks at the latest. Then it sleeps, and whoever changes what it waits for wakes it.
//!
//! There are two pairs of full fences. In each, one side stores and then loads what the other side stores, so
//! at least one of them sees the other:
//!
//! | One side | The other |
//! |---|---|
//! | a CPU says that it is in, and looks whether somebody is alone | who wants to be alone says so, and looks who is in |
//! | a sleeper says that it sleeps, and looks once more | who changes something looks whether anybody sleeps |
//!
//! `model.rs` runs this file under loom.
use super::sync::{
    AtomicU64, AtomicUsize, Condvar, LOOKS, Mutex,
    Ordering::{Acquire, Relaxed, Release, SeqCst},
    fence, look_again,
};
use carrick_wire::wrong;

/// One bit for each CPU, so there can't be more.
pub const MOST_CPUS: usize = 64;

/// See the top of this file.
#[derive(Debug, Default)]
pub struct Everyone {
    /// The CPUs that are in.
    inside: AtomicU64,
    /// The CPU that is alone, plus one. 0 is nobody.
    alone: AtomicUsize,
    /// How many sleep.
    asleep: AtomicUsize,
    lock: Mutex<()>,
    changed: Condvar,
}

/// Every other CPU has left translated code, and stays out while this exists. It is for a locked access that
/// crosses a page or a cache line: the host can't lock two pages that lie apart, and shouldn't lock two lines.
///
/// Take this first and a [`Changing`](crate::code::Changing) after it. Spend it with [`Everyone::go`].
#[must_use = "nobody else runs until it is given back"]
#[derive(Debug)]
pub struct Alone {
    cpu: usize,
    spent: bool,
}
impl Drop for Alone {
    fn drop(&mut self) {
        debug_assert!(
            self.spent || std::thread::panicking(),
            "everybody is still stopped"
        );
    }
}

/// A CPU's bit in `inside`.
fn bit(cpu: usize) -> u64 {
    // If the shift wrapped, two CPUs would have the same one.
    1u64.strict_shl(cpu as u32)
}
/// What `alone` says while `cpu` is. 0 is nobody.
fn name(cpu: usize) -> usize {
    cpu.strict_add(1)
}

impl Everyone {
    /// `cpu` may use addresses from now on. If another one is alone, this waits.
    pub fn come_in(&self, cpu: usize) {
        loop {
            self.inside.fetch_or(bit(cpu), Relaxed);
            if !wrong!(ComeInWithoutFence) {
                fence(SeqCst);
            }
            if !self.somebody_else_is_alone(cpu) {
                return;
            }
            self.go_out(cpu);
            self.wait_until(|| !self.somebody_else_is_alone(cpu));
        }
    }
    /// `cpu` uses no address any more that it has looked up.
    pub fn go_out(&self, cpu: usize) {
        self.inside.fetch_and(!bit(cpu), Release);
        self.wake();
    }
    /// Must `cpu` go out, because another one is alone or wants to be? It asks before each block.
    pub fn somebody_else_is_alone(&self, cpu: usize) -> bool {
        let alone = self.alone.load(Acquire);
        alone != 0 && alone != name(cpu)
    }
    /// Waits until every other CPU is out, and keeps them there. The CPU itself must be out. If two want this
    /// at once, one comes after the other.
    pub fn stop(&self, cpu: usize) -> Alone {
        while (self.alone.compare_exchange(0, name(cpu), Acquire, Relaxed)).is_err() {
            self.wait_until(|| self.alone.load(Relaxed) == 0);
        }
        if !wrong!(StopWithoutFence) {
            fence(SeqCst);
        }
        if !wrong!(LockStopsNobody) {
            self.wait_until(|| self.inside.load(Acquire) & !bit(cpu) == 0);
        }
        Alone { cpu, spent: false }
    }
    /// Lets the others in again.
    pub fn go(&self, mut alone: Alone) {
        let was = self.alone.swap(0, Release);
        debug_assert_eq!(was, name(alone.cpu), "somebody else is alone");
        alone.spent = true;
        self.wake();
    }

    /// Waits for something that another CPU changes, and then calls [`wake`](Self::wake) for. Whoever waits must
    /// be out.
    pub fn wait_until(&self, mut there: impl FnMut() -> bool) {
        for _ in 0..LOOKS {
            if there() {
                return;
            }
            look_again();
        }
        self.asleep.fetch_add(1, Relaxed);
        if !wrong!(SleepWithoutFence) {
            fence(SeqCst);
        }
        let mut held = self.lock.lock().expect("nobody panics in here");
        while !there() {
            held = self.changed.wait(held).expect("nobody panics in here");
        }
        drop(held);
        self.asleep.fetch_sub(1, Relaxed);
    }
    /// For whoever has changed something that somebody may wait for.
    pub fn wake(&self) {
        if !wrong!(WakeWithoutFence) {
            fence(SeqCst);
        }
        if self.asleep.load(Relaxed) != 0 {
            // Whoever sleeps has the lock from its last look until it sleeps.
            drop(self.lock.lock().expect("nobody panics in here"));
            self.changed.notify_all();
        }
    }
}
