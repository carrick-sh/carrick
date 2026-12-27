//! Per-CPU free-frame stock wakeup protocol (plan for #5146, point 2) under loom, using the real
//! [`Gate`], [`State`], [`Prompt`], and [`HeapL`] types of `carrick-sync`.
//!
//! Two CPUs each have a local stock of free frames. The shared list starts empty while CPU 1 holds
//! the last free frame. CPU 0 needs a frame while CPU 1 heads to `idle`.
//!
//! This model uses zero shipping kernel code: it lives solely under `#[cfg(test)] mod model`.
//! To confirm it catches a missing waker, flip `WAKE_ON_ASK` to `false` (CPU 0 asks CPU 1 to flush
//! without sending `Arch::wake`) or `CLEAR_WAITS_FOR` to `false` (CPU 1 flushes an empty stock
//! without clearing its bit in `Line::waits_for`).
use super::{platform::*, scenarios};
use crate::*;
use loom::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread::{Thread, current, park},
};
use std::sync::Arc;

scenarios! {
    waiter_wakes_idle_holder = waiter_wakes_idle_holder(), Some(3);
    waiter_hears_refusal_when_last_page_is_used = waiter_hears_refusal_when_last_page_is_used(), Some(3);
    holder_flushes_before_idle = holder_flushes_before_idle(), Some(3);
}

const CPUS: usize = 2;
/// Set to `false` to verify `waiter_wakes_idle_holder` deadlocks when `Arch::wake` is omitted.
const WAKE_ON_ASK: bool = true;
/// Set to `false` to verify `waiter_hears_refusal_when_last_page_is_used` deadlocks when
/// `gave_all` forgets to clear the CPU's bit in `waits_for`.
const CLEAR_WAITS_FOR: bool = true;

/// One bit per CPU.
const fn bit(cpu: usize) -> u64 {
    1 << cpu
}

/// Stands in for `CpuHead::pending`, `Arch::wake(cpu)`, and `Arch::idle()` on each CPU.
struct WakeLines {
    pending: [AtomicBool; CPUS],
    thread: [Mutex<Option<Thread>>; CPUS],
    done: AtomicBool,
}

impl WakeLines {
    fn new() -> Self {
        WakeLines {
            pending: [(); CPUS].map(|_| AtomicBool::new(false)),
            thread: [(); CPUS].map(|_| Mutex::new(None)),
            done: AtomicBool::new(false),
        }
    }

    /// Returns the wake flag for `cpu`.
    fn pending(&self, cpu: usize) -> &AtomicBool {
        self.pending.get(cpu).expect("valid cpu")
    }

    /// Returns the registered thread slot for `cpu`.
    fn thread(&self, cpu: usize) -> &Mutex<Option<Thread>> {
        self.thread.get(cpu).expect("valid cpu")
    }

    /// Registers the thread running on `cpu` before it ever reads `pending[cpu]`.
    fn register(&self, cpu: usize) {
        let mut slot = self.thread(cpu).lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(current());
    }

    /// Stands in for `Arch::wake(cpu)`: publishes the wake bit before unparking.
    fn wake(&self, cpu: usize) {
        let thread = {
            let slot = self.thread(cpu).lock().unwrap_or_else(|e| e.into_inner());
            self.pending(cpu).store(true, SeqCst);
            slot.clone()
        };
        if let Some(t) = thread {
            t.unpark();
        }
    }

    /// Stands in for the `pending.swap(0, SeqCst)` at the start of `ThisCpu::catch_up`.
    fn take_pending(&self, cpu: usize) -> bool {
        self.pending(cpu).swap(false, SeqCst)
    }

    /// Stands in for `Arch::idle()`: returns once `pending[cpu]` is set.
    fn idle(&self, cpu: usize) {
        while !self.pending(cpu).swap(false, SeqCst) {
            park();
        }
    }
}

/// Shared allocator state behind `Gate<Pool, HeapL, Loom<ONE>>`.
struct Pool {
    /// Free pages currently on the shared `FreeFrames.runs` list.
    free: u32,
    /// Bit mask of CPUs whose local stock may hold free pages.
    stocked: u64,
    /// Bit mask of CPUs that a waiter has asked to return their stock.
    asks_back: u64,
    /// Mirrors `FreeFrames.line.long`.
    line_long: u32,
    /// Mirrors `FreeFrames.line.waits_for`.
    waits_for: u64,
    wakes: Arc<WakeLines>,
}

impl Pool {
    fn new(free: u32, stocked: u64, wakes: Arc<WakeLines>) -> Self {
        Pool {
            free,
            stocked,
            asks_back: 0,
            line_long: 0,
            waits_for: 0,
            wakes,
        }
    }

    /// Called in `wait_prompt_after`'s `first` closure under `HeapL`.
    /// Records every stocked CPU not yet asked, adds them to `waits_for`, and sends `Arch::wake`.
    fn ask_stocked_and_join(&mut self) {
        let to_wake = self.stocked & !self.asks_back;
        self.asks_back |= to_wake;
        if self.line_long == 0 {
            self.waits_for = self.stocked;
        } else {
            self.waits_for |= to_wake;
        }
        self.line_long += 1;
        if WAKE_ON_ASK {
            for cpu in 0..CPUS {
                if to_wake & bit(cpu) != 0 {
                    self.wakes.wake(cpu);
                }
            }
        }
    }

    /// Called by `cpu` when it returns all frames from its stock to the shared list.
    fn flush_from(&mut self, cpu: usize, frames: u32) {
        self.free += frames;
        self.stocked &= !bit(cpu);
        self.asks_back &= !bit(cpu);
        if CLEAR_WAITS_FOR {
            self.waits_for &= !bit(cpu);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Page,
    Refused,
}

impl State for Pool {
    type Want = ();
    type Got = Answer;
    const NAME: &'static str = "per-cpu frame stock drain";
    const FIFO: bool = true;

    fn ready(&self, _: &()) -> bool {
        self.free > 0 || self.waits_for == 0
    }

    fn take(&mut self, _: &()) -> Answer {
        self.line_long -= 1;
        if self.line_long > 0 {
            self.waits_for = self.stocked;
        }
        if self.free > 0 {
            self.free -= 1;
            Answer::Page
        } else {
            Answer::Refused
        }
    }
}

impl Prompt for Pool {}

type PoolGate<const ONE: bool> = Arc<Grave<Gate<Pool, HeapL, Loom<ONE>>>>;

fn pool_gate<const ONE: bool>(pool: Pool) -> PoolGate<ONE> {
    Arc::new(Grave::new(Gate::new(pool)))
}

/// Flushes CPU `cpu`'s local stock if a waiter asked for it (standing in for `catch_up`).
fn flush_if_asked<const ONE: bool>(pool: &PoolGate<ONE>, cpu: usize, stock: &mut u32) {
    pool.with(&mut top(), |p, _| {
        if p.asks_back & bit(cpu) != 0 {
            let count = std::mem::take(stock);
            p.flush_from(cpu, count);
        }
    });
}

/// Shared list is empty, CPU 1 holds the only free frame in its stock and goes idle.
/// CPU 0 asks for a frame via `Gate::wait_prompt_after`, wakes CPU 1, and must get that frame.
fn waiter_wakes_idle_holder<const ONE: bool>() {
    let w = World::<ONE>::new();
    let wakes = Arc::new(WakeLines::new());
    let pool = pool_gate::<ONE>(Pool::new(0, bit(1), Arc::clone(&wakes)));

    let holder = go!([pool, wakes] {
        wakes.register(1);
        let mut stock = 1u32;
        loop {
            let _ = wakes.take_pending(1);
            flush_if_asked(&pool, 1, &mut stock);
            if wakes.done.load(SeqCst) {
                break stock;
            }
            wakes.idle(1);
        }
    });

    let answer = pool.wait_prompt_after(&mut top(), &w.me(0), (), Pool::ask_stocked_and_join);
    assert_eq!(
        answer,
        Answer::Page,
        "refused while CPU 1 held a free frame"
    );

    wakes.done.store(true, SeqCst);
    wakes.wake(1);

    let holder_left = join(holder);
    pool.with(&mut top(), |p, _| {
        assert_eq!(p.free, 0, "the frame moved to CPU 0");
        assert_eq!(holder_left, 0, "CPU 1 flushed its stock");
        assert_eq!(p.stocked, 0, "stocked bit cleared");
        assert_eq!(p.asks_back, 0, "asks_back bit cleared");
        assert_eq!(p.line_long, 0, "waiter left the line");
    });
}

/// CPU 1 had its bit in `stocked` while spending its last frame, so when woken it flushes 0
/// frames. Clearing `waits_for` must still wake CPU 0 with `Answer::Refused` (never hanging).
fn waiter_hears_refusal_when_last_page_is_used<const ONE: bool>() {
    let w = World::<ONE>::new();
    let wakes = Arc::new(WakeLines::new());
    let pool = pool_gate::<ONE>(Pool::new(0, bit(1), Arc::clone(&wakes)));

    let holder = go!([pool, wakes] {
        wakes.register(1);
        // CPU 1 spends its last stocked frame right before checking `asks_back`.
        let mut stock = 0u32;
        loop {
            let _ = wakes.take_pending(1);
            flush_if_asked(&pool, 1, &mut stock);
            if wakes.done.load(SeqCst) {
                break stock;
            }
            wakes.idle(1);
        }
    });

    let answer = pool.wait_prompt_after(&mut top(), &w.me(0), (), Pool::ask_stocked_and_join);
    assert_eq!(answer, Answer::Refused, "no free frame remained anywhere");

    wakes.done.store(true, SeqCst);
    wakes.wake(1);

    assert_eq!(join(holder), 0);
    pool.with(&mut top(), |p, _| {
        assert_eq!(p.stocked, 0);
        assert_eq!(p.asks_back, 0);
        assert_eq!(p.waits_for, 0);
        assert_eq!(p.line_long, 0);
    });
}

/// Recommended `Desk::next` rule: a CPU returning to idle flushes its stock unconditionally
/// before sleeping, so CPU 0 gets the page even without waking an already-idle CPU.
fn holder_flushes_before_idle<const ONE: bool>() {
    let w = World::<ONE>::new();
    let wakes = Arc::new(WakeLines::new());
    let pool = pool_gate::<ONE>(Pool::new(0, bit(1), Arc::clone(&wakes)));

    let holder = go!([pool, wakes] {
        wakes.register(1);
        let mut stock = 1u32;
        // Unconditional flush right before entering `idle` (like `Desk::next` beside `leave_space`).
        pool.with(&mut top(), |p, _| {
            let count = std::mem::take(&mut stock);
            p.flush_from(1, count);
        });
        assert_eq!(stock, 0);
        wakes.done.load(SeqCst)
    });

    let answer = pool.wait_prompt_after(&mut top(), &w.me(0), (), Pool::ask_stocked_and_join);
    assert_eq!(
        answer,
        Answer::Page,
        "refused while CPU 1 held a free frame"
    );
    let _ = join(holder);
    pool.with(&mut top(), |p, _| {
        assert_eq!(p.free, 0);
        assert_eq!(p.stocked, 0);
        assert_eq!(p.line_long, 0);
    });
}
