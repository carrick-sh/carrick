//! A thread keeps its thread pointer and its stack when many threads share few CPUs.
//!
//! The old carrick once stopped with `*** stack smashing detected ***` in programs that have nothing in common. The C
//! library compares a value on the stack with one that it finds through the thread pointer. So either the stack was
//! overwritten, or a thread went on with a wrong thread pointer. This tells the two apart. Each of 24 threads looks
//! again and again, and gives the CPU away in between:
//!
//!   1. The thread pointer is what it was: TPIDR_EL0 on arm64. On x86-64 it is the base of FS, and the word there holds
//!      its own address.
//!   2. A buffer on the stack still holds the thread's pattern.
//!   3. A variable of the thread holds the number that `gettid` gives.

use conformance_probes::{must, report};
use std::arch::asm;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const THREADS: usize = 24;
const ROUNDS: u32 = 2_000;

static POINTER_CHANGED: AtomicU64 = AtomicU64::new(0);
static STACK_CHANGED: AtomicU64 = AtomicU64::new(0);
static OTHER_THREADS_TID: AtomicU64 = AtomicU64::new(0);
static LOOKED: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static TID: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

fn gettid() -> i64 {
    must(unsafe { libc::syscall(libc::SYS_gettid) }) as i64
}

fn thread_pointer() -> u64 {
    let value: u64;
    unsafe {
        #[cfg(target_arch = "aarch64")]
        asm!("mrs {}, tpidr_el0", out(reg) value, options(nomem, nostack));
        #[cfg(target_arch = "x86_64")]
        asm!("mov {}, fs:[0]", out(reg) value, options(readonly, nostack));
    }
    value
}

/// Its frame holds the pattern while the thread gives the CPU away `yields` times.
#[inline(never)]
fn stack_holds(pattern: u8, yields: u32) -> bool {
    let mut buf: [u8; 256] = std::array::from_fn(|i| pattern.wrapping_add(i as u8));
    std::hint::black_box(&mut buf);
    for _ in 0..yields {
        std::thread::yield_now();
    }
    let holds = |(i, byte): (usize, &u8)| *byte == pattern.wrapping_add(i as u8);
    std::hint::black_box(&buf).iter().enumerate().all(holds)
}

fn look(index: usize) {
    TID.set(gettid());
    let start = thread_pointer();
    let pattern = (index as u8).wrapping_mul(31).wrapping_add(7);
    for round in 0..ROUNDS {
        if thread_pointer() != start {
            POINTER_CHANGED.fetch_add(1, Relaxed);
        }
        if !stack_holds(pattern, round % 4) {
            STACK_CHANGED.fetch_add(1, Relaxed);
        }
        if TID.get() != gettid() {
            OTHER_THREADS_TID.fetch_add(1, Relaxed);
        }
        LOOKED.fetch_add(1, Relaxed);
    }
}

fn main() {
    let threads: Vec<_> = (0..THREADS)
        .map(|index| std::thread::spawn(move || look(index)))
        .collect();
    let joined = threads.into_iter().filter_map(|it| it.join().ok()).count();
    report!(
        thread_pointer_changed = POINTER_CHANGED.load(Relaxed),
        stack_changed = STACK_CHANGED.load(Relaxed),
        other_threads_tid = OTHER_THREADS_TID.load(Relaxed),
        joined = joined,
        looked = LOOKED.load(Relaxed),
    );
}
