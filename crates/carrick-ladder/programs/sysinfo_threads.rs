#![no_std]
#![no_main]

//! sysinfo(2): `procs` counts threads, not only processes.
//!
//! Spawns 20 threads, waits until all 20 are running, calls `sysinfo`, lets them all end, and checks that
//! `procs` rose while they lived and fell again afterwards.

use core::sync::atomic::{AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// `struct sysinfo`, on a machine with 64 bits.
#[repr(C)]
#[derive(Clone, Copy)]
struct Info {
    uptime: i64,
    loads: [u64; 3],
    total: u64,
    free: u64,
    shared: u64,
    buffers: u64,
    total_swap: u64,
    free_swap: u64,
    processes: u16,
    _gap: [u16; 3],
    total_high: u64,
    free_high: u64,
    unit: u32,
    _gap_2: u32,
}

fn procs() -> u16 {
    let mut info = core::mem::MaybeUninit::<Info>::zeroed();
    must(call(SYSINFO, [info.as_mut_ptr() as u64]));
    // SAFETY: sysinfo fills the whole struct and zeros are valid numbers.
    unsafe { info.assume_init() }.processes
}

const MANY: usize = 20;
const MINIMUM_DELTA: i64 = 10;
static READY: AtomicUsize = AtomicUsize::new(0);
static GO: AtomicUsize = AtomicUsize::new(0);

extern "C" fn wait_then_leave(_: u64) {
    READY.fetch_add(1, Ordering::SeqCst);
    until(|| GO.load(Ordering::SeqCst) != 0);
}

fn main(_: Start) {
    let before = procs();
    let mut threads = [const { None }; MANY];
    for slot in &mut threads {
        *slot = Some(Thread::new(wait_then_leave, 0));
    }
    until(|| READY.load(Ordering::SeqCst) == MANY);
    let during = procs();
    GO.store(1, Ordering::SeqCst);
    for slot in &mut threads {
        if let Some(thread) = slot.take() {
            thread.join();
        }
    }
    let mut after = procs();
    for _ in 0..1000 {
        if i64::from(during) - i64::from(after) >= MINIMUM_DELTA {
            break;
        }
        let _ = call(SCHED_YIELD, []);
        after = procs();
    }
    let raised = i64::from(during) - i64::from(before) >= MINIMUM_DELTA;
    let fell = i64::from(during) - i64::from(after) >= MINIMUM_DELTA;
    say(b"raised with 20 threads ", i64::from(raised));
    say(b"fell after 20 threads ", i64::from(fell));
}
