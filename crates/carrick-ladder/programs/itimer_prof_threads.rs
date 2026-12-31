#![no_std]
#![no_main]

//! setitimer(2) (`ITIMER_PROF` and `ITIMER_VIRTUAL`):
//! - which thread's handler receives `SIGPROF` / `SIGVTALRM` when one thread blocks it and
//!   another unblocks it (both spinning-worker-hears and sleeping-main-hears);
//! - periodic firing, blocked firing, and ignored firing for both timers;
//! - what counts: `ITIMER_PROF` counts kernel + user CPU time while `ITIMER_VIRTUAL` counts
//!   user CPU time only (tested with a pipe write/read loop).

use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const GETITIMER: u64 = number(36, 102);
const SETITIMER: u64 = number(38, 103);
const VIRTUAL: u64 = 1;
const PROF: u64 = 2;
const SIGVTALRM: u64 = 26;
const SIGPROF: u64 = 27;

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Timer {
    every: [i64; 2],
    left: [i64; 2],
}

impl Timer {
    const NONE: Timer = Timer {
        every: [0, 0],
        left: [0, 0],
    };
    const fn new(every: [i64; 2], left: [i64; 2]) -> Timer {
        Timer { every, left }
    }
    fn set(self, which: u64) {
        must(call(SETITIMER, [which, &raw const self as u64, 0]));
    }
}

fn now(which: u64) -> Timer {
    let mut t = Timer::NONE;
    must(call(GETITIMER, [which, &raw mut t as u64]));
    t
}

fn tid() -> u64 {
    must(call(GETTID, []))
}

static ACTIVE_WHICH: AtomicU64 = AtomicU64::new(PROF);
static STOP_AT: AtomicU32 = AtomicU32::new(0);
static GOT_COUNT: AtomicU32 = AtomicU32::new(0);
/// A signal that was there already when the handler had disarmed its timer. It still comes.
static LATE_COUNT: AtomicU32 = AtomicU32::new(0);
static GOT_SIG: AtomicI32 = AtomicI32::new(0);
static GOT_CODE: AtomicI32 = AtomicI32::new(0);
static GOT_TID: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_timer(_: i32, info: &Info, _: u64) {
    GOT_SIG.store(info.signal, Ordering::SeqCst);
    GOT_CODE.store(info.code, Ordering::SeqCst);
    GOT_TID.store(tid(), Ordering::SeqCst);
    let prev = GOT_COUNT.fetch_add(1, Ordering::SeqCst);
    let stop_at = STOP_AT.load(Ordering::SeqCst);
    if stop_at != 0 && prev + 1 >= stop_at {
        Timer::NONE.set(ACTIVE_WHICH.load(Ordering::SeqCst));
        // The timer may have come once more since this handler began: that takes 2 ms of CPU time, and a busy host may use them up in between. No
        // other one can come from now on.
        let is_there = waiting() & only(info.signal as u64) != 0;
        LATE_COUNT.fetch_add(is_there.into(), Ordering::SeqCst);
    }
}

fn reset_handler_state(which: u64, stop_at: u32) {
    ACTIVE_WHICH.store(which, Ordering::SeqCst);
    STOP_AT.store(stop_at, Ordering::SeqCst);
    GOT_COUNT.store(0, Ordering::SeqCst);
    LATE_COUNT.store(0, Ordering::SeqCst);
    GOT_SIG.store(0, Ordering::SeqCst);
    GOT_CODE.store(0, Ordering::SeqCst);
    GOT_TID.store(0, Ordering::SeqCst);
}

fn install_handler(sig: u64) {
    Action {
        handler: on_timer as *const () as u64,
        ..Action::heard(0)
    }
    .set(sig);
}

fn burn_step() {
    for n in 0..4_000u32 {
        core::hint::black_box(n);
    }
}

/// Burn at least `target_us` of CPU time on timer `which` (already armed with 100s).
fn burn_cpu_us(which: u64, target_us: i64) {
    loop {
        let [s, us] = now(which).left;
        let gone = 100_000_000 - (s * 1_000_000 + us);
        if gone >= target_us {
            break;
        }
        burn_step();
    }
}

static WORKER_TID: AtomicU64 = AtomicU64::new(0);
static WORKER_READY: AtomicU32 = AtomicU32::new(0);
static WORKER_STOP: AtomicU32 = AtomicU32::new(0);

extern "C" fn worker_hears(sig: u64) {
    block_only(NONE_AT_ALL);
    WORKER_TID.store(tid(), Ordering::SeqCst);
    WORKER_READY.store(1, Ordering::SeqCst);
    while GOT_COUNT.load(Ordering::SeqCst) == 0 {
        burn_step();
    }
    let _ = sig;
}

extern "C" fn worker_blocks(sig: u64) {
    block_only(only(sig));
    WORKER_TID.store(tid(), Ordering::SeqCst);
    WORKER_READY.store(1, Ordering::SeqCst);
    while WORKER_STOP.load(Ordering::SeqCst) == 0 {
        burn_step();
    }
}

fn test_which_thread(name: &[u8], which: u64, sig: u64) {
    let main_tid = tid();
    install_handler(sig);

    // 1. Worker unblocks `sig` and spins; main blocks `sig` and sleeps in `join`.
    title(name);
    title(b"  worker unblocked, main blocked");
    reset_handler_state(which, 1);
    WORKER_TID.store(0, Ordering::SeqCst);
    WORKER_READY.store(0, Ordering::SeqCst);
    block_only(only(sig));
    let worker = Thread::new(worker_hears, sig);
    until(|| WORKER_READY.load(Ordering::SeqCst) != 0);
    Timer::new([0, 0], [0, 2_000]).set(which);
    worker.join();
    Timer::NONE.set(which);
    let got_tid = GOT_TID.load(Ordering::SeqCst);
    say(b"    sig ", GOT_SIG.load(Ordering::SeqCst).into());
    say(b"    code ", GOT_CODE.load(Ordering::SeqCst).into());
    say(
        b"    tid_is_worker ",
        (got_tid == WORKER_TID.load(Ordering::SeqCst)).into(),
    );
    say(b"    tid_is_main ", (got_tid == main_tid).into());

    // 2. Worker blocks `sig` and spins; main sleeps in `rt_sigsuspend` with `sig` unblocked.
    title(b"  main unblocked in sigsuspend, worker blocked");
    reset_handler_state(which, 1);
    WORKER_TID.store(0, Ordering::SeqCst);
    WORKER_READY.store(0, Ordering::SeqCst);
    WORKER_STOP.store(0, Ordering::SeqCst);
    block_only(only(sig));
    let worker = Thread::new(worker_blocks, sig);
    until(|| WORKER_READY.load(Ordering::SeqCst) != 0);
    Timer::new([0, 0], [0, 2_000]).set(which);
    let none = NONE_AT_ALL;
    let ret = call(RT_SIGSUSPEND, [&raw const none as u64, SET_LEN]);
    WORKER_STOP.store(1, Ordering::SeqCst);
    worker.join();
    Timer::NONE.set(which);
    let got_tid = GOT_TID.load(Ordering::SeqCst);
    say(b"    suspend_ret ", ret);
    say(b"    sig ", GOT_SIG.load(Ordering::SeqCst).into());
    say(b"    code ", GOT_CODE.load(Ordering::SeqCst).into());
    say(b"    tid_is_main ", (got_tid == main_tid).into());
    say(
        b"    tid_is_worker ",
        (got_tid == WORKER_TID.load(Ordering::SeqCst)).into(),
    );
    block_only(NONE_AT_ALL);
}

fn test_periodic_blocked_ignored(name: &[u8], which: u64, sig: u64) {
    title(name);
    install_handler(sig);
    block_only(NONE_AT_ALL);

    // Periodic: 2 ms interval, handler disarms on 3rd fire.
    title(b"  periodic 2ms, disarm on 3rd");
    reset_handler_state(which, 3);
    Timer::new([0, 2_000], [0, 2_000]).set(which);
    while GOT_COUNT.load(Ordering::SeqCst) < 3 {
        burn_step();
    }
    let fires = GOT_COUNT.load(Ordering::SeqCst) - LATE_COUNT.load(Ordering::SeqCst);
    say(b"    fires ", fires.into());
    say(b"    left_zero ", (now(which) == Timer::NONE).into());

    // Blocked: periodic 2 ms timer while signal is blocked; disarm then unblock.
    title(b"  blocked periodic 2ms");
    reset_handler_state(which, 0);
    block_only(only(sig));
    Timer::new([0, 2_000], [0, 2_000]).set(which);
    while waiting() & only(sig) == 0 {
        burn_step();
    }
    for _ in 0..20 {
        burn_step();
    }
    let pend = (waiting() & only(sig)) != 0;
    let t_blocked = now(which);
    Timer::NONE.set(which);
    block_only(NONE_AT_ALL);
    say(b"    pending ", pend.into());
    say(b"    every_us ", t_blocked.every[1]);
    say(
        b"    fires_after_unblock ",
        GOT_COUNT.load(Ordering::SeqCst).into(),
    );

    // Ignored: periodic 2 ms timer while signal is SIG_IGN; burn CPU, check getitimer,
    // then install a handler without re-arming to see whether the timer kept running.
    title(b"  ignored periodic 2ms");
    Action::plain(IGNORE).set(sig);
    Timer::new([0, 2_000], [0, 2_000]).set(which);
    // Use the other timer to measure 30 ms of CPU work.
    let other = if which == PROF { VIRTUAL } else { PROF };
    Timer::new([0, 0], [100, 0]).set(other);
    burn_cpu_us(other, 30_000);
    Timer::NONE.set(other);
    let t_ign = now(which);
    say(b"    every_us ", t_ign.every[1]);
    reset_handler_state(which, 1);
    install_handler(sig);
    // It has ten seconds of work for that, and stops at the first signal. Nearly all of the work is its own and not the kernel's: with a call after
    // each short step, a slow kernel would have taken nearly all the time, and `ITIMER_VIRTUAL` doesn't count that.
    Timer::new([0, 0], [100, 0]).set(other);
    while GOT_COUNT.load(Ordering::SeqCst) == 0 && now(other).left[0] >= 90 {
        (0..1_000).for_each(|_| burn_step());
    }
    Timer::NONE.set(other);
    Timer::NONE.set(which);
    say(
        b"    fires_after_handler ",
        (GOT_COUNT.load(Ordering::SeqCst) != 0).into(),
    );
}

fn test_kernel_vs_user() {
    title(b"kernel vs user time (pipe write/read)");
    block_only(NONE_AT_ALL);
    Timer::new([0, 0], [100, 0]).set(PROF);
    Timer::new([0, 0], [100, 0]).set(VIRTUAL);

    let (reader, writer) = Pipe::ends();
    let mut buf = [0x5au8; PAGE];
    let rfd = reader.descriptor();
    let wfd = writer.descriptor();

    let mut prof_gone: i64;
    let mut virt_gone: i64;
    loop {
        for _ in 0..64 {
            must(call(WRITE, [wfd, buf.as_ptr() as u64, PAGE as u64]));
            must(call(READ, [rfd, buf.as_mut_ptr() as u64, PAGE as u64]));
        }
        // This one first. The time between the two then counts for the other, whoever used it.
        let [vs, vus] = now(VIRTUAL).left;
        let [ps, pus] = now(PROF).left;
        prof_gone = 100_000_000 - (ps * 1_000_000 + pus);
        virt_gone = 100_000_000 - (vs * 1_000_000 + vus);
        if prof_gone >= 50_000 {
            break;
        }
    }
    Timer::NONE.set(PROF);
    Timer::NONE.set(VIRTUAL);
    reader.close();
    writer.close();
    say(b"  prof_reached_50ms ", (prof_gone >= 50_000).into());
    say(b"  prof_gt_virt ", (prof_gone > virt_gone).into());
}

fn main(_: Start) {
    test_which_thread(b"ITIMER_PROF thread delivery", PROF, SIGPROF);
    test_which_thread(b"ITIMER_VIRTUAL thread delivery", VIRTUAL, SIGVTALRM);
    test_periodic_blocked_ignored(b"ITIMER_PROF periodic/blocked/ignored", PROF, SIGPROF);
    test_periodic_blocked_ignored(
        b"ITIMER_VIRTUAL periodic/blocked/ignored",
        VIRTUAL,
        SIGVTALRM,
    );
    test_kernel_vs_user();
}
