//! Threads that make small calls as fast as they can, while signals keep coming in: SIGURG from another thread with
//! `tgkill`, as Go does to interrupt its threads, and SIGALRM from a timer every millisecond. No call gives a wrong
//! answer, and no thread is lost.
//!
//! In the old carrick, a signal could come while a thread was in the code that makes the call for it. Then the thread went
//! on at the wrong place, and died of SIGSEGV.
//!
//! It goes on until each thread has made 1000 rounds and there were enough signals of each kind.

use slice5::{first, install_handler};
use std::{
    sync::{
        Barrier,
        atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering::SeqCst},
    },
    thread,
    time::Duration,
};

#[path = "../slice5/mod.rs"]
mod slice5;

const WORKERS: usize = 4;
const ROUNDS: u64 = 1000;
const SIGNALS: u64 = 200;
static STOP: AtomicBool = AtomicBool::new(false);
static CAPPED: AtomicBool = AtomicBool::new(false);
static URGENT: AtomicU64 = AtomicU64::new(0);
static ALARMS: AtomicU64 = AtomicU64::new(0);
static CAP: AtomicU64 = AtomicU64::new(0);
static BEGAN: AtomicU64 = AtomicU64::new(0);
static MOST: AtomicU64 = AtomicU64::new(0);
static LOOPS: AtomicU64 = AtomicU64::new(0);
static MAINS: AtomicU64 = AtomicU64::new(0);
static T: [AtomicI32; WORKERS] = [const { AtomicI32::new(0) }; WORKERS];
static R: [AtomicU64; WORKERS] = [const { AtomicU64::new(0) }; WORKERS];
static BY: [AtomicU64; WORKERS] = [const { AtomicU64::new(0) }; WORKERS];

extern "C" fn count(signal: i32) {
    let counter = if signal == libc::SIGURG { &URGENT } else { &ALARMS };
    let now = counter.fetch_add(1, SeqCst) + 1;
    let me = unsafe { libc::gettid() };
    match T.iter().position(|tid| tid.load(SeqCst) == me) {
        Some(n) => BY[n].fetch_add(1, SeqCst),
        None => MAINS.fetch_add(1, SeqCst),
    };
    let late = now % 16 == 0 && ms() - BEGAN.load(SeqCst) > MOST.load(SeqCst);
    if signal == libc::SIGALRM && (late || now >= CAP.load(SeqCst)) && !STOP.swap(true, SeqCst) {
        CAPPED.store(true, SeqCst);
        every(0)
    }
}
fn ms() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * 1_000 + now.tv_nsec as u64 / 1_000_000
}
fn every(us: i64) {
    let every = libc::timeval { tv_sec: us / 1_000_000, tv_usec: us % 1_000_000 };
    let timer = libc::itimerval { it_interval: every, it_value: every };
    unsafe { libc::setitimer(libc::ITIMER_REAL, &timer, core::ptr::null_mut()) };
}
fn main() {
    first::tgkill();
    let process = unsafe { libc::getpid() };
    for signal in [libc::SIGURG, libc::SIGALRM] {
        assert!(unsafe { install_handler(signal, count, libc::SA_RESTART) });
    }
    for (us, most) in [(1000i64, 40_000), (4000, 5_000), (2000, 5_000), (1400, 5_000), (1000, 15_000), (700, 5_000)] {
        for n in [&URGENT, &ALARMS, &LOOPS, &MAINS].into_iter().chain(&R).chain(&BY) {
            n.store(0, SeqCst)
        }
        STOP.store(false, SeqCst);
        CAPPED.store(false, SeqCst);
        CAP.store(u64::MAX, SeqCst);
        MOST.store(most, SeqCst);
        BEGAN.store(ms(), SeqCst);
        let ready = Barrier::new(WORKERS + 1);
        let begin = std::time::Instant::now();
        thread::scope(|scope| {
            for (tid, rounds) in T.iter().zip(&R) {
                let ready = &ready;
                scope.spawn(move || unsafe {
                    tid.store(libc::gettid(), SeqCst);
                    ready.wait();
                    while !STOP.load(SeqCst) {
                        libc::getpid();
                        libc::sched_yield();
                        let file = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                        libc::close(file);
                        rounds.fetch_add(1, SeqCst);
                    }
                });
            }
            ready.wait();
            every(us);
            while !STOP.load(SeqCst)
                && (R.iter().any(|rounds| rounds.load(SeqCst) < ROUNDS)
                    || [&URGENT, &ALARMS].iter().any(|counter| counter.load(SeqCst) < SIGNALS))
            {
                LOOPS.fetch_add(1, SeqCst);
                for tid in &T {
                    let tid = tid.load(SeqCst);
                    unsafe { libc::syscall(libc::SYS_tgkill, process, tid, libc::SIGURG) };
                    if !STOP.load(SeqCst) {
                        thread::sleep(Duration::from_nanos(us as u64 * 200));
                    }
                }
            }
            STOP.store(true, SeqCst);
            every(0);
        });
        eprintln!(
            "SWEEP {us} us{}: {:?} loops {LOOPS:?} rounds {R:?} urgent {URGENT:?} alarms {ALARMS:?} by {BY:?} main {MAINS:?}",
            if CAPPED.load(SeqCst) { " CAPPED" } else { "" },
            begin.elapsed()
        );
    }
}
