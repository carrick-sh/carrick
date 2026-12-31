#![no_std]
#![no_main]

//! getrlimit(2) `RLIMIT_CPU` signal delivery details not covered by `cpu_limit`:
//! - which thread receives `SIGXCPU` when a spinning worker blocks it and the main thread
//!   waits in `rt_sigsuspend` with it unblocked;
//! - `SIGXCPU` blocked with soft=1, hard=2: hard limit still kills with `SIGKILL` (9) at 2 s;
//! - `SIGXCPU` blocked with soft=1, hard=3, then unblocked after 1.3 s: pending `SIGXCPU` (24)
//!   is delivered immediately on unblock and the soft limit is bumped to 2.
//!
//! All three scenarios run in parallel forked children (~2 s wall time total).

use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGXCPU: u64 = 24;
const RLIMIT_CPU: u64 = 0;
const GETITIMER: u64 = number(36, 102);
const SETITIMER: u64 = number(38, 103);
const ITIMER_PROF: u64 = 2;
const DUP3: u64 = number(292, 24);
const STDOUT: u64 = 1;
const MILLISECONDS: i64 = 1_000;
const LONG: i64 = 1_000;

type Timer = [[i64; 2]; 2];

static LAST_SEEN: AtomicUsize = AtomicUsize::new(0);

fn start_prof_clock() {
    let timer: Timer = [[0; 2], [LONG, 0]];
    must(call(SETITIMER, [ITIMER_PROF, timer.as_ptr() as u64, 0]));
}

fn used_ms() -> i64 {
    let mut timer: Timer = [[0; 2]; 2];
    must(call(GETITIMER, [ITIMER_PROF, timer.as_mut_ptr() as u64]));
    let [_, [seconds, micros]] = timer;
    let time = (LONG - seconds) * MILLISECONDS - micros / 1_000;
    let place = LAST_SEEN.load(Ordering::SeqCst) as *const AtomicUsize;
    // SAFETY: `Child::new` mapped a shared page and stored its address in `LAST_SEEN`.
    if let Some(place) = unsafe { place.as_ref() } {
        place.store(time as usize, Ordering::SeqCst);
    }
    time
}

fn whole_seconds(time: i64) -> i64 {
    (time + MILLISECONDS / 2) / MILLISECONDS
}

fn limits() -> [u64; 2] {
    let mut both = [0u64; 2];
    must(call(
        PRLIMIT64,
        [0, RLIMIT_CPU, 0, both.as_mut_ptr() as u64],
    ));
    both
}

fn set_cpu_limit(soft: u64, hard: u64) {
    let both = [soft, hard];
    must(call(PRLIMIT64, [0, RLIMIT_CPU, both.as_ptr() as u64]));
}

fn burn_step() {
    for n in 0..10_000u32 {
        core::hint::black_box(n);
    }
}

fn burn_until(ms: i64) {
    while used_ms() < ms {
        burn_step();
    }
}

fn tid() -> u64 {
    must(call(GETTID, []))
}

static GOT_COUNT: AtomicU32 = AtomicU32::new(0);
static GOT_SIG: AtomicI32 = AtomicI32::new(0);
static GOT_CODE: AtomicI32 = AtomicI32::new(0);
static GOT_TID: AtomicU64 = AtomicU64::new(0);
static GOT_SOFT: AtomicU64 = AtomicU64::new(0);
static GOT_HARD: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_xcpu(_: i32, info: &Info, _: u64) {
    let [soft, hard] = limits();
    GOT_SIG.store(info.signal, Ordering::SeqCst);
    GOT_CODE.store(info.code, Ordering::SeqCst);
    GOT_TID.store(tid(), Ordering::SeqCst);
    GOT_SOFT.store(soft, Ordering::SeqCst);
    GOT_HARD.store(hard, Ordering::SeqCst);
    GOT_COUNT.fetch_add(1, Ordering::SeqCst);
}

fn install_xcpu_handler() {
    Action {
        handler: on_xcpu as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGXCPU);
}

struct Child(u64, &'static AtomicUsize);

impl Child {
    fn new(does: impl FnOnce()) -> Child {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        let args = [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        let at = must(call(MMAP, args));
        // SAFETY: anonymous shared page zero-initialized, lives until process exit.
        let seen = unsafe { &*(at as *const AtomicUsize) };
        let child = fork();
        if child == 0 {
            LAST_SEEN.store(at as usize, Ordering::SeqCst);
            start_prof_clock();
            does();
            exit(0)
        }
        Child(child, seen)
    }
    fn say_end(self) {
        let Child(pid, seen) = self;
        say(b"  end ", end_of(pid).into());
        let time = seen.load(Ordering::SeqCst) as i64;
        say(b"  seconds ", whole_seconds(time));
    }
}

static WORKER_READY: AtomicU32 = AtomicU32::new(0);
static WORKER_STOP: AtomicU32 = AtomicU32::new(0);

extern "C" fn spinning_worker(_: u64) {
    block_only(only(SIGXCPU));
    WORKER_READY.store(1, Ordering::SeqCst);
    while WORKER_STOP.load(Ordering::SeqCst) == 0 {
        burn_step();
    }
}

fn thread_delivery() {
    let child = Child::new(|| {
        let main_tid = tid();
        install_xcpu_handler();
        block_only(only(SIGXCPU));
        set_cpu_limit(1, 3);
        let worker = Thread::new(spinning_worker, 0);
        until(|| WORKER_READY.load(Ordering::SeqCst) != 0);
        let none = NONE_AT_ALL;
        let ret = call(RT_SIGSUSPEND, [&raw const none as u64, SET_LEN]);
        WORKER_STOP.store(1, Ordering::SeqCst);
        worker.join();
        say(b"  suspend_ret ", ret);
        say(b"  sig ", GOT_SIG.load(Ordering::SeqCst).into());
        say(b"  code ", GOT_CODE.load(Ordering::SeqCst).into());
        say(
            b"  tid_is_main ",
            (GOT_TID.load(Ordering::SeqCst) == main_tid).into(),
        );
        say(b"  soft ", GOT_SOFT.load(Ordering::SeqCst) as i64);
        say(b"  hard ", GOT_HARD.load(Ordering::SeqCst) as i64);
    });
    ended(child.0, 0);
}

fn blocked_hits_hard() {
    let child = Child::new(|| {
        install_xcpu_handler();
        block_only(only(SIGXCPU));
        set_cpu_limit(1, 2);
        burn_until(5 * MILLISECONDS);
        exit(1)
    });
    child.say_end();
}

fn blocked_then_unblocked() {
    let child = Child::new(|| {
        install_xcpu_handler();
        block_only(only(SIGXCPU));
        set_cpu_limit(1, 3);
        burn_until(1_300);
        let pend = (waiting() & only(SIGXCPU)) != 0;
        let before = GOT_COUNT.load(Ordering::SeqCst);
        block_only(NONE_AT_ALL);
        let after = GOT_COUNT.load(Ordering::SeqCst);
        say(b"  pending ", pend.into());
        say(b"  before ", before.into());
        say(b"  after ", after.into());
        say(b"  sig ", GOT_SIG.load(Ordering::SeqCst).into());
        say(b"  code ", GOT_CODE.load(Ordering::SeqCst).into());
        say(b"  soft ", GOT_SOFT.load(Ordering::SeqCst) as i64);
        say(b"  hard ", GOT_HARD.load(Ordering::SeqCst) as i64);
    });
    ended(child.0, 0);
}

fn side_by_side<const N: usize>(questions: [(&[u8], fn()); N]) {
    no_core_dumps();
    let all = questions.map(|(words, question)| {
        let (reader, writer) = Pipe::ends();
        let child = fork();
        if child == 0 {
            must(call(DUP3, [writer.descriptor(), STDOUT]));
            writer.close();
            question();
            exit(0)
        }
        writer.close();
        (words, reader, child)
    });
    for (words, reader, child) in all {
        title(words);
        let mut text = [0u8; 256];
        loop {
            let len = must(call(
                READ,
                [reader.descriptor(), text.as_mut_ptr() as u64, 256],
            ));
            if len == 0 {
                break;
            }
            must(call(WRITE, [STDOUT, text.as_ptr() as u64, len]));
        }
        ended(child, 0);
        reader.close();
    }
}

fn main(_: Start) {
    side_by_side([
        (
            b"SIGXCPU delivered to unblocked main while worker blocks",
            thread_delivery,
        ),
        (b"SIGXCPU blocked, soft=1 hard=2", blocked_hits_hard),
        (
            b"SIGXCPU blocked, soft=1 hard=3, unblocked at 1.3s",
            blocked_then_unblocked,
        ),
    ]);
}
