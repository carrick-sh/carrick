#![no_std]
#![no_main]

//! 1,000 threads are killed with `SIGKILL` while each holds a robust mutex (`set_robust_list(2)`)
//! in memory shared with another process (the survivor). Each wave forks a child process that
//! starts 10 threads (itself plus 9 siblings); every thread locks its own mutex, registers its
//! robust list, increments a shared counter (waking the survivor when all 10 are ready), and blocks
//! in `futex(WAIT)`. Only once all 10 hold their mutexes does the survivor send `SIGKILL` to the
//! child, reap it, verify every mutex word is marked `FUTEX_OWNER_DIED` with no owning TID, take
//! ownership (recovering as `EOWNERDEAD`), and unlock it.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const WAVES: usize = 100;
const PER_WAVE: usize = 10;
const TOTAL: usize = WAVES * PER_WAVE;

const FUTEX_OWNER_DIED: u32 = 1 << 30;
const TID: u32 = (1 << 30) - 1;
const FAILED: u32 = 1 << 31;
const WAIT: u64 = 0;
const WAKE: u64 = 1;
const EINTR: i64 = -4;
const EAGAIN: i64 = -11;
const SHARED_ANONYMOUS: u64 = 0x21;
const READ_WRITE: u64 = 3;
const SIGKILL: u64 = 9;

/// One thread's robust list head and single held lock entry.
#[repr(C)]
struct Held {
    first: AtomicU64,
    offset: AtomicI64,
    pending: AtomicU64,
    next: AtomicU64,
    word: AtomicU32,
}

#[repr(C)]
struct Both {
    ready: AtomicU32,
    go: AtomicU32,
    failed: AtomicI64,
    held: [Held; TOTAL],
}

static BOTH: AtomicU64 = AtomicU64::new(0);

fn both() -> &'static Both {
    // SAFETY: `main` maps `Both` once before forking and keeps it mapped for the whole run.
    unsafe { &*(BOTH.load(SeqCst) as *const Both) }
}

extern "C" fn hold_mutex(idx: u64) {
    let b = both();
    let slot = &b.held[idx as usize];
    let head = &raw const slot.first as u64;
    let me = must(call(GETTID, [])) as u32;
    slot.offset.store(size_of::<u64>() as i64, SeqCst);
    slot.next.store(head, SeqCst);
    slot.first.store(&raw const slot.next as u64, SeqCst);
    slot.word.store(me, SeqCst);
    let r = call(SET_ROBUST_LIST, [head, 3 * size_of::<u64>() as u64]);
    if r < 0 {
        b.failed.store(r, SeqCst);
        b.ready.fetch_or(FAILED, SeqCst);
        let _ = call(FUTEX, [b.ready.as_ptr() as u64, WAKE, 1]);
        exit(2)
    }
    if b.ready.fetch_add(1, SeqCst) + 1 == PER_WAVE as u32 {
        must(call(FUTEX, [b.ready.as_ptr() as u64, WAKE, 1]));
    }
    loop {
        let r = call(FUTEX, [b.go.as_ptr() as u64, WAIT, 0]);
        if r != 0 && r != EAGAIN && r != EINTR {
            b.failed.store(r, SeqCst);
            b.ready.fetch_or(FAILED, SeqCst);
            let _ = call(FUTEX, [b.ready.as_ptr() as u64, WAKE, 1]);
            exit(2)
        }
    }
}

fn main(_: Start) {
    let len = (size_of::<Both>() as u64).next_multiple_of(PAGE as u64);
    let at = must(call(
        MMAP,
        [0, len, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0],
    ));
    BOTH.store(at, SeqCst);
    let b = both();
    let survivor = must(call(GETTID, [])) as u32;

    let mut marked = 0i64;
    let mut taken = 0i64;
    let mut still_locked = 0i64;

    for wave in 0..WAVES {
        let base = wave * PER_WAVE;
        b.ready.store(0, SeqCst);
        let child = fork();
        if child == 0 {
            for t in 1..PER_WAVE {
                Thread::new(hold_mutex, (base + t) as u64);
            }
            hold_mutex(base as u64);
            exit(99)
        }
        loop {
            let cur = b.ready.load(SeqCst);
            if cur & FAILED != 0 {
                stop(b"  child thread failed: ", b.failed.load(SeqCst));
            }
            if cur == PER_WAVE as u32 {
                break;
            }
            let r = call(FUTEX, [b.ready.as_ptr() as u64, WAIT, u64::from(cur)]);
            if r != 0 && r != EAGAIN && r != EINTR {
                stop(b"  it can't wait for its threads: ", r);
            }
        }
        must(call(KILL, [child, SIGKILL]));
        let status = end_of(child);
        if status != SIGKILL as u32 {
            stop(b"  child ended with unexpected status ", status.into());
        }
        for t in 0..PER_WAVE {
            let word = &b.held[base + t].word;
            let w = word.load(SeqCst);
            if w & FUTEX_OWNER_DIED != 0 && w & TID == 0 {
                marked += 1;
                if word.compare_exchange(w, survivor, SeqCst, SeqCst).is_ok() {
                    taken += 1;
                    word.store(0, SeqCst);
                } else {
                    still_locked += 1;
                }
            } else {
                still_locked += 1;
            }
        }
    }

    say(b"threads killed ", TOTAL as i64);
    say(b"mutexes marked ", marked);
    say(b"mutexes taken ", taken);
    say(b"mutexes still locked ", still_locked);
    if marked != TOTAL as i64 || taken != TOTAL as i64 || still_locked != 0 {
        exit(1)
    }
}
