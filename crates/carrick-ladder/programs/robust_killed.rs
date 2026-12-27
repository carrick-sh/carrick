#![no_std]
#![no_main]

//! 1,000 threads are killed with `SIGKILL` while each holds a robust mutex (`set_robust_list(2)`)
//! in memory shared with another process (the survivor). Each wave forks a child process that
//! starts 10 threads (itself plus 9 siblings); every thread locks its own mutex, registers its
//! robust list, increments a shared counter (waking the survivor when all 10 are ready), and enters
//! a `futex(WAIT)` loop. Once all 10 hold their mutexes and have registered their lists (the last
//! ones may still be on their way to `futex(WAIT)`), the survivor sends `SIGKILL` to the child,
//! reaps it, verifies every mutex word is marked `FUTEX_OWNER_DIED` with no owning TID, takes
//! ownership (recovering as `EOWNERDEAD`), and unlocks it. Nobody waits for any of these mutexes,
//! so this program checks the mark and not the wake (`robust_ends` checks the wake).

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const WAVES: usize = 100;
const PER_WAVE: usize = 10;
const TOTAL: usize = WAVES * PER_WAVE;
const STACK_LEN: usize = 4 * PAGE;

const FUTEX_OWNER_DIED: u32 = 1 << 30;
const TID: u32 = (1 << 30) - 1;
const FAILED: u32 = 1 << 31;
const WAIT: u64 = 0;
const WAKE: u64 = 1;
const EINTR: i64 = -4;
const EAGAIN: i64 = -11;
const PRIVATE_ANONYMOUS: u64 = 0x22;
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

fn fail_wave(b: &Both, err: i64) -> ! {
    b.failed.store(err, SeqCst);
    b.ready.fetch_or(FAILED, SeqCst);
    let _ = call(FUTEX, [b.ready.as_ptr() as u64, WAKE, 1]);
    exit(1)
}

extern "C" fn thread_entry(what: *const [u64; 2]) {
    // SAFETY: `spawn_thread` writes `[hold_mutex as u64, idx]` at `what` before cloning.
    let (func, arg) = unsafe {
        let [func, arg] = *what;
        (core::mem::transmute::<u64, extern "C" fn(u64)>(func), arg)
    };
    func(arg);
    call(EXIT, []);
}

fn spawn_thread(b: &Both, stacks: u64, slot: usize, idx: u64) {
    let top = stacks + ((slot + 1) * STACK_LEN) as u64 - 32;
    let frame = [
        thread_entry as *const () as u64,
        top + 16,
        hold_mutex as *const () as u64,
        idx,
    ];
    // SAFETY: this wave's child has exclusive use of its stack slot before `new_thread`.
    unsafe { (top as *mut [u64; 4]).write(frame) };
    // SAFETY: `top` points to a 16-byte-aligned stack frame matching `new_thread`.
    let r = unsafe { new_thread(A_THREAD, top, 0, 0, 0) };
    if r < 0 {
        fail_wave(b, r);
    }
}

extern "C" fn hold_mutex(idx: u64) {
    let b = both();
    let slot = &b.held[idx as usize];
    let head = &raw const slot.first as u64;
    let tid = call(GETTID, []);
    if tid < 0 {
        fail_wave(b, tid);
    }
    slot.offset.store(size_of::<u64>() as i64, SeqCst);
    slot.next.store(head, SeqCst);
    slot.first.store(&raw const slot.next as u64, SeqCst);
    slot.word.store(tid as u32, SeqCst);
    let r = call(SET_ROBUST_LIST, [head, 3 * size_of::<u64>() as u64]);
    if r < 0 {
        fail_wave(b, r);
    }
    if b.ready.fetch_add(1, SeqCst) + 1 == PER_WAVE as u32 {
        let r = call(FUTEX, [b.ready.as_ptr() as u64, WAKE, 1]);
        if r < 0 {
            fail_wave(b, r);
        }
    }
    loop {
        let r = call(FUTEX, [b.go.as_ptr() as u64, WAIT, 0]);
        if r != 0 && r != EAGAIN && r != EINTR {
            fail_wave(b, r);
        }
    }
}

fn main(_: Start) {
    let len = (size_of::<Both>() as u64).next_multiple_of(PAGE as u64);
    let at = must(call(
        MMAP,
        [0, len, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0],
    ));
    let stacks_len = ((PER_WAVE - 1) * STACK_LEN) as u64;
    let stacks = must(call(
        MMAP,
        [0, stacks_len, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0],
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
                spawn_thread(b, stacks, t - 1, (base + t) as u64);
            }
            hold_mutex(base as u64);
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
