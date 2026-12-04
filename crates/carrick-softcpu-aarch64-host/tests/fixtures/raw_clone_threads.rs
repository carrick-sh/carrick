//! #3352 raw two-thread fixture. The root makes two raw thread `clone`s
//! (no libc thread runtime), so the soft carrier's lifecycle is driven by the
//! guest's own words:
//!
//! 1. The first thread stores `0x5a` and leaves with a raw `exit` (93) while
//!    the root is still live: a non-last thread's exit. Its
//!    `CLONE_CHILD_CLEARTID` word is cleared, and the root joins on that
//!    state, using a bounded `futex` wait (98) if it observes the live tid.
//! 2. The second thread spins forever, counting. The root waits (a timed
//!    `futex` wait on a word nobody wakes) until the count moves: two live
//!    threads.
//! 3. The root prints its line and calls `exit_group` with the worker still
//!    runnable.
//!
//! On Linux it prints `first=0x5a joined=1 worker_ran=1` and exits 0.
use std::arch::asm;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SYSVSEM: u64 = 0x4_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID;

const NR_FUTEX: u64 = 98;
const NR_CLONE: u64 = 220;
const FUTEX_WAIT: u64 = 0;
const FUTEX_WAIT_PRIVATE: u64 = 128;

static FIRST: AtomicU32 = AtomicU32::new(0);
static FIRST_TID: AtomicU32 = AtomicU32::new(0);
static WORKER_TID: AtomicU32 = AtomicU32::new(0);
static SPINS: AtomicU64 = AtomicU64::new(0);
static NOBODY: AtomicU32 = AtomicU32::new(0);

const STACK_BYTES: usize = 64 * 1024;
#[repr(C, align(16))]
struct Stack([u8; STACK_BYTES]);
static mut FIRST_STACK: Stack = Stack([0; STACK_BYTES]);
static mut WORKER_STACK: Stack = Stack([0; STACK_BYTES]);

fn stack_top(stack: *mut Stack) -> u64 {
    stack as u64 + STACK_BYTES as u64
}

/// `futex(word, op, value, timeout)`, the raw result.
fn futex(word: &AtomicU32, op: u64, value: u32, timeout: *const [i64; 2]) -> i64 {
    let mut ret = word.as_ptr() as i64;
    // SAFETY: a futex call on a live word; the kernel reads only `timeout`.
    unsafe {
        asm!(
            "svc #0",
            inlateout("x0") ret,
            in("x1") op,
            in("x2") u64::from(value),
            in("x3") timeout,
            in("x8") NR_FUTEX,
            options(nostack),
        );
    }
    ret
}

/// Clone the first thread: it stores `0x5a` in `FIRST` and raw-`exit`s.
fn clone_first() -> i64 {
    let mut ret = FLAGS as i64;
    // SAFETY: the child runs only the words below, on its own stack, and
    // touches only `FIRST`; it never returns into Rust code.
    unsafe {
        asm!(
            "svc #0",
            "cbnz x0, 2f",
            "mov w10, #0x5a",
            "stlr w10, [x9]",
            "mov x0, #0",
            "mov x8, #93",
            "svc #0",
            "brk #0",
            "2:",
            inlateout("x0") ret,
            in("x1") stack_top(&raw mut FIRST_STACK),
            in("x2") FIRST_TID.as_ptr(),
            in("x3") 0u64,
            in("x4") FIRST_TID.as_ptr(),
            in("x8") NR_CLONE,
            in("x9") FIRST.as_ptr(),
            out("x10") _,
            options(nostack),
        );
    }
    ret
}

/// Clone the worker: it counts in `SPINS` forever.
fn clone_worker() -> i64 {
    let mut ret = FLAGS as i64;
    // SAFETY: the child runs only the loop below, on its own stack, and
    // touches only `SPINS`; it never returns into Rust code.
    unsafe {
        asm!(
            "svc #0",
            "cbnz x0, 2f",
            "3:",
            "ldr x10, [x9]",
            "add x10, x10, #1",
            "str x10, [x9]",
            "b 3b",
            "2:",
            inlateout("x0") ret,
            in("x1") stack_top(&raw mut WORKER_STACK),
            in("x2") WORKER_TID.as_ptr(),
            in("x3") 0u64,
            in("x4") WORKER_TID.as_ptr(),
            in("x8") NR_CLONE,
            in("x9") SPINS.as_ptr(),
            out("x10") _,
            options(nostack),
        );
    }
    ret
}

fn main() {
    let first = clone_first();
    if first <= 0 {
        println!("first clone={first}");
        std::process::exit(11);
    }
    // Join: the exit clears FIRST_TID. If the root sees the live tid, it
    // waits for a shared futex wake; the cleared word is the assertion.
    let join_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let tid = FIRST_TID.load(Ordering::Acquire);
        if tid == 0 {
            break;
        }
        let remaining = join_deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            println!("first join timed out");
            std::process::exit(13);
        }
        let bound = [remaining.as_secs() as i64, i64::from(remaining.subsec_nanos())];
        futex(&FIRST_TID, FUTEX_WAIT, tid, &bound);
    }
    let value = FIRST.load(Ordering::Acquire);

    let worker = clone_worker();
    if worker <= 0 {
        println!("worker clone={worker}");
        std::process::exit(12);
    }
    // Wait, never spin, for the worker's count to move: 1 ms timed waits on
    // a word nobody wakes, at most 10 s in all.
    let tick = [0i64, 1_000_000];
    let mut ran = false;
    for _ in 0..10_000 {
        if SPINS.load(Ordering::Relaxed) != 0 {
            ran = true;
            break;
        }
        futex(&NOBODY, FUTEX_WAIT_PRIVATE, 0, &tick);
    }
    println!("first={value:#x} joined=1 worker_ran={}", u8::from(ran));
    // exit_group with the worker still runnable.
    std::process::exit(0);
}
