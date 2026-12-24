//! `FUTEX_CMP_REQUEUE` / `FUTEX_REQUEUE` — the primitive Darwin's `__ulock`
//! lacks, implemented over `parking_lot_core::unpark_requeue` for private
//! (parking-lot) futexes. This is the operation glibc/musl `pthread_cond`
//! broadcast/signal use to avoid the thundering herd: wake one waiter on the
//! condvar word, requeue the rest onto the mutex word. Stands in for LTP
//! `futex_cmp_requeue01`.
//!
//! The invariants are the syscall RETURN VALUES, which are computed atomically
//! under the futex bucket lock and are therefore deterministic regardless of
//! scheduling (the same values LTP futex_cmp_requeue01 asserts):
//!
//!   1. **CMP_REQUEUE value mismatch → -1/EAGAIN** (the race-free condvar
//!      guard; if `*uaddr1 != val3` nothing moves).
//!   2. **CMP_REQUEUE(nr_wake=1, nr_requeue=INT_MAX) on N parked waiters
//!      returns N** (1 woken + N-1 requeued — Linux returns the sum).
//!   3. **A FUTEX_WAKE(uaddr1) immediately after returns 0** — proof the N-1
//!      really LEFT uaddr1's queue (they were requeued, not just left behind).
//!   4. **FUTEX_WAKE(uaddr2, INT_MAX) returns N-1** — proof they ARE on
//!      uaddr2's queue and a wake there reaches them.
//!   5. **all N threads then run to completion** (no waiter is stranded).
//!
//! Each thread makes one single `FUTEX_WAIT`, on a third word, the lobby. The main thread moves whoever is there to
//! uaddr1 with `FUTEX_CMP_REQUEUE(nr_wake=0)`, until all N have come. So they are known to wait, however slow the
//! machine is. A requeued thread stays blocked in that one syscall and returns when it is woken where it is.

use std::sync::atomic::{AtomicU32, Ordering};

// Per-target: libc resolves to 98 on aarch64-linux, 202 on x86_64-linux. A raw
// `98` ran getrusage on the x86_64 lanes and false-MATCHed.
const SYS_FUTEX: libc::c_long = libc::SYS_futex;
const FUTEX_WAIT: libc::c_int = 0;
const FUTEX_WAKE: libc::c_int = 1;
const FUTEX_REQUEUE: libc::c_int = 3;
const FUTEX_CMP_REQUEUE: libc::c_int = 4;
const FUTEX_PRIVATE: libc::c_int = 128;
const N: u32 = 4;

static WORD1: AtomicU32 = AtomicU32::new(0);
static WORD2: AtomicU32 = AtomicU32::new(0);
static LOBBY: AtomicU32 = AtomicU32::new(0);
/// How many waits returned 0.
static RETURNED: AtomicU32 = AtomicU32::new(0);

unsafe fn futex_op(addr: *const AtomicU32, op: libc::c_int, val: u32) -> libc::c_long {
    libc::syscall(
        SYS_FUTEX,
        addr,
        op | FUTEX_PRIVATE,
        val,
        std::ptr::null::<libc::timespec>(),
    )
}

/// FUTEX_(CMP_)REQUEUE: arg3=nr_requeue, arg4=uaddr2, arg5=val3 (CMP only).
unsafe fn requeue(
    op: libc::c_int,
    uaddr1: *const AtomicU32,
    nr_wake: u32,
    nr_requeue: u32,
    uaddr2: *const AtomicU32,
    val3: u32,
) -> libc::c_long {
    libc::syscall(
        SYS_FUTEX,
        uaddr1,
        op | FUTEX_PRIVATE,
        nr_wake,
        nr_requeue as u64,
        uaddr2,
        val3 as u64,
    )
}

/// Everybody waits on `WORD1`. Returns what the requeue said, then the wakes on `WORD1` and `WORD2`, and joins all.
unsafe fn run_round() -> (libc::c_long, libc::c_long, libc::c_long) {
    let all = i32::MAX as u32;
    let threads = [(); N as usize].map(|()| {
        std::thread::spawn(|| {
            if futex_op(&LOBBY, FUTEX_WAIT, 0) == 0 {
                RETURNED.fetch_add(1, Ordering::SeqCst);
            }
        })
    });
    let mut came = 0;
    while came < N as libc::c_long {
        let moved = requeue(FUTEX_CMP_REQUEUE, &LOBBY, 0, all, &WORD1, 0);
        assert!(moved >= 0, "requeue from the lobby");
        came += moved;
        std::thread::yield_now();
    }

    let moved = requeue(FUTEX_CMP_REQUEUE, &WORD1, 1, all, &WORD2, 0);
    // The other N-1 have left WORD1, so nobody is there.
    let wake1 = futex_op(&WORD1, FUTEX_WAKE, all);
    // They are here.
    let wake2 = futex_op(&WORD2, FUTEX_WAKE, all);
    for thread in threads {
        thread.join().unwrap();
    }
    (moved, wake1, wake2)
}

fn main() {
    unsafe {
        // (1) CMP_REQUEUE mismatch → -1/EAGAIN, no side effects.
        WORD1.store(5, Ordering::SeqCst);
        let rc = requeue(
            FUTEX_CMP_REQUEUE,
            &WORD1 as *const AtomicU32,
            1,
            i32::MAX as u32,
            &WORD2 as *const AtomicU32,
            999,
        );
        let er = *libc::__errno_location();
        println!("cmp_requeue_mismatch_rc_neg_one={}", rc == -1);
        println!("cmp_requeue_mismatch_errno_eagain={}", er == libc::EAGAIN);

        // (2) Negative nr_requeue → -1/EINVAL (the kernel reads it as a signed
        // int — which is exactly why "requeue all" must be INT_MAX, not ~0u32).
        // No threads needed.
        WORD1.store(0, Ordering::SeqCst);
        let rc = requeue(
            FUTEX_CMP_REQUEUE,
            &WORD1 as *const AtomicU32,
            1,
            0xFFFF_FFFF, /* -1 as int */
            &WORD2 as *const AtomicU32,
            0,
        );
        let er = *libc::__errno_location();
        println!("cmp_requeue_neg_count_rc_neg_one={}", rc == -1);
        println!("cmp_requeue_neg_count_errno_einval={}", er == libc::EINVAL);

        // (3) Plain FUTEX_REQUEUE on an empty queue → 0 (no waiters, no compare).
        WORD1.store(0, Ordering::SeqCst);
        let rc = requeue(
            FUTEX_REQUEUE,
            &WORD1 as *const AtomicU32,
            0,
            i32::MAX as u32,
            &WORD2 as *const AtomicU32,
            0,
        );
        println!("requeue_empty_returns_zero={}", rc == 0);

        // (4) The canonical CMP_REQUEUE(nr_wake=1, INT_MAX) over N parked
        // waiters — the pthread_cond_broadcast shape (LTP futex_cmp_requeue01).
        let (moved, wake1, wake2) = run_round();
        println!("cmp_requeue_returned_n={}", moved == N as libc::c_long);
        println!("cmp_requeue_word1_drained={}", wake1 == 0);
        println!(
            "cmp_requeue_word2_has_rest={}",
            wake2 == (N - 1) as libc::c_long
        );
        println!(
            "cmp_requeue_all_completed={}",
            RETURNED.load(Ordering::SeqCst) == N
        );
    }
}
