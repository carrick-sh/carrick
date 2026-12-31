#![no_std]
#![no_main]

//! futex(2) and signal(7): a parent sleeping in `FUTEX_WAIT` must stay asleep when
//! a child process exits with default `SIGCHLD` (no handler installed), and wake
//! normally when a helper thread calls `FUTEX_WAKE`.

use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::{sleeps_in, state_of};
use shared_signals::*;

const EXIT_THREAD: u64 = number(60, 93);
const FUTEX: u64 = number(202, 98);
const FUTEX_WAIT_PRIVATE: u64 = 128;
const FUTEX_WAKE_PRIVATE: u64 = 129;

struct HelperCtx {
    pid: u64,
    main_tid: u64,
    child: u64,
    w_go: u64,
    futex: AtomicU32,
    main_done: AtomicU32,
    still_sleeping: AtomicI64,
    done: AtomicU32,
}

extern "C" fn helper_main(arg: u64) {
    // SAFETY: stack-pinned HelperCtx outlives the helper thread.
    let ctx = unsafe { &*(arg as *const HelperCtx) };
    until(|| {
        if ctx.main_done.load(Ordering::Acquire) == 1 {
            ctx.done.store(1, Ordering::Release);
            call(EXIT_THREAD, [0]);
            exit(98);
        }
        match sleeps_in(ctx.pid, ctx.main_tid) {
            Ok(Some(n)) if n == FUTEX => true,
            Ok(_) => false,
            Err(e) => stop(b"sleeps_in failed", e),
        }
    });

    // Let child exit and wait until it is a zombie so SIGCHLD has been delivered.
    let one = 1u64;
    must(call(WRITE, [ctx.w_go, &raw const one as u64, 8]));
    until(|| match state_of(ctx.child, ctx.child) {
        Ok(b'Z') => true,
        Ok(_) => false,
        Err(e) => stop(b"state_of failed", e),
    });

    // The child's end may wake the wait for a moment. So either it sleeps again, or it is over.
    until(|| match sleeps_in(ctx.pid, ctx.main_tid) {
        Ok(Some(n)) if n == FUTEX => true,
        Ok(_) => ctx.main_done.load(Ordering::Acquire) == 1,
        Err(e) => stop(b"sleeps_in after child exit failed", e),
    });
    let still = ctx.main_done.load(Ordering::Acquire) == 0;
    ctx.still_sleeping.store(still.into(), Ordering::Release);

    ctx.futex.store(1, Ordering::Release);
    let _ = call(
        FUTEX,
        [&raw const ctx.futex as u64, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0],
    );
    ctx.done.store(1, Ordering::Release);
    call(EXIT_THREAD, [0]);
    exit(98);
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    let pid = must(call(GETPID, []));
    let main_tid = must(call(GETTID, []));

    let (r_go, w_go) = Pipe::ends();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [w_go.0]));
        let _ = r_go.take();
        must(call(CLOSE, [r_go.0]));
        exit(0);
    }
    must(call(CLOSE, [r_go.0]));

    let ctx = HelperCtx {
        pid,
        main_tid,
        child,
        w_go: w_go.0,
        futex: AtomicU32::new(0),
        main_done: AtomicU32::new(0),
        still_sleeping: AtomicI64::new(-1),
        done: AtomicU32::new(0),
    };
    let _ = must(clone_does(
        A_THREAD,
        [0, 0, 0],
        helper_main,
        &raw const ctx as u64,
    ));

    let rc = call(
        FUTEX,
        [&raw const ctx.futex as u64, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0],
    );
    ctx.main_done.store(1, Ordering::Release);
    until(|| ctx.done.load(Ordering::Acquire) == 1);
    must(call(CLOSE, [w_go.0]));
    ended(child, 0);

    title(b"child exit during FUTEX_WAIT");
    say(b"  futex ret ", rc);
    say(
        b"  still_sleeping ",
        ctx.still_sleeping.load(Ordering::Acquire),
    );
    exit(0);
}
