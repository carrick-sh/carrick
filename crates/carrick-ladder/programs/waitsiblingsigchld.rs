#![no_std]
#![no_main]

//! wait4(2) and signal(7): a parent waiting for child A by PID with default `SIGCHLD`
//! (no handler) must stay blocked when sibling child B exits, and then reap child A
//! once A exits, followed by child B.

use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::{sleeps_in, state_of};
use shared_signals::*;

const EXIT_THREAD: u64 = number(60, 93);
const WAIT4: u64 = number(61, 260);

struct HelperCtx {
    pid: u64,
    main_tid: u64,
    child_b: u64,
    w_a: u64,
    w_b: u64,
    main_done: AtomicU32,
    still_waiting: AtomicI64,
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
            Ok(Some(n)) if n == WAIT4 => true,
            Ok(_) => false,
            Err(e) => stop(b"sleeps_in failed", e),
        }
    });

    // Let child B exit first and wait until it is a zombie so SIGCHLD has been delivered.
    let one = 1u64;
    must(call(WRITE, [ctx.w_b, &raw const one as u64, 8]));
    until(|| match state_of(ctx.child_b, ctx.child_b) {
        Ok(b'Z') => true,
        Ok(_) => false,
        Err(e) => stop(b"state_of failed", e),
    });

    // B's end wakes the wait for a moment. So either it sleeps again, or it is over.
    until(|| match sleeps_in(ctx.pid, ctx.main_tid) {
        Ok(Some(n)) if n == WAIT4 => true,
        Ok(_) => ctx.main_done.load(Ordering::Acquire) == 1,
        Err(e) => stop(b"sleeps_in after B exit failed", e),
    });
    let still = ctx.main_done.load(Ordering::Acquire) == 0;
    ctx.still_waiting.store(still.into(), Ordering::Release);

    // Now let child A exit so wait4(child_a) finishes.
    must(call(WRITE, [ctx.w_a, &raw const one as u64, 8]));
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

    let (r_a, w_a) = Pipe::ends();
    let child_a = fork();
    if child_a == 0 {
        must(call(CLOSE, [w_a.0]));
        let _ = r_a.take();
        must(call(CLOSE, [r_a.0]));
        exit(11);
    }
    must(call(CLOSE, [r_a.0]));

    let (r_b, w_b) = Pipe::ends();
    let child_b = fork();
    if child_b == 0 {
        must(call(CLOSE, [w_a.0]));
        must(call(CLOSE, [w_b.0]));
        let _ = r_b.take();
        must(call(CLOSE, [r_b.0]));
        exit(22);
    }
    must(call(CLOSE, [r_b.0]));

    let ctx = HelperCtx {
        pid,
        main_tid,
        child_b,
        w_a: w_a.0,
        w_b: w_b.0,
        main_done: AtomicU32::new(0),
        still_waiting: AtomicI64::new(-1),
        done: AtomicU32::new(0),
    };
    let _ = must(clone_does(
        A_THREAD,
        [0, 0, 0],
        helper_main,
        &raw const ctx as u64,
    ));

    let mut status_a = 0i32;
    let ra = call(WAIT4, [child_a, &raw mut status_a as u64, 0, 0]);
    ctx.main_done.store(1, Ordering::Release);
    until(|| ctx.done.load(Ordering::Acquire) == 1);
    must(call(CLOSE, [w_a.0]));
    must(call(CLOSE, [w_b.0]));

    let mut status_b = 0i32;
    let rb = call(WAIT4, [child_b, &raw mut status_b as u64, 0, 0]);

    title(b"wait4(A) while sibling B exits");
    say(b"  wait_a_eq_a ", i64::from(ra == child_a as i64));
    say(b"  status_a ", i64::from((status_a >> 8) & 0xff));
    say(b"  wait_b_eq_b ", i64::from(rb == child_b as i64));
    say(b"  status_b ", i64::from((status_b >> 8) & 0xff));
    say(
        b"  still_waiting ",
        ctx.still_waiting.load(Ordering::Acquire),
    );
    exit(0);
}
