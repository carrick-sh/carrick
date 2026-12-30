#![no_std]
#![no_main]

//! rt_sigqueueinfo(2) and rt_tgsigqueueinfo(2) across threads:
//! - Main thread blocks `SIGRTMIN+1` (35) and `SIGUSR1` and spawns a sibling thread that
//!   unblocks both and waits in `rt_sigsuspend`.
//! - Main thread sends `rt_sigqueueinfo(pid, 35, &info)` with `si_code = -1` and `si_value = 0x1234`,
//!   and verifies the sibling receives it with exact `si_code`, `si_value`, `si_pid`, and `gettid()`.
//! - Main thread sends `rt_tgsigqueueinfo(pid, sibling_tid, SIGUSR1, &info)` with `si_code = -42`
//!   and `si_value = 0x5678`, and verifies the sibling receives it with exact fields and `gettid()`.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::sleeps_in;
use shared_signals::*;

const EXIT_THREAD: u64 = number(60, 93);
const RT_SIGSUSPEND: u64 = number(130, 133);
const RT_SIGQUEUEINFO: u64 = number(129, 138);
const RT_TGSIGQUEUEINFO: u64 = number(297, 240);
const RT1: u64 = 35;

static LAST_SIG: AtomicI64 = AtomicI64::new(0);
static LAST_CODE: AtomicI64 = AtomicI64::new(0);
static LAST_VAL: AtomicU64 = AtomicU64::new(0);
static LAST_PID: AtomicU64 = AtomicU64::new(0);
static LAST_TID: AtomicU64 = AtomicU64::new(0);
static SEEN_COUNT: AtomicU32 = AtomicU32::new(0);

extern "C" fn record_handler(_: i32, info: *const Info, _: u64) {
    // SAFETY: kernel supplies a valid `siginfo_t` for `SA_SIGINFO`.
    let info = unsafe { &*info };
    LAST_SIG.store(i64::from(info.signal), Ordering::Relaxed);
    LAST_CODE.store(i64::from(info.code), Ordering::Relaxed);
    LAST_VAL.store(info.value, Ordering::Relaxed);
    LAST_PID.store(info.pid as u64, Ordering::Relaxed);
    LAST_TID.store(must(call(GETTID, [])), Ordering::Relaxed);
    SEEN_COUNT.fetch_add(1, Ordering::Release);
}

struct SibCtx {
    tid: AtomicU64,
    w_ready: u64,
    done: AtomicU32,
}

extern "C" fn sibling_main(arg: u64) {
    // SAFETY: stack-pinned SibCtx outlives the sibling thread.
    let ctx = unsafe { &*(arg as *const SibCtx) };
    ctx.tid.store(must(call(GETTID, [])), Ordering::Release);
    let b = 1u64;
    must(call(WRITE, [ctx.w_ready, &raw const b as u64, 8]));

    // Wait for first signal (RT1 via rt_sigqueueinfo)
    let empty = NONE_AT_ALL;
    let _ = call(RT_SIGSUSPEND, [&raw const empty as u64, SET_LEN]);

    // Wait for second signal (SIGUSR1 via rt_tgsigqueueinfo)
    let _ = call(RT_SIGSUSPEND, [&raw const empty as u64, SET_LEN]);

    ctx.done.store(1, Ordering::Release);
    call(EXIT_THREAD, [0]);
    exit(98);
}

fn wait_sleeps(pid: u64, tid: u64, ctx: &SibCtx) {
    until(|| {
        if ctx.done.load(Ordering::Acquire) == 1 {
            stop(b"sibling exited before sigsuspend", 0);
        }
        match sleeps_in(pid, tid) {
            Ok(Some(n)) if n == RT_SIGSUSPEND => true,
            Ok(_) => false,
            Err(e) => stop(b"sleeps_in failed", e),
        }
    });
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    let pid = must(call(GETPID, []));
    let act = Action {
        handler: record_handler as *const () as u64,
        ..Action::heard(0)
    };
    act.set(RT1);
    act.set(SIGUSR1);
    block_only(only(RT1) | only(SIGUSR1));

    let (r_ready, w_ready) = Pipe::ends();
    let ctx = SibCtx {
        tid: AtomicU64::new(0),
        w_ready: w_ready.0,
        done: AtomicU32::new(0),
    };
    let _ = must(clone_does(
        A_THREAD,
        [0, 0, 0],
        sibling_main,
        &raw const ctx as u64,
    ));
    let _ = r_ready.take();
    must(call(CLOSE, [r_ready.0]));
    must(call(CLOSE, [w_ready.0]));
    let sib_tid = ctx.tid.load(Ordering::Acquire);

    title(b"rt_sigqueueinfo across threads");
    wait_sleeps(pid, sib_tid, &ctx);
    let info1 = Info {
        signal: RT1 as i32,
        code: -1,
        pid: pid as i32,
        value: 0x1234,
        ..Info::EMPTY
    };
    let r1 = call(RT_SIGQUEUEINFO, [pid, RT1, &raw const info1 as u64]);
    say(b"  send ret ", r1);
    if r1 < 0 {
        stop(b"rt_sigqueueinfo failed", r1);
    }
    until(|| SEEN_COUNT.load(Ordering::Acquire) >= 1);
    say(b"  signal ", LAST_SIG.load(Ordering::Relaxed));
    say(b"  code ", LAST_CODE.load(Ordering::Relaxed));
    say(b"  value ", LAST_VAL.load(Ordering::Relaxed) as i64);
    say(
        b"  pid_eq_self ",
        i64::from(LAST_PID.load(Ordering::Relaxed) == pid),
    );
    say(
        b"  tid_eq_sib ",
        i64::from(LAST_TID.load(Ordering::Relaxed) == sib_tid),
    );

    title(b"rt_tgsigqueueinfo to sibling");
    wait_sleeps(pid, sib_tid, &ctx);
    let info2 = Info {
        signal: SIGUSR1 as i32,
        code: -42,
        pid: pid as i32,
        value: 0x5678,
        ..Info::EMPTY
    };
    let r2 = call(
        RT_TGSIGQUEUEINFO,
        [pid, sib_tid, SIGUSR1, &raw const info2 as u64],
    );
    say(b"  send ret ", r2);
    if r2 < 0 {
        stop(b"rt_tgsigqueueinfo failed", r2);
    }
    until(|| SEEN_COUNT.load(Ordering::Acquire) >= 2);
    say(b"  signal ", LAST_SIG.load(Ordering::Relaxed));
    say(b"  code ", LAST_CODE.load(Ordering::Relaxed));
    say(b"  value ", LAST_VAL.load(Ordering::Relaxed) as i64);
    say(
        b"  pid_eq_self ",
        i64::from(LAST_PID.load(Ordering::Relaxed) == pid),
    );
    say(
        b"  tid_eq_sib ",
        i64::from(LAST_TID.load(Ordering::Relaxed) == sib_tid),
    );

    until(|| ctx.done.load(Ordering::Acquire) == 1);
    exit(0);
}
