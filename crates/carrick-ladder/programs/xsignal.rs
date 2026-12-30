#![no_std]
#![no_main]

//! kill(2), sigaction(2), and signal(7): a child sends `SIGUSR1` via `kill(getppid(), SIGUSR1)`
//! while its parent sleeps in `read(2)` on a pipe, both without and with `SA_RESTART`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::sleeps_in;
use shared_signals::*;

const GETPPID: u64 = number(110, 173);
const SA_RESTART: u64 = 0x1000_0000;

static SHARED_PAGE: AtomicU64 = AtomicU64::new(0);

fn shared_flag() -> &'static AtomicU32 {
    // SAFETY: `SHARED_PAGE` holds a mapped `MAP_SHARED` page initialized before fork.
    unsafe { &*(SHARED_PAGE.load(Ordering::Acquire) as *const AtomicU32) }
}

extern "C" fn usr1_handler(sig: i32, info: *const Info, uctx: u64) {
    hear(sig, info, uctx);
    shared_flag().store(1, Ordering::Release);
}

fn run_case(label: &[u8], flags: u64, write_after: bool) {
    title(label);
    shared_flag().store(0, Ordering::Release);
    Action {
        handler: usr1_handler as *const () as u64,
        ..Action::heard(flags)
    }
    .set(SIGUSR1);

    let (r, w) = Pipe::ends();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [r.0]));
        let ppid = must(call(GETPPID, []));
        until(|| match sleeps_in(ppid, ppid) {
            Ok(Some(n)) if n == READ => true,
            Ok(_) => false,
            Err(e) => stop(b"sleeps_in failed", e),
        });
        must(call(KILL, [ppid, SIGUSR1]));
        until(|| shared_flag().load(Ordering::Acquire) == 1);
        if write_after {
            w.give(42);
        }
        must(call(CLOSE, [w.0]));
        exit(0);
    }
    must(call(CLOSE, [w.0]));
    let mut val = 0u64;
    let rc = call(READ, [r.0, &raw mut val as u64, 8]);
    must(call(CLOSE, [r.0]));
    ended(child, 0);

    say(b"  read ret ", rc);
    if rc == 8 {
        say(b"  read val ", val as i64);
    }
    heard(|info, _| {
        say(b"  signal ", i64::from(info.signal));
        say(b"  code ", i64::from(info.code));
        say(b"  pid_eq_child ", i64::from(info.pid as u64 == child));
    });
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let page = must(call(
        MMAP,
        [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0],
    ));
    SHARED_PAGE.store(page, Ordering::Release);

    run_case(b"child kill without SA_RESTART", 0, false);
    run_case(b"child kill with SA_RESTART", SA_RESTART, true);
    exit(0);
}
