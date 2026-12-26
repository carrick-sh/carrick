#![no_std]
#![no_main]

//! How a shell waits for its child, sigsuspend(2): it holds SIGCHLD back, asks whether the child has ended, and sleeps until the handler has
//! run. In the first round the child ends once its parent has asked. So it ends beside that sleep. In the second round it has ended
//! before, and the signal waits.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

static RUNS: AtomicU64 = AtomicU64::new(0);
extern "C" fn runs(_: i32) {
    RUNS.fetch_add(1, SeqCst);
}
/// `wait4`, which doesn't sleep.
fn asks(words: &[u8], child: u64) {
    const WNOHANG: u64 = 1;
    let mut status = 0u32;
    let answer = call(WAIT4, [u64::MAX, &raw mut status as u64, WNOHANG]);
    say(words, is(answer, child));
    if answer > 0 {
        say(b"    its status ", status.into());
    }
}
/// Sleeps until this child has ended, and leaves it there.
fn has_ended(child: u64) {
    const P_PID: u64 = 1;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    must(call(WAITID, [P_PID, child, 0, WEXITED | WNOWAIT]));
}

fn main(_: Start) {
    block_only(NONE_AT_ALL);
    // No SA_RESTART: `rt_sigsuspend` says EINTR with it too.
    Action {
        handler: runs as *const () as u64,
        flags: SA_RESTORER,
        restorer: back as *const () as u64,
        mask: EVERY_ONE,
    }
    .set(SIGCHLD);
    for (words, before) in [
        (&b"the child ends beside its parent's sleep"[..], false),
        (b"the child has ended before", true),
    ] {
        title(words);
        block_only(EVERY_ONE);
        let asked = Pipe::new();
        let child = fork();
        if child == 0 {
            asked.reader().wait();
            exit(7)
        }
        let asked = asked.writer();
        if before {
            asked.give(1);
            has_ended(child);
        } else {
            asks(b"  the parent asks, and hears ", child);
            asked.give(1);
        }
        say(b"  handlers that have run ", RUNS.load(SeqCst) as i64);
        let nobody = NONE_AT_ALL;
        let answer = call(RT_SIGSUSPEND, [&raw const nobody as u64, SET_LEN]);
        say(b"  rt_sigsuspend says ", answer);
        say(b"  handlers that have run ", RUNS.load(SeqCst) as i64);
        say_set(b"  held back are ", blocked());
        say_set(b"  these wait ", waiting());
        block_only(NONE_AT_ALL);
        asks(b"  the parent asks again, and it's the child ", child);
        asks(b"  and once more ", child);
        asked.close();
    }
}
