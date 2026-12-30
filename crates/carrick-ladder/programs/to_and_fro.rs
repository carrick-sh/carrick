#![no_std]
#![no_main]

//! kill(2), rt_sigsuspend(2), and sigaction(2): two processes send each other
//! `SIGUSR1` back and forth, each catching it with a signal handler.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::{sleeps_in, state_of};
use shared_signals::*;

const GETPPID: u64 = number(110, 173);
const RT_SIGSUSPEND: u64 = number(130, 133);
const ROUNDS: u64 = 100;

static HANDLED: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_usr1(_: i32, _: *const Info, _: u64) {
    HANDLED.fetch_add(1, Ordering::Relaxed);
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    let act = Action {
        handler: on_usr1 as *const () as u64,
        ..Action::heard(0)
    };
    act.set(SIGUSR1);
    block_only(only(SIGUSR1));

    let (r_ready, w_ready) = Pipe::ends();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [r_ready.0]));
        let ppid = must(call(GETPPID, []));
        w_ready.give(1);
        must(call(CLOSE, [w_ready.0]));

        let empty = NONE_AT_ALL;
        for _ in 0..ROUNDS {
            let r = call(RT_SIGSUSPEND, [&raw const empty as u64, SET_LEN]);
            if r != -4 {
                exit(2);
            }
            must(call(KILL, [ppid, SIGUSR1]));
        }
        exit(if HANDLED.load(Ordering::Relaxed) == ROUNDS {
            0
        } else {
            3
        });
    }
    must(call(CLOSE, [w_ready.0]));
    let _ = r_ready.take();
    must(call(CLOSE, [r_ready.0]));

    until(|| {
        if state_of(child, child) == Ok(b'Z') {
            stop(b"child exited before sigsuspend", 0);
        }
        match sleeps_in(child, child) {
            Ok(Some(n)) if n == RT_SIGSUSPEND => true,
            Ok(_) => false,
            Err(e) => stop(b"sleeps_in failed", e),
        }
    });

    let empty = NONE_AT_ALL;
    for _ in 0..ROUNDS {
        must(call(KILL, [child, SIGUSR1]));
        let r = call(RT_SIGSUSPEND, [&raw const empty as u64, SET_LEN]);
        if r != -4 {
            stop(b"rt_sigsuspend unexpected", r);
        }
    }
    ended(child, 0);

    title(b"to_and_fro");
    say(b"  rounds ", ROUNDS as i64);
    say(b"  handled ", HANDLED.load(Ordering::Relaxed) as i64);
    exit(0);
}
