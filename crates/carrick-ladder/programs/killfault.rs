#![no_std]
#![no_main]

//! kill(2) and sigaction(2): sending fault signals (`SIGILL`, `SIGTRAP`, `SIGABRT`,
//! `SIGBUS`, `SIGFPE`, `SIGSEGV`) via `kill(2)` to a child that ignores them (`SIG_IGN`)
//! must not kill the child.

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::{sleeps_in, state_of};
use shared_signals::*;

const SIGILL: u64 = 4;
const SIGTRAP: u64 = 5;
const SIGABRT: u64 = 6;
const SIGBUS: u64 = 7;
const SIGFPE: u64 = 8;
const SIGSEGV: u64 = 11;

const FAULT_SIGNALS: [u64; 6] = [SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV];

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    let (r_ready, w_ready) = Pipe::ends();
    let (r_done, w_done) = Pipe::ends();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [r_ready.0]));
        must(call(CLOSE, [w_done.0]));
        let ign = Action {
            handler: IGNORE,
            flags: 0,
            restorer: 0,
            mask: NONE_AT_ALL,
        };
        for sig in FAULT_SIGNALS {
            ign.set(sig);
        }
        w_ready.give(1);
        must(call(CLOSE, [w_ready.0]));

        let v = r_done.take();
        must(call(CLOSE, [r_done.0]));
        let _ = must(call(GETPID, []));
        exit(if v == 77 { 0 } else { 2 });
    }
    must(call(CLOSE, [w_ready.0]));
    must(call(CLOSE, [r_done.0]));
    let _ = r_ready.take();
    must(call(CLOSE, [r_ready.0]));

    until(|| {
        if state_of(child, child) == Ok(b'Z') {
            stop(b"child exited before read", 0);
        }
        match sleeps_in(child, child) {
            Ok(Some(n)) if n == READ => true,
            Ok(_) => false,
            Err(e) => stop(b"sleeps_in failed", e),
        }
    });

    title(b"kill ignored fault signals");
    for sig in FAULT_SIGNALS {
        let rc = call(KILL, [child, sig]);
        say(b"  sig ", sig as i64);
        say(b"  kill ret ", rc);
        if rc < 0 {
            stop(b"kill failed", rc);
        }
    }
    w_done.give(77);
    must(call(CLOSE, [w_done.0]));
    ended(child, 0);
    say(b"  child_exited ", 0);
    exit(0);
}
