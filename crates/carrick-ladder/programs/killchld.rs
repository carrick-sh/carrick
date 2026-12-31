#![no_std]
#![no_main]

//! kill(2), sigaction(2), and wait4(2): bidirectional signaling between parent and child.
//!
//! - Child calls `getppid()`, sends `SIGUSR1` to its parent, and waits in `rt_sigsuspend`
//!   for `SIGUSR2` from its parent.
//! - Parent verifies `SIGUSR1` arrived with `si_code == SI_USER (0)` and `si_pid == child`,
//!   sends `SIGUSR2` to child, reaps child, and verifies `SIGCHLD` arrived with
//!   `si_code == CLD_EXITED (1)` and `si_pid == child`.

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::{sleeps_in, state_of};
use shared_signals::*;

const GETPPID: u64 = number(110, 173);
const RT_SIGSUSPEND: u64 = number(130, 133);

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    let parent_pid = must(call(GETPID, []));
    Action::heard(0).set(SIGUSR1);
    Action::heard(0).set(SIGUSR2);
    Action::heard(0).set(SIGCHLD);
    block_only(only(SIGUSR1) | only(SIGUSR2) | only(SIGCHLD));

    let (r_ready, w_ready) = Pipe::ends();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [r_ready.0]));
        let ppid = must(call(GETPPID, []));
        must(call(KILL, [ppid, SIGUSR1]));
        w_ready.give(1);
        must(call(CLOSE, [w_ready.0]));

        let wait_mask = only(SIGUSR1) | only(SIGCHLD);
        let r = call(RT_SIGSUSPEND, [&raw const wait_mask as u64, SET_LEN]);
        let mut ok = i64::from(r == -4);
        heard(|info, _| {
            if info.signal == SIGUSR2 as i32 && info.code == 0 && info.pid as u64 == ppid {
                ok += 10;
            }
        });
        exit(if ok == 11 { 0 } else { 2 });
    }
    must(call(CLOSE, [w_ready.0]));
    let _ = r_ready.take();
    must(call(CLOSE, [r_ready.0]));

    title(b"child to parent SIGUSR1");
    let wait_usr1 = only(SIGUSR2) | only(SIGCHLD);
    let r = call(RT_SIGSUSPEND, [&raw const wait_usr1 as u64, SET_LEN]);
    say(b"  sigsuspend ret ", r);
    if r != -4 {
        stop(b"sigsuspend unexpected", r);
    }
    heard(|info, _| {
        say(b"  signal ", i64::from(info.signal));
        say(b"  code ", i64::from(info.code));
        say(b"  pid_eq_child ", i64::from(info.pid as u64 == child));
    });

    title(b"parent to child SIGUSR2 and SIGCHLD");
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
    must(call(KILL, [child, SIGUSR2]));
    ended(child, 0);

    let wait_chld = only(SIGUSR1) | only(SIGUSR2);
    say(
        b"  sigsuspend chld ret ",
        call(RT_SIGSUSPEND, [&raw const wait_chld as u64, SET_LEN]),
    );
    heard(|info, _| {
        say(b"  signal ", i64::from(info.signal));
        say(b"  code ", i64::from(info.code));
        say(b"  pid_eq_child ", i64::from(info.pid as u64 == child));
        say(b"  not_self ", i64::from(info.pid as u64 != parent_pid));
    });
    exit(0);
}
