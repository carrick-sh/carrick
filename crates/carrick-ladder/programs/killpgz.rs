#![no_std]
#![no_main]

//! kill(2), setpgid(2), and /proc/<pid>/stat:
//! - A child in its own process group (`setpgid(0, 0)`) stopped with `SIGSTOP` shows
//!   state `T` in `/proc/<pid>/stat`, responds to `kill(-pgid, 0)` with 0, and resumes
//!   on `kill(-pgid, SIGCONT)`.
//! - Once the child exits and is a zombie (sole member of its process group), checks
//!   `kill(child, 0)`, `kill(-pgid, 0)`, and `kill(-pgid, SIGUSR1)` before reaping,
//!   and `kill(-pgid, 0)` after reaping (`-ESRCH`).

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::state_of;
use shared_signals::*;

const SETPGID: u64 = number(109, 154);
const SIGCONT: u64 = 18;
const SIGSTOP: u64 = 19;

fn neg_pid(pid: u64) -> u64 {
    (-(pid as i64)) as u64
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    let (r_ready, w_ready) = Pipe::ends();
    let (r_go, w_go) = Pipe::ends();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [r_ready.0]));
        must(call(CLOSE, [w_go.0]));
        must(call(SETPGID, [0, 0]));
        w_ready.give(1);
        must(call(CLOSE, [w_ready.0]));
        let _ = r_go.take();
        must(call(CLOSE, [r_go.0]));
        exit(0);
    }
    must(call(CLOSE, [w_ready.0]));
    must(call(CLOSE, [r_go.0]));
    let _ = r_ready.take();
    must(call(CLOSE, [r_ready.0]));

    title(b"stopped process group");
    must(call(KILL, [child, SIGSTOP]));
    until(|| match state_of(child, child) {
        Ok(b'T') => true,
        Ok(b'Z') => stop(b"child exited instead of stopping", 0),
        Ok(_) => false,
        Err(e) => stop(b"state_of failed", e),
    });
    say(b"  stopped_T ", 1);
    say(b"  kill_pg_stopped ", call(KILL, [neg_pid(child), 0]));
    must(call(KILL, [neg_pid(child), SIGCONT]));
    until(|| match state_of(child, child) {
        Ok(b'T') => false,
        Ok(_) => true,
        Err(e) => stop(b"state_of after cont failed", e),
    });

    title(b"zombie process group");
    w_go.give(1);
    must(call(CLOSE, [w_go.0]));
    until(|| match state_of(child, child) {
        Ok(b'Z') => true,
        Ok(_) => false,
        Err(e) => stop(b"state_of waiting zombie failed", e),
    });
    say(b"  kill_pid_zombie ", call(KILL, [child, 0]));
    say(b"  kill_pg_0_zombie ", call(KILL, [neg_pid(child), 0]));
    say(
        b"  kill_pg_usr1_zombie ",
        call(KILL, [neg_pid(child), SIGUSR1]),
    );

    ended(child, 0);
    say(b"  kill_pg_0_reaped ", call(KILL, [neg_pid(child), 0]));
    exit(0);
}
