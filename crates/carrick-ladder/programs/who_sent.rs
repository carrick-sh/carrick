#![no_std]
#![no_main]

//! Who has sent a signal, as its handler hears it: sigaction(2), "`si_pid` ... sending process ID", and the codes `SI_USER` and `SI_TKILL`.
//! The pages don't say who is named if nobody has called `kill`, nor whose name it is if two have sent the same signal.
//!
//! - `who_sent` asks with one thread: calls, pipes, two senders, an `execve`.
//! - `who_sent ends` asks about signals that somebody's end sends.

use core::ffi::CStr;
use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGPIPE: u64 = 13;
const PR_SET_PDEATHSIG: u64 = 1;
const PR_SET_CHILD_SUBREAPER: u64 = 36;

/// Says of each signal that a handler has heard its number, its code and its sender: 0 for none, 1 for this process, 2 for `other`, 3 for
/// process 1, 4 for anybody else.
fn say_who(other: u64) {
    let me = must(call(GETPID, []));
    say(b"    handlers have heard ", how_many());
    heard(|info, _| {
        say(b"      signal ", info.signal.into());
        say(b"        code ", info.code.into());
        let who = match info.pid as u64 {
            0 => 0,
            pid if pid == me => 1,
            pid if pid == other => 2,
            1 => 3,
            _ => 4,
        };
        say(b"        from ", who);
        let user = must(call(GETUID, []));
        say(
            b"        the right user ",
            (u64::from(info.uid) == user).into(),
        )
    })
}
fn kill(whom: u64, signal: u64) {
    must(call(KILL, [whom, signal]));
}
/// A child sends this process these, and has gone when this comes back. Its number is what comes back.
fn a_child_sends(signals: &[u64]) -> u64 {
    let me = must(call(GETPID, []));
    let child = fork();
    if child == 0 {
        for &signal in signals {
            kill(me, signal)
        }
        exit(0)
    }
    // Its signal may come in the middle of this.
    let mut status = 0u32;
    let args = [child, &raw mut status as u64, 0, 0];
    must(retried(|| call(WAIT4, args)));
    if status != 0 {
        stop(b"  its child has ended with the status ", status.into())
    }
    child
}

fn calls(path: &CStr) {
    let me = must(call(GETPID, []));
    let thread = must(call(GETTID, []));
    for signal in [SIGUSR1, SIGUSR2, SIGPIPE] {
        Action::heard(0).set(signal)
    }
    title(b"`kill` to itself");
    kill(me, SIGUSR1);
    say_who(0);
    title(b"`tkill` to itself");
    must(call(TKILL, [thread, SIGUSR1]));
    say_who(0);
    title(b"`tgkill` to itself");
    must(call(TGKILL, [me, thread, SIGUSR1]));
    say_who(0);
    title(b"a pipe that nobody reads");
    let pipe = Pipe::new();
    let writer = pipe.writer();
    let byte = 0u8;
    say(
        b"  write ",
        call(WRITE, [writer.0, &raw const byte as u64, 1]),
    );
    writer.close();
    say_who(0);
    title(b"a child, which has gone by now");
    let child = a_child_sends(&[SIGUSR1, SIGUSR2]);
    say_who(child);
    let both = only(SIGUSR1) | only(SIGUSR2);
    title(b"held back: first a child sends it, and then this process");
    block_only(both);
    let child = a_child_sends(&[SIGUSR1]);
    kill(me, SIGUSR1);
    block_only(NONE_AT_ALL);
    say_who(child);
    title(b"held back: first this process, and then a child");
    block_only(both);
    kill(me, SIGUSR1);
    let child = a_child_sends(&[SIGUSR1]);
    block_only(NONE_AT_ALL);
    say_who(child);
    title(b"held back: `tgkill` from this process, and `kill` from a child");
    block_only(both);
    must(call(TGKILL, [me, thread, SIGUSR1]));
    let child = a_child_sends(&[SIGUSR1]);
    block_only(NONE_AT_ALL);
    say_who(child);
    title(b"held back: a child sends it, it's ignored for a moment, and this process sends it");
    block_only(both);
    let child = a_child_sends(&[SIGUSR1]);
    Action::plain(IGNORE).set(SIGUSR1);
    Action::heard(0).set(SIGUSR1);
    kill(me, SIGUSR1);
    block_only(NONE_AT_ALL);
    say_who(child);
    title(b"held back: a child sends SIGCONT and SIGTSTP, and this process SIGCONT");
    const SIGTSTP: u64 = 20;
    Action::heard(0).set(SIGCONT);
    Action::heard(0).set(SIGTSTP);
    block_only(only(SIGCONT) | only(SIGTSTP));
    let child = a_child_sends(&[SIGCONT, SIGTSTP]);
    kill(me, SIGCONT);
    block_only(NONE_AT_ALL);
    say_who(child);
    title(b"held back, and then this process runs a new program");
    let (child, talk) = Talk::with(|parent| {
        block_only(only(SIGUSR1));
        parent.say();
        parent.hear();
        again(path, c"after-exec")
    });
    talk.hear();
    kill(child, SIGUSR1);
    talk.say();
    ended(child, 0)
}
/// Its signal came before this program did, from its parent.
fn after_exec() {
    Action::heard(0).set(SIGUSR1);
    block_only(NONE_AT_ALL);
    say_who(must(call(GETPPID, [])))
}

fn ends() {
    title(b"a child's end sends SIGUSR1, because its `clone` said so");
    Action::heard(0).set(SIGUSR1);
    let child = must(call(CLONE, [SIGUSR1, 0, 0, 0, 0]));
    if child == 0 {
        exit(7)
    }
    // `__WALL`: a plain wait doesn't see such a child.
    let mut status = 0u32;
    must(retried(|| {
        call(WAIT4, [child, &raw mut status as u64, 0x4000_0000, 0])
    }));
    say(b"  its status ", status.into());
    until(|| how_many() != 0);
    heard_with_status(child);
    title(b"SIGCHLD from `kill`, and then from an end");
    Action::heard(0).set(SIGCHLD);
    block_only(only(SIGCHLD));
    let me = must(call(GETPID, []));
    kill(me, SIGCHLD);
    let child = fork();
    if child == 0 {
        exit(7)
    }
    ended(child, 7);
    block_only(NONE_AT_ALL);
    heard_with_status(child);
    Action::plain(DEFAULT).set(SIGCHLD);
    must(call(PRCTL, [PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0]));
    title(b"a parent has ended, and its child wanted a signal then");
    a_parent_goes(false);
    title(b"a thread of the parent has ended, and its child wanted a signal then");
    a_parent_goes(true)
}
/// The same as [`say_who`] for one signal, and with what the child has ended.
fn heard_with_status(child: u64) {
    say(b"    handlers have heard ", how_many());
    heard(|info, _| {
        say(b"      signal ", info.signal.into());
        say(b"        code ", info.code.into());
        say(
            b"        from the child ",
            (info.pid as u64 == child).into(),
        );
        say(b"        status ", (info.value as i32).into())
    })
}
static PARENT: AtomicU64 = AtomicU64::new(0);
fn a_parent_goes(only_a_thread: bool) {
    extern "C" fn makes_one(_: u64) {
        PARENT.store(must(call(GETPID, [])), Ordering::SeqCst);
        let (_, its) = Talk::with(|parent| {
            Action::heard(0).set(SIGUSR1);
            must(call(PRCTL, [PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0]));
            parent.say();
            until(|| how_many() != 0);
            say_who(PARENT.load(Ordering::SeqCst));
            exit(5)
        });
        its.hear()
    }
    let parent = fork();
    if parent == 0 {
        if only_a_thread {
            Thread::new(makes_one, 0).join();
            let mut status = 0u32;
            must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
            say(b"  its child's status ", status.into());
        } else {
            makes_one(0)
        }
        exit(0)
    }
    ended(parent, 0);
    if !only_a_thread {
        let mut status = 0u32;
        must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
        say(b"  its child's status ", status.into())
    }
}

fn main(start: Start) {
    match start.part {
        b"" => calls(start.path),
        b"after-exec" => after_exec(),
        b"ends" => ends(),
        _ => no_such_part(),
    }
}
