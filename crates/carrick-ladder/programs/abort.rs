#![no_std]
#![no_main]

//! abort(3): how a process ends itself, whatever it has done with SIGABRT, and what its parent hears of that. The page says what the
//! function does, step by step, and this program does it with system calls: it unblocks SIGABRT, sends it to the calling thread, and if
//! that wasn't enough, it sets back what the signal does and sends it once more.
//!
//! - `abort` does it in processes with one thread.
//! - `abort threads` does it in a second thread.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SIGABRT: u64 = 6;
const SA_RESETHAND: u64 = 0x8000_0000;

/// `raise`: for the thread that calls.
fn raise(signal: u64) {
    let [process, thread] = [GETPID, GETTID].map(|which| must(call(which, [])));
    must(call(TGKILL, [process, thread, signal]));
}
fn abort() -> ! {
    let set = only(SIGABRT);
    must(call(
        RT_SIGPROCMASK,
        [UNBLOCK, &raw const set as u64, 0, SET_LEN],
    ));
    raise(SIGABRT);
    Action::plain(DEFAULT).set(SIGABRT);
    raise(SIGABRT);
    // Nobody gets here.
    exit(99)
}

/// A child does this, and then it aborts. Its parent waits, and says how it has ended.
fn a_child(words: &[u8], first: impl Fn()) {
    let child = fork();
    if child == 0 {
        first();
        abort()
    }
    say(words, end_of(child).into());
}
fn ends() {
    let counts = Counts::new();
    title(b"SIGABRT, and how a child ends that aborts");
    a_child(b"  by default ", || ());
    a_child(b"  it's blocked ", || block_only(only(SIGABRT)));
    a_child(b"  every signal is blocked ", || block_only(EVERY_ONE));
    a_child(b"  it's ignored ", || Action::plain(IGNORE).set(SIGABRT));
    a_child(b"  it's ignored and blocked ", || {
        Action::plain(IGNORE).set(SIGABRT);
        block_only(only(SIGABRT))
    });
    let mut before = 0;
    let mut heard = || {
        let now = counts.so_far();
        say(b"    its handler has run ", (now - before) as i64);
        before = now;
    };
    a_child(b"  a handler comes back ", || counts.action(0).set(SIGABRT));
    heard();
    a_child(b"  a handler, and it's blocked ", || {
        counts.action(0).set(SIGABRT);
        block_only(only(SIGABRT))
    });
    heard();
    a_child(b"  a handler with SA_RESETHAND ", || {
        counts.action(SA_RESETHAND).set(SIGABRT)
    });
    heard();
    extern "C" fn ends_with_5(_: i32) {
        exit(5)
    }
    a_child(b"  a handler ends the process with 5 ", || {
        Action {
            handler: ends_with_5 as *const () as u64,
            ..Action::heard(0)
        }
        .set(SIGABRT)
    });
}
/// Whoever waits at this pipe hears if the last thread of the child is gone.
fn a_second_thread() {
    title(b"a second thread aborts, while the first one sleeps");
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        let _writer = pipe.writer();
        extern "C" fn aborts(_: u64) {
            abort()
        }
        Thread::new(aborts, 0);
        Pipe::silent().wait();
        exit(98)
    }
    let mut nothing = 0;
    say(
        b"  its pipe has nobody left ",
        pipe.reader().read_to(&mut nothing),
    );
    say(b"  its end ", end_of(child).into());
}

/// waitid(2), and SIGCHLD. Whether there is a core dump depends on the machine, so there is none here.
fn what_its_parent_hears() {
    const P_PID: u64 = 1;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    title(b"what its parent hears");
    block_only(NONE_AT_ALL);
    Action::heard(0).set(SIGCHLD);
    // The signal may come before anybody waits, so nobody waits with a call that it would end.
    block_only(only(SIGCHLD));
    let child = fork();
    if child == 0 {
        abort()
    }
    let mut info = Info::EMPTY;
    let place = &raw mut info as u64;
    say(
        b"  waitid ",
        call(WAITID, [P_PID, child, place, WEXITED | WNOWAIT]),
    );
    info.say(child);
    // The status is in the lower half of what a signal with a value has there.
    say(b"      status ", (info.value & 0xffff_ffff) as i64);
    block_only(NONE_AT_ALL);
    say(b"  signals ", how_many());
    heard(|info, _| {
        info.say(child);
        say(b"      status ", (info.value & 0xffff_ffff) as i64);
    });
    say(b"  wait4 ", end_of(child).into());
}

fn main(start: Start) {
    no_core_dumps();
    match start.part {
        b"" => {
            ends();
            what_its_parent_hears()
        }
        b"threads" => a_second_thread(),
        _ => no_such_part(),
    }
}
