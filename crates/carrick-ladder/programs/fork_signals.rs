#![no_std]
#![no_main]

//! fork(2) and signal(7): what a child has of its parent's signals. It has the same handlers and ignores the same signals, but each
//! can change its own. What waits for the parent doesn't wait for the child. `rt_sigprocmask fork` asks about the blocked set, and
//! `sigaltstack exec` about the stack for handlers.
//!
//! - `fork_signals` asks all of this.
//! - `fork_signals queued` asks about a real-time signal, of which several can wait at once.
//! - `fork_signals often` forks while signals come all the time. Whoever sends them has to sleep in between.

mod shared;
mod shared_signals;
use core::sync::atomic::{AtomicU64, Ordering};
use shared::*;
use shared_signals::*;

#[track_caller]
fn action(signal: u64) -> Action {
    let mut action = Action::UNKNOWN;
    let at = &raw mut action as u64;
    must(call(RT_SIGACTION, [signal, 0, at, SET_LEN]));
    action
}

fn what_it_has() {
    title(b"a child has what its parent has set");
    const SA_NODEFER: u64 = 0x4000_0000;
    let mine = Action {
        mask: only(SIGTERM),
        ..Action::heard(SA_NODEFER)
    };
    mine.set(SIGUSR1);
    let before = action(SIGUSR1);
    Action::plain(IGNORE).set(SIGUSR2);
    block_only(NONE_AT_ALL);
    let child = fork();
    if child == 0 {
        say(
            b"  the same handler, flags and mask ",
            (action(SIGUSR1) == before).into(),
        );
        say(
            b"  it ignores the same ",
            (action(SIGUSR2).handler == IGNORE).into(),
        );
        send(SIGUSR1);
        send(SIGUSR2);
        say_heard(b"  it sends itself both, and has heard ");
        Action::plain(IGNORE).set(SIGUSR1);
        Action::heard(0).set(SIGUSR2);
        exit(0)
    }
    ended(child, 0);
    title(b"it has set others, and its parent has its own still");
    say(b"  the first one ", (action(SIGUSR1) == before).into());
    say(
        b"  the second one ",
        (action(SIGUSR2).handler == IGNORE).into(),
    );
    say(b"  its parent has heard ", how_many());
    title(b"its parent sets others, and the child has the old ones");
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        pipe.reader().take();
        say(b"  the first one ", (action(SIGUSR1) == before).into());
        say(
            b"  the second one ",
            (action(SIGUSR2).handler == IGNORE).into(),
        );
        exit(0)
    }
    Action::plain(DEFAULT).set(SIGUSR1);
    Action::plain(DEFAULT).set(SIGUSR2);
    pipe.writer().give(1);
    ended(child, 0);
}

/// "The child's set of pending signals is initially empty."
fn what_waits() {
    title(b"signals wait: one for the process, and one for its thread");
    for signal in [SIGUSR1, SIGUSR2] {
        Action::heard(0).set(signal);
    }
    block_only(EVERY_ONE);
    send(SIGUSR1);
    must(call(TKILL, [must(call(GETTID, [])), SIGUSR2]));
    a_child_has_none();
    say_heard(b"    it has heard ");
}
/// The same, and each of them has a value.
fn what_is_queued() {
    title(b"three of one real-time signal wait");
    Action::heard(0).set(40);
    block_only(EVERY_ONE);
    let me = must(call(GETPID, []));
    for value in 1..=3 {
        must(queue(me, 40, value));
    }
    a_child_has_none();
    say(b"    it has heard ", how_many());
    heard(|info, _| {
        say(b"      ", info.signal.into());
        say(b"        with the value ", info.value as i64);
    });
}
/// Signals wait for this process. Afterwards it hears them.
fn a_child_has_none() {
    say_set(b"  before ", waiting());
    let child = fork();
    if child == 0 {
        say_set(b"  for the child ", waiting());
        block_only(NONE_AT_ALL);
        say(b"    it has heard ", how_many());
        exit(0)
    }
    ended(child, 0);
    say_set(b"  for its parent, afterwards ", waiting());
    block_only(NONE_AT_ALL);
}

/// Signals come to the parent all the time, while it forks. The child never hears one of them.
fn while_signals_come() {
    title(b"a parent forks 50 times, and signals come to it all the time");
    // Whose handler was the last one. A child begins with its parent's number there.
    static ITS_OWN: AtomicU64 = AtomicU64::new(0);
    extern "C" fn notes_who(_: i32) {
        ITS_OWN.store(must(call(GETPID, [])), Ordering::SeqCst);
    }
    Action {
        handler: notes_who as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGUSR1);
    let caller = Caller::new(SIGUSR1);
    until(|| ITS_OWN.load(Ordering::SeqCst) != 0);
    let (mut wrong, mut interrupted) = (0, 0);
    for _ in 0..50 {
        // The page has no EINTR for it. A signal that comes meanwhile waits until the child is there.
        let forks = || {
            let answer = call(CLONE, [SIGCHLD]);
            interrupted += i64::from(answer == EINTR);
            answer
        };
        let child = must(retried(forks));
        if child == 0 {
            let some = [0u64, 100_000];
            must(call(NANOSLEEP, [some.as_ptr() as u64]));
            let me = must(call(GETPID, []));
            exit((ITS_OWN.load(Ordering::SeqCst) == me).into())
        }
        let mut status = 0u32;
        let at = &raw mut status as u64;
        must(retried(|| call(WAIT4, [child, at])));
        wrong += i64::from(status != 0);
    }
    caller.enough();
    say(b"  children that have heard one of them ", wrong);
    say(b"  a signal has ended a fork ", interrupted);
}

/// A handler forks. Both processes come back from it to where the signal has come.
fn in_a_handler() {
    static CHILD: AtomicU64 = AtomicU64::new(1);
    extern "C" fn forks(_: i32) {
        CHILD.store(fork(), Ordering::SeqCst);
    }
    title(b"a handler forks");
    Action {
        handler: forks as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGUSR1);
    block_only(only(SIGUSR2));
    send(SIGUSR1);
    let child = CHILD.load(Ordering::SeqCst);
    if child == 0 {
        say_set(b"  the child goes on, and blocks ", blocked());
        exit(0)
    }
    ended(child, 0);
    say_set(b"  its parent goes on, and blocks ", blocked());
    block_only(NONE_AT_ALL);
}

/// Of a signal that waits already, no second one waits. The children don't get lost by that.
fn many_ends() {
    const WNOHANG: u64 = 1;
    title(b"three children end while SIGCHLD is blocked");
    Action::heard(0).set(SIGCHLD);
    block_only(only(SIGCHLD));
    let children = [1, 2, 3].map(|code| {
        let child = fork();
        if child == 0 {
            exit(code)
        }
        child
    });
    for child in children {
        has_ended_and_stays(child)
    }
    block_only(NONE_AT_ALL);
    say(b"  signals ", how_many());
    heard(|_, _| ());
    let mut codes = [0u32; 3];
    for code in &mut codes {
        let mut status = 0u32;
        must(call(WAIT4, [-1i64 as u64, &raw mut status as u64, WNOHANG]));
        *code = status >> 8;
    }
    codes.sort_unstable();
    for code in codes {
        say(b"  somebody waits, and one has ended with ", code.into());
    }
    Action::plain(DEFAULT).set(SIGCHLD);
}
/// waitid(2) with WNOWAIT.
fn has_ended_and_stays(child: u64) {
    const P_PID: u64 = 1;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    let mut info = Info::EMPTY;
    let place = &raw mut info as u64;
    must(call(WAITID, [P_PID, child, place, WEXITED | WNOWAIT]));
}

fn main(start: Start) {
    match start.part {
        b"" => {
            what_it_has();
            what_waits();
            in_a_handler();
            many_ends()
        }
        b"queued" => what_is_queued(),
        b"often" => while_signals_come(),
        _ => no_such_part(),
    }
}
