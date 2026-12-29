#![no_std]
#![no_main]

//! sigtimedwait(2): waits for a signal that is blocked, and takes it. The page doesn't say which mistake wins, nor whether a signal is
//! still there after a call that couldn't tell of it. Real Linux has answered that.
//!
//! - `rt_sigtimedwait` asks about signals that have come before.
//! - `rt_sigtimedwait sleeps` asks about signals that come later, and about those that others hear.
//! - `rt_sigtimedwait open` asks who gets a signal if one thread waits for it, and another one doesn't block it.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_proc::*;
use shared_signals::*;

const SA_RESTART: u64 = 0x1000_0000;
/// `struct timespec`: seconds and nanoseconds.
type Time = [i64; 2];
const AT_ONCE: Time = [0, 0];
const MILLISECOND: Time = [0, 1_000_000];
/// So long that nobody waits for its end.
const LONG: Time = [1 << 40, 0];
/// No time is given, so it waits until there is a signal.
const FOR_EVER: u64 = 0;

fn wait(set: u64, info: u64, time: u64, len: u64) -> i64 {
    call(RT_SIGTIMEDWAIT, [&raw const set as u64, info, time, len])
}
fn time(time: &Time) -> u64 {
    &raw const *time as u64
}
/// Takes one if there is one.
fn take(set: u64) -> i64 {
    wait(set, 0, time(&AT_ONCE), SET_LEN)
}
fn me() -> u64 {
    must(call(GETPID, []))
}

fn what_is_there() {
    // A handler would hear of a signal that this call has left.
    for signal in [SIGUSR1, SIGUSR2, SIGSEGV, 40, 41] {
        Action::heard(0).set(signal);
    }
    block_only(EVERY_ONE);
    let two = only(SIGUSR1) | only(SIGUSR2);
    title(b"nothing has come");
    say(b"  two signals, and no time ", take(two));
    say(b"  none at all ", take(NONE_AT_ALL));
    say(b"  every one ", take(EVERY_ONE));
    say(
        b"  a millisecond ",
        wait(two, 0, time(&MILLISECOND), SET_LEN),
    );
    title(b"signals that nobody can wait for");
    say(b"  SIGKILL ", take(only(SIGKILL)));
    say(b"  SIGSTOP ", take(only(SIGSTOP)));
    title(b"SIGUSR1 has come");
    send(SIGUSR1);
    say(b"  SIGUSR2 ", take(only(SIGUSR2)));
    let mut info = Info::EMPTY;
    let place = &raw mut info as u64;
    say(b"  one of both ", wait(two, place, time(&AT_ONCE), SET_LEN));
    info.say(me());
    say(
        b"      the rest is 0 ",
        (info.value == 0 && info.rest == [0; 12]).into(),
    );
    say_set(b"    waiting are ", waiting());
    say(b"  once more ", take(two));
    title(b"many have come: 41, 40 twice, 12, 11, 10 twice");
    for (signal, value) in [
        (41, 1),
        (40, 2),
        (40, 3),
        (SIGUSR2, 4),
        (SIGSEGV, 5),
        (SIGUSR1, 6),
        (SIGUSR1, 7),
    ] {
        must(queue(me(), signal, value));
    }
    for (words, time) in [
        (&b"  one of them, and no time "[..], time(&AT_ONCE)),
        (b"  a long time ", time(&LONG)),
        (b"  for ever ", FOR_EVER),
        (b"  again ", FOR_EVER),
        (b"  again ", FOR_EVER),
        (b"  again ", FOR_EVER),
    ] {
        say(words, wait(EVERY_ONE, place, time, SET_LEN));
        say(b"    code ", info.code.into());
        say(b"    with ", info.value as i64);
    }
    say(b"  again, and no time ", take(EVERY_ONE));
    title(b"SIGURG comes, which is ignored by default");
    Action::plain(DEFAULT).set(SIGURG);
    send(SIGURG);
    say(b"  it's there ", take(only(SIGURG)));
    Action::plain(IGNORE).set(SIGURG);
    send(SIGURG);
    say(
        b"  it's ignored on purpose, and blocked ",
        take(only(SIGURG)),
    );
    title(b"one for the process, and one for its thread");
    must(queue(me(), 40, 1));
    must(call(TKILL, [must(call(GETTID, [])), 41]));
    say(b"  the first ", take(EVERY_ONE));
    say(b"  the second ", take(EVERY_ONE));
    block_only(NONE_AT_ALL);
    say_heard(b"no handler has heard anything ");
}
fn mistakes() {
    block_only(EVERY_ONE);
    title(b"times that there aren't");
    for (words, wrong) in [
        (&b"  -1 seconds "[..], [-1, 0]),
        (b"  -1 nanoseconds ", [0, -1]),
        (b"  10^9 nanoseconds ", [0, 1_000_000_000]),
        (b"  the largest number of nanoseconds ", [0, i64::MAX]),
    ] {
        say(words, wait(only(SIGUSR1), 0, time(&wrong), SET_LEN));
        send(SIGUSR1);
        say(
            b"    and there is a signal ",
            wait(only(SIGUSR1), 0, time(&wrong), SET_LEN),
        );
        say(b"    it's still there ", take(only(SIGUSR1)));
    }
    let set = only(SIGUSR1);
    let good = &raw const set as u64;
    let at_once = time(&AT_ONCE);
    title(b"wrong lengths and addresses, and there is a signal");
    for (words, set, info, time, len) in [
        (&b"  length 0 "[..], good, 0, at_once, 0),
        (b"  length 4 ", good, 0, at_once, 4),
        (b"  length 16 ", good, 0, at_once, 16),
        (b"  length 2^32 + 8 ", good, 0, at_once, HIGH | 8),
        (b"  a set nowhere ", NOWHERE, 0, at_once, SET_LEN),
        (b"  no set ", 0, 0, at_once, SET_LEN),
        (b"  a set nowhere, and length 4 ", NOWHERE, 0, at_once, 4),
        (b"  a time nowhere ", good, 0, NOWHERE, SET_LEN),
        (b"  a time in the kernel ", good, 0, KERNELS, SET_LEN),
        (
            b"  a time and what it tells nowhere ",
            good,
            NOWHERE,
            NOWHERE,
            SET_LEN,
        ),
        (b"  what it tells nowhere ", good, NOWHERE, at_once, SET_LEN),
        (b"  in the kernel ", good, KERNELS, at_once, SET_LEN),
        (
            b"  where one may only read ",
            good,
            READ_ONLY.as_ptr() as u64,
            at_once,
            SET_LEN,
        ),
    ] {
        send(SIGUSR1);
        say(words, call(RT_SIGTIMEDWAIT, [set, info, time, len]));
        say(b"    it's still there ", take(only(SIGUSR1)));
    }
    say(b"  written there ", changed_where_one_may_only_read());
    title(b"there is none");
    say(
        b"  what it tells nowhere ",
        wait(only(SIGUSR1), NOWHERE, at_once, SET_LEN),
    );
    let mut place = Memory([OLD; PAGE]);
    let info = place.0.as_mut_ptr() as u64;
    say(b"  bytes that it writes then ", {
        take(only(SIGUSR1));
        wait(only(SIGUSR1), info, at_once, SET_LEN);
        changed(&place.0)
    });
    send(SIGUSR1);
    say(
        b"there is one ",
        wait(only(SIGUSR1), info, at_once, SET_LEN),
    );
    say(
        b"  bytes behind the first 128 ",
        changed(&place.0[size_of::<Info>()..]),
    );
}

fn sleeps() {
    const CLOCK_GETTIME: u64 = if cfg!(target_arch = "x86_64") {
        228
    } else {
        113
    };
    const CLOCK_MONOTONIC: u64 = 1;
    let now = || {
        let mut now = [0i64; 2];
        must(call(CLOCK_GETTIME, [CLOCK_MONOTONIC, &raw mut now as u64]));
        now[0] * 1_000_000_000 + now[1]
    };
    block_only(EVERY_ONE);
    Action::plain(DEFAULT).set(SIGCHLD);
    let begin = now();
    say(
        b"20 milliseconds, and nothing comes ",
        wait(only(SIGUSR1), 0, time(&[0, 20_000_000]), SET_LEN),
    );
    say(
        b"  so much time has passed ",
        (now() - begin >= 20_000_000).into(),
    );
    let mut info = Info::EMPTY;
    let place = &raw mut info as u64;
    let parent = me();
    title(b"a child sends a signal with 5, and ends with 6");
    // It may do so before its parent waits, or after that. That makes no difference. But if it can't, its parent waits in vain.
    must(queue(parent, 0, 0));
    let child = fork();
    if child == 0 {
        must(queue(parent, 40, 5));
        exit(6)
    }
    say(
        b"  a long time ",
        wait(only(40), place, time(&LONG), SET_LEN),
    );
    info.say(child);
    say(b"      with ", info.value as i64);
    say(
        b"  for ever, for SIGCHLD ",
        wait(only(SIGCHLD), place, FOR_EVER, SET_LEN),
    );
    info.say(child);
    say(b"      status ", i64::from(info.value as i32));
    say(b"  its end ", end_of(child).into());
    title(b"SIGUSR2 comes again and again, and has a handler. SIGUSR1 doesn't come");
    for (words, flags) in [
        (&b"  "[..], SA_RESTORER),
        (b"  with SA_RESTART ", SA_RESTORER | SA_RESTART),
    ] {
        Action {
            handler: nothing as *const () as u64,
            flags,
            ..Action::heard(0)
        }
        .set(SIGUSR2);
        block_only(!only(SIGUSR2));
        for (more, time) in [
            (&b"for ever "[..], FOR_EVER),
            (b"a long time ", time(&LONG)),
        ] {
            title(words);
            let caller = Caller::new(SIGUSR2);
            let answer = wait(only(SIGUSR1), 0, time, SET_LEN);
            caller.enough();
            say(more, answer);
        }
    }
    title(b"SIGUSR1 comes again and again. It isn't blocked, and has a handler");
    Action {
        handler: nothing as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGUSR1);
    block_only(NONE_AT_ALL);
    // Whatever comes before it sleeps goes to the handler.
    let caller = Caller::new(SIGUSR1);
    let answer = wait(only(SIGUSR1), 0, FOR_EVER, SET_LEN);
    caller.enough();
    say(b"  this call gets it ", answer);
    two_threads();
    either_of_two();
}
/// The first thread blocks a signal, and so does the second. But that one waits for it.
fn two_threads() {
    extern "C" fn waits(writer: u64) {
        // SAFETY: the first thread has put it there, and leaves it.
        let writer = unsafe { &*(writer as *const Writer) };
        for _ in 0..2 {
            writer.give(wait(only(SIGUSR1), 0, FOR_EVER, SET_LEN));
        }
    }
    title(b"a second thread waits for SIGUSR1, and both block it");
    block_only(EVERY_ONE);
    let (reader, writer) = Pipe::ends();
    let second = Thread::new(waits, &raw const writer as u64);
    say_must(b"  kill to the process ", call(KILL, [me(), SIGUSR1]));
    say(b"    the second thread gets ", reader.take());
    say_must(
        b"  tkill to the first thread ",
        call(TKILL, [must(call(GETTID, [])), SIGUSR1]),
    );
    title(b"    only the first one can take it");
    say(
        b"      it's there ",
        wait(only(SIGUSR1), 0, time(&AT_ONCE), SET_LEN),
    );
    say_must(b"  tkill to the second ", call(TKILL, [second.id, SIGUSR1]));
    say(b"    the second thread gets ", reader.take());
    second.join();
}

/// "Exactly one of the threads will actually receive the signal". Which of them is luck.
fn either_of_two() {
    extern "C" fn waits(writer: u64) {
        // SAFETY: the first thread has put it there, and leaves it.
        let writer = unsafe { &*(writer as *const Writer) };
        // When one of them gets it, Linux now and then wakes the other one too, with EINTR, and no handler has run. That is luck, so
        // it sleeps again.
        const EINTR: i64 = -4;
        let gets = loop {
            match wait(only(SIGUSR1), 0, FOR_EVER, SET_LEN) {
                EINTR => (),
                answer => break answer,
            }
        };
        writer.give(gets);
    }
    title(b"two threads wait for SIGUSR1, and it comes twice, one after the other");
    let (reader, writer) = Pipe::ends();
    let both = [(); 2].map(|()| Thread::new(waits, &raw const writer as u64));
    for words in [&b"  one of them gets "[..], b"  the other one gets "] {
        must(call(KILL, [me(), SIGUSR1]));
        say(words, reader.take());
    }
    both.into_iter().for_each(Thread::join);
    say_set(b"  waiting are ", waiting());
}

/// The thread that waits in this call, and what that has said.
static WAITS: AtomicU64 = AtomicU64::new(0);
static GETS: AtomicI64 = AtomicI64::new(0);
/// The thread that doesn't block SIGUSR1, and the one in which its handler has run.
static OPEN: AtomicU64 = AtomicU64::new(0);
static RUNS_IN: AtomicU64 = AtomicU64::new(0);
fn this_thread() -> u64 {
    must(call(GETTID, []))
}
/// The signal goes to the process. SIGUSR2 is only there to end this wait if the other thread has got SIGUSR1.
extern "C" fn waits_for_both(_: u64) {
    WAITS.store(this_thread(), SeqCst);
    let both = only(SIGUSR1) | only(SIGUSR2);
    // The others wait until this one sleeps there, so it may not just go on after an error.
    let gets = must(wait(both, 0, FOR_EVER, SET_LEN));
    GETS.store(gets as i64, SeqCst);
}
/// With a pipe it sleeps there until it is let go. Without one it sends the signal itself.
extern "C" fn has_it_open(pipe: u64) {
    block_only(!only(SIGUSR1));
    OPEN.store(this_thread(), SeqCst);
    if pipe != 0 {
        Reader(pipe).take();
        return;
    }
    until(|| WAITS.load(SeqCst) != 0 && is_in(&WAITS, RT_SIGTIMEDWAIT));
    must(call(KILL, [me(), SIGUSR1]));
    ends_the_wait()
}
/// Whether this thread sleeps in this call.
#[track_caller]
fn is_in(thread: &AtomicU64, wanted: u64) -> bool {
    match sleeps_in(me(), thread.load(SeqCst)) {
        Ok(call) => call == Some(wanted),
        Err(why) => stop(b"  nobody says where the thread is: ", why),
    }
}
/// Somebody has got SIGUSR1. If that wasn't the one that waits, it waits still.
fn ends_the_wait() {
    until(|| GETS.load(SeqCst) != 0 || RUNS_IN.load(SeqCst) != 0);
    if GETS.load(SeqCst) == 0 {
        must(call(TGKILL, [me(), WAITS.load(SeqCst), SIGUSR2]));
    }
}
/// It blocks all signals itself.
extern "C" fn sends_when_both_sleep(writer: u64) {
    until(|| {
        WAITS.load(SeqCst) != 0
            && OPEN.load(SeqCst) != 0
            && is_in(&WAITS, RT_SIGTIMEDWAIT)
            && is_in(&OPEN, READ)
    });
    must(call(KILL, [me(), SIGUSR1]));
    ends_the_wait();
    Writer(writer).give(1);
}
fn beside_an_open_one() {
    extern "C" fn runs(_: i32) {
        RUNS_IN.store(this_thread(), SeqCst);
    }
    Action {
        handler: runs as *const () as u64,
        ..Action::heard(SA_RESTART)
    }
    .set(SIGUSR1);
    let (reader, writer) = Pipe::ends();
    for (words, its, pipe) in [
        (
            &b"a third thread sends SIGUSR1 to the process, and both sleep"[..],
            true,
            reader.0,
        ),
        (
            b"the thread that doesn't block SIGUSR1 sends it to the process",
            false,
            0,
        ),
    ] {
        title(words);
        for (words, first_waits) in [
            (
                &b"  the first thread waits for it, and the second one doesn't block it"[..],
                true,
            ),
            (
                b"  the first thread doesn't block it, and the second one waits for it",
                false,
            ),
        ] {
            title(words);
            block_only(EVERY_ONE);
            for number in [&WAITS, &OPEN, &RUNS_IN] {
                number.store(0, SeqCst);
            }
            GETS.store(0, SeqCst);
            let sender = its.then(|| Thread::new(sends_when_both_sleep, writer.0));
            let second = if first_waits {
                let second = Thread::new(has_it_open, pipe);
                waits_for_both(0);
                second
            } else {
                let second = Thread::new(waits_for_both, 0);
                has_it_open(pipe);
                second
            };
            second.join();
            sender.into_iter().for_each(Thread::join);
            let gets = GETS.load(SeqCst);
            say(b"    the call gets it ", (gets == SIGUSR1 as i64).into());
            let runs = RUNS_IN.load(SeqCst);
            say(b"    a handler has run ", (runs != 0).into());
            let open = OPEN.load(SeqCst);
            say(
                b"      in the thread that doesn't block it ",
                (runs == open).into(),
            );
            say_set(b"    waiting are ", waiting());
        }
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            what_is_there();
            mistakes();
        }
        b"sleeps" => sleeps(),
        b"open" => beside_an_open_one(),
        _ => no_such_part(),
    }
}
