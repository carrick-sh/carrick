#![no_std]
#![no_main]

//! tkill(2) and tgkill(2): a signal for one thread. The page doesn't say which mistake wins, nor what a thread hears first if one
//! signal is for it and one for its process. Real Linux has answered that.
//!
//! - `tkill` asks about the calls themselves.
//! - `tkill threads` asks which of two threads hears a signal.
//!
//! EPERM depends on who runs this, and EAGAIN on how many signals wait for all the processes of a user.

use core::sync::atomic::{AtomicU64, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x100_0000;

fn tkill(thread: u64, signal: u64) -> i64 {
    call(TKILL, [thread, signal])
}
fn tgkill(process: u64, thread: u64, signal: u64) -> i64 {
    call(TGKILL, [process, thread, signal])
}
fn me() -> u64 {
    must(call(GETPID, []))
}
fn my_thread() -> u64 {
    must(call(GETTID, []))
}

fn the_calls() {
    block_only(NONE_AT_ALL);
    let (process, thread) = (me(), my_thread());
    say(
        b"the first thread has the number of its process ",
        is(thread as i64, process),
    );
    title(b"tkill, and no signal");
    let (minus_one, smallest) = (-1i64 as u64, i32::MIN as u64);
    for (words, thread) in [
        (&b"  this thread "[..], thread),
        (b"  nobody ", NOBODY),
        (b"  0 ", 0),
        (b"  -1 ", minus_one),
        (b"  the smallest number ", smallest),
        (b"  2^32 and this thread ", HIGH | thread),
    ] {
        say(words, tkill(thread, 0));
        say(b"    and a signal that there isn't ", tkill(thread, 65));
    }
    title(b"signals");
    for (words, signal) in [
        (&b"  -1 "[..], minus_one),
        (b"  2^31 ", 1 << 31),
        (b"  2^32 ", HIGH),
    ] {
        say(words, tkill(thread, signal));
    }
    title(b"tgkill, and no signal");
    for (words, process, thread) in [
        (&b"  this process and this thread "[..], process, thread),
        (b"  this process and nobody ", process, NOBODY),
        (b"  nobody and this thread ", NOBODY, thread),
        (b"  this process and 0 ", process, 0),
        (b"  this process and -1 ", process, minus_one),
        (b"  0 and this thread ", 0, thread),
        (b"  -1 and this thread ", minus_one, thread),
        (b"  2^32 more, both of them ", HIGH | process, HIGH | thread),
    ] {
        say(words, tgkill(process, thread, 0));
        say(
            b"    and a signal that there isn't ",
            tgkill(process, thread, 65),
        );
    }
    title(b"what a handler hears");
    Action::heard(0).set(SIGUSR1);
    say(b"  tkill ", tkill(thread, SIGUSR1));
    heard(|info, _| info.say(process));
    say(b"  tgkill ", tgkill(process, thread, SIGUSR1));
    heard(|info, _| info.say(process));
    title(b"another process");
    // It has to be so before there is a child, because the signal may be faster than the child.
    Action::plain(DEFAULT).set(SIGUSR1);
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        pipe.writer().give(1);
        exit(Pipe::silent().read_to(&mut 0).unsigned_abs())
    }
    pipe.reader().take();
    say(b"  its first thread, and no signal ", tkill(child, 0));
    say(b"    with its process ", tgkill(child, child, 0));
    say(b"    with this process ", tgkill(process, child, 0));
    say_must(b"  SIGUSR1 ", tkill(child, SIGUSR1));
    must(call(WAITID, [1, child, 0, WEXITED | WNOWAIT]));
    title(b"  it has ended, and nobody has waited for it");
    say(b"    no signal ", tkill(child, 0));
    say(b"    SIGUSR1 ", tkill(child, SIGUSR1));
    say(
        b"    SIGUSR1 with its process ",
        tgkill(child, child, SIGUSR1),
    );
    say(b"  its end ", (end_of(child) & !128).into());
    say(
        b"  somebody has waited for it, and no signal ",
        tkill(child, 0),
    );
    say(b"    with its process ", tgkill(child, child, 0));
}
/// One signal waits for the process, and one for its thread. A standard signal waits only once in each place.
fn one_for_each() {
    title(b"SIGUSR1 is blocked. It comes twice for the process, and twice for the thread");
    Action::heard(0).set(SIGUSR1);
    block_only(only(SIGUSR1));
    for _ in 0..2 {
        must(call(KILL, [me(), SIGUSR1]));
        must(tkill(my_thread(), SIGUSR1));
    }
    block_only(NONE_AT_ALL);
    let comes = || {
        say(b"  heard ", how_many());
        heard(|info, _| say(b"    code ", info.code.into()));
    };
    comes();
    title(b"no signal may wait with what is told: RLIMIT_SIGPENDING is 0");
    Action::heard(0).set(40);
    limit(RLIMIT_SIGPENDING, 0);
    for signal in [SIGUSR1, 40] {
        say(b"  signal ", signal as i64);
        say(b"    tkill ", tkill(my_thread(), signal));
        say(b"    tgkill ", tgkill(me(), my_thread(), signal));
        comes();
    }
}

/// Which thread hears a signal is told here.
static TELLS: AtomicU64 = AtomicU64::new(0);
extern "C" fn hears(_: i32) {
    // SAFETY: whoever sets this handler has put an end of a pipe there before, and leaves it.
    let writer = unsafe { &*(TELLS.load(Ordering::SeqCst) as *const Writer) };
    writer.give(my_thread() as i64);
}
/// What the second thread does when somebody tells it to.
const BLOCK_IT: i64 = 1;
const DON_T_BLOCK_IT: i64 = 2;
const END: i64 = 3;
struct Second {
    told: Reader,
    done: Writer,
}
extern "C" fn second(with: u64) {
    // SAFETY: that is what `threads` gives it, and it stays there as long as this thread.
    let Second { told, done } = unsafe { &*(with as *const Second) };
    loop {
        // It sleeps here, and SA_RESTART lets it go on with that.
        match told.take() {
            BLOCK_IT => block_only(only(SIGUSR1)),
            DON_T_BLOCK_IT => block_only(NONE_AT_ALL),
            _ => return,
        }
        done.give(0);
    }
}
fn threads() {
    const SA_RESTART: u64 = 0x1000_0000;
    let (told, tell) = Pipe::ends();
    let (wait, done) = Pipe::ends();
    let (who, writer) = Pipe::ends();
    TELLS.store(&raw const writer as u64, Ordering::SeqCst);
    Action {
        handler: hears as *const () as u64,
        flags: SA_RESTORER | SA_RESTART,
        ..Action::heard(0)
    }
    .set(SIGUSR1);
    let both = Second { told, done };
    block_only(only(SIGUSR1));
    let thread = Thread::new(second, &raw const both as u64);
    let id = thread.id;
    let (process, first) = (me(), my_thread());
    let the_second = |does: i64| {
        tell.give(does);
        wait.take();
    };
    // Waits until somebody has heard it: 1 or 2.
    let say_who = || {
        let who = who.take() as u64;
        let which = if who == first {
            1
        } else if who == id {
            2
        } else {
            0
        };
        say(b"    it comes to thread ", which);
    };
    // If a signal came to this thread here, a line too much would follow below.
    let the_first_would_hear = || {
        block_only(NONE_AT_ALL);
        block_only(only(SIGUSR1));
    };
    title(b"two threads, and both block SIGUSR1");
    say_must(b"  tkill to the second ", tkill(id, SIGUSR1));
    title(b"    the first one unblocks it, and then the second");
    the_first_would_hear();
    the_second(DON_T_BLOCK_IT);
    say_who();
    the_second(BLOCK_IT);
    say_must(b"  tgkill to the first ", tgkill(process, first, SIGUSR1));
    title(b"    the second one unblocks it, and then the first");
    the_second(DON_T_BLOCK_IT);
    the_second(BLOCK_IT);
    the_first_would_hear();
    say_who();
    say_must(b"  kill to the process ", call(KILL, [process, SIGUSR1]));
    title(b"    the second one unblocks it, and then the first");
    the_second(DON_T_BLOCK_IT);
    the_second(BLOCK_IT);
    the_first_would_hear();
    say_who();
    say_must(b"  kill to the process ", call(KILL, [process, SIGUSR1]));
    title(b"    the first one unblocks it, and then the second");
    the_first_would_hear();
    the_second(DON_T_BLOCK_IT);
    say_who();
    title(b"the second one sleeps and doesn't block it, and the first one does");
    say_must(b"  kill to the process ", call(KILL, [process, SIGUSR1]));
    say_who();
    say_must(b"  tkill to the second ", tkill(id, SIGUSR1));
    say_who();
    the_second(BLOCK_IT);
    title(b"the first one doesn't block it, and the second one does");
    block_only(NONE_AT_ALL);
    say_must(b"  kill to the process ", call(KILL, [process, SIGUSR1]));
    say_who();
    title(b"the number of the second thread, and no signal");
    say(b"  tkill ", tkill(id, 0));
    say(b"  tgkill, with its process ", tgkill(process, id, 0));
    say(
        b"  tgkill, with its own number as the process ",
        tgkill(id, id, 0),
    );
    say(b"  kill ", call(KILL, [id, 0]));
    tell.give(END);
    thread.join();
    // What its number answers now is luck: Linux wakes whoever waits for a thread a little before the thread has gone.
    title(b"SIGTERM is for one thread of a child, and nobody handles it");
    let child = fork();
    if child == 0 {
        Action::plain(DEFAULT).set(SIGTERM);
        extern "C" fn sleeps(_: u64) {
            exit(Pipe::silent().read_to(&mut 0).unsigned_abs())
        }
        let thread = Thread::new(sleeps, 0);
        must(tkill(thread.id, SIGTERM));
        sleeps(0)
    }
    say(b"  the child ends with ", end_of(child).into());
}

fn main(start: Start) {
    match start.part {
        b"" => {
            the_calls();
            one_for_each();
        }
        b"threads" => threads(),
        _ => no_such_part(),
    }
}
