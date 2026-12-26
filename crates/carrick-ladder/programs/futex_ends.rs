#![no_std]
#![no_main]

//! Sleepers that will never come back. futex(2) says how many a wake reaches, but not whether one counts that has been killed, or that is
//! stopped. If it did, a wake for one would go to the dead, and the others would sleep on.
//!
//! - `futex_ends` asks about processes that are killed, that end, or that run another program.
//! - `futex_ends stopped` asks about a process that is stopped while it sleeps.

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_futex;
mod shared_signals;
use shared::*;
use shared_futex::*;
use shared_signals::*;

const REQUEUE: u64 = 3;
/// Two numbers that this process has together with its children.
#[track_caller]
fn numbers() -> [u64; 2] {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let at = must(call(
        MMAP,
        [0, PAGE as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0],
    ));
    [at, at + 64]
}
/// A child of this process sleeps there.
#[track_caller]
fn sleeper(at: u64) -> Asleep {
    Asleep::process([at, 0, 0, 0, 0, 0])
}
fn say_there(at: u64) {
    say(b"  so many sleep there ", sleep_at(at, 0))
}

fn killed() {
    title(b"two children sleep, and the first one is killed");
    let [at, other] = numbers();
    let (first, second) = (sleeper(at), sleeper(at));
    must(call(KILL, [first.child(), SIGKILL]));
    say(b"  its end ", end_of(first.child()).into());
    say_there(at);
    say(b"  a wake for one reaches ", wake(at, 0, 1));
    say(b"    the other one's call says ", second.answer());

    title(b"a child is moved to another number, and killed");
    let (first, second) = (sleeper(at), sleeper(at));
    let moved = call(FUTEX, [at, REQUEUE, 0, ALL, other]);
    say(b"  moved ", moved);
    must(call(KILL, [first.child(), SIGKILL]));
    say(b"  its end ", end_of(first.child()).into());
    say_there(other);
    say(b"  a wake for one reaches ", wake(other, 0, 1));
    say(b"    the other one's call says ", second.answer());
}

/// A child with three threads that sleep there. Then its first thread does this.
#[track_caller]
fn three_sleep(at: u64, does: impl Fn()) -> u64 {
    let child = fork();
    if child == 0 {
        let threads = [0; 3].map(|_| Asleep::thread([at, 0, 0, 0, 0, 0]));
        say(
            b"  its threads sleep ",
            threads.iter().filter(|one| one.said().is_none()).count() as i64,
        );
        does();
        exit(97)
    }
    child
}
fn end_together(start: &Start) {
    title(b"a child with three threads that sleep ends with `exit_group`");
    let [at, _] = numbers();
    let child = three_sleep(at, || exit(3));
    say(b"  its end ", end_of(child).into());
    say_there(at);
    say(b"  a wake reaches ", wake(at, 0, ALL));

    title(b"it runs another program, which waits");
    let (is_there, may_end) = (Pipe::new(), Pipe::new());
    let child = three_sleep(at, || {
        const DUP3: u64 = number(292, 24);
        for (from, to) in [
            (is_there.writer().0, IS_THERE.0),
            (may_end.reader().0, MAY_END.0),
        ] {
            must(call(DUP3, [from, to]));
        }
        again(start.path, c"after")
    });
    // It says so itself. So its threads have gone at `execve`, and not when their process ends.
    is_there.reader().take();
    say_there(at);
    say(b"  a wake reaches ", wake(at, 0, ALL));
    may_end.writer().give(1);
    say(b"  its end ", end_of(child).into());
}
/// Where the other program finds its two pipes.
const IS_THERE: Writer = Writer(10);
const MAY_END: Reader = Reader(11);
fn after() -> ! {
    IS_THERE.give(1);
    MAY_END.take();
    exit(4)
}

/// A stop ends the sleep. Once the child goes on, it makes the call again.
fn stopped() {
    const WUNTRACED: u64 = 2;
    for (words, number) in [
        (&b"a child sleeps, and is stopped"[..], 0u32),
        (b"the same, and the number changes before it goes on", 1),
    ] {
        title(words);
        let [at, _] = numbers();
        let one = sleeper(at);
        let child = one.child();
        must(call(KILL, [child, SIGSTOP]));
        let mut status = 0u32;
        must(call(WAIT4, [child, &raw mut status as u64, WUNTRACED]));
        say(b"  its parent hears ", status.into());
        say_there(at);
        say(b"  a wake reaches ", wake(at, 0, ALL));
        say(b"    its call has come back ", one.said().is_some().into());
        // SAFETY: the memory is there, and everybody uses it as this.
        unsafe { &*(at as *const AtomicU32) }.store(number, Ordering::SeqCst);
        must(call(KILL, [child, SIGCONT]));
        if number == 0 {
            until(|| must(sleep_at(at, 0)) == 1 || one.said().is_some());
            title(b"  it goes on");
            say_there(at);
            say(b"  a wake reaches ", wake(at, 0, ALL));
        }
        say(b"  its call says ", one.answer());
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            killed();
            end_together(&start);
        }
        b"after" => after(),
        b"stopped" => stopped(),
        _ => no_such_part(),
    }
}
