#![no_std]
#![no_main]

//! wait(2) in a process with several threads. The page says: "since Linux 2.4, a thread can, and by default will, wait on children of
//! other threads in the same thread group", and `__WNOTHREAD` is for whoever doesn't want that. It doesn't say who hears of a child that
//! two threads wait for, or what a sleeper hears whose last child somebody else has taken. Real Linux has answered that.
//!
//! Who of two gets a child is open, so nobody prints that: it says how many have got one, and how many heard of none.
//!
//! Nobody asks what becomes of a thread that waits for a group whose last child then moves to another one. On Linux it sleeps on, even
//! when that child has ended, and one that comes a little later hears ECHILD. A program can't make sure which of the two it is.
//!
//! - `wait4_threads` asks each question once.
//! - `wait4_threads crowd` lets six threads wait for many children that end at once.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const ECHILD: i64 = -10;
const ANY: u64 = -1i64 as u64;
const WNOTHREAD: u64 = 0x2000_0000;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 1 << 24;
const P_PID: u64 = 1;

/// A thread that waits, and what it has heard.
struct Waiter {
    whom: AtomicU64,
    options: AtomicU64,
    answer: AtomicI64,
    status: AtomicU32,
}
static WAITERS: [Waiter; 3] = [const {
    Waiter {
        whom: AtomicU64::new(0),
        options: AtomicU64::new(0),
        answer: AtomicI64::new(0),
        status: AtomicU32::new(0),
    }
}; 3];
static ABOUT_TO_WAIT: AtomicUsize = AtomicUsize::new(0);
/// So many threads wait like this. They sleep by now, or are about to. The answers are the same if one is late.
#[track_caller]
fn wait_here<const MANY: usize>(whom: u64, options: u64) -> [Thread; MANY] {
    extern "C" fn waits(which: u64) {
        let of = &WAITERS[which as usize];
        let mut status = 0u32;
        let (whom, options) = (
            of.whom.load(Ordering::SeqCst),
            of.options.load(Ordering::SeqCst),
        );
        ABOUT_TO_WAIT.fetch_add(1, Ordering::SeqCst);
        let answer = call(WAIT4, [whom, &raw mut status as u64, options]);
        of.answer.store(answer, Ordering::SeqCst);
        of.status.store(status, Ordering::SeqCst);
    }
    ABOUT_TO_WAIT.store(0, Ordering::SeqCst);
    let threads = core::array::from_fn(|which| {
        WAITERS[which].whom.store(whom, Ordering::SeqCst);
        WAITERS[which].options.store(options, Ordering::SeqCst);
        Thread::new(waits, which as u64)
    });
    until(|| ABOUT_TO_WAIT.load(Ordering::SeqCst) == MANY);
    a_moment();
    threads
}
/// What they have all heard, once they are done: how many got one of these children, how many heard that there is none, and the sum of
/// the ends they were told.
#[track_caller]
fn say_all<const MANY: usize>(threads: [Thread; MANY], children: &[u64]) {
    threads.into_iter().for_each(Thread::join);
    let heard = || {
        WAITERS[..MANY]
            .iter()
            .map(|of| of.answer.load(Ordering::SeqCst))
    };
    let got = heard()
        .filter(|&answer| children.iter().any(|&child| answer == child as i64))
        .count();
    let none = heard().filter(|&answer| answer == ECHILD).count();
    say(b"    have got one ", got as i64);
    say(b"    heard that there is none ", none as i64);
    say(
        b"    the ends together ",
        WAITERS[..MANY]
            .iter()
            .map(|of| i64::from(of.status.load(Ordering::SeqCst)))
            .sum(),
    );
    if got + none != MANY {
        heard().for_each(|answer| say(b"    an answer ", answer))
    }
}

/// A child that ends with this code when somebody says so, or when nobody can say it any more.
struct Child {
    id: u64,
    go: Writer,
}
impl Child {
    #[track_caller]
    fn new(code: u64) -> Child {
        let (hears, go) = Pipe::ends();
        let id = fork();
        if id == 0 {
            must(call(CLOSE, [go.0]));
            hears.take();
            exit(code)
        }
        hears.close();
        Child { id, go }
    }
    /// It ends now. Whoever waits for it hears of it.
    #[track_caller]
    fn ends(self) {
        self.go.give(1);
        self.go.close();
    }
}
/// A child of another thread, which has a place for the number.
static MADE: AtomicU64 = AtomicU64::new(0);
static STEP: AtomicU32 = AtomicU32::new(0);
extern "C" fn makes_one(code: u64) {
    let child = fork();
    if child == 0 {
        exit(code)
    }
    MADE.store(child, Ordering::SeqCst);
    STEP.store(1, Ordering::SeqCst);
}

fn whose_child_it_is() {
    title(b"another thread's child has ended");
    extern "C" fn makes_and_takes(code: u64) {
        makes_one(code);
        until(|| STEP.load(Ordering::SeqCst) == 2);
        let child = MADE.load(Ordering::SeqCst);
        say(
            b"  its own thread, with __WNOTHREAD ",
            is(call(WAIT4, [child, 0, WNOTHREAD]), child),
        );
    }
    let thread = Thread::new(makes_and_takes, 1);
    until(|| STEP.load(Ordering::SeqCst) == 1);
    let child = MADE.load(Ordering::SeqCst);
    has_ended(child);
    say(
        b"  this thread, with __WNOTHREAD ",
        call(WAIT4, [child, 0, WNOTHREAD]),
    );
    say(b"    for any child ", call(WAIT4, [ANY, 0, WNOTHREAD]));
    say(
        b"    and with WNOHANG ",
        call(WAIT4, [ANY, 0, WNOTHREAD | WNOHANG]),
    );
    let mut info = Info::EMPTY;
    let at = &raw mut info as u64;
    say(
        b"    waitid ",
        call(WAITID, [P_PID, child, at, WEXITED | WNOTHREAD]),
    );
    STEP.store(2, Ordering::SeqCst);
    thread.join();
    say(b"  then there is none ", call(WAIT4, [child]));

    STEP.store(0, Ordering::SeqCst);
    let thread = Thread::new(makes_one, 2);
    until(|| STEP.load(Ordering::SeqCst) == 1);
    let child = MADE.load(Ordering::SeqCst);
    say(b"  this thread, without it ", end_of(child).into());
    thread.join();

    title(b"a child whose own thread has gone");
    STEP.store(0, Ordering::SeqCst);
    let thread = Thread::new(makes_one, 3);
    let id = thread.id;
    thread.join();
    has_left(id);
    let child = MADE.load(Ordering::SeqCst);
    has_ended(child);
    let mut status = 0u32;
    let answer = call(WAIT4, [child, &raw mut status as u64, WNOTHREAD]);
    say(
        b"  the only thread left, with __WNOTHREAD ",
        is(answer, child),
    );
    say(b"    its end ", status.into());

    title(b"a thread isn't a child");
    static STAYS: AtomicU32 = AtomicU32::new(0);
    extern "C" fn stays(_: u64) {
        until(|| STAYS.load(Ordering::SeqCst) == 1)
    }
    let thread = Thread::new(stays, 0);
    for (words, options) in [
        (&b"  wait4 "[..], 0),
        (b"  with __WCLONE ", WCLONE),
        (b"  with __WALL ", WALL),
    ] {
        say(words, call(WAIT4, [thread.id, 0, options]))
    }
    STAYS.store(1, Ordering::SeqCst);
    thread.join();
}

fn several_wait() {
    title(b"two threads wait for one child");
    title(b"  by its number");
    let child = Child::new(1);
    let (id, waiters) = (child.id, wait_here::<2>(child.id, 0));
    child.ends();
    say_all(waiters, &[id]);
    title(b"  for any");
    let child = Child::new(2);
    let (id, waiters) = (child.id, wait_here::<2>(ANY, 0));
    child.ends();
    say_all(waiters, &[id]);

    title(b"three threads wait for any, and two children end");
    let children = [Child::new(1), Child::new(2)];
    let (ids, waiters) = (
        children.each_ref().map(|child| child.id),
        wait_here::<3>(ANY, 0),
    );
    children.into_iter().for_each(Child::ends);
    say_all(waiters, &ids);

    title(b"two threads look with WNOWAIT, and leave it there");
    let child = Child::new(4);
    let id = child.id;
    static WHOM: AtomicU64 = AtomicU64::new(0);
    static LOOKED: AtomicU32 = AtomicU32::new(0);
    extern "C" fn looks(_: u64) {
        let mut info = Info::EMPTY;
        let at = &raw mut info as u64;
        ABOUT_TO_WAIT.fetch_add(1, Ordering::SeqCst);
        must(call(
            WAITID,
            [P_PID, WHOM.load(Ordering::SeqCst), at, WEXITED | WNOWAIT],
        ));
        if info.signal == SIGCHLD as i32 {
            LOOKED.fetch_add(1, Ordering::SeqCst);
        }
    }
    WHOM.store(id, Ordering::SeqCst);
    ABOUT_TO_WAIT.store(0, Ordering::SeqCst);
    let both = [0; 2].map(|_| Thread::new(looks, 0));
    until(|| ABOUT_TO_WAIT.load(Ordering::SeqCst) == 2);
    a_moment();
    child.ends();
    both.into_iter().for_each(Thread::join);
    say(
        b"    have heard of it ",
        LOOKED.load(Ordering::SeqCst).into(),
    );
    say(b"    its end ", end_of(id).into());
}

/// What a thread that sleeps hears of what another one does meanwhile.
fn meanwhile() {
    title(b"a thread waits for any child. Another thread");
    title(b"  makes one more, which ends first");
    let stays = Child::new(1);
    let waiters = wait_here::<1>(ANY, 0);
    let child = Child::new(2);
    let id = child.id;
    child.ends();
    say_all(waiters, &[id]);
    let id = stays.id;
    stays.ends();
    ended(id, 1);

    title(b"  ignores SIGCHLD, and then its last child ends");
    let child = Child::new(3);
    let (id, waiters) = (child.id, wait_here::<1>(ANY, 0));
    Action::plain(IGNORE).set(SIGCHLD);
    child.ends();
    say_all(waiters, &[id]);
    Action::plain(DEFAULT).set(SIGCHLD);

    title(b"  waits for that child by its number");
    let child = Child::new(4);
    let (id, waiters) = (child.id, wait_here::<1>(ANY, 0));
    child.ends();
    // Either of them gets it, and the other one hears of none.
    let mut status = 0u32;
    let answer = call(WAIT4, [id, &raw mut status as u64, 0]);
    waiters.into_iter().for_each(Thread::join);
    let other = WAITERS[0].answer.load(Ordering::SeqCst);
    let (this, that) = (answer == id as i64, other == id as i64);
    say(b"    one has got it ", (this != that).into());
    say(b"    the other heard ", if this { other } else { answer });
    say(
        b"    the ends together ",
        i64::from(status + WAITERS[0].status.load(Ordering::SeqCst)),
    );

    title(b"a thread waits for a group. Another thread");
    let stays = Child::new(5);
    must(call(SETPGID, [stays.id, stays.id]));
    title(b"  moves a child there, and that ends");
    let child = Child::new(7);
    let waiters = wait_here::<1>((stays.id as i64).wrapping_neg() as u64, 0);
    let id = child.id;
    must(call(SETPGID, [id, stays.id]));
    child.ends();
    say_all(waiters, &[id]);
    let id = stays.id;
    stays.ends();
    ended(id, 5);
}

/// Six threads each wait until there is no child left. Every child is heard of once, whoever makes it, and with its own code.
fn crowd() {
    const ROUNDS: u64 = 50;
    const CHILDREN: u64 = 30;
    static GOT: AtomicU32 = AtomicU32::new(0);
    static CODES: AtomicU32 = AtomicU32::new(0);
    static WRONG: AtomicU32 = AtomicU32::new(0);
    extern "C" fn waits(_: u64) {
        loop {
            let mut status = 0u32;
            match call(WAIT4, [ANY, &raw mut status as u64, 0]) {
                ECHILD => return,
                answer if answer > 0 => {
                    GOT.fetch_add(1, Ordering::SeqCst);
                    CODES.fetch_add(status >> 8, Ordering::SeqCst);
                }
                _ => {
                    WRONG.fetch_add(1, Ordering::SeqCst);
                    return;
                }
            }
        }
    }
    title(b"six threads wait for thirty children that end at once");
    for _ in 0..ROUNDS {
        // They all end when their parent has closed its end.
        let (hears, go) = Pipe::ends();
        for code in 0..CHILDREN {
            if fork() == 0 {
                must(call(CLOSE, [go.0]));
                hears.wait();
                exit(code)
            }
        }
        hears.close();
        let threads = [0; 6].map(|_| Thread::new(waits, 0));
        go.close();
        threads.into_iter().for_each(Thread::join);
    }
    say(
        b"  children, in all rounds ",
        GOT.load(Ordering::SeqCst).into(),
    );
    say(
        b"  their codes together ",
        CODES.load(Ordering::SeqCst).into(),
    );
    say(b"  other answers ", WRONG.load(Ordering::SeqCst).into());

    title(b"three threads each make children, and wait for any");
    static DONE: AtomicU32 = AtomicU32::new(0);
    static NONE: AtomicU32 = AtomicU32::new(0);
    extern "C" fn makes_and_waits(_: u64) {
        for _ in 0..ROUNDS * 4 {
            if fork() == 0 {
                exit(1)
            }
            // Another thread may have taken this one, and this thread takes another one's. Or there is none just now.
            let mut status = 0u32;
            match call(WAIT4, [ANY, &raw mut status as u64, 0]) {
                ECHILD => NONE.fetch_add(1, Ordering::SeqCst),
                answer if answer > 0 && status == 0x100 => DONE.fetch_add(1, Ordering::SeqCst),
                _ => WRONG.fetch_add(1, Ordering::SeqCst),
            };
        }
    }
    [0; 3]
        .map(|_| Thread::new(makes_and_waits, 0))
        .into_iter()
        .for_each(Thread::join);
    say(
        b"  nobody heard of none ",
        (NONE.load(Ordering::SeqCst) == 0).into(),
    );
    say(b"  children ", DONE.load(Ordering::SeqCst).into());
    say(b"  other answers ", WRONG.load(Ordering::SeqCst).into());
    say(b"  then there is none ", call(WAIT4, [ANY]));
}

fn main(start: Start) {
    match start.part {
        b"" => {
            whose_child_it_is();
            several_wait();
            meanwhile();
        }
        b"crowd" => crowd(),
        _ => no_such_part(),
    }
}
