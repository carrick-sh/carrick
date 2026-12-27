#![no_std]
#![no_main]

//! execve(2) in a process with several threads: "All threads other than the calling thread are destroyed", and the new program has the
//! process's number, whichever thread has asked. Real Linux says what the page leaves open: what the new program finds of its old
//! threads, whose signals are left, and what a call that fails leaves of the others.
//!
//! - `execve_threads` asks while the others sleep in calls or compute: [`Sleepers`].
//! - `execve_threads fails` asks what becomes of them if there is no new program.
//! - `execve_threads takes-turns` and `execve_threads fails-in-turns` ask the same, and nobody computes for long: [`TAKE_TURNS`].
//! - `execve_threads together` asks what comes of two threads that do it at once, and of one that does it beside a `fork` or the end of
//!   the process. Which of them is first is luck. So it asks many times, and only for what holds in each case.
//! - `execve_threads pair-…` asks once for one of these pairs: [`PAIRS`]. That is short enough for a test that makes it stumble at each place.
//!
//! What becomes of the place where a thread has its number is for `set_tid_address`, and of its locks for `robust_ends`.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const DUP3: u64 = number(292, 24);
/// Numbers for the new program are in the pipe that ends here.
const FOR_LATER: u64 = 100;

/// Who runs the new program, and from where. A thread gets only one argument, so this is for all.
static PATH: AtomicU64 = AtomicU64::new(0);
fn path() -> &'static CStr {
    // SAFETY: `main` has put it there, and it stays.
    unsafe { *(PATH.load(Ordering::SeqCst) as *const &CStr) }
}
/// For the new program: these numbers. Whoever has written them has no end of the pipe left but that one.
#[track_caller]
fn hand_on(numbers: &[i64]) {
    let (reader, writer) = Pipe::ends();
    numbers.iter().for_each(|number| writer.give(*number));
    writer.close();
    must(call(DUP3, [reader.descriptor(), FOR_LATER, 0]));
    reader.close();
}
/// The next of the numbers.
#[track_caller]
fn handed() -> i64 {
    Reader(FOR_LATER).take()
}
/// Another thread does it, and this one sleeps for ever.
fn another_does(does: extern "C" fn(u64)) -> ! {
    Thread::new(does, 0);
    sleep()
}
/// `takes-turns` and `fails-in-turns` do what the program does with no argument and with `fails`. But no thread of theirs computes for as
/// long as the others want something, so with one CPU they run the same way each time, and a test can go to each of their places.
static TAKE_TURNS: AtomicBool = AtomicBool::new(false);
fn sleep() -> ! {
    let word = AtomicU32::new(0);
    loop {
        must(call(FUTEX, [&raw const word as u64]));
    }
}

/// The new program asks what is left. Before that, its process has given it its number, its parent's, and those of its threads.
fn beside_sleepers() {
    fn becomes_another() -> ! {
        let sleepers = Sleepers::begin(TAKE_TURNS.load(Ordering::SeqCst));
        let me = must(call(GETPID, []));
        let mut numbers = [0; Sleepers::ALL + 4];
        numbers[0] = me as i64;
        numbers[1] = must(call(GETPPID, [])) as i64;
        numbers[2] = must(call(GETTID, [])) as i64;
        numbers[3] = sleepers.child as i64;
        for (place, thread) in numbers[4..].iter_mut().zip(&sleepers.threads) {
            *place = thread.id as i64
        }
        hand_on(&numbers);
        again(path(), c"after")
    }
    extern "C" fn does(_: u64) {
        becomes_another()
    }
    // Whatever the parent hears of the child comes later.
    block_only(only(SIGCHLD));
    for (words, by_another) in [
        (&b"the first thread runs another program"[..], false),
        (b"another thread does", true),
    ] {
        title(words);
        let (ready, is_ready) = Pipe::ends();
        let (go, goes) = Pipe::ends();
        let child = fork();
        if child == 0 {
            goes.close();
            ready.close();
            must(call(DUP3, [is_ready.descriptor(), IS_READY, 0]));
            must(call(DUP3, [go.descriptor(), GO, 0]));
            if by_another {
                another_does(does)
            }
            becomes_another()
        }
        go.close();
        is_ready.close();
        ready.take();
        say(
            b"  its parent waits, and nothing has happened ",
            not_yet(child),
        );
        say_set(b"    signals that have come ", waiting());
        goes.give(0);
        ended(child, 3);
        say_set(b"  it ends, and these have come ", waiting());
        // It does nothing by itself, so it goes when nobody blocks it.
        block_only(NONE_AT_ALL);
        block_only(only(SIGCHLD));
    }
    block_only(NONE_AT_ALL);
}
/// The ends that the new program has to its parent.
const IS_READY: u64 = 101;
const GO: u64 = 102;
fn after() {
    let (process, parent, old, child) = (handed(), handed(), handed(), handed());
    let me = must(call(GETPID, [])) as i64;
    say(
        b"  the new program has the process's number ",
        (me == process).into(),
    );
    say(
        b"    and its thread too ",
        (must(call(GETTID, [])) as i64 == me).into(),
    );
    say(
        b"    its parent is the same ",
        (must(call(GETPPID, [])) as i64 == parent).into(),
    );
    let is_there = |thread: i64| call(TGKILL, [me as u64, thread as u64, 0]);
    if old != process {
        say(
            b"  whoever has asked had another number before. Has anybody now ",
            is_there(old),
        );
    }
    let mut there = 0;
    for _ in 0..Sleepers::ALL {
        there += i64::from(is_there(handed()) != -3)
    }
    say(b"  so many of the others are there ", there);
    // Its end came when nobody had the other end of its pipe any more. So this doesn't wait for long.
    say(
        b"  its child is its child still, and has ended ",
        is(call(WAIT4, [child as u64]), child as u64),
    );
    Writer(IS_READY).give(0);
    Reader(GO).take();
    exit(3)
}

/// Signals that are blocked, and some that have come: for the process, for the thread that runs the new program, and for the first one.
fn whose_signals() {
    static SECOND: AtomicU64 = AtomicU64::new(0);
    static STEP: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn does(_: u64) {
        block_only(only(SIGUSR1) | only(SIGUSR2) | only(40));
        SECOND.store(must(call(GETTID, [])), Ordering::SeqCst);
        STEP.store(1, Ordering::SeqCst);
        until(|| STEP.load(Ordering::SeqCst) == 2);
        say_set(b"  the other one has waiting ", waiting());
        again(path(), c"signals")
    }
    title(b"the first thread blocks 10, 12, 15 and 40. Another one blocks 10, 12 and 40, and runs the new program");
    let child = fork();
    if child == 0 {
        Action::heard(0).set(SIGUSR2);
        Action::plain(IGNORE).set(SIGTERM);
        block_only(only(SIGUSR1) | only(SIGUSR2) | only(SIGTERM) | only(40));
        Thread::new(does, 0);
        until(|| STEP.load(Ordering::SeqCst) == 1);
        let me = must(call(GETPID, []));
        must(call(KILL, [me, SIGUSR1]));
        must(call(TGKILL, [me, SECOND.load(Ordering::SeqCst), SIGUSR2]));
        must(call(TGKILL, [me, me, 40]));
        title(b"10 is for the process, 12 for the other thread, and 40 for the first one");
        say_set(b"  the first one has waiting ", waiting());
        STEP.store(2, Ordering::SeqCst);
        sleep()
    }
    ended(child, 0);
}
/// The new program has these.
fn signals_after() {
    say_set(b"  the new program blocks ", blocked());
    say_set(b"    waiting are ", waiting());
    let mut now = Action::UNKNOWN;
    for (words, signal, wanted) in [
        (
            &b"    12 had a handler, and now it does what it does by default "[..],
            SIGUSR2,
            DEFAULT,
        ),
        (b"    15 was ignored, and is still ", SIGTERM, IGNORE),
    ] {
        let at = &raw mut now as u64;
        must(call(RT_SIGACTION, [signal, 0, at, SET_LEN]));
        say(words, (now.handler == wanted).into());
    }
}

/// There is no new program, so everybody goes on as before.
fn fails() {
    /// One text can't be longer than 32 pages.
    static mut LONG: Memory<{ 33 * PAGE }> = Memory([0; 33 * PAGE]);
    fn tries() {
        let sleepers = Sleepers::begin(TAKE_TURNS.load(Ordering::SeqCst));
        let me = must(call(GETPID, []));
        let mine = must(call(GETTID, []));
        let is_there = |thread: u64| i64::from(call(TGKILL, [me, thread, 0]) == 0);
        let nothing = [0u64];
        // It's far more than a thread's stack has room for, so it's written where it stays.
        // SAFETY: it's as long as that, and nobody looks at it before.
        unsafe { (&raw mut LONG).cast::<u8>().write_bytes(b'x', 33 * PAGE) };
        let long = [&raw const LONG as u64, 0];
        for (words, path, arguments) in [
            (
                &b"  there is no such program "[..],
                c"/none".as_ptr() as u64,
                nothing.as_ptr(),
            ),
            (b"  it is a folder ", c"/".as_ptr() as u64, nothing.as_ptr()),
            (b"  its name is nowhere ", NOWHERE, nothing.as_ptr()),
            (
                b"  an argument is too long ",
                path().as_ptr() as u64,
                long.as_ptr(),
            ),
        ] {
            say(words, call(EXECVE, [path, arguments as u64]));
            say(
                b"    this thread has its number still ",
                is(call(GETTID, []), mine),
            );
            let there = sleepers.threads.iter().map(|thread| is_there(thread.id));
            say(b"    so many of the others are there ", there.sum());
            say(
                b"    so many sleep at the futex ",
                Sleepers::on_the_number() as i64,
            );
        }
        exit(5)
    }
    extern "C" fn does(_: u64) {
        tries()
    }
    title(b"the first thread tries to run another program");
    let child = fork();
    if child == 0 {
        tries()
    }
    ended(child, 5);
    title(b"another one does");
    let child = fork();
    if child == 0 {
        another_does(does)
    }
    ended(child, 5);
}

/// So often it asks for each pair.
const ROUNDS: usize = 25;
/// How many threads are about to do what they have to. Whoever comes last lets all of them go.
static AT_THE_LINE: AtomicUsize = AtomicUsize::new(0);
fn at_once(all: usize) {
    AT_THE_LINE.fetch_add(1, Ordering::SeqCst);
    // Nobody gives up the turn here, so that they go in the same moment. If there is only one CPU, somebody has to.
    let mut looks = 0u32;
    while AT_THE_LINE.load(Ordering::SeqCst) < all {
        looks += 1;
        if looks > 1000 {
            must(call(SCHED_YIELD, []));
        }
    }
}
extern "C" fn becomes_another(_: u64) {
    at_once(2);
    again(path(), c"begins")
}
/// The new program. It says that it is there.
fn begins() {
    Writer(IS_READY).give(1);
    exit(4)
}
/// The new program waits for all children of the old one, and says if one has ended otherwise than it should.
fn takes_children() {
    let mut status = 0u32;
    let mut some = 0;
    loop {
        match call(WAIT4, [u64::MAX, &raw mut status as u64]) {
            -10 => break,
            answer => must(answer),
        };
        if status != 0 {
            exit(97)
        }
        some += 1;
    }
    Writer(IS_READY).give((some > 0).into());
    exit(4)
}
/// How `wait4` says that the new program has ended.
const NEW_PROGRAM: u32 = 4 << 8;
/// What another thread does beside an `execve`.
struct Pair {
    /// As the program's argument has it.
    part: &'static [u8],
    title: &'static [u8],
    other: extern "C" fn(u64),
    /// How the other thread ends the process, if it does.
    its_end: Option<u32>,
}
const PAIRS: [Pair; 5] = [
    Pair {
        part: b"pair-execs",
        title: b"two threads run another program at once",
        other: becomes_another,
        its_end: None,
    },
    Pair {
        part: b"pair-ends",
        title: b"one does, and another one ends",
        other: ends,
        its_end: None,
    },
    Pair {
        part: b"pair-threads",
        title: b"one does, and another one makes threads",
        other: makes_threads,
        its_end: None,
    },
    Pair {
        part: b"pair-ends-all",
        title: b"one does, and another one ends the process with 7",
        other: ends_all,
        its_end: Some(7 << 8),
    },
    Pair {
        part: b"pair-kills",
        title: b"one does, and another one kills the process",
        other: kills,
        its_end: Some(SIGKILL as u32),
    },
];
fn together() {
    for pair in &PAIRS {
        pair.asks(ROUNDS)
    }
    beside_processes(ROUNDS)
}
/// One pair alone, and once. What the other thread makes is only a few then.
fn once(part: &[u8]) {
    SO_MANY.store(3, Ordering::SeqCst);
    match PAIRS.iter().find(|pair| pair.part == part) {
        Some(pair) => pair.asks(1),
        None if part == b"pair-processes" => beside_processes(1),
        None => no_such_part(),
    }
}
impl Pair {
    fn asks(&self, rounds: usize) {
        title(self.title);
        let [mut programs, mut fours, mut its_ends, mut others] = [0; 4];
        for _ in 0..rounds {
            let pipe = Pipe::new();
            let child = fork();
            if child == 0 {
                must(call(DUP3, [pipe.writer().descriptor(), IS_READY, 0]));
                Thread::new(self.other, 0);
                becomes_another(0)
            }
            let reader = pipe.reader();
            let status = end_of(child);
            let mut number = 0;
            let mut begun = 0;
            while reader.read_to(&mut number) == 8 {
                begun += 1
            }
            reader.close();
            programs += i64::from(begun == 1);
            // Whoever has ended the process has done so before there was a new program, or not at all.
            match (status, begun) {
                (NEW_PROGRAM, 1) => fours += 1,
                (end, 0) if Some(end) == self.its_end => its_ends += 1,
                _ => others += 1,
            }
        }
        if self.its_end.is_some() {
            // Who comes first is luck.
            say(
                b"  so often a new program has ended with 4, or there was none and it has ended that way ",
                fours + its_ends,
            );
        } else {
            say(b"  so often there was one new program ", programs);
            say(b"  so often it has ended with the new program's 4 ", fours);
        }
        say(b"  so often otherwise ", others);
    }
}
fn beside_processes(rounds: usize) {
    title(b"one does, and another one makes processes");
    let mut fine = 0;
    for _ in 0..rounds {
        let pipe = Pipe::new();
        let child = fork();
        if child == 0 {
            must(call(DUP3, [pipe.writer().descriptor(), IS_READY, 0]));
            Thread::new(makes_processes, 0);
            at_once(2);
            again(path(), c"takes-children")
        }
        let reader = pipe.reader();
        fine += reader.take();
        reader.close();
        ended(child, 4)
    }
    say(
        b"  so often the new program had them, and each has ended with 0 ",
        fine,
    );
}
extern "C" fn ends(_: u64) {
    at_once(2)
}
/// With one CPU, whoever comes to the line last goes on at once, and the other one would never begin its `execve`. So this lets it go first.
/// Then the two meet only if the `execve` has to wait for something, and a test can make it do that at each place.
fn once_it_has_begun() {
    at_once(2);
    must(call(SCHED_YIELD, []));
}
extern "C" fn ends_all(_: u64) {
    once_it_has_begun();
    exit(7)
}
extern "C" fn kills(_: u64) {
    once_it_has_begun();
    send(SIGKILL)
}
extern "C" fn makes_threads(_: u64) {
    extern "C" fn sleeps(_: u64) {
        sleep()
    }
    Thread::new(sleeps, 0);
    at_once(2);
    // If it had no end, a slow `execve` would meet a limit for all threads. While another thread is in `execve`, real Linux says
    // EAGAIN now and then, which no page tells. When it does is luck, so nobody prints it.
    for _ in 0..SO_MANY.load(Ordering::SeqCst) {
        let answer = clone_does(A_THREAD, [0; 3], sleeps, 0);
        if answer != -11 {
            must(answer);
        }
    }
}
/// How many threads or processes the other one makes.
static SO_MANY: AtomicUsize = AtomicUsize::new(50);
extern "C" fn makes_processes(_: u64) {
    for made in 0..SO_MANY.load(Ordering::SeqCst) {
        if fork() == 0 {
            exit(0)
        }
        if made == 0 {
            at_once(2)
        }
    }
}

fn main(start: Start) {
    PATH.store(&raw const start.path as u64, Ordering::SeqCst);
    TAKE_TURNS.store(start.part.ends_with(b"turns"), Ordering::SeqCst);
    match start.part {
        b"" | b"takes-turns" => {
            beside_sleepers();
            whose_signals();
        }
        b"after" => after(),
        b"signals" => signals_after(),
        b"fails" | b"fails-in-turns" => fails(),
        b"together" => together(),
        b"begins" => begins(),
        b"takes-children" => takes_children(),
        pair => once(pair),
    }
}
