#![no_std]
#![no_main]

//! Whose CPU clock a program may look at by its number, and what it shows. clock_getcpuclockid(3) and pthread_getcpuclockid(3) say that
//! there are such clocks. They leave open what a child's clock shows once it has ended, whose number stands for whom, and what
//! waitid(2) says of a child that it leaves there. The part `ended` asks about such a child, and the other part about those that live.
//!
//! No time is printed, only whether it's more or less than another one.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const CLOCK_GETTIME: u64 = number(228, 113);
const CLOCK_GETRES: u64 = number(229, 114);
const GETRUSAGE: u64 = number(98, 165);
const WAITID: u64 = number(247, 95);
const OF_ITS_CHILDREN: u64 = u64::MAX;
const PID: u64 = 1;
const ESRCH: i64 = -3;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 1 << 24;

/// The C library turns round the bits of a number, and puts three behind them. The lowest two say what counts.
fn clock(who: u64, kind: u64) -> u64 {
    !who << 3 | kind
}
/// Everything that counts as work, as clock_getcpuclockid(3) means it.
const ALL: u64 = 2;
/// Only the program's own.
const ITS_PROGRAMS: u64 = 1;
/// One thread's, and not a whole process's.
const A_THREADS: u64 = 4;
const MILLISECOND: i64 = 1_000_000;

/// The answer, and what it shows, in nanoseconds.
fn ask(asks: u64, clock: u64) -> (i64, i64) {
    let mut time = [0i64; 2];
    let answer = call(asks, [clock, time.as_mut_ptr() as u64]);
    (answer, time[0] * 1000 * MILLISECOND + time[1])
}
fn shows(clock: u64) -> i64 {
    let (answer, time) = ask(CLOCK_GETTIME, clock);
    must(answer);
    time
}
fn say_both(words: &[u8], clock: u64) {
    say(words, ask(CLOCK_GETTIME, clock).0);
    say(b"    how fine it is ", ask(CLOCK_GETRES, clock).0);
}
/// This thread works until its clock has gone on by so much.
fn works(milliseconds: i64) {
    const OF_THE_THREAD: u64 = 3;
    let until = shows(OF_THE_THREAD) + milliseconds * MILLISECOND;
    while shows(OF_THE_THREAD) < until {
        (0..100_000u32).for_each(|n| _ = core::hint::black_box(n))
    }
}
type Usage = [i64; 18];
/// Both times of it, in nanoseconds.
fn time_of(usage: &Usage) -> i64 {
    (usage[0] + usage[2]) * 1000 * MILLISECOND + (usage[1] + usage[3]) * 1000
}
fn of_children() -> i64 {
    let mut usage: Usage = [0; 18];
    must(call(
        GETRUSAGE,
        [OF_ITS_CHILDREN, usage.as_mut_ptr() as u64],
    ));
    time_of(&usage)
}

/// Waits for this child. One that something has killed has said nothing, so then this program stops.
fn has_ended(child: u64) {
    let end = end_of(child);
    if end & 0x7f != 0 {
        stop(b"  a child was killed: ", end.into())
    }
}

/// It works for 20 ms, and its own child for 200.
fn a_child_that_has_ended() {
    title(b"a child has ended, and so has its own child, which worked for much longer");
    let child = fork();
    if child == 0 {
        let its = fork();
        if its == 0 {
            works(200);
            exit(0)
        }
        has_ended(its);
        works(20);
        exit(0)
    }
    let mut usage: Usage = [0; 18];
    let waits = |options, usage: &mut Usage| {
        let args = [PID, child, 0, options, usage.as_mut_ptr() as u64];
        must(call(WAITID, args));
    };
    waits(WEXITED | WNOWAIT, &mut usage);
    let much = 200 * MILLISECOND;
    // Linux counts these in microseconds and in ticks, so they may be a little less than the clock.
    let nearly = much / 2;
    say(
        b"  whoever only looks hears of both ",
        (time_of(&usage) > nearly).into(),
    );
    say(
        b"  and they count for the parent ",
        (of_children() > nearly).into(),
    );
    say_both(b"  its clock is there ", clock(child, ALL));
    let its = shows(clock(child, ALL));
    say(
        b"  it shows its own work ",
        (its >= 20 * MILLISECOND).into(),
    );
    say(b"  and its child's ", (its >= much).into());
    say_both(b"  that of its thread ", clock(child, A_THREADS | ALL));
    usage = [0; 18];
    waits(WEXITED, &mut usage);
    say(
        b"  whoever waits hears of both ",
        (time_of(&usage) > nearly).into(),
    );
    say(
        b"  and they count for the parent ",
        (of_children() > nearly).into(),
    );
    say_both(b"  its clock is there ", clock(child, ALL));
}
fn what_counts() {
    title(b"each kind of clock, for this process, and then for this thread");
    works(20);
    let me = must(call(GETPID, []));
    for kind in 0..8 {
        let (answer, fine) = ask(CLOCK_GETRES, clock(me, kind));
        say(b"  ", ask(CLOCK_GETTIME, clock(me, kind)).0);
        say(b"    how fine it is ", answer);
        if answer == 0 {
            say(b"    a millisecond or more ", (fine >= MILLISECOND).into())
        }
    }
    let program = shows(clock(me, ITS_PROGRAMS));
    let all = shows(clock(me, ALL));
    // The first one is no finer than some milliseconds.
    let isnt_more = program <= all + 20 * MILLISECOND;
    say(
        b"  the program's part isn't more than all ",
        isnt_more.into(),
    );
}

static GOES_ON: AtomicU32 = AtomicU32::new(0);
static NUMBER: AtomicU64 = AtomicU64::new(0);
extern "C" fn another_thread(me: u64) {
    const GETTID: u64 = number(186, 178);
    let its = must(call(GETTID, []));
    title(b"a thread that isn't its process's first asks for a clock by");
    say_both(b"  its own number, as a process ", clock(its, ALL));
    say_both(
        b"  its own number, as a thread ",
        clock(its, A_THREADS | ALL),
    );
    say_both(
        b"  the first one's number, as a thread ",
        clock(me, A_THREADS | ALL),
    );
    say_both(b"  0, as a process ", clock(0, ALL));
    say_both(b"  0, as a thread ", clock(0, A_THREADS | ALL));
    NUMBER.store(its, SeqCst);
    until(|| GOES_ON.load(SeqCst) != 0)
}
fn threads() {
    let me = must(call(GETPID, []));
    let other = Thread::new(another_thread, me);
    until(|| NUMBER.load(SeqCst) != 0);
    let its = NUMBER.load(SeqCst);
    title(b"the first thread asks for a clock by");
    say_both(b"  the other one's number, as a process ", clock(its, ALL));
    say_both(
        b"  the other one's number, as a thread ",
        clock(its, A_THREADS | ALL),
    );
    let child = fork();
    if child == 0 {
        title(b"a child asks for a clock by");
        say_both(b"  its parent's number ", clock(me, ALL));
        say_both(
            b"  its parent's number, as a thread ",
            clock(me, A_THREADS | ALL),
        );
        say_both(b"  its parent's other thread's ", clock(its, ALL));
        say_both(b"  the same, as a thread ", clock(its, A_THREADS | ALL));
        exit(0)
    }
    has_ended(child);
    GOES_ON.store(1, SeqCst);
    other.join();
    // Its number is free a moment later.
    until(|| match call(TGKILL, [me, its, 0]) {
        0 => false,
        ESRCH => true,
        answer => stop(b"  tgkill ", answer),
    });
    title(b"the other thread has gone");
    say_both(b"  its clock ", clock(its, A_THREADS | ALL));
}

fn main(start: Start) {
    match start.part {
        b"" => {
            what_counts();
            threads()
        }
        b"ended" => a_child_that_has_ended(),
        _ => no_such_part(),
    }
}
