#![no_std]
#![no_main]

//! clock_gettime(2) and clock_getres(2): which clocks there are, that each goes on and none goes back, not even from one process to
//! the next, that they are equally fast, and which of two mistakes wins. `clocks cpu-time` asks for the time that a process or a thread
//! has worked, and `clocks older` with the older calls, gettimeofday(2) and time(2). Only x86-64 has the last one.
//!
//! What a clock shows is never printed, only what has to be true of it. Two things aren't asked, because they depend on the machine
//! and not on Linux: the clocks that can wake a sleeping machine (8 and 9), which need a device for it, and how fine a coarse clock is.
//! Nor are the numbers from 16 on: Linux had none there in 6.12, and has some now.
//!
//! **Two things would change an answer, and neither is a mistake of Linux.** Somebody may set the wall clock back just between two looks at
//! it. And a time namespace may move the monotonic clock ahead of the time since the start: time_namespaces(7).

mod shared;
use shared::*;

const GETTIMEOFDAY: u64 = number(96, 169);
const CLOCK_GETTIME: u64 = number(228, 113);
const CLOCK_GETRES: u64 = number(229, 114);

/// clock_gettime(2) has the names.
const REALTIME: u64 = 0;
const MONOTONIC: u64 = 1;
const OF_THE_PROCESS: u64 = 2;
const OF_THE_THREAD: u64 = 3;
const MONOTONIC_RAW: u64 = 4;
const REALTIME_COARSE: u64 = 5;
const MONOTONIC_COARSE: u64 = 6;
const BOOTTIME: u64 = 7;
const TAI: u64 = 11;
const CLOCKS: [(&[u8], u64); 7] = [
    (b"realtime ", REALTIME),
    (b"monotonic ", MONOTONIC),
    (b"monotonic, raw ", MONOTONIC_RAW),
    (b"realtime, coarse ", REALTIME_COARSE),
    (b"monotonic, coarse ", MONOTONIC_COARSE),
    (b"since the start ", BOOTTIME),
    (b"atomic time ", TAI),
];
const CPU_CLOCKS: [(&[u8], u64); 2] = [
    (b"the process's CPU time ", OF_THE_PROCESS),
    (b"the thread's CPU time ", OF_THE_THREAD),
];
/// Linux has no such clock.
const WRONG: u64 = 12;
const SECOND: u64 = 1_000_000_000;

/// `struct timespec`, and for gettimeofday(2) `struct timeval`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, PartialOrd)]
struct Time {
    seconds: i64,
    rest: i64,
}
const NONE: Time = Time {
    seconds: -1,
    rest: -1,
};
fn ask(clock: u64) -> (i64, Time) {
    let mut time = NONE;
    let answer = call(CLOCK_GETTIME, [clock, &raw mut time as u64]);
    (answer, time)
}
#[track_caller]
fn now(clock: u64) -> Time {
    let (answer, time) = ask(clock);
    must(answer);
    time
}
/// In nanoseconds.
#[track_caller]
fn nanoseconds(clock: u64) -> u64 {
    let time = now(clock);
    time.seconds as u64 * SECOND + time.rest as u64
}

fn which_there_are(clocks: &[(&[u8], u64)]) {
    for &(words, clock) in clocks {
        let (answer, time) = ask(clock);
        say(words, answer);
        let fine = time.seconds >= 0 && (0..SECOND as i64).contains(&time.rest);
        say(b"  a time ", fine.into());
        let mut finest = NONE;
        let answer = call(CLOCK_GETRES, [clock, &raw mut finest as u64]);
        say(b"  how fine it is ", answer);
        let coarse = clock == REALTIME_COARSE || clock == MONOTONIC_COARSE;
        if coarse {
            let some = finest.seconds == 0 && (2..=10_000_000).contains(&finest.rest);
            say(b"    between 2 ns and 10 ms ", some.into());
        } else {
            say(b"    seconds ", finest.seconds);
            say(b"    nanoseconds ", finest.rest);
        }
    }
}
fn numbers() {
    title(b"numbers that aren't clocks");
    for clock in [10, WRONG, 15, 1000, 1 << 31, u64::MAX] {
        say(b"  of ", clock as i64);
        say(b"    ", ask(clock).0);
    }
    say(
        b"only the low half of the number counts ",
        ask(HIGH | MONOTONIC).0,
    );
}
/// The clock of another process. No manual page has its number. It follows from what the C library said about real processes, on each
/// CPU: `native/c-library-clocks`. `tests/native/c_library_clocks.rs` works it out from there, and compares it with this program's.
fn of_process(process: u64) -> u64 {
    (-6 - 8 * process as i64) as u64
}
/// The same for a thread, from the threads in the same files.
fn of_thread(thread: u64) -> u64 {
    (-2 - 8 * thread as i64) as u64
}
/// clock_gettime(2), "Dynamic clocks": the clock of a device, which somebody has opened.
fn of_device(descriptor: u64) -> u64 {
    const CLOCKFD: u64 = 3;
    !descriptor << 3 | CLOCKFD
}
fn of_others() {
    title(b"the clock with the CPU time of process 1, and of 100");
    say(b"  ", of_process(1) as i64);
    say(b"  ", of_process(100) as i64);
    title(b"the clock with the CPU time of thread 1, and of 100");
    say(b"  ", of_thread(1) as i64);
    say(b"  ", of_thread(100) as i64);
    let me = must(call(GETPID, []));
    title(b"the CPU time of a process, by its number");
    say(b"  this one ", ask(of_process(me)).0);
    say(b"  0, which is this one too ", ask(of_process(0)).0);
    say(b"  this thread ", ask(of_thread(me)).0);
    say(b"  nobody ", ask(of_process(NOBODY)).0);
    say(
        b"  nobody, and nowhere to tell ",
        call(CLOCK_GETTIME, [of_process(NOBODY), NOWHERE]),
    );
    let pipe = Pipe::new();
    let child = fork();
    if child == 0 {
        pipe.reader().wait();
        exit(0)
    }
    let writer = pipe.writer();
    say(b"  a child ", ask(of_process(child)).0);
    say(b"  a child's thread, from here ", ask(of_thread(child)).0);
    writer.close();
    ended(child, 0);
    say(b"  a child that has gone ", ask(of_process(child)).0);
    title(b"a device as a clock");
    say(b"  the input isn't one ", ask(of_device(0)).0);
    say(b"  not open ", ask(of_device(99)).0);
}

/// Somebody can turn these back, and then they do go back. So nobody promises anything here.
fn may_be_set(clock: u64) -> bool {
    matches!(clock, REALTIME | REALTIME_COARSE | TAI)
}
fn none_goes_back(clocks: &[(&[u8], u64)]) {
    const LOOKS: usize = 10_000;
    title(b"10000 looks at each clock, and how many of them went back");
    for &(words, clock) in clocks {
        if may_be_set(clock) {
            continue;
        }
        let mut last = now(clock);
        let mut back = 0;
        for _ in 0..LOOKS {
            let time = now(clock);
            back += i64::from(time < last);
            last = time;
        }
        say(words, back);
    }
}
fn nor_from_one_process_to_the_next() {
    // Two processes look in turn. Each hears what the other one saw before it looks itself.
    const TURNS: usize = 1000;
    title(b"two processes, 1000 times each in turn, and how often one was behind the other");
    for (words, clock) in CLOCKS {
        if may_be_set(clock) {
            continue;
        }
        let (there, here) = (Pipe::new(), Pipe::new());
        let child = fork();
        let (from, to) = if child == 0 {
            (there.reader(), here.writer())
        } else {
            (here.reader(), there.writer())
        };
        let mut back = 0;
        for turn in 0..TURNS {
            if child != 0 || turn > 0 {
                to.give(nanoseconds(clock) as i64)
            }
            if child == 0 || turn + 1 < TURNS {
                let theirs = from.take();
                back += i64::from((nanoseconds(clock) as i64) < theirs);
            }
        }
        if child == 0 {
            exit(back.min(100) as u64)
        }
        from.close();
        to.close();
        say(words, back + i64::from(end_of(child) >> 8));
    }
}
/// Works until this clock has gone on by so much. If it stands still, this gives up, because a program always ends.
fn work(clock: u64, nanoseconds_long: u64) {
    // We take it that no look is quicker than this. So a clock that goes on gets there first, and one that stands still doesn't take a
    // minute.
    const A_LOOK: u64 = 20;
    let start = nanoseconds(clock);
    for _ in 0..nanoseconds_long / A_LOOK {
        if nanoseconds(clock) - start >= nanoseconds_long {
            break;
        }
    }
}
const MILLISECOND: u64 = 1_000_000;
fn each_goes_on(clocks: &[(&[u8], u64)]) {
    // Not for a certain time: whose clock could say when it is over?
    const LOOKS: usize = 1_000_000;
    title(b"looked at often enough, each clock shows another time");
    for &(words, clock) in clocks {
        let first = now(clock);
        say(words, (0..LOOKS).any(|_| now(clock) != first).into());
    }
}
/// Each look at a clock is between two at the monotonic one. So between both looks at it the monotonic clock has gone on by something
/// that lies between two numbers. A machine that stands still makes both larger, and changes nothing.
fn all_are_equally_fast() {
    struct Look {
        before: u64,
        its: u64,
        after: u64,
    }
    let look = |clock| Look {
        before: nanoseconds(MONOTONIC),
        its: nanoseconds(clock),
        after: nanoseconds(MONOTONIC),
    };
    title(b"in 50 ms, each clock goes on as far as the monotonic one");
    for (words, clock) in CLOCKS {
        if may_be_set(clock) || clock == MONOTONIC {
            continue;
        }
        let first = look(clock);
        work(MONOTONIC, 50 * MILLISECOND);
        let second = look(clock);
        let its = second.its.saturating_sub(first.its);
        let least = second.before - first.after;
        let most = second.after - first.before;
        // A coarse clock may be behind by its own step, so this doesn't notice one that is a little too slow. Whoever corrects the
        // machine's clock changes how fast the monotonic one goes, but not the raw one: clock_gettime(2). A tick may become a tenth
        // longer or shorter, and there is a finer correction beside it: adjtimex(2). An eighth has room for both. The clock since the
        // start is corrected as the monotonic one is.
        let (part, step) = match clock {
            MONOTONIC_RAW => (8, 0),
            MONOTONIC_COARSE => (100, 20 * MILLISECOND),
            _ => (100, 0),
        };
        let right = least - least / part <= its + step && its <= most + most / part + step;
        say(words, right.into())
    }
}
fn between_clocks() {
    title(b"one clock, and then another one that can't be behind it");
    let in_order = |first, then| {
        let before = now(first);
        i64::from(now(then) >= before)
    };
    for (words, first, then) in [
        (
            &b"  monotonic, and since the start "[..],
            MONOTONIC,
            BOOTTIME,
        ),
        (b"  coarse, and monotonic ", MONOTONIC_COARSE, MONOTONIC),
        (b"  coarse, and realtime ", REALTIME_COARSE, REALTIME),
    ] {
        say(words, in_order(first, then));
    }
    title(b"after the year 2020");
    for (words, clock) in CLOCKS {
        if may_be_set(clock) {
            say(words, (now(clock).seconds > 1_609_459_200).into())
        }
    }
}
fn work_and_its_clock() {
    // In this order. If something comes between two looks, the later clock begins later and shows less.
    let thread = nanoseconds(OF_THE_THREAD);
    let start = nanoseconds(MONOTONIC);
    work(OF_THE_PROCESS, 20 * MILLISECOND);
    let took = nanoseconds(MONOTONIC) - start;
    // Whoever corrects the machine's clock may make the monotonic one a tenth slower: adjtimex(2). No manual page says whether CPU time is
    // corrected with it. If it isn't, 20 ms of work take 18 ms there, or a little less.
    say(
        b"  20 ms of work take at least 17 ms ",
        (took >= 17 * MILLISECOND).into(),
    );
    let worked = nanoseconds(OF_THE_THREAD) - thread;
    say(
        b"  the thread's clock shows them too ",
        (worked >= 19 * MILLISECOND).into(),
    );
    // A machine that takes the CPU away may count that as work. So no answer here has a limit in milliseconds.
    let before = nanoseconds(MONOTONIC);
    let child = fork();
    if child == 0 {
        // Its own time begins with it, so it can't be more than what has gone by since then. Its parent's is 20 ms more. The eighth is for
        // a clock that is corrected, as above.
        let its = nanoseconds(OF_THE_PROCESS);
        let gone_by = nanoseconds(MONOTONIC) - before;
        exit((its <= gone_by + gone_by / 8 + MILLISECOND).into())
    }
    say(
        b"  a child begins without its parent's ",
        i64::from(end_of(child) >> 8),
    );
    // Its parent sleeps in the meantime. Once in ten times is enough: a clock that counts what the child does, or the waiting, shows more
    // each time.
    const TRIES: usize = 10;
    let less = |clock| {
        (0..TRIES).any(|_| {
            let start = nanoseconds(clock);
            let child = fork();
            if child == 0 {
                work(OF_THE_PROCESS, 100 * MILLISECOND);
                exit(0)
            }
            ended(child, 0);
            nanoseconds(clock) - start < 100 * MILLISECOND
        })
    };
    title(b"a child's 100 ms aren't in the CPU time of");
    say(b"  its parent ", less(OF_THE_PROCESS).into());
    say(b"  its parent's thread ", less(OF_THE_THREAD).into());
}

static mut MEMORY: Memory<PAGE> = Memory([0; PAGE]);
/// Room for so many bytes, and behind them a hole.
fn before_a_hole(good: usize) -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    let page = unsafe { &mut (*(&raw mut MEMORY)).0 };
    let from = page.len() - good;
    page.fill(OLD);
    &mut page[from..]
}
/// To all the wrong places. `ask` gets an address, and says what the call answered.
fn wrong_places(ask: impl Fn(u64) -> i64) {
    say(b"  0 ", ask(0));
    say(b"  nowhere ", ask(NOWHERE));
    say(b"  the kernel's half ", ask(KERNELS));
    say(b"  only for reading ", ask(READ_ONLY.as_ptr() as u64));
    say(b"    written there ", changed_where_one_may_only_read());
    let good = before_a_hole(8);
    say(b"  room for 8 of 16 bytes ", ask(good.as_ptr() as u64));
    let good = before_a_hole(16);
    say(b"  room for 16 bytes ", ask(good.as_ptr() as u64));
    let good = before_a_hole(24);
    say(b"  an odd address ", ask(good.as_ptr() as u64 + 3));
    let beside = changed(&good[..3]) + changed(&good[19..]);
    say(b"    written beside it ", beside);
}
fn which_mistake_wins() {
    title(b"clock_gettime of a clock, to");
    wrong_places(|to| call(CLOCK_GETTIME, [MONOTONIC, to]));
    title(b"clock_gettime of no clock, to");
    say(b"  0 ", call(CLOCK_GETTIME, [WRONG, 0]));
    say(b"  nowhere ", call(CLOCK_GETTIME, [WRONG, NOWHERE]));
    title(b"clock_getres of a clock, to");
    wrong_places(|to| call(CLOCK_GETRES, [MONOTONIC, to]));
    title(b"clock_getres of no clock, to");
    say(b"  0 ", call(CLOCK_GETRES, [WRONG, 0]));
    say(b"  nowhere ", call(CLOCK_GETRES, [WRONG, NOWHERE]));
}
fn gettimeofday() {
    let both = |time: u64, zone: u64| call(GETTIMEOFDAY, [time, zone]);
    const NO_ZONE: i32 = i32::MIN;
    let (mut time, mut zone) = (NONE, [NO_ZONE; 2]);
    let before = now(REALTIME_COARSE).seconds;
    say(
        b"gettimeofday ",
        both(&raw mut time as u64, &raw mut zone as u64),
    );
    say(
        b"  microseconds ",
        (0..1_000_000).contains(&time.rest).into(),
    );
    let after = now(REALTIME).seconds;
    say(
        b"  the realtime clock's seconds ",
        (before..=after).contains(&time.seconds).into(),
    );
    // What they say is a setting of the machine: hwclock(8).
    say(
        b"  minutes west, and daylight saving, are written ",
        zone.iter().all(|number| *number != NO_ZONE).into(),
    );
    title(b"gettimeofday to");
    wrong_places(|to| both(to, 0));
    title(b"its time zone to");
    say(b"  nowhere ", both(0, NOWHERE));
    time = NONE;
    say(
        b"  nowhere, and a good time ",
        both(&raw mut time as u64, NOWHERE),
    );
    say(b"    which is written ", (time != NONE).into());
}
/// arm64 doesn't have it.
#[cfg(target_arch = "x86_64")]
fn time() {
    const TIME: u64 = 201;
    let before = now(REALTIME_COARSE).seconds;
    let answer = call(TIME, [0]);
    let after = now(REALTIME).seconds;
    say(
        b"time is the realtime clock's seconds ",
        if answer < 0 {
            answer
        } else {
            (before..=after).contains(&answer).into()
        },
    );
    let mut told = -1i64;
    let answer = call(TIME, [&raw mut told as u64]);
    say(b"  it tells the same twice ", is(answer, told as u64));
    say(b"  nowhere to tell ", call(TIME, [NOWHERE]));
    say(b"  the kernel's half ", call(TIME, [KERNELS]));
}
#[cfg(target_arch = "aarch64")]
fn time() {
    title(b"this CPU has no `time`")
}

fn main(start: Start) {
    match start.part {
        b"" => {
            which_there_are(&CLOCKS);
            numbers();
            each_goes_on(&CLOCKS);
            none_goes_back(&CLOCKS);
            nor_from_one_process_to_the_next();
            all_are_equally_fast();
            between_clocks();
            which_mistake_wins();
        }
        b"cpu-time" => {
            which_there_are(&CPU_CLOCKS);
            of_others();
            each_goes_on(&CPU_CLOCKS);
            none_goes_back(&CPU_CLOCKS);
            work_and_its_clock();
        }
        b"older" => {
            gettimeofday();
            time();
        }
        _ => no_such_part(),
    }
}
