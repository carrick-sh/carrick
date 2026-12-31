#![no_std]
#![no_main]

//! timerfd_create(2), `timerfd_settime` and `timerfd_gettime`: timers that are read from a descriptor. Real Linux says what the page
//! leaves open: which mistake wins, and what becomes of a timer that is set again.
//!
//! - `timerfd_create` asks about the calls, with timers that never expire.
//! - `timerfd_create expires` asks about timers that do.
//! - `timerfd_create wall` asks about those that go by the wall clock.
//!
//! How late a timer is depends on the machine. So a timer is only asked whether it came too early, and whether its count fits the
//! time that has passed. Whether somebody may have a clock that wakes the machine (CLOCK_REALTIME_ALARM) depends on more than Linux,
//! and what happens if somebody sets the clock can't be asked here.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const TIMERFD_CREATE: u64 = number(283, 85);
const TIMERFD_SETTIME: u64 = number(286, 86);
const TIMERFD_GETTIME: u64 = number(287, 87);
const BOOTTIME: u64 = 7;
const ABSTIME: u64 = 1;
const CANCEL_ON_SET: u64 = 2;

const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;

const MILLISECOND: i64 = 1_000_000;
const SECOND: i64 = 1000 * MILLISECOND;
/// `struct itimerspec`: seconds and nanoseconds of the interval, and then of the time until the timer expires.
type Timer = [i64; 4];
const UNKNOWN: Timer = [-7; 4];
const NEVER: Timer = [0; 4];
/// It expires once, after this time.
const fn once(nanoseconds: i64) -> Timer {
    [0, 0, nanoseconds / SECOND, nanoseconds % SECOND]
}
/// It expires after this time, and then again and again.
const fn every(nanoseconds: i64) -> Timer {
    let [_, _, seconds, rest] = once(nanoseconds);
    [seconds, rest, seconds, rest]
}
/// So long that nobody sees it expire.
const LONG: Timer = [5, 7, 1000, 0];

fn settime(one: u64, flags: u64, new: &Timer) -> i64 {
    call(TIMERFD_SETTIME, [one, flags, new.as_ptr() as u64])
}
#[track_caller]
fn set(one: u64, new: &Timer) {
    must(settime(one, 0, new));
}
#[track_caller]
fn new(clock: u64, flags: u64) -> u64 {
    must(call(TIMERFD_CREATE, [clock, flags]))
}
#[track_caller]
fn close(descriptor: u64) {
    must(call(CLOSE, [descriptor]));
}
#[track_caller]
fn now(one: u64) -> Timer {
    let mut timer = UNKNOWN;
    must(call(TIMERFD_GETTIME, [one, timer.as_mut_ptr() as u64]));
    timer
}
/// The interval, and whether nearly all of 1,000 seconds is left.
fn say_timer(timer: Timer) {
    let [seconds, nanoseconds, left, rest] = timer;
    say(b"    every so many seconds ", seconds);
    say(b"      and nanoseconds ", nanoseconds);
    let nearly_all = (900..=1000).contains(&left) && (0..SECOND).contains(&rest);
    say(
        b"    nearly all of 1000 seconds is left ",
        nearly_all.into(),
    );
    say(b"    nothing is left ", ((left, rest) == (0, 0)).into());
}
/// How often it has expired, or an error.
fn count(one: u64) -> i64 {
    let mut count = 0i64;
    match call(READ, [one, &raw mut count as u64, 8]) {
        8 => count,
        answer => answer,
    }
}

fn creates() {
    title(b"clocks");
    for (words, clock) in [
        (&b"  CLOCK_MONOTONIC "[..], MONOTONIC),
        (b"  CLOCK_PROCESS_CPUTIME_ID ", 2),
        (b"  CLOCK_THREAD_CPUTIME_ID ", 3),
        (b"  CLOCK_MONOTONIC_RAW ", 4),
        (b"  CLOCK_REALTIME_COARSE ", 5),
        (b"  CLOCK_MONOTONIC_COARSE ", 6),
        (b"  CLOCK_BOOTTIME ", BOOTTIME),
        (b"  100 ", 100),
        (b"  -1 ", -1i64 as u64),
        (b"  2^32 + 1 ", HIGH | MONOTONIC),
    ] {
        let answer = call(TIMERFD_CREATE, [clock, 0]);
        say(words, answer.min(0));
        if answer >= 0 {
            close(answer as u64)
        }
    }
    title(b"flags");
    for (words, flags) in [
        (&b"  none "[..], 0),
        (b"  TFD_NONBLOCK ", O_NONBLOCK),
        (b"  TFD_CLOEXEC ", O_CLOEXEC),
        (b"  both ", O_NONBLOCK | O_CLOEXEC),
    ] {
        let answer = call(TIMERFD_CREATE, [MONOTONIC, flags]);
        say(words, answer.min(0));
        let one = must(answer);
        let has = must(call(FCNTL, [one, F_GETFL]));
        say(b"    it reads and writes ", (has & 3 == 2).into());
        say(b"    it waits ", (has & O_NONBLOCK == 0).into());
        let on_exec = must(call(FCNTL, [one, F_GETFD]));
        say(b"    a new program has it ", (on_exec == 0).into());
        close(one);
    }
    title(b"each other bit");
    for bit in (0..32).filter(|bit| 1 << bit & (O_NONBLOCK | O_CLOEXEC) == 0) {
        say(b"  bit ", bit);
        say(b"    ", call(TIMERFD_CREATE, [MONOTONIC, 1 << bit]));
    }
    title(b"a child may have no more descriptors");
    let child = fork();
    if child == 0 {
        limit(RLIMIT_NOFILE, 0);
        say(b"  a new one ", call(TIMERFD_CREATE, [MONOTONIC, 0]));
        say(b"    of an unknown clock ", call(TIMERFD_CREATE, [100, 0]));
        exit(0)
    }
    ended(child, 0);
}
fn sets() {
    let one = new(MONOTONIC, O_NONBLOCK);
    title(b"a new timer");
    say_timer(now(one));
    say(b"  read ", count(one));
    say(b"  poll ", poll(one));
    title(b"1000 seconds, and then every 5 seconds and 7 nanoseconds");
    let mut old = UNKNOWN;
    let place = old.as_mut_ptr() as u64;
    let at = LONG.as_ptr() as u64;
    say(b"  set ", call(TIMERFD_SETTIME, [one, 0, at, place]));
    say(b"  it says how it was ", (old == NEVER).into());
    title(b"  how it is");
    say_timer(now(one));
    say(b"  read ", count(one));
    say(b"  poll ", poll(one));
    title(b"set again, and only once now");
    let next = once(2000 * SECOND);
    let at = next.as_ptr() as u64;
    say(b"  set ", call(TIMERFD_SETTIME, [one, 0, at, place]));
    say_timer(old);
    title(b"an interval alone sets nothing");
    let at = [5i64, 7, 0, 0];
    say(b"  set ", settime(one, 0, &at));
    let is = now(one);
    say(b"    its seconds ", is[0]);
    say(b"    its nanoseconds ", is[1]);
    say(b"    what is left ", is[2] | is[3]);
    title(b"at a time of its clock");
    let at = time_by(MONOTONIC) + 1000 * SECOND;
    say(b"  set ", settime(one, ABSTIME, &once(at)));
    say_timer(now(one));
    title(b"the longest time that there is");
    let longest = [i64::MAX, SECOND - 1, i64::MAX, SECOND - 1];
    say(b"  set ", settime(one, 0, &longest));
    say(
        b"    more than 100 years are left ",
        (now(one)[2] > 3_155_760_000).into(),
    );
    say(b"  read ", count(one));
    set(one, &NEVER);
}
fn mistakes() {
    let one = new(MONOTONIC, O_NONBLOCK);
    set(one, &LONG);
    title(b"times that there aren't");
    for (words, timer) in [
        (&b"  -1 second "[..], [0, 0, -1, 0]),
        (b"  -1 nanosecond ", [0, 0, 0, -1]),
        (b"  10^9 nanoseconds ", [0, 0, 0, SECOND]),
        (b"  every -1 second ", [-1, 0, 1, 0]),
        (b"  every -1 nanosecond ", [0, -1, 1, 0]),
        (b"  every 10^9 nanoseconds ", [0, SECOND, 1, 0]),
        (b"  every -1 second, but never at first ", [-1, 0, 0, 0]),
    ] {
        say(words, settime(one, 0, &timer));
    }
    title(b"flags");
    for bit in 1..32 {
        say(b"  bit ", bit);
        say(b"    ", settime(one, 1 << bit, &LONG));
    }
    title(b"descriptors");
    let (reader, _writer) = Pipe::ends();
    let gone = must(call(DUP, [one]));
    close(gone);
    let mut timer = UNKNOWN;
    let good = LONG.as_ptr() as u64;
    let place = timer.as_mut_ptr() as u64;
    let bad = [0, 0, -1, 0i64];
    let bad = bad.as_ptr() as u64;
    for (words, descriptor) in [
        (&b"  a closed one "[..], gone),
        (b"  -1 ", -1i64 as u64),
        (b"  a pipe's ", reader.descriptor()),
        (b"  2^32 more ", HIGH | one),
    ] {
        say(words, call(TIMERFD_SETTIME, [descriptor, 0, good]));
        say(
            b"    a wrong flag ",
            call(TIMERFD_SETTIME, [descriptor, 8, good]),
        );
        say(
            b"    a wrong time ",
            call(TIMERFD_SETTIME, [descriptor, 0, bad]),
        );
        say(
            b"    from nowhere ",
            call(TIMERFD_SETTIME, [descriptor, 0, NOWHERE]),
        );
        say(b"    gettime ", call(TIMERFD_GETTIME, [descriptor, place]));
        say(
            b"      to nowhere ",
            call(TIMERFD_GETTIME, [descriptor, NOWHERE]),
        );
    }
    title(b"addresses");
    set(one, &LONG);
    for (words, new, old) in [
        (&b"  from nowhere "[..], NOWHERE, 0),
        (b"  from no address ", 0, 0),
        (b"  from the kernel ", KERNELS, 0),
        (
            b"  a wrong time, and the old one goes nowhere ",
            bad,
            NOWHERE,
        ),
    ] {
        say(words, call(TIMERFD_SETTIME, [one, 0, new, old]));
    }
    title(b"  it is as before");
    say_timer(now(one));
    let other = [9i64, 0, 1000, 0];
    let other = other.as_ptr() as u64;
    let read_only = READ_ONLY.as_ptr() as u64;
    say(
        b"  the old one goes nowhere ",
        call(TIMERFD_SETTIME, [one, 0, other, NOWHERE]),
    );
    title(b"    it's set all the same");
    say_timer(now(one));
    say(
        b"  gettime, where one may only read ",
        call(TIMERFD_GETTIME, [one, read_only]),
    );
    say(b"    written there ", changed_where_one_may_only_read());
    say(b"  to the kernel ", call(TIMERFD_GETTIME, [one, KERNELS]));
    say(b"  to no address ", call(TIMERFD_GETTIME, [one, 0]));
    title(b"read and write");
    for (words, len) in [(&b"  0 bytes "[..], 0), (b"  7 ", 7), (b"  8 ", 8)] {
        let mut some = [0u64; 2];
        let at = some.as_mut_ptr() as u64;
        say(words, call(READ, [one, at, len]));
        say(b"    to write ", call(WRITE, [one, at, len]));
    }
}

fn expires() {
    let one = new(MONOTONIC, 0);
    title(b"once, after 20 milliseconds");
    let begin = time_by(MONOTONIC);
    set(one, &once(20 * MILLISECOND));
    say(b"  read ", count(one));
    let end = time_by(MONOTONIC);
    say(b"    too early ", (end - begin < 20 * MILLISECOND).into());
    let again = new(MONOTONIC, O_NONBLOCK);
    set(again, &once(1));
    until(|| poll(again) != 0);
    say(b"  poll says that it has expired ", poll(again));
    say(
        b"    nothing is left of its time ",
        (now(again) == NEVER).into(),
    );
    say(b"    read ", count(again));
    say(b"    once more ", count(again));
    say(b"    poll ", poll(again));
    title(b"at a time of its clock");
    let at = time_by(MONOTONIC) + 20 * MILLISECOND;
    must(settime(one, ABSTIME, &once(at)));
    say(b"  read ", count(one));
    say(b"    too early ", (time_by(MONOTONIC) < at).into());
    must(settime(one, ABSTIME, &once(1)));
    say(b"  a time that has long passed: read ", count(one));
    let boot = new(BOOTTIME, 0);
    set(boot, &once(MILLISECOND));
    say(b"  CLOCK_BOOTTIME, a millisecond ", count(boot));
    periods(one);
    set_again();
    who_has_it();
    waits(one);
}
/// Those that wait for a time of day.
fn by_the_wall_clock() {
    title(b"at a time of day");
    let real = new(REALTIME, O_NONBLOCK);
    let at = time_by(REALTIME) + 1000 * SECOND;
    say(b"  set ", settime(real, ABSTIME, &once(at)));
    say_timer(now(real));
    let later = once(time_by(REALTIME) + 1000 * SECOND);
    say(
        b"  and somebody wants to hear if the clock is set ",
        settime(real, ABSTIME | CANCEL_ON_SET, &later),
    );
    say(b"    read ", count(real));
    let real = new(REALTIME, 0);
    must(settime(real, ABSTIME, &once(SECOND)));
    say(b"  one that has long passed: read ", count(real));
    set(real, &once(MILLISECOND));
    say(b"  a millisecond from now: read ", count(real));
}
/// Whether so many periods of this length fit between two moments that lie a bit further apart than the timer's begin and the count,
/// and between two that lie a bit closer.
fn fits(count: i64, period: i64, most: i64, least: i64) -> i64 {
    (count <= most / period && count >= least / period).into()
}
fn periods(one: u64) {
    title(b"every millisecond");
    let before = time_by(MONOTONIC);
    set(one, &every(MILLISECOND));
    let after = time_by(MONOTONIC);
    let mut all = 0;
    while all < 20 {
        let some = count(one);
        if some < 1 {
            stop(b"  a read has answered ", some)
        }
        all += some
    }
    must(call(NANOSLEEP, [[0u64, 20_000_000].as_ptr() as u64]));
    let least = time_by(MONOTONIC) - after;
    all += count(one);
    let most = time_by(MONOTONIC) - before;
    say(
        b"  all of them fit the time ",
        fits(all, MILLISECOND, most, least),
    );
    let [_, nanoseconds, seconds, left] = now(one);
    say(b"  its interval ", nanoseconds);
    say(
        b"  what is left is no more than that ",
        (seconds == 0 && left <= MILLISECOND).into(),
    );
    set(one, &NEVER);
    // A machine that has only just started has no time of its clock that is long ago but this one.
    title(b"every millisecond since its clock began");
    let least = time_by(MONOTONIC) - 1;
    must(settime(one, ABSTIME, &[0, MILLISECOND, 0, 1]));
    let some = count(one);
    let most = time_by(MONOTONIC) - 1;
    // The first time is at the beginning.
    say(
        b"  the count fits the time ",
        fits(some - 1, MILLISECOND, most, least),
    );
    set(one, &NEVER);
}
/// It has expired, and nobody has read that yet.
fn has_expired() -> u64 {
    let one = new(MONOTONIC, O_NONBLOCK);
    set(one, &once(1));
    until(|| poll(one) != 0);
    one
}
fn set_again() {
    title(b"it has expired, and is set again before anybody reads");
    let one = has_expired();
    set(one, &LONG);
    say(b"  1000 seconds: poll ", poll(one));
    say(b"    read ", count(one));
    let one = has_expired();
    set(one, &NEVER);
    say(b"  never: poll ", poll(one));
    say(b"    read ", count(one));
    let one = has_expired();
    say(b"  a wrong time ", settime(one, 0, &[0, 0, -1, 0]));
    say(b"    read ", count(one));
    title(b"a read that goes nowhere");
    let one = has_expired();
    say(b"  read ", call(READ, [one, NOWHERE, 8]));
    say(b"    once more ", count(one));
    let one = has_expired();
    let mut some = [0u64, 0xa5];
    say(
        b"  room for 7 bytes ",
        call(READ, [one, some.as_mut_ptr() as u64, 7]),
    );
    say(
        b"  for 16 ",
        call(READ, [one, some.as_mut_ptr() as u64, 16]),
    );
    say(b"    its count ", some[0] as i64);
    say(b"    the rest is as before ", (some[1] == 0xa5).into());
}
fn who_has_it() {
    title(b"a child has the same timer");
    let one = has_expired();
    let child = fork();
    if child == 0 {
        say(b"  it reads ", count(one));
        set(one, &LONG);
        exit(0)
    }
    ended(child, 0);
    say(b"  its parent reads ", count(one));
    title(b"  the child has set it");
    say_timer(now(one));
}
fn waits(one: u64) {
    const SA_RESTART: u64 = 0x1000_0000;
    title(b"a read waits, and somebody else sets the timer");
    // It may be before its parent waits, or after that.
    let child = fork();
    if child == 0 {
        set(one, &once(MILLISECOND));
        exit(0)
    }
    say(b"  read ", count(one));
    ended(child, 0);
    set(one, &LONG);
    let child = fork();
    if child == 0 {
        set(one, &once(MILLISECOND));
        exit(0)
    }
    say(b"  it was set to 1000 seconds before ", count(one));
    ended(child, 0);
    title(b"poll waits for a millisecond");
    set(one, &once(MILLISECOND));
    const POLLIN: u64 = 1;
    let mut entry = one | POLLIN << 32;
    say(b"  poll ", call(PPOLL, [&raw mut entry as u64, 1, 0]));
    say(b"    found ", (entry >> 48) as i64);
    say(b"    read ", count(one));
    set(one, &once(1));
    until(|| poll(one) != 0);
    let mut entry = one | 0xffff << 32;
    say(
        b"  and whoever asks for everything ",
        call(PPOLL, [&raw mut entry as u64, 1, 0]),
    );
    say(b"    found ", (entry >> 48) as i64);
    say(b"    read ", count(one));
    title(b"a handler hears a signal again and again");
    let counts = Counts::new();
    block_only(NONE_AT_ALL);
    counts.action(0).set(SIGUSR1);
    let caller = Caller::new(SIGUSR1);
    let answer = count(one);
    caller.enough();
    say(b"  without SA_RESTART ", answer);
    counts.action(SA_RESTART).set(SIGUSR1);
    let child = fork();
    if child == 0 {
        // Its parent hears some more first.
        counts.wait_for_more(20);
        set(one, &once(1));
        exit(0)
    }
    let caller = Caller::new(SIGUSR1);
    let answer = count(one);
    // The child needs those signals, also if `read` hasn't waited for it.
    ended(child, 0);
    caller.enough();
    say(b"  with SA_RESTART ", answer);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            creates();
            sets();
            mistakes()
        }
        b"expires" => expires(),
        b"wall" => by_the_wall_clock(),
        _ => no_such_part(),
    }
}
