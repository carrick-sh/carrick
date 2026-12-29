#![no_std]
#![no_main]

//! getitimer(2), setitimer(2) and alarm(2): a signal when some time has passed. Real Linux says what the pages leave open: what holds
//! after a call that couldn't tell of the old timer, and what is left of a timer that somebody has stopped.
//!
//! - `getitimer` asks about the calls themselves. None of these timers ever ends.
//! - `getitimer ends` asks what comes when the time has passed.
//! - `getitimer late` asks about signals that come so often that the program can't take them all: they are blocked, or ignored.
//! - `getitimer exec` asks what a child and a new program have of it (fork(2), execve(2)).
//! - `getitimer alarm` asks about `alarm`, which only x86-64 has.
//!
//! Nobody asks how much time has passed exactly. A timer is set to so much that nearly all of it is left at the next question.

use core::ffi::CStr;
use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const GETITIMER: u64 = if cfg!(target_arch = "x86_64") {
    36
} else {
    102
};
const SETITIMER: u64 = if cfg!(target_arch = "x86_64") {
    38
} else {
    103
};
const REAL: u64 = 0;
const VIRTUAL: u64 = 1;
const PROF: u64 = 2;
const EACH: [(&[u8], u64); 3] = [
    (b"  ITIMER_REAL ", REAL),
    (b"  ITIMER_VIRTUAL ", VIRTUAL),
    (b"  ITIMER_PROF ", PROF),
];
const SIGALRM: u64 = 14;
const SIGVTALRM: u64 = 26;
const SIGPROF: u64 = 27;

/// `struct itimerval`: seconds and microseconds, first until the next one that follows, and then until this one.
#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Timer {
    every: [i64; 2],
    left: [i64; 2],
}
impl Timer {
    const NONE: Timer = Timer::new([0, 0], [0, 0]);
    /// Far longer than this program needs.
    const LONG: Timer = Timer::new([500, 7], [1000, 9]);
    /// For the kernel to write to.
    const UNKNOWN: Timer = Timer::new([-7, -7], [-7, -7]);
    const fn new(every: [i64; 2], left: [i64; 2]) -> Timer {
        Timer { every, left }
    }
    /// 0 if there is none, 1 if it's [`Timer::LONG`] and hardly anything of it has passed, and otherwise 2.
    fn which(&self) -> i64 {
        if *self == Timer::NONE {
            0
        } else if self.every == Timer::LONG.every && (900..=1000).contains(&self.left[0]) {
            1
        } else {
            2
        }
    }
    #[track_caller]
    fn set(self, which: u64) {
        must(set(which, address(&self), 0));
    }
}
fn address(timer: &Timer) -> u64 {
    &raw const *timer as u64
}
fn get(which: u64, to: u64) -> i64 {
    call(GETITIMER, [which, to])
}
fn set(which: u64, new: u64, old: u64) -> i64 {
    call(SETITIMER, [which, new, old])
}
#[track_caller]
fn now(which: u64) -> Timer {
    let mut timer = Timer::UNKNOWN;
    must(get(which, &raw mut timer as u64));
    timer
}
fn stop_all() {
    for (_, which) in EACH {
        Timer::NONE.set(which);
    }
}

fn the_calls() {
    // Whoever has started this program may have left one: execve(2).
    stop_all();
    title(b"there is no timer");
    for (words, which) in EACH {
        say(words, now(which).which());
    }
    title(b"there is one: 1000 seconds, and then every 500");
    for (words, which) in EACH {
        let mut old = Timer::UNKNOWN;
        say(
            words,
            set(which, address(&Timer::LONG), &raw mut old as u64),
        );
        say(b"    before ", old.which());
        say(b"    now ", now(which).which());
        say(
            b"    once more ",
            set(which, address(&Timer::LONG), &raw mut old as u64),
        );
        say(b"      before ", old.which());
    }
    title(b"each has its own");
    Timer::NONE.set(VIRTUAL);
    for (words, which) in EACH {
        say(words, now(which).which());
    }
    title(b"the time until the first one is 0, and then it's 500 seconds");
    for (words, which) in EACH {
        Timer::LONG.set(which);
        let stopped = Timer::new([500, 7], [0, 0]);
        say(words, set(which, address(&stopped), 0));
        let now = now(which);
        say(b"    until the first one ", now.left[0]);
        say(b"    and then ", now.every[0]);
        say(b"      microseconds ", now.every[1]);
    }
    title(b"only once");
    for (words, which) in EACH {
        Timer::new([0, 0], [1000, 0]).set(which);
        let now = now(which);
        say(words, (900..=1000).contains(&now.left[0]).into());
        say(b"    and then ", now.every[0]);
    }
    title(b"no new one: it stops the old one");
    for (words, which) in EACH {
        Timer::LONG.set(which);
        let mut old = Timer::UNKNOWN;
        say(words, set(which, 0, &raw mut old as u64));
        say(b"    before ", old.which());
        say(b"    now ", now(which).which());
    }
    title(b"both in the same place");
    let mut both = Timer::LONG;
    let at = &raw mut both as u64;
    say(b"  ", set(REAL, at, at));
    say(b"    there is now ", both.which());
    say(b"    the timer ", now(REAL).which());
}
fn mistakes() {
    title(b"timers that there aren't");
    for (words, which) in [
        (&b"  3 "[..], 3),
        (b"  -1 ", -1i64 as u64),
        (b"  2^32 ", HIGH),
    ] {
        let mut old = Timer::UNKNOWN;
        let place = &raw mut old as u64;
        say(words, get(which, place));
        say(b"    set ", set(which, address(&Timer::LONG), place));
        say(b"    get, to nowhere ", get(which, NOWHERE));
        say(b"    set, from nowhere ", set(which, NOWHERE, 0));
    }
    title(b"times that there aren't");
    for (words, timer) in [
        (&b"  -1 second "[..], Timer::new([0, 0], [-1, 0])),
        (b"  -1 microsecond ", Timer::new([0, 0], [5, -1])),
        (b"  10^6 microseconds ", Timer::new([0, 0], [5, 1_000_000])),
        (
            b"  999999 microseconds ",
            Timer::new([0, 0], [1000, 999_999]),
        ),
        (
            b"  -1 second, for those that follow ",
            Timer::new([-1, 0], [5, 0]),
        ),
        (b"  -1 microsecond ", Timer::new([0, -1], [5, 0])),
        (b"  10^6 microseconds ", Timer::new([0, 1_000_000], [5, 0])),
        (
            b"  10^6 microseconds, and no first one ",
            Timer::new([0, 1_000_000], [0, 0]),
        ),
    ] {
        Timer::LONG.set(REAL);
        let mut old = Timer::UNKNOWN;
        say(words, set(REAL, address(&timer), &raw mut old as u64));
        say(
            b"    it has told of the old one ",
            (old != Timer::UNKNOWN).into(),
        );
        say(b"    the old one is still there ", now(REAL).which());
    }
    title(b"wrong addresses");
    let read_only = READ_ONLY.as_ptr() as u64;
    for (words, to) in [
        (&b"  get, to nowhere "[..], NOWHERE),
        (b"  no address ", 0),
        (b"  in the kernel ", KERNELS),
        (b"  where one may only read ", read_only),
    ] {
        say(words, get(REAL, to));
    }
    for (words, new, old) in [
        (&b"  set, from nowhere "[..], NOWHERE, 0),
        (b"  from the kernel ", KERNELS, 0),
        (
            b"  none, and the old one to nowhere ",
            address(&Timer::NONE),
            NOWHERE,
        ),
        (b"  from nowhere to nowhere ", NOWHERE, NOWHERE),
        (
            b"  none, and the old one where one may only read ",
            address(&Timer::NONE),
            read_only,
        ),
    ] {
        Timer::LONG.set(REAL);
        say(words, set(REAL, new, old));
        say(b"    the timer is now ", now(REAL).which());
    }
    say(b"  written there ", changed_where_one_may_only_read());
    stop_all();
}

/// Sleeps until this signal has come, takes it, and says what it tells.
fn say_comes(words: &[u8], signal: u64) {
    let set = only(signal);
    let mut info = Info::EMPTY;
    let answer = call(
        RT_SIGTIMEDWAIT,
        [&raw const set as u64, &raw mut info as u64, 0, SET_LEN],
    );
    say(words, answer);
    say(b"    errno ", info.error.into());
    say(b"    code ", info.code.into());
    say(
        b"    the rest is 0 ",
        (info.pid == 0 && info.uid == 0 && info.value == 0).into(),
    );
}
/// The kernel's own signal is there, so nobody has to sleep for it.
fn use_time_until(signal: u64) {
    while waiting() & only(signal) == 0 {
        for number in 0..1000u32 {
            core::hint::black_box(number);
        }
    }
}
fn sleep_50_milliseconds() {
    let some_time = [0u64, 50_000_000];
    must(call(NANOSLEEP, [some_time.as_ptr() as u64]));
}
const SOON: Timer = Timer::new([0, 0], [0, 2000]);
fn ends() {
    block_only(EVERY_ONE);
    stop_all();
    title(b"ITIMER_REAL, 2 milliseconds, once");
    must(set(REAL, address(&SOON), 0));
    // Its signal may be there a moment before Linux says that the timer has ended.
    sleep_50_milliseconds();
    say(
        b"  a long time after that, this is left ",
        now(REAL).which(),
    );
    say_comes(b"  comes ", SIGALRM);
    let begin = time_by(MONOTONIC);
    must(set(REAL, address(&SOON), 0));
    say_comes(b"  once more, and nobody asks before it comes ", SIGALRM);
    say(
        b"    so much time has passed ",
        (time_by(MONOTONIC) - begin >= 2_000_000).into(),
    );
    title(b"and then every 2 milliseconds");
    Timer::new([0, 2000], [0, 2000]).set(REAL);
    for _ in 0..3 {
        say_comes(b"  comes ", SIGALRM);
    }
    say(b"  every so many microseconds ", now(REAL).every[1]);
    Timer::NONE.set(REAL);
    say(b"  what is left of it ", now(REAL).which());
    for (words, which, signal) in [
        (
            &b"ITIMER_VIRTUAL, 2 milliseconds that this program works"[..],
            VIRTUAL,
            SIGVTALRM,
        ),
        (b"ITIMER_PROF", PROF, SIGPROF),
    ] {
        title(words);
        SOON.set(which);
        use_time_until(signal);
        say_comes(b"  comes ", signal);
        say(b"  what is left ", now(which).which());
    }
    // Another thread works, and has no other thing to do.
    static WORKS: AtomicU32 = AtomicU32::new(1);
    extern "C" fn works(_: u64) {
        while WORKS.load(Ordering::Relaxed) != 0 {
            core::hint::spin_loop();
        }
    }
    title(b"another thread works, and this one sleeps");
    let thread = Thread::new(works, 0);
    for (words, which, signal) in [
        (&b"  ITIMER_VIRTUAL "[..], VIRTUAL, SIGVTALRM),
        (b"  ITIMER_PROF ", PROF, SIGPROF),
    ] {
        SOON.set(which);
        say_comes(words, signal);
    }
    WORKS.store(0, Ordering::Relaxed);
    thread.join();
    title(b"100 seconds of work, and this program sleeps for 50 milliseconds");
    for (_, which) in EACH {
        Timer::new([0, 0], [100, 0]).set(which);
    }
    sleep_50_milliseconds();
    for (words, which) in EACH {
        let [seconds, more] = now(which).left;
        let gone = 100_000_000 - (seconds * 1_000_000 + more);
        // For the first one that is so for sure. The other ones count only what this program does, and that's next to nothing.
        say(words, (gone >= 50_000).into());
    }
    stop_all();
    title(b"a child has no handler, and sleeps");
    let child = fork();
    if child == 0 {
        Action::plain(DEFAULT).set(SIGALRM);
        SOON.set(REAL);
        // Its signal is blocked until the child sleeps. Otherwise it could end the child before this call.
        let none = NONE_AT_ALL;
        call(RT_SIGSUSPEND, [&raw const none as u64, SET_LEN]);
        exit(0)
    }
    say(b"  it ends with ", end_of(child).into());
}

/// How often SIGALRM's handler has run. From the third time on it stops the timer, so that no signal comes into the calls after that.
static ALARMS: AtomicU32 = AtomicU32::new(0);
extern "C" fn counts(_: i32) {
    if ALARMS.fetch_add(1, Ordering::SeqCst) >= 2 {
        Timer::NONE.set(REAL)
    }
}
fn late() {
    const EVERY_MILLISECOND: Timer = Timer::new([0, 1000], [0, 1000]);
    let has_handler = Action {
        handler: counts as *const () as u64,
        ..Action::heard(0)
    };
    let alarms = || ALARMS.swap(0, Ordering::SeqCst).into();
    let it_comes = |words: &[u8]| {
        until(|| ALARMS.load(Ordering::SeqCst) >= 3);
        ALARMS.store(0, Ordering::SeqCst);
        say(words, 1);
    };
    let say_timer = || {
        let timer = now(REAL);
        say(b"    it comes every so many microseconds ", timer.every[1]);
        say(b"    so many are left ", timer.left[1]);
    };
    has_handler.set(SIGALRM);
    block_only(only(SIGALRM));
    title(b"a millisecond, again and again. SIGALRM is blocked for 50 milliseconds");
    EVERY_MILLISECOND.set(REAL);
    sleep_50_milliseconds();
    say_set(b"  waiting are ", waiting());
    say_timer();
    Timer::NONE.set(REAL);
    block_only(NONE_AT_ALL);
    say(
        b"  the timer is stopped, and nothing is blocked. The handler runs ",
        alarms(),
    );
    title(b"the same, and the timer isn't stopped");
    block_only(only(SIGALRM));
    EVERY_MILLISECOND.set(REAL);
    sleep_50_milliseconds();
    block_only(NONE_AT_ALL);
    it_comes(b"  nothing is blocked, and it comes again and again ");

    title(b"SIGALRM is ignored for 50 milliseconds");
    Action::plain(IGNORE).set(SIGALRM);
    EVERY_MILLISECOND.set(REAL);
    sleep_50_milliseconds();
    say_timer();
    title(b"  it has a handler from now on");
    has_handler.set(SIGALRM);
    sleep_50_milliseconds();
    sleep_50_milliseconds();
    say(
        b"    it runs within a tenth of a second ",
        (alarms() != 0).into(),
    );
    say_timer();
    EVERY_MILLISECOND.set(REAL);
    it_comes(b"  the timer is set once more, and it comes again and again ");
    Timer::NONE.set(REAL);
}

fn before_exec(path: &CStr) {
    block_only(EVERY_ONE);
    for (_, which) in EACH {
        Timer::LONG.set(which);
    }
    let child = fork();
    if child == 0 {
        title(b"a child has none of its parent's");
        for (words, which) in EACH {
            say(words, now(which).which());
        }
        exit(0)
    }
    ended(child, 0);
    title(b"its parent has them still");
    for (words, which) in EACH {
        say(words, now(which).which());
    }
    again(path, c"after")
}

fn alarms() {
    only_on_x86();
    block_only(EVERY_ONE);
    stop_all();
    // It answers with a number without a sign.
    let alarm = |seconds: u64| call(37, [seconds]);
    say(b"alarm of 1000 seconds, and there was none ", alarm(1000));
    title(b"  it's the timer ITIMER_REAL");
    let timer = now(REAL);
    say(
        b"    nearly all is left ",
        (900..=1000).contains(&timer.left[0]).into(),
    );
    say(b"    and then ", timer.every[0]);
    say(
        b"another one says what was left of the first ",
        (900..=1000).contains(&alarm(500)).into(),
    );
    say(
        b"0 stops it, and says what was left ",
        (400..=500).contains(&alarm(0)).into(),
    );
    say(b"  the timer is now ", now(REAL).which());
    say(b"0, and there is none ", alarm(0));
    Timer::LONG.set(REAL);
    say(
        b"a timer that comes again and again: alarm says what was left ",
        (900..=1000).contains(&alarm(1000)).into(),
    );
    say(
        b"  it comes only once now ",
        (now(REAL).every == [0, 0]).into(),
    );
    Timer::new([0, 0], [1, 200_000]).set(REAL);
    say(b"1.2 seconds are left, and it says ", alarm(0));
    title(b"large numbers");
    for (words, seconds) in [
        (&b"  2^31 - 1 "[..], i32::MAX as u64),
        (b"  2^31 ", 1 << 31),
        (b"  2^32 - 1 ", u32::MAX.into()),
        (b"  2^32 + 1000 ", HIGH + 1000),
    ] {
        say(words, alarm(seconds));
        let left = alarm(0);
        // A second may have passed, or some more.
        let about = [1000, i64::from(i32::MAX), 1 << 31, i64::from(u32::MAX)];
        let which = about
            .iter()
            .position(|one| (one - 100..=*one).contains(&left));
        say(
            b"    about so much was left ",
            which.map_or(-1, |which| about[which]),
        );
    }
    title(b"it comes");
    must(alarm(1));
    say_comes(b"  ", SIGALRM);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            the_calls();
            mistakes();
        }
        b"ends" => ends(),
        b"late" => late(),
        b"exec" => before_exec(start.path),
        b"after" => {
            title(b"a new program has the old one's");
            for (words, which) in EACH {
                say(words, now(which).which());
            }
        }
        b"alarm" => alarms(),
        _ => no_such_part(),
    }
}
