#![no_std]
#![no_main]

//! select(2) and `pselect6`: descriptors in sets of bits. Real Linux says what the page leaves open: which mistake wins, and what becomes
//! of a bit that nobody asks for.
//!
//! - `select` asks `pselect6`, which both CPUs have.
//! - `select old` asks the same of `select`, which only x86-64 has.
//! - `select signals` asks what `pselect6` does with a set of signals.
//!
//! The page says that a number beyond the last open descriptor is ignored. How far beyond depends on how many a process has had, so
//! nobody asks for that.

use core::ffi::CStr;

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const PSELECT6: u64 = if cfg!(target_arch = "x86_64") {
    270
} else {
    72
};
const SELECT: u64 = 23;
/// Which call is asked. They count the parts of a second in other units.
#[derive(Clone, Copy)]
enum Which {
    New,
    Old,
}
impl Which {
    fn second(self) -> i64 {
        match self {
            Which::New => 1_000_000_000,
            Which::Old => 1_000_000,
        }
    }
    fn raw(self, count: u64, sets: [u64; 3], time: u64) -> i64 {
        let [read, write, except] = sets;
        match self {
            Which::New => call(PSELECT6, [count, read, write, except, time]),
            Which::Old => call(SELECT, [count, read, write, except, time]),
        }
    }
    /// Asks for three sets, without waiting, and says what is in them afterwards.
    fn say(self, words: &[u8], count: u64, mut sets: [Set; 3]) {
        let at_once = [0i64; 2];
        let places = sets.each_mut().map(|set| set.0.as_mut_ptr() as u64);
        say(words, self.raw(count, places, at_once.as_ptr() as u64));
        for (words, set) in [
            &b"      to read "[..],
            b"      to write ",
            b"      special ",
        ]
        .into_iter()
        .zip(sets)
        {
            say(words, set.count());
        }
    }
}
/// Room for the descriptors below 192.
#[derive(Clone, Copy, PartialEq)]
struct Set([u64; 3]);
impl Set {
    const NONE: Set = Set([0; 3]);
    fn of<const N: usize>(all: [u64; N]) -> Set {
        let mut set = Set::NONE;
        for one in all {
            let Some(word) = set.0.get_mut(one as usize / 64) else {
                title(b"a descriptor has a larger number than this program can ask for");
                exit(1)
            };
            *word |= 1 << (one % 64);
        }
        set
    }
    fn has(&self, one: u64) -> i64 {
        (self.0[one as usize / 64] >> (one % 64) & 1) as i64
    }
    fn count(&self) -> i64 {
        self.0.iter().map(|word| i64::from(word.count_ones())).sum()
    }
}
#[track_caller]
fn close(descriptor: u64) {
    must(call(CLOSE, [descriptor]));
}
/// The largest of them, and one more.
fn count<const N: usize>(all: [u64; N]) -> u64 {
    all.into_iter().max().map_or(0, |last| last + 1)
}
const AT_FDCWD: u64 = -100i64 as u64;
const F_SETFL: u64 = 4;

fn what_is_ready(which: Which, path: &CStr) {
    let (reader, writer) = Pipe::ends();
    let (out, into) = (reader.descriptor(), writer.descriptor());
    let both = Set::of([out, into]);
    let last = count([out, into]);
    title(b"both ends of a pipe, in all three sets");
    which.say(b"  nothing is in it ", last, [both; 3]);
    writer.give(1);
    which.say(b"  there is a number ", last, [both; 3]);
    let mut set = both;
    let at_once = [0i64; 2];
    let time = at_once.as_ptr() as u64;
    must(which.raw(last, [set.0.as_mut_ptr() as u64, 0, 0], time));
    say(b"  only to read: the reading end is there ", set.has(out));
    say(b"    the writing end ", set.has(into));
    let mut set = both;
    must(which.raw(last, [0, set.0.as_mut_ptr() as u64, 0], time));
    say(b"  only to write: the reading end is there ", set.has(out));
    say(b"    the writing end ", set.has(into));
    must(reader.read_to(&mut 0));
    title(b"a pipe that is full can't be written");
    must(call(FCNTL, [into, F_SETFL, O_NONBLOCK]));
    let page = [0u8; PAGE];
    while call(WRITE, [into, page.as_ptr() as u64, PAGE as u64]) > 0 {}
    which.say(b"  ", last, [both; 3]);
    title(b"somebody has read all of it");
    must(call(FCNTL, [out, F_SETFL, O_NONBLOCK]));
    let mut page = [0u8; PAGE];
    while call(READ, [out, page.as_mut_ptr() as u64, PAGE as u64]) > 0 {}
    which.say(b"  ", last, [both; 3]);
    while call(WRITE, [into, page.as_ptr() as u64, PAGE as u64]) > 0 {}
    title(b"one end is closed");
    writer.close();
    let one = Set::of([out]);
    which.say(
        b"  the writing end, and the pipe is full ",
        count([out]),
        [one; 3],
    );
    let (reader, writer) = Pipe::ends();
    let one = Set::of([reader.descriptor()]);
    writer.close();
    which.say(
        b"  the writing end, and nothing is in it ",
        count([reader.descriptor()]),
        [one; 3],
    );
    let (reader, writer) = Pipe::ends();
    let one = Set::of([writer.descriptor()]);
    let last = count([writer.descriptor()]);
    reader.close();
    which.say(b"  the reading end ", last, [one; 3]);
    let file = must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, 0]));
    which.say(
        b"a file that is open for reading ",
        count([file]),
        [Set::of([file]); 3],
    );
}
fn numbers(which: Which) {
    const F_DUPFD: u64 = 0;
    let (reader, writer) = Pipe::ends();
    writer.give(1);
    let one = reader.descriptor();
    // In the second word of a set, and in the third.
    let far = must(call(FCNTL, [one, F_DUPFD, 100]));
    let farther = must(call(FCNTL, [one, F_DUPFD, 130]));
    let all = Set::of([one, far, farther]);
    let last = count([far, farther]);
    title(b"one below 64, one from 100 on and one from 130 on");
    which.say(b"  all ", last, [all, Set::NONE, Set::NONE]);
    let at_once = [0i64; 2];
    let time = at_once.as_ptr() as u64;
    for (words, count) in [
        (&b"  only the first can be meant "[..], one + 1),
        (b"  one below the second ", far),
        (b"  the second too ", far + 1),
        (b"  one below the third ", farther),
    ] {
        let mut set = all;
        say(
            words,
            which.raw(count, [set.0.as_mut_ptr() as u64, 0, 0], time),
        );
        say(b"    the first is there afterwards ", set.has(one));
        say(b"    the second ", set.has(far));
        say(b"    the third ", set.has(farther));
    }
    title(b"a bit that nobody asks for");
    close(far);
    let mut set = all;
    say(
        b"  a closed one, below the number ",
        which.raw(farther + 1, [set.0.as_mut_ptr() as u64, 0, 0], time),
    );
    say(b"    the set is as before ", (set == all).into());
    say(
        b"  a closed one, at the number ",
        which.raw(far, [set.0.as_mut_ptr() as u64, 0, 0], time),
    );
    title(b"no descriptor");
    say(b"  0, and no sets ", which.raw(0, [0; 3], time));
    let mut set = all;
    say(
        b"  0, and a set ",
        which.raw(0, [set.0.as_mut_ptr() as u64, 0, 0], time),
    );
    say(b"    it is as before ", (set == all).into());
    say(b"  no sets ", which.raw(last, [0; 3], time));
    which.say(b"  three sets with nothing in them ", last, [Set::NONE; 3]);
    say(b"  -1 ", which.raw(-1i64 as u64, [0; 3], time));
    say(b"  2^31 ", which.raw(1 << 31, [0; 3], time));
    say(b"  2^32 ", which.raw(HIGH, [0; 3], time));
    say(
        b"  2^31 - 1, and no sets ",
        which.raw(i32::MAX as u64, [0; 3], time),
    );
    title(b"wrong addresses");
    let mut set = all;
    let good = set.0.as_mut_ptr() as u64;
    let closed = Set::of([far]);
    let closed_at = &raw const closed as u64;
    let bad_time = [-1i64, 0];
    let bad_time = bad_time.as_ptr() as u64;
    for (words, count, sets, time) in [
        (
            &b"  the first set nowhere "[..],
            one + 1,
            [NOWHERE, 0, 0],
            time,
        ),
        (b"  the second ", one + 1, [0, NOWHERE, 0], time),
        (
            b"  the third, and the first is good ",
            one + 1,
            [good, 0, NOWHERE],
            time,
        ),
        (
            b"  the first in the kernel ",
            one + 1,
            [KERNELS, 0, 0],
            time,
        ),
        (b"  nowhere, and 0 descriptors ", 0, [NOWHERE, 0, 0], time),
        (b"  nowhere, and -1 ", -1i64 as u64, [NOWHERE, 0, 0], time),
        (
            b"  nowhere, and a closed one ",
            far + 1,
            [closed_at, NOWHERE, 0],
            time,
        ),
        (b"  a time nowhere ", one + 1, [good, 0, 0], NOWHERE),
        (b"  a time nowhere, and -1 ", -1i64 as u64, [0; 3], NOWHERE),
        (
            b"  a time that there isn't ",
            one + 1,
            [good, 0, 0],
            bad_time,
        ),
        (b"  and -1 ", -1i64 as u64, [0; 3], bad_time),
        (b"  and a set nowhere ", one + 1, [NOWHERE, 0, 0], bad_time),
        (b"  and a closed one ", far + 1, [closed_at, 0, 0], bad_time),
    ] {
        say(words, which.raw(count, sets, time));
        say(b"    the good set is as before ", (set == all).into());
    }
    let read_only = READ_ONLY.as_ptr() as u64;
    say(
        b"a set where one may only read ",
        which.raw(1, [0, 0, read_only], time),
    );
    say(b"  written there ", changed_where_one_may_only_read());
}
fn times(which: Which) {
    let (reader, writer) = Pipe::ends();
    let one = reader.descriptor();
    let last = one + 1;
    let wait = |time: &mut [i64; 2]| {
        let mut set = Set::of([one]);
        which.raw(
            last,
            [set.0.as_mut_ptr() as u64, 0, 0],
            time.as_mut_ptr() as u64,
        )
    };
    let second = which.second();
    title(b"nothing comes");
    let mut time = [0, second / 50];
    let mut set = Set::of([one]);
    // The page says that O_NONBLOCK makes no difference.
    must(call(FCNTL, [one, F_SETFL, O_NONBLOCK]));
    let begin = time_by(MONOTONIC);
    let answer = which.raw(
        last,
        [set.0.as_mut_ptr() as u64, 0, 0],
        time.as_mut_ptr() as u64,
    );
    let end = time_by(MONOTONIC);
    must(call(FCNTL, [one, F_SETFL, 0]));
    say(b"  20 milliseconds ", answer);
    say(
        b"    so much time has passed ",
        (end - begin >= 20_000_000).into(),
    );
    say(
        b"    so much is left ",
        (time[0] * second + time[1] != 0).into(),
    );
    say(b"    its set is empty ", (set == Set::NONE).into());
    let mut time = [0, second / 50];
    say(
        b"  no descriptor at all ",
        which.raw(0, [0; 3], time.as_mut_ptr() as u64),
    );
    title(b"something is there");
    writer.give(1);
    for (words, given) in [
        (&b"  a long time "[..], [1000, 0]),
        (b"  the largest one ", [i64::MAX, second - 1]),
        (b"  a second too many in its second part ", [0, second]),
        (b"  many ", [0, 1000 * second]),
        (b"  -1 in its second part ", [0, -1]),
        (b"  -1 second ", [-1, 0]),
        (b"  the smallest number ", [i64::MIN, 0]),
    ] {
        let mut time = given;
        say(words, wait(&mut time));
        // Nobody knows what is left after an error, nor of a time that is too long to count.
        if given == [1000, 0] {
            say(
                b"    nearly all is left ",
                (900..=1000).contains(&time[0]).into(),
            );
        }
    }
    must(reader.read_to(&mut 0));
    let mut set = Set::of([one]);
    let child = fork();
    if child == 0 {
        // This may be before its parent waits, or after that.
        writer.give(1);
        exit(0)
    }
    say(
        b"a child writes: for ever ",
        which.raw(last, [set.0.as_mut_ptr() as u64, 0, 0], 0),
    );
    say(b"  it's in the set ", set.has(one));
    ended(child, 0);
    must(reader.read_to(&mut 0));
    title(b"a pipe is full, and a child reads all of it");
    let into = writer.descriptor();
    for end in [one, into] {
        must(call(FCNTL, [end, F_SETFL, O_NONBLOCK]));
    }
    let mut page = [0u8; PAGE];
    while call(WRITE, [into, page.as_ptr() as u64, PAGE as u64]) > 0 {}
    let child = fork();
    if child == 0 {
        while call(READ, [one, page.as_mut_ptr() as u64, PAGE as u64]) > 0 {}
        exit(0)
    }
    let mut set = Set::of([into]);
    say(
        b"  for ever ",
        which.raw(into + 1, [0, set.0.as_mut_ptr() as u64, 0], 0),
    );
    ended(child, 0);
    title(b"a handler hears a signal again and again");
    block_only(NONE_AT_ALL);
    const SA_RESTART: u64 = 0x1000_0000;
    for (words, flags) in [
        (&b"  without SA_RESTART"[..], 0),
        (b"  with SA_RESTART", SA_RESTART),
    ] {
        Action {
            handler: nothing as *const () as u64,
            ..Action::heard(flags)
        }
        .set(SIGUSR1);
        title(words);
        let mut some_time = [1000, 0];
        for (more, time) in [
            (&b"    no time "[..], 0),
            (b"    1,000 seconds ", some_time.as_mut_ptr() as u64),
        ] {
            let mut set = Set::of([one]);
            let caller = Caller::new(SIGUSR1);
            let answer = which.raw(last, [set.0.as_mut_ptr() as u64, 0, 0], time);
            caller.enough();
            say(more, answer);
            say(
                b"      its set is as before ",
                (set == Set::of([one])).into(),
            );
        }
        let left = some_time[0] * second + some_time[1];
        say(
            b"      nearly all is left, and not all ",
            (900 * second..1000 * second).contains(&left).into(),
        );
    }
}

/// `pselect6` takes the address and the length of a set in a structure.
fn signals() {
    block_only(only(SIGUSR1));
    Action::heard(0).set(SIGUSR1);
    let none = NONE_AT_ALL;
    let set = &raw const none as u64;
    let after = || {
        say_heard(b"    heard ");
        say_set(b"    blocked ", blocked());
        say_set(b"    waiting ", waiting());
    };
    let (at_once, for_ever) = ([0i64; 2], 0);
    let at_once = at_once.as_ptr() as u64;
    let wait = |time: u64, mask: u64| call(PSELECT6, [0, 0, 0, 0, time, mask]);
    let with = |time: u64, mask: [u64; 2]| wait(time, mask.as_ptr() as u64);
    title(b"SIGUSR1 is blocked, and has come. Meanwhile, no signal is blocked");
    send(SIGUSR1);
    say(b"  for ever ", with(for_ever, [set, SET_LEN]));
    after();
    send(SIGUSR1);
    say(b"  no time ", with(at_once, [set, SET_LEN]));
    after();
    title(b"wrong sets, and no time");
    // The one from before is still there, or it isn't. So there is one for sure.
    send(SIGUSR1);
    for (words, mask) in [
        (&b"  no set "[..], [0, SET_LEN]),
        (b"  no set, and length 0 ", [0, 0]),
        (b"  no set, and length 4 ", [0, 4]),
        (b"  length 0 ", [set, 0]),
        (b"  length 4 ", [set, 4]),
        (b"  length 16 ", [set, 16]),
        (b"  length 2^32 + 8 ", [set, HIGH | 8]),
        (b"  nowhere ", [NOWHERE, SET_LEN]),
        (b"  nowhere, and length 4 ", [NOWHERE, 4]),
    ] {
        say(words, with(at_once, mask));
    }
    say(
        b"  the structure itself is nowhere ",
        wait(at_once, NOWHERE),
    );
    say(b"  in the kernel ", wait(at_once, KERNELS));
    say(b"  nowhere, and the time too ", wait(NOWHERE, NOWHERE));
    let nowhere = [NOWHERE, SET_LEN];
    say(
        b"  a set nowhere, and -1 descriptors ",
        call(
            PSELECT6,
            [-1i64 as u64, 0, 0, 0, at_once, nowhere.as_ptr() as u64],
        ),
    );
    title(b"and a time that there isn't");
    let no_time = [-1i64, 0];
    let no_time = no_time.as_ptr() as u64;
    for (words, mask) in [
        (&b"  length 4 "[..], [set, 4]),
        (b"  nowhere ", nowhere),
        (b"  a good set ", [set, SET_LEN]),
    ] {
        say(words, with(no_time, mask));
    }
    say(
        b"  the structure itself is nowhere ",
        wait(no_time, NOWHERE),
    );
    after();
    let (reader, writer) = Pipe::ends();
    writer.give(1);
    let one = reader.descriptor();
    let mut ready = Set::of([one]);
    let mask = [set, SET_LEN];
    title(b"SIGUSR1 has come, and there is something to read");
    let place = ready.0.as_mut_ptr() as u64;
    say(
        b"  for ever ",
        call(
            PSELECT6,
            [one + 1, place, 0, 0, for_ever, mask.as_ptr() as u64],
        ),
    );
    say(b"    it's in the set ", ready.has(one));
    after();
}

fn main(start: Start) {
    let ask = |which: Which| {
        what_is_ready(which, start.path);
        numbers(which);
        times(which);
    };
    match start.part {
        b"" => ask(Which::New),
        b"old" => {
            only_on_x86();
            ask(Which::Old)
        }
        b"signals" => signals(),
        _ => no_such_part(),
    }
}
