#![no_std]
#![no_main]

//! poll(2) and `ppoll`: descriptors in a list. Real Linux says what the page leaves open: which mistake wins, and which bits belong
//! together.
//!
//! - `poll` only looks, with `ppoll`, which both CPUs have.
//! - `poll waits` waits with it.
//! - `poll signals` asks what it does with a set of signals.
//! - `poll old` and `poll old-waits` ask the same of `poll`, which only x86-64 has.

use core::ffi::CStr;

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const IN: u16 = 1;
const PRI: u16 = 2;
const OUT: u16 = 4;
const ERR: u16 = 8;
const HUP: u16 = 0x10;
const NVAL: u16 = 0x20;
const RDNORM: u16 = 0x40;
const RDBAND: u16 = 0x80;
const WRNORM: u16 = 0x100;
const WRBAND: u16 = 0x200;
const RDHUP: u16 = 0x2000;
/// All that the page names.
const ALL: u16 = IN | PRI | OUT | ERR | HUP | NVAL | RDNORM | RDBAND | WRNORM | WRBAND | RDHUP;

/// `struct pollfd`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {
    descriptor: i32,
    asked: u16,
    found: u16,
}
/// What nobody would find.
const UNKNOWN: u16 = 0xa5a5;
impl Entry {
    const fn new(descriptor: u64, asked: u16) -> Entry {
        Entry {
            descriptor: descriptor as i32,
            asked,
            found: UNKNOWN,
        }
    }
    fn found(&self) -> i64 {
        self.found.into()
    }
}
const ENTRY: u64 = size_of::<Entry>() as u64;

const MILLISECOND: i64 = 1_000_000;
const SECOND: i64 = 1000 * MILLISECOND;
/// How long one waits at most.
#[derive(Clone, Copy)]
enum Time {
    Not,
    Milliseconds(i64),
    ForEver,
}
/// Which call is asked. They take the time in other ways.
#[derive(Clone, Copy)]
enum Which {
    New,
    Old,
}
impl Which {
    fn raw(self, list: u64, count: u64, time: Time) -> i64 {
        const POLL: u64 = 7;
        let milliseconds = match time {
            Time::Not => 0,
            Time::Milliseconds(some) => some,
            Time::ForEver => -1,
        };
        match self {
            Which::Old => call(POLL, [list, count, milliseconds as u64]),
            Which::New => {
                let some = [milliseconds / 1000, milliseconds % 1000 * MILLISECOND];
                let at = match time {
                    Time::ForEver => 0,
                    _ => some.as_ptr() as u64,
                };
                call(PPOLL, [list, count, at])
            }
        }
    }
    fn ask(self, list: &mut [Entry], time: Time) -> i64 {
        self.raw(list.as_mut_ptr() as u64, list.len() as u64, time)
    }
    /// Asks for this descriptor alone, without waiting.
    fn say(self, words: &[u8], descriptor: u64) {
        for (more, asked) in [
            (&b"    for everything "[..], ALL),
            (b"    to read ", IN),
            (b"    to write ", OUT),
            (b"    for nothing ", 0),
        ] {
            let mut one = [Entry::new(descriptor, asked)];
            if asked == ALL {
                title(words);
            }
            say(more, self.ask(&mut one, Time::Not));
            say(b"      found ", one[0].found());
        }
    }
}
#[track_caller]
fn close(descriptor: u64) {
    must(call(CLOSE, [descriptor]));
}
/// From now on, its `read` and `write` don't wait. The page says that this makes no difference here.
#[track_caller]
fn never_wait(descriptor: u64) {
    const F_SETFL: u64 = 4;
    must(call(FCNTL, [descriptor, F_SETFL, O_NONBLOCK]));
}
/// Writes until there is no more room.
fn fill(writer: &Writer) {
    let page = [0u8; PAGE];
    while call(
        WRITE,
        [writer.descriptor(), page.as_ptr() as u64, PAGE as u64],
    ) > 0
    {}
}
/// Reads until there is nothing left.
fn empty(reader: &Reader) {
    let mut page = [0u8; PAGE];
    while call(
        READ,
        [reader.descriptor(), page.as_mut_ptr() as u64, PAGE as u64],
    ) > 0
    {}
}

fn what_is_ready(which: Which) {
    let (reader, writer) = Pipe::ends();
    let (out, into) = (reader.descriptor(), writer.descriptor());
    title(b"nothing is in a pipe");
    which.say(b"  its reading end", out);
    which.say(b"  its writing end", into);
    title(b"there is a number");
    writer.give(1);
    which.say(b"  its reading end", out);
    which.say(b"  its writing end", into);
    title(b"it's full");
    never_wait(into);
    never_wait(out);
    fill(&writer);
    which.say(b"  its reading end", out);
    which.say(b"  its writing end", into);
    title(b"somebody has read all of it");
    empty(&reader);
    which.say(b"  its reading end", out);
    which.say(b"  its writing end", into);
    title(b"nobody can write any more");
    writer.give(1);
    writer.close();
    which.say(b"  there is a number", out);
    empty(&reader);
    which.say(b"  nothing is left", out);
    let (reader, writer) = Pipe::ends();
    reader.close();
    which.say(b"nobody can read any more", writer.descriptor());
    let closed = must(call(DUP, [out]));
    close(closed);
    which.say(b"nobody has it open", closed);
}
/// It's always ready, and in both ways.
fn a_file(which: Which, path: &CStr) {
    const AT_FDCWD: u64 = -100i64 as u64;
    let file = must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, 0]));
    which.say(b"a file that is open for reading", file);
}

fn lists(which: Which) {
    let (reader, writer) = Pipe::ends();
    writer.give(1);
    let (out, into) = (reader.descriptor(), writer.descriptor());
    let closed = must(call(DUP, [out]));
    close(closed);
    title(b"a list");
    let mut list = [
        Entry::new(-1i64 as u64, ALL),
        Entry::new(out, IN),
        Entry::new(closed, 0),
        Entry::new(out, OUT),
        Entry::new(out, IN),
        Entry::new(into, OUT),
        Entry::new(i32::MIN as u64, ALL),
        Entry::new(1 << 30, IN),
    ];
    let before = list;
    say(b"  of eight ", which.ask(&mut list, Time::Not));
    for (words, one) in [
        &b"    -1 "[..],
        b"    one with a number ",
        b"    a closed one, for nothing ",
        b"    the first again, to write ",
        b"    and again, to read ",
        b"    one that has room ",
        b"    the smallest number ",
        b"    2^30 ",
    ]
    .into_iter()
    .zip(&list)
    {
        say(words, one.found());
    }
    let same =
        |(old, new): (&Entry, &Entry)| old.descriptor == new.descriptor && old.asked == new.asked;
    say(
        b"    what was asked is as before ",
        before.iter().zip(&list).all(same).into(),
    );
    title(b"a list of 1,000 entries, and all but the last are for nobody");
    // Longer than a page.
    let mut long = [Entry::new(-1i64 as u64, IN); 1000];
    long[999] = Entry::new(out, IN);
    say(b"  ", which.ask(&mut long, Time::Not));
    say(b"    the last ", long[999].found());
    let others = long[..999].iter().all(|one| one.found == 0);
    say(b"    the others are all 0 ", others.into());
    title(b"no list");
    say(b"  nowhere ", which.raw(NOWHERE, 0, Time::Not));
    say(b"  no address ", which.raw(0, 0, Time::Not));
    say(b"  in the kernel ", which.raw(KERNELS, 0, Time::Not));
    title(b"how many");
    let at = list.as_mut_ptr() as u64;
    say(b"  2^32 + 2 ", which.raw(at, HIGH | 2, Time::Not));
    say(b"  2^32 ", which.raw(at, HIGH, Time::Not));
    say(b"  -1 ", which.raw(at, -1i64 as u64, Time::Not));
    limit(RLIMIT_NOFILE, 20);
    say(
        b"  20, and nobody may have more descriptors ",
        which.ask(&mut long[980..], Time::Not),
    );
    say(b"  21 ", which.ask(&mut long[979..], Time::Not));
    say(b"  21, nowhere ", which.raw(NOWHERE, 21, Time::Not));
}

/// Two pages, and nobody has the second.
fn before_a_hole() -> u64 {
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const MUNMAP: u64 = number(11, 215);
    let page = PAGE as u64;
    let args = [0, 2 * page, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
    let at = must(call(MMAP, args));
    must(call(MUNMAP, [at + page, page]));
    at + page
}
fn wrong_addresses(which: Which) {
    let (reader, writer) = Pipe::ends();
    writer.give(1);
    let one = Entry::new(reader.descriptor(), IN);
    title(b"a list at a wrong address");
    let hole = before_a_hole();
    let last = hole - ENTRY;
    // SAFETY: these are the last bytes of a page that nobody else uses.
    unsafe { (last as *mut Entry).write(one) };
    for (words, at, count) in [
        (&b"  the end of a page "[..], last, 1),
        (b"  one more, which nobody has ", last, 2),
        (b"  half of one ", last + ENTRY / 2, 1),
        (b"  nowhere ", NOWHERE, 1),
        (b"  no address ", 0, 1),
        (b"  in the kernel ", KERNELS, 1),
    ] {
        say(words, which.raw(at, count, Time::Not));
    }
    // It's all 0xa5, so these are descriptors below 0.
    say(
        b"  where one may only read ",
        which.raw(READ_ONLY.as_ptr() as u64, 2, Time::Not),
    );
    say(b"    written there ", changed_where_one_may_only_read());
}
/// Only `ppoll` takes its time from memory.
fn wrong_times() {
    let (reader, writer) = Pipe::ends();
    writer.give(1);
    let mut one = Entry::new(reader.descriptor(), IN);
    let good = &raw mut one as u64;
    let many = -1i64 as u64;
    title(b"a time that there isn't");
    for (words, time) in [
        (&b"  -1 second "[..], [-1, 0]),
        (b"  the smallest number of seconds ", [i64::MIN, 0]),
        (b"  -1 nanosecond ", [0, -1]),
        (b"  10^9 nanoseconds ", [0, SECOND]),
    ] {
        let at = time.as_ptr() as u64;
        say(words, call(PPOLL, [good, 1, at]));
        say(b"    and a list nowhere ", call(PPOLL, [NOWHERE, 1, at]));
        say(b"    and too many ", call(PPOLL, [good, many, at]));
    }
    title(b"a time at a wrong address");
    for (words, at) in [
        (&b"  nowhere "[..], NOWHERE),
        (b"  in the kernel ", KERNELS),
        (b"  half of it is in a hole ", before_a_hole() - 8),
    ] {
        say(words, call(PPOLL, [good, 1, at]));
        say(b"    and too many ", call(PPOLL, [good, many, at]));
    }
    // It's a time that there isn't too.
    say(
        b"  where one may only read ",
        call(PPOLL, [good, 1, READ_ONLY.as_ptr() as u64]),
    );
    static NO_TIME: [i64; 2] = [0; 2];
    say(
        b"  no time at all, where one may only read ",
        call(PPOLL, [good, 1, NO_TIME.as_ptr() as u64]),
    );
}

fn waits(which: Which) {
    let (reader, writer) = Pipe::ends();
    let (out, into) = (reader.descriptor(), writer.descriptor());
    title(b"nothing comes for 20 milliseconds");
    let some = Time::Milliseconds(20);
    let enough = 20 * MILLISECOND;
    let long_enough = |words: &[u8], list: &mut [Entry]| {
        let begin = time_by(MONOTONIC);
        let answer = which.ask(list, some);
        let end = time_by(MONOTONIC);
        say(words, answer);
        say(
            b"    so much time has passed ",
            (end - begin >= enough).into(),
        );
    };
    let mut one = [Entry::new(out, IN)];
    long_enough(b"  a pipe with nothing in it ", &mut one);
    say(b"    found ", one[0].found());
    long_enough(b"  no list ", &mut []);
    long_enough(b"  -1 ", &mut [Entry::new(-1i64 as u64, ALL)]);
    writer.give(1);
    let mut one = [Entry::new(out, 0)];
    long_enough(b"  a number is there, and nobody asks for it ", &mut one);
    say(b"    found ", one[0].found());
    title(b"it is there already");
    for (words, time) in [
        (&b"  1,000 seconds "[..], Time::Milliseconds(1_000_000)),
        (b"  for ever ", Time::ForEver),
    ] {
        let mut one = [Entry::new(out, IN)];
        say(words, which.ask(&mut one, time));
        say(b"    found ", one[0].found());
    }
    empty_one(&reader);

    title(b"for ever, and a child does something about it");
    // It may be before its parent waits, or after that.
    let by_a_child = |words: &[u8], list: &mut [Entry], does: &dyn Fn()| {
        let child = fork();
        if child == 0 {
            does();
            exit(0)
        }
        say(words, which.ask(list, Time::ForEver));
        for one in list {
            say(b"    found ", one.found());
        }
        ended(child, 0);
    };
    let (silent, _writer) = Pipe::ends();
    by_a_child(
        b"  it writes ",
        &mut [
            Entry::new(silent.descriptor(), IN),
            Entry::new(out, IN),
            Entry::new(-1i64 as u64, IN),
        ],
        &|| writer.give(1),
    );
    empty_one(&reader);
    never_wait(into);
    never_wait(out);
    fill(&writer);
    by_a_child(
        b"  it reads all that there is ",
        &mut [Entry::new(into, OUT)],
        &|| empty(&reader),
    );
    let last_one = |words: &[u8], its: fn(Pipe) -> u64, others: fn(Pipe) -> u64| {
        let ends = Pipe::new();
        let child = fork();
        if child == 0 {
            // The end of a process closes it.
            others(ends);
            exit(0)
        }
        let mut one = [Entry::new(its(ends), 0)];
        say(words, which.ask(&mut one, Time::ForEver));
        say(b"    found ", one[0].found());
        ended(child, 0);
    };
    last_one(
        b"  nobody asks for anything, and the last one who could write goes ",
        |ends| ends.reader().descriptor(),
        |ends| ends.writer().descriptor(),
    );
    last_one(
        b"  the last one who could read goes ",
        |ends| ends.writer().descriptor(),
        |ends| ends.reader().descriptor(),
    );
    title(b"two children wait for the same number");
    let children = [(); 2].map(|()| {
        let child = fork();
        if child == 0 {
            let mut one = [Entry::new(out, IN)];
            let answer = must(which.ask(&mut one, Time::ForEver));
            exit(answer << 4 | u64::from(one[0].found))
        }
        child
    });
    writer.give(1);
    for child in children {
        say(b"  one has found ", (end_of(child) >> 8).into());
    }
    empty(&reader);
    interrupted(which, &reader, &writer);
}
#[track_caller]
fn empty_one(reader: &Reader) {
    must(reader.read_to(&mut 0));
}
/// Signals come while a call waits.
fn interrupted(which: Which, reader: &Reader, writer: &Writer) {
    const SA_RESTART: u64 = 0x1000_0000;
    let out = reader.descriptor();
    block_only(NONE_AT_ALL);
    title(b"a handler hears a signal again and again");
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
        for (more, time) in [
            (&b"    for ever "[..], Time::ForEver),
            (b"    1,000 seconds ", Time::Milliseconds(1_000_000)),
        ] {
            let mut one = [Entry::new(out, IN)];
            let caller = Caller::new(SIGUSR1);
            let answer = which.ask(&mut one, time);
            caller.enough();
            say(more, answer);
        }
    }
    title(b"nobody has a handler for the signal");
    Action::plain(DEFAULT).set(SIGURG);
    let mut one = [Entry::new(out, IN)];
    let caller = Caller::new(SIGURG);
    let answer = which.ask(&mut one, Time::Milliseconds(20));
    caller.enough();
    say(b"  20 milliseconds ", answer);
    title(b"somebody stops it again and again, and it goes on each time");
    let begun = Together::new();
    let child = fork();
    if child == 0 {
        let mut one = [Entry::new(out, IN)];
        begun.add();
        let answer = must(which.ask(&mut one, Time::ForEver));
        exit(answer << 4 | u64::from(one[0].found))
    }
    until(|| begun.get() == 1);
    for _ in 0..20 {
        stop_and_go(child);
    }
    writer.give(1);
    say(b"  for ever: it has found ", (end_of(child) >> 8).into());
    empty(reader);
}
/// Only `ppoll` can say what is left of its time.
fn what_is_left() {
    let (reader, writer) = Pipe::ends();
    let mut one = Entry::new(reader.descriptor(), IN);
    let at = &raw mut one as u64;
    title(b"what is left of the time");
    let mut time = [0, 20 * MILLISECOND];
    say(
        b"  nothing comes ",
        call(PPOLL, [at, 1, time.as_mut_ptr() as u64]),
    );
    say(b"    0 is left ", (time == [0, 0]).into());
    let nearly_all = |time: [i64; 2]| {
        i64::from((900..=1000).contains(&time[0]) && (0..SECOND).contains(&time[1]))
    };
    block_only(NONE_AT_ALL);
    Action {
        handler: nothing as *const () as u64,
        ..Action::heard(0)
    }
    .set(SIGUSR1);
    let mut time = [1000, 0];
    let caller = Caller::new(SIGUSR1);
    let answer = call(PPOLL, [at, 1, time.as_mut_ptr() as u64]);
    caller.enough();
    say(b"  a signal comes ", answer);
    say(b"    nearly all is left ", nearly_all(time));
    writer.give(1);
    let mut time = [1000, 0];
    say(
        b"  a number is there ",
        call(PPOLL, [at, 1, time.as_mut_ptr() as u64]),
    );
    say(b"    nearly all is left ", nearly_all(time));
    let time = [i64::MAX, SECOND - 1];
    say(
        b"  the longest time ",
        call(PPOLL, [at, 1, time.as_ptr() as u64]),
    );
    static LONG: [i64; 2] = [1000, 0];
    say(
        b"  a time where one may only read ",
        call(PPOLL, [at, 1, LONG.as_ptr() as u64]),
    );
}
/// `poll` takes an `int`.
fn how_many_milliseconds() {
    let (reader, writer) = Pipe::ends();
    let mut one = [Entry::new(reader.descriptor(), IN)];
    title(b"numbers of milliseconds");
    say(
        b"  2^32, and nothing comes ",
        Which::Old.ask(&mut one, Time::Milliseconds(HIGH as i64)),
    );
    writer.give(1);
    for (words, some) in [
        (&b"  2^31 - 1 "[..], i32::MAX),
        (b"  -2 ", -2),
        (b"  the smallest number ", i32::MIN),
    ] {
        say(
            words,
            Which::Old.ask(&mut one, Time::Milliseconds(some.into())),
        );
    }
}

/// `ppoll` takes the address of a set, and its length.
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
    let with = |time: u64, set: u64, len: u64| call(PPOLL, [0, 0, time, set, len]);
    title(b"SIGUSR1 is blocked, and has come. Meanwhile, no signal is blocked");
    send(SIGUSR1);
    say(b"  for ever ", with(for_ever, set, SET_LEN));
    after();
    send(SIGUSR1);
    say(b"  no time ", with(at_once, set, SET_LEN));
    after();
    title(b"wrong sets, and no time");
    // The one from before is still there, or it isn't. So there is one for sure.
    send(SIGUSR1);
    for (words, set, len) in [
        (&b"  no set "[..], 0, SET_LEN),
        (b"  no set, and length 0 ", 0, 0),
        (b"  no set, and length 4 ", 0, 4),
        (b"  length 0 ", set, 0),
        (b"  length 4 ", set, 4),
        (b"  length 16 ", set, 16),
        (b"  length 2^32 + 8 ", set, HIGH | 8),
        (b"  nowhere ", NOWHERE, SET_LEN),
        (b"  in the kernel ", KERNELS, SET_LEN),
        (b"  nowhere, and length 4 ", NOWHERE, 4),
    ] {
        say(words, with(at_once, set, len));
    }
    say(
        b"  nowhere, and the time too ",
        with(NOWHERE, NOWHERE, SET_LEN),
    );
    say(
        b"  length 4, and the time is nowhere ",
        with(NOWHERE, set, 4),
    );
    say(
        b"  nowhere, and the list too ",
        call(PPOLL, [NOWHERE, 1, at_once, NOWHERE, SET_LEN]),
    );
    say(
        b"  a good set, and the list is nowhere ",
        call(PPOLL, [NOWHERE, 1, at_once, set, SET_LEN]),
    );
    after();
    let (reader, writer) = Pipe::ends();
    writer.give(1);
    let mut one = Entry::new(reader.descriptor(), IN);
    send(SIGUSR1);
    title(b"SIGUSR1 has come, and there is something to read");
    let at = &raw mut one as u64;
    say(b"  for ever ", call(PPOLL, [at, 1, for_ever, set, SET_LEN]));
    say(b"    found ", one.found());
    after();
    title(b"SIGUSR1 comes again and again, and is blocked only meanwhile");
    must(reader.read_to(&mut 0));
    block_only(NONE_AT_ALL);
    let every = EVERY_ONE;
    let some = [0, 20 * MILLISECOND];
    let caller = Caller::new(SIGUSR1);
    let answer = call(
        PPOLL,
        [
            at,
            1,
            some.as_ptr() as u64,
            &raw const every as u64,
            SET_LEN,
        ],
    );
    caller.enough();
    say(b"  20 milliseconds ", answer);
    say_set(b"    blocked ", blocked());
}

fn main(start: Start) {
    let look = |which: Which| {
        what_is_ready(which);
        lists(which);
        wrong_addresses(which);
    };
    match start.part {
        b"" => {
            look(Which::New);
            wrong_times()
        }
        b"waits" => {
            waits(Which::New);
            a_file(Which::New, start.path);
            what_is_left()
        }
        b"signals" => signals(),
        b"old" => {
            only_on_x86();
            look(Which::Old)
        }
        b"old-waits" => {
            only_on_x86();
            waits(Which::Old);
            a_file(Which::Old, start.path);
            how_many_milliseconds()
        }
        _ => no_such_part(),
    }
}
