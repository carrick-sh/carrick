#![no_std]
#![no_main]

//! getrlimit(2), and there `prlimit`: the one call that reads a process's limits and sets them. It has two addresses, for a new limit
//! and for the old one, and either may be missing. The page doesn't say which of two mistakes wins, nor what holds if the old limit
//! has no place to go. Real Linux has answered that.
//!
//! Which limits a program starts with is for whoever starts it to say, so each question here begins with a limit that this program has
//! set. Whether it may raise a hard limit is a matter of its privileges, so that is asked only where everybody hears no: no limit for
//! descriptors, which is more than the machine allows.
//!
//! Without an argument, it asks about its own limits. With `each`, it sets every limit that there is. With `others`, it asks about
//! its children's limits, and about those of nobody.

mod shared;
use shared::*;

/// `struct rlimit`
#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Limit {
    soft: u64,
    hard: u64,
}
const fn limit(soft: u64, hard: u64) -> Limit {
    Limit { soft, hard }
}
const RLIM_INFINITY: u64 = u64::MAX;
/// Nothing in Linux goes by these two any more, so they can be anything.
const RLIMIT_RSS: u64 = 5;
const RLIMIT_LOCKS: u64 = 10;
const RLIMIT_NOFILE: u64 = 7;
/// How many there are. The last one is RLIMIT_RTTIME.
const LIMITS: u64 = 16;

/// What is in a place before the kernel writes to it.
const OLD: Limit = limit(0x5a5a_5a5a, 0x5a5a_5a5b);
/// It can be a new limit, but it's no place for an old one.
static READ_ONLY: Limit = limit(70, 200);

fn prlimit(of: u64, which: u64, new: u64, old: u64) -> i64 {
    call(PRLIMIT64, [of, which, new, old])
}
fn set(which: u64, new: Limit) -> i64 {
    prlimit(0, which, &raw const new as u64, 0)
}
fn get_of(of: u64, which: u64) -> (i64, Limit) {
    let mut old = OLD;
    let answer = prlimit(of, which, 0, &raw mut old as u64);
    (answer, old)
}
fn say_limit(limit: Limit) {
    say(b"    soft ", limit.soft as i64);
    say(b"    hard ", limit.hard as i64);
}
/// The answer, and the limit.
fn say_get(words: &[u8], which: u64) {
    let (answer, limit) = get_of(0, which);
    say(words, answer);
    say_limit(limit);
}

/// The hard limit only goes down, so each step has one that isn't above the last.
fn set_and_read_back() {
    title(b"one limit");
    say(
        b"  set to 7000 and 9000 ",
        set(RLIMIT_RSS, limit(7000, 9000)),
    );
    say_get(b"  now ", RLIMIT_RSS);
    let mut old = OLD;
    let new = limit(9000, 9000);
    let at = [&raw const new as u64, &raw mut old as u64];
    say(
        b"  the soft one up to the hard one ",
        prlimit(0, RLIMIT_RSS, at[0], at[1]),
    );
    title(b"  the same call gave the old one");
    say_limit(old);
    say_get(b"  now ", RLIMIT_RSS);
    let mut both = limit(1, 8999);
    let at = &raw mut both as u64;
    say(
        b"  one place for the new and the old one ",
        prlimit(0, RLIMIT_RSS, at, at),
    );
    say_limit(both);
    say_get(b"  now ", RLIMIT_RSS);
    say(b"  both to 0 ", set(RLIMIT_RSS, limit(0, 0)));
    say_get(b"  now ", RLIMIT_RSS);
    say(b"  to the same again ", set(RLIMIT_RSS, limit(0, 0)));
    title(b"another one, and the largest numbers. -1 is no limit");
    let most = RLIM_INFINITY - 1;
    say(
        b"  the largest number that is a limit ",
        set(RLIMIT_LOCKS, limit(most, most)),
    );
    say_get(b"  now ", RLIMIT_LOCKS);
    say(
        b"  no soft limit, above the hard one ",
        set(RLIMIT_LOCKS, limit(RLIM_INFINITY, most)),
    );
    say(b"  2^63 ", set(RLIMIT_LOCKS, limit(1 << 63, 1 << 63)));
    say_get(b"  now ", RLIMIT_LOCKS);
    say(b"  and down to 10 ", set(RLIMIT_LOCKS, limit(10, 10)));
    say_get(b"  now ", RLIMIT_LOCKS);
}
/// Which limit, and whose.
fn numbers() {
    must(set(RLIMIT_LOCKS, limit(5, 6)));
    let me = must(call(GETPID, []));
    for (words, of, which) in [
        (&b"by the caller's own number "[..], me, RLIMIT_LOCKS),
        (b"by the low half of its number ", HIGH | me, RLIMIT_LOCKS),
        (
            b"by the low half of the limit's number ",
            0,
            HIGH | RLIMIT_LOCKS,
        ),
        (b"the first number that is no limit ", 0, LIMITS),
        (b"the next one ", 0, LIMITS + 1),
        (b"the largest one ", 0, i32::MAX as u64),
        (b"a negative one ", 0, u32::MAX as u64),
    ] {
        let (answer, limit) = get_of(of, which);
        say(words, answer);
        say_limit(limit);
    }
    say(
        b"neither a new limit nor a place for the old ",
        prlimit(0, RLIMIT_LOCKS, 0, 0),
    );
    say(b"  and a wrong number ", prlimit(0, LIMITS, 0, 0));
}
fn above_the_hard_one() {
    must(set(RLIMIT_LOCKS, limit(3, 4)));
    let (mut old, new) = (OLD, limit(5, 4));
    let new = &raw const new as u64;
    say(
        b"a soft limit above the hard one ",
        prlimit(0, RLIMIT_LOCKS, new, &raw mut old as u64),
    );
    say(
        b"  the place for the old one is as before ",
        (old == OLD).into(),
    );
    say_get(b"  the limit is ", RLIMIT_LOCKS);
    // `nr_open` stands above everybody, whatever it is: proc_sys_fs(5).
    title(b"descriptors, without a limit");
    must(set(RLIMIT_NOFILE, limit(100, 200)));
    for (words, new) in [
        (&b"  no hard limit "[..], limit(100, RLIM_INFINITY)),
        (b"  no limit at all ", limit(RLIM_INFINITY, RLIM_INFINITY)),
        (
            b"  no soft limit, above the hard one ",
            limit(RLIM_INFINITY, 200),
        ),
    ] {
        say(words, set(RLIMIT_NOFILE, new));
    }
    say_get(b"  the limit is ", RLIMIT_NOFILE);
}
/// Once there is a limit, more descriptors than it allows can stay open, but there can be no new one.
fn a_limit_holds() {
    let numbers = [(); 3].map(|()| must(call(DUP, [1])));
    let highest = numbers[2];
    title(b"descriptors, where the highest is open");
    let dup = |words: &[u8], soft: u64| {
        must(set(RLIMIT_NOFILE, limit(soft, 200)));
        match call(DUP, [1]) {
            new @ 0.. => {
                say(words, 1);
                say(b"    how far above the highest ", new - highest as i64);
                must(call(CLOSE, [new as u64]));
            }
            why => say(words, why),
        }
    };
    dup(b"  a limit of two more, dup ", highest + 2);
    dup(b"  one more, so that is the last ", highest + 1);
    dup(b"  none is left ", highest);
    dup(b"  fewer than are open ", 1);
    dup(b"  no descriptor at all ", 0);
    dup(b"  as many as before ", 100);
    for number in numbers {
        must(call(CLOSE, [number]));
    }
}
fn wrong_places() {
    let read_only = &raw const READ_ONLY as u64;
    for (words, bad) in [
        (&b"where nothing is"[..], NOWHERE),
        (b"in the kernel's memory", KERNELS),
        (b"where one may only read", read_only),
    ] {
        must(set(RLIMIT_NOFILE, limit(30, 200)));
        title(words);
        let mut old = OLD;
        let at = &raw mut old as u64;
        say(b"  a new limit ", prlimit(0, RLIMIT_NOFILE, bad, at));
        say(
            b"    the place for the old one is as before ",
            (old == OLD).into(),
        );
        say_get(b"    the limit is ", RLIMIT_NOFILE);
        must(set(RLIMIT_NOFILE, limit(40, 200)));
        say(
            b"  a place for the old one ",
            prlimit(0, RLIMIT_NOFILE, 0, bad),
        );
        let new = limit(50, 200);
        let at = &raw const new as u64;
        say(
            b"  the same, and a new limit ",
            prlimit(0, RLIMIT_NOFILE, at, bad),
        );
        say_get(b"    the limit is ", RLIMIT_NOFILE);
        say(
            b"  a new limit, and no such limit ",
            prlimit(0, LIMITS, bad, 0),
        );
        say(b"  a place, and no such limit ", prlimit(0, LIMITS, 0, bad));
    }
    // SAFETY: it is always there.
    let there = unsafe { (&raw const READ_ONLY).read_volatile() };
    say(
        b"changed where one may only read ",
        (there != READ_ONLY).into(),
    );
}
/// Each of them can be read and set. What it is at the start isn't said here, because that depends on whoever started this.
fn each() {
    for which in 0..LIMITS {
        say(b"limit ", which as i64);
        let (answer, first) = get_of(0, which);
        say(b"  read ", answer);
        // Half of the largest one, 2^39, stops nobody before this ends.
        let new = limit(first.hard.min(1 << 40) / 2, first.hard.min(1 << 40));
        say(
            b"  its soft one down to half of the hard one ",
            set(which, new),
        );
        say(
            b"  that is what it is now ",
            (get_of(0, which).1 == new).into(),
        );
        say(
            b"  the soft one above ",
            set(which, limit(new.hard + 1, new.hard)),
        );
        say(b"  it is as before ", (get_of(0, which).1 == new).into());
    }
}
fn a_child_has_its_parents() {
    must(set(RLIMIT_LOCKS, limit(2, 3)));
    must(set(RLIMIT_NOFILE, limit(50, 60)));
    let child = fork();
    if child == 0 {
        title(b"a child has its parent's limits");
        say_get(b"  locks ", RLIMIT_LOCKS);
        say_get(b"  descriptors ", RLIMIT_NOFILE);
        must(set(RLIMIT_LOCKS, limit(1, 2)));
        exit(0)
    }
    ended(child, 0);
    title(b"the child has lowered its own");
    say_get(b"  the parent's is as before ", RLIMIT_LOCKS);
}
fn others() {
    must(set(RLIMIT_LOCKS, limit(300, 400)));
    let (ready, go) = (Pipe::new(), Pipe::new());
    let me = must(call(GETPID, []));
    let child = fork();
    if child == 0 {
        let (ready, go) = (ready.writer(), go.reader());
        let (answer, limit) = get_of(me, RLIMIT_LOCKS);
        say(b"a child asks for its parent's ", answer);
        say_limit(limit);
        ready.give(0);
        go.take();
        say_get(b"the parent has set the child's ", RLIMIT_LOCKS);
        exit(0)
    }
    let (ready, go) = (ready.reader(), go.writer());
    ready.take();
    must(set(RLIMIT_LOCKS, limit(200, 400)));
    let (answer, its) = get_of(child, RLIMIT_LOCKS);
    say(b"the parent asks for the child's ", answer);
    say_limit(its);
    let new = limit(20, 30);
    let mut old = OLD;
    let places = [&raw const new as u64, &raw mut old as u64];
    say(
        b"  and sets it ",
        prlimit(child, RLIMIT_LOCKS, places[0], places[1]),
    );
    title(b"  the old one was");
    say_limit(old);
    go.give(0);
    ended(child, 0);
    say_get(b"the parent's own is as before ", RLIMIT_LOCKS);
    // The page doesn't say what becomes of the limits of a process that has ended. On Linux it has them until somebody waits for it.
    let child = fork();
    if child == 0 {
        must(set(RLIMIT_LOCKS, limit(12, 14)));
        exit(0)
    }
    has_ended(child);
    let (answer, its) = get_of(child, RLIMIT_LOCKS);
    say(b"a child has ended, and nobody has waited for it ", answer);
    say_limit(its);
    let new = limit(7, 8);
    let set = prlimit(child, RLIMIT_LOCKS, &raw const new as u64, 0);
    say(b"  its parent sets it ", set);
    say_limit(get_of(child, RLIMIT_LOCKS).1);
    ended(child, 0);
    title(b"nobody has this number");
    let mut old = OLD;
    let place = &raw mut old as u64;
    for (words, of, which, new) in [
        (&b"  the child, which is gone "[..], child, RLIMIT_LOCKS, 0),
        (b"  more than there can be ", NOBODY, RLIMIT_LOCKS, 0),
        (b"  the largest number ", i32::MAX as u64, RLIMIT_LOCKS, 0),
        (b"  a negative one ", u64::MAX, RLIMIT_LOCKS, 0),
        (b"  and no such limit ", NOBODY, LIMITS, 0),
        (
            b"  and a new limit from nowhere ",
            NOBODY,
            RLIMIT_LOCKS,
            NOWHERE,
        ),
        (b"  and all of that ", NOBODY, LIMITS, NOWHERE),
    ] {
        say(words, prlimit(of, which, new, place));
    }
    say(
        b"  the place for the old one is as before ",
        (old == OLD).into(),
    );
    say(
        b"  no place for the old one ",
        prlimit(NOBODY, RLIMIT_LOCKS, 0, NOWHERE),
    );
}

fn main(start: Start) {
    match start.part {
        b"" => {
            set_and_read_back();
            numbers();
            above_the_hard_one();
            a_limit_holds();
            wrong_places();
            a_child_has_its_parents();
        }
        b"each" => each(),
        b"others" => others(),
        _ => no_such_part(),
    }
}
