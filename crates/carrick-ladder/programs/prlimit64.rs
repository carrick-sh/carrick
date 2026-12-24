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
//! its children's limits, and about those of nobody. `memory` is for the two limits on memory: what counts for them, and what is
//! refused. `memory-more` asks the same about other kinds of memory.

mod shared;
use core::ffi::CStr;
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

/// How much may be mapped, and how much of that may be written: `RLIMIT_AS` and `RLIMIT_DATA`.
const RLIMIT_AS: u64 = 9;
const RLIMIT_DATA: u64 = 2;
const NO_LIMIT: Limit = limit(RLIM_INFINITY, RLIM_INFINITY);

const MUNMAP: u64 = number(11, 215);
const BRK: u64 = number(12, 214);
const MREMAP: u64 = number(25, 216);
const PROT_NONE: u64 = 0;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const RW: u64 = PROT_READ | PROT_WRITE;
const MAP_PRIVATE: u64 = 2;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_NORESERVE: u64 = 0x4000;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
/// In bytes.
const fn pages(count: u64) -> u64 {
    count * PAGE as u64
}
fn mmap(at: u64, count: u64, rights: u64, flags: u64) -> i64 {
    let flags = MAP_ANONYMOUS | flags;
    call(MMAP, [at, pages(count), rights, flags, u64::MAX, 0])
}
fn new(count: u64, rights: u64) -> u64 {
    must(mmap(0, count, rights, MAP_PRIVATE))
}
/// An error, or 0. An address is another one each time.
fn worked(answer: i64) -> i64 {
    answer.min(0)
}
fn at(at: u64, count: u64, rights: u64) -> i64 {
    worked(mmap(at, count, rights, MAP_PRIVATE | MAP_FIXED))
}
fn unmap(at: u64, count: u64) {
    must(call(MUNMAP, [at, pages(count)]));
}
fn protect(at: u64, count: u64, rights: u64) -> i64 {
    call(MPROTECT, [at, pages(count), rights])
}
/// Where the heap ends then: brk(2), "C library/kernel differences".
fn brk(to: u64) -> u64 {
    must(call(BRK, [to]))
}
/// How many pages this program has by now, as this limit counts them. Nobody says so, but there is a lowest limit at which it
/// gets one more.
///
/// It doesn't try 0, because that may be no limit at all: `no_data_at_all`. On arm64 this program begins without any page of data.
fn has(which: u64) -> u64 {
    let (mut low, mut high) = (1, 1 << 34);
    while low < high {
        let middle = (low + high) / 2;
        must(set(which, limit(pages(middle), RLIM_INFINITY)));
        let one = mmap(0, 1, RW, MAP_PRIVATE);
        if one < 0 {
            low = middle + 1
        } else {
            unmap(one as u64, 1);
            high = middle
        }
    }
    must(set(which, NO_LIMIT));
    low - 1
}
/// How much more that is than last time.
struct Grows {
    addresses: u64,
    data: u64,
}
impl Grows {
    fn new() -> Grows {
        Grows {
            addresses: has(RLIMIT_AS),
            data: has(RLIMIT_DATA),
        }
    }
    fn say(&mut self, words: &[u8]) {
        let now = Grows::new();
        title(words);
        say(
            b"    addresses ",
            now.addresses as i64 - self.addresses as i64,
        );
        say(b"    data ", now.data as i64 - self.data as i64);
        *self = now
    }
}
/// It may have so many pages more by this limit, and a part of one.
fn leaves(which: u64, more: u64) {
    let most = pages(has(which) + more) + 100;
    must(set(which, limit(most, RLIM_INFINITY)));
}
/// In a process of its own, whose limits and memory are nobody else's.
fn apart(what: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        what();
        exit(0)
    }
    ended(child, 0)
}
/// Touches so many pages of the stack, from here down.
#[inline(never)]
fn goes_down(count: u64) {
    let here = 0u8;
    let here = &raw const here as u64;
    for page in 0..count {
        // SAFETY: the stack may be 8 MiB long, and nobody has anything below this function's frame.
        unsafe { ((here - pages(page)) as *mut u8).write_volatile(1) }
    }
}
/// The page names what counts for both limits, but for mmap(2) only that it does.
fn what_counts() {
    let mut grows = Grows::new();
    let writes = new(3, RW);
    grows.say(b"3 pages to read and write");
    let reads = new(3, PROT_READ);
    grows.say(b"3 to read");
    let nothing = new(3, PROT_NONE);
    grows.say(b"3 for nothing");
    new(3, RW | PROT_EXEC);
    grows.say(b"3 for everything");
    must(mmap(0, 3, PROT_WRITE, MAP_PRIVATE | MAP_NORESERVE));
    grows.say(b"3 to write, which nobody reserves");
    must(protect(reads, 2, RW));
    grows.say(b"2 of those to read can be written now");
    must(protect(reads, 1, PROT_READ));
    grows.say(b"one of them can't any more");
    // SAFETY: it's this program's, and may be written.
    unsafe { ((reads + pages(1)) as *mut u8).write_volatile(1) }
    must(protect(reads + pages(1), 1, PROT_NONE));
    grows.say(b"nor can the other one, which has been touched");
    unmap(writes + pages(1), 1);
    grows.say(b"one of the first 3 goes");
    must(at(nothing, 1, RW));
    grows.say(b"one to write takes the place of one for nothing");
    let end = brk(0).next_multiple_of(pages(1));
    must(worked(brk(end) as i64));
    grows = Grows::new();
    brk(end + 1);
    grows.say(b"the heap is a byte longer");
    brk(end + pages(3));
    grows.say(b"and 3 pages");
    must(protect(end, 1, PROT_READ));
    grows.say(b"one of them only to read");
    brk(end);
    grows.say(b"and it's as short as before");
    // It begins with some pages that nobody has touched yet.
    goes_down(64);
    grows = Grows::new();
    goes_down(128);
    grows.say(b"the stack is 64 pages longer");
}
fn addresses_run_out() {
    let mine = new(5, RW);
    leaves(RLIMIT_AS, 0);
    title(b"no address is left");
    say(b"  a page ", worked(mmap(0, 1, RW, MAP_PRIVATE)));
    say(
        b"  one for nothing ",
        worked(mmap(0, 1, PROT_NONE, MAP_PRIVATE)),
    );
    say(b"  5 in place of 5 ", at(mine, 5, PROT_READ));
    say(b"  to read and write again ", protect(mine, 5, RW));
    let taken = MAP_PRIVATE | MAP_FIXED_NOREPLACE;
    say(b"  where something is ", mmap(mine, 1, RW, taken));
    say(b"  neither private nor shared ", mmap(0, 1, RW, 0));
    let end = brk(0).next_multiple_of(pages(1));
    say(b"  the heap can grow ", is(brk(end + 1) as i64, end + 1));
    title(b"3 of the 5 have gone, and 2 are left");
    unmap(mine + pages(2), 3);
    leaves(RLIMIT_AS, 2);
    say(b"  5 in place of 2, and of 3 holes ", at(mine, 5, RW));
    say(b"  4 in place of 2, and of 2 holes ", at(mine, 4, RW));
    title(b"one of them has gone");
    unmap(mine + pages(3), 1);
    say(
        b"  the heap can grow by 2 ",
        is(brk(end + pages(2)) as i64, end + pages(2)),
    );
    say(b"  by one ", is(brk(end + pages(1)) as i64, end + pages(1)));
    must(set(RLIMIT_AS, limit(pages(1), RLIM_INFINITY)));
    title(b"it has far more than it may");
    say(b"  2 in place of 2 ", at(mine, 2, RW));
    say(b"  only to read ", protect(mine, 1, PROT_READ));
    say(b"  to read and write again ", protect(mine, 1, RW));
    say(
        b"  the heap in its last page ",
        is(brk(end + 9) as i64, end + 9),
    );
    say(b"  and back ", is(brk(end) as i64, end));
    say(b"  a page goes ", call(MUNMAP, [mine, pages(1)]));
    apart(|| {
        say(
            b"  it has a child, and that maps a page ",
            mmap(0, 1, RW, MAP_PRIVATE),
        );
    });
}
fn data_runs_out() {
    let mine = new(4, RW);
    let reads = new(9, PROT_READ);
    leaves(RLIMIT_DATA, 0);
    title(b"no page is left that could be written");
    say(b"  a page ", worked(mmap(0, 1, RW, MAP_PRIVATE)));
    say(
        b"  one to read ",
        worked(mmap(0, 1, PROT_READ, MAP_PRIVATE)),
    );
    say(b"  can be written now ", protect(reads, 1, RW));
    say(b"  4 in place of 4 ", at(mine, 4, RW));
    say(
        b"  everything is allowed there ",
        protect(mine, 4, RW | PROT_EXEC),
    );
    let end = brk(0).next_multiple_of(pages(1));
    say(b"  the heap can grow ", is(brk(end + 1) as i64, end + 1));
    // So a program gets more than it may have. The page doesn't say so.
    title(b"what gives way counts as if it could be written");
    say(b"  2 to write in place of 2 to read ", at(reads, 2, RW));
    unmap(reads + pages(3), 1);
    say(
        b"  and of one to read and a hole ",
        at(reads + pages(2), 2, RW),
    );
    leaves(RLIMIT_DATA, 3);
    title(b"3 are left");
    must(protect(reads + pages(5), 1, RW));
    must(protect(reads + pages(7), 1, PROT_NONE));
    say(
        b"  5 to write, and one of them can be ",
        protect(reads + pages(4), 5, RW),
    );
    leaves(RLIMIT_DATA, 0);
    for page in 4..9 {
        // Who can be written already, can be run as well.
        let already = protect(reads + pages(page), 1, RW | PROT_EXEC);
        say(b"    this one can be written ", already);
    }
    must(set(RLIMIT_DATA, limit(pages(1), RLIM_INFINITY)));
    title(b"it has far more than it may");
    say(b"  4 in place of 4 ", at(mine, 4, RW));
    say(b"  only to read ", protect(mine, 1, PROT_READ));
    say(b"  to read and write again ", protect(mine, 1, RW));
    must(set(RLIMIT_AS, limit(pages(1), RLIM_INFINITY)));
    say(
        b"  if it has too many addresses, too ",
        protect(mine, 1, RW),
    );
}
/// The page has no word for 0. Real Linux goes by the hard limit then, but not for the heap.
fn no_data_at_all() {
    title(b"no data");
    let most = pages(has(RLIMIT_DATA) + 2);
    let end = brk(0).next_multiple_of(pages(1));
    must(set(RLIMIT_DATA, limit(0, most)));
    say(b"  the heap can grow ", is(brk(end + 1) as i64, end + 1));
    say(
        b"  2 pages, up to the hard limit ",
        worked(mmap(0, 2, RW, MAP_PRIVATE)),
    );
    say(b"  one more ", worked(mmap(0, 1, RW, MAP_PRIVATE)));
    must(set(RLIMIT_DATA, limit(0, 0)));
    say(
        b"  the hard one is 0 too, and it maps a page ",
        worked(mmap(0, 1, RW, MAP_PRIVATE)),
    );
}
/// A new program finds its arguments and its environment on the stack: execve(2). The page doesn't say how long that is at first, and
/// it counts. Each new program here says how many addresses it has.
fn long_strings(path: &CStr) {
    const EXECVE: u64 = number(59, 221);
    const MOST: u64 = 100_000;
    title(b"a new program's stack, with a long string in its environment");
    let text = new(MOST.div_ceil(PAGE as u64), RW);
    let has_with = |bytes: u64| {
        let child = fork();
        if child == 0 {
            for at in text..text + bytes {
                // SAFETY: the pages are this program's own.
                unsafe { (at as *mut u8).write_volatile(b'x') }
            }
            let args = [path.as_ptr() as u64, HOW_MANY.as_ptr() as u64, 0];
            let env = [text, 0];
            let [path, args, env] = [args[0], args.as_ptr() as u64, env.as_ptr() as u64];
            must(call(EXECVE, [path, args, env]));
        }
        i64::from(end_of(child) >> 8)
    };
    let short = has_with(1);
    for bytes in [5_000, 10_000, MOST - 1] {
        say(b"  so many bytes ", bytes as i64);
        say(b"    pages more than with one ", has_with(bytes) - short);
    }
}
/// The argument that `long_strings` gives to a new program.
const HOW_MANY: &CStr = c"how-many";
/// Ends with the number of its addresses' pages, or with 0 if there are too many for that.
fn how_many() -> ! {
    let pages = has(RLIMIT_AS);
    exit(if pages < 256 { pages } else { 0 })
}
fn memory(path: &CStr) {
    apart(what_counts);
    apart(addresses_run_out);
    apart(data_runs_out);
    apart(no_data_at_all);
    apart(|| long_strings(path));
}
/// Shared memory, a mapping that grows, and one that moves: mmap(2) and mremap(2).
fn more_memory() {
    const MAP_SHARED: u64 = 1;
    const MAP_GROWSDOWN: u64 = 0x100;
    const MREMAP_MAYMOVE: u64 = 1;
    let grow = |at: u64, from: u64, to: u64| {
        worked(call(MREMAP, [at, pages(from), pages(to), MREMAP_MAYMOVE]))
    };
    apart(|| {
        let mut grows = Grows::new();
        must(mmap(0, 3, RW, MAP_SHARED));
        grows.say(b"3 shared pages to read and write");
        must(mmap(0, 3, RW, MAP_PRIVATE | MAP_GROWSDOWN));
        grows.say(b"3 that grow down");
        let mine = new(3, RW);
        grows = Grows::new();
        must(grow(mine, 3, 5));
        grows.say(b"3 have become 5");
    });
    for (words, which) in [
        (&b"no address is left"[..], RLIMIT_AS),
        (b"no page is left that could be written", RLIMIT_DATA),
    ] {
        apart(|| {
            let (writes, reads) = (new(3, RW), new(3, PROT_READ));
            leaves(which, 0);
            title(words);
            say(b"  a shared one ", worked(mmap(0, 1, RW, MAP_SHARED)));
            say(b"  3 to write become 4 ", grow(writes, 3, 4));
            say(b"  3 to read become 4 ", grow(reads, 3, 4));
            say(b"  3 to write become 2 ", grow(writes, 3, 2));
        })
    }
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
        b"memory" => memory(start.path),
        part if part == HOW_MANY.to_bytes() => how_many(),
        b"memory-more" => more_memory(),
        _ => no_such_part(),
    }
}
