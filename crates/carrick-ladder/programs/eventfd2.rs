#![no_std]
#![no_main]

//! eventfd(2): a number that somebody adds to with `write`, and that a `read` takes away. Real Linux says what the page leaves open:
//! which mistake wins, how long a buffer may be, and in how many pieces, and what is left of the number after a `read` that couldn't tell of it.
//!
//! - `eventfd2` asks about the call, and what nobody has to wait for.
//! - `eventfd2 waits` waits.
//! - `eventfd2 stops` is stopped while it waits.
//! - `eventfd2 old` asks `eventfd`, which only x86-64 has.

mod shared;
mod shared_files;
mod shared_signals;
use shared::*;
use shared_files::{LSEEK, PREAD64};
use shared_signals::*;

const EVENTFD2: u64 = number(290, 19);
const READV: u64 = number(19, 65);
const WRITEV: u64 = number(20, 66);
const EFD_SEMAPHORE: u64 = 1;
/// The largest number that can be in there.
const MOST: u64 = u64::MAX - 1;

const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;

/// One that doesn't wait, with this number in it.
#[track_caller]
fn at_once(number: u64, flags: u64) -> u64 {
    must(call(EVENTFD2, [number, flags | O_NONBLOCK]))
}
#[track_caller]
fn close(descriptor: u64) {
    must(call(CLOSE, [descriptor]));
}
fn read(one: u64, number: &mut u64) -> i64 {
    call(READ, [one, &raw mut *number as u64, 8])
}
fn write(one: u64, number: u64) -> i64 {
    call(WRITE, [one, &raw const number as u64, 8])
}
const UNKNOWN: u64 = 0xa5a5;
/// What a `read` answers, and which number it gives.
fn say_read(words: &[u8], one: u64) {
    let mut number = UNKNOWN;
    say(words, read(one, &mut number));
    // As a number with a sign, the largest one of all is -1.
    say(b"      and gives ", number as i64);
}

fn the_call() {
    title(b"flags");
    for (words, flags) in [
        (&b"  none "[..], 0),
        (b"  EFD_NONBLOCK ", O_NONBLOCK),
        (b"  EFD_CLOEXEC ", O_CLOEXEC),
        (b"  EFD_SEMAPHORE ", EFD_SEMAPHORE),
        (b"  all three ", O_NONBLOCK | O_CLOEXEC | EFD_SEMAPHORE),
    ] {
        let answer = call(EVENTFD2, [0, flags]);
        say(words, answer.min(0));
        let one = must(answer);
        const O_RDWR: u64 = 2;
        const O_ACCMODE: u64 = 3;
        let has = must(call(FCNTL, [one, F_GETFL]));
        say(b"    it waits ", (has & O_NONBLOCK == 0).into());
        say(
            b"    it's for reading and writing ",
            (has & O_ACCMODE == O_RDWR).into(),
        );
        let on_exec = must(call(FCNTL, [one, F_GETFD]));
        say(b"    a new program has it ", (on_exec == 0).into());
        close(one);
    }
    title(b"each other bit");
    let known = O_NONBLOCK | O_CLOEXEC | EFD_SEMAPHORE;
    for bit in (0..32).filter(|bit| 1 << bit & known == 0) {
        say(b"  bit ", bit);
        say(b"    ", call(EVENTFD2, [0, 1 << bit]));
    }
    title(b"the number at the beginning");
    for (words, number) in [
        (&b"  0 "[..], 0),
        (b"  5 ", 5),
        (b"  2^32 - 1 ", HIGH - 1),
        (b"  2^32 + 7 ", HIGH + 7),
    ] {
        let one = at_once(number, 0);
        say_read(words, one);
        close(one);
    }
    title(b"a child may have no more descriptors");
    let child = fork();
    if child == 0 {
        limit(RLIMIT_NOFILE, 0);
        say(b"  a new one ", call(EVENTFD2, [0, 0]));
        say(b"    and a wrong flag ", call(EVENTFD2, [0, 2]));
        exit(0)
    }
    ended(child, 0);
    title(b"the first two numbers are free");
    let child = fork();
    if child == 0 {
        close(0);
        close(1);
        let first = must(call(EVENTFD2, [0, 0]));
        exit(first * 10 + must(call(EVENTFD2, [0, 0])))
    }
    say(
        b"  the first new one, and the second ",
        (end_of(child) >> 8).into(),
    );
}
/// It has no places, and two calls don't agree on what that means.
fn no_places() {
    const END: u64 = 2;
    let one = at_once(5, 0);
    title(b"lseek");
    for (words, by, whence) in [
        (&b"  to 5 "[..], 5, 0),
        (b"  below 0 ", u64::MAX, 0),
        (b"  on from here ", 3, 1),
        (b"  to the end ", 0, END),
        (b"  counted from nothing that there is ", 0, 9),
    ] {
        say(words, call(LSEEK, [one, by, whence]));
    }
    title(b"pread64");
    let mut number = UNKNOWN;
    let to = &raw mut number as u64;
    for (words, from) in [
        (&b"  at 0 "[..], 0),
        (b"  at 8 ", 8),
        (b"  below 0 ", u64::MAX),
    ] {
        say(words, call(PREAD64, [one, to, 8, from]));
    }
    say_read(b"  the number is as before ", one);
}
fn numbers() {
    title(b"some are added");
    let one = at_once(0, 0);
    say(b"  poll ", poll(one));
    say(b"  3 ", write(one, 3));
    say(b"  0 ", write(one, 0));
    say(b"  4 ", write(one, 4));
    say(b"  poll ", poll(one));
    say_read(b"  read ", one);
    say_read(b"  once more ", one);
    say(b"  0, and nothing else ", write(one, 0));
    say(b"  poll ", poll(one));
    say_read(b"  read ", one);
    title(b"EFD_SEMAPHORE: one after the other");
    let two = at_once(2, EFD_SEMAPHORE);
    say_read(b"  read ", two);
    say(b"  poll ", poll(two));
    say_read(b"  read ", two);
    say(b"  poll ", poll(two));
    say_read(b"  read ", two);
    title(b"it's full");
    say(b"  the largest ", write(one, MOST));
    say(b"    what one can do ", ready(one));
    say(b"  0 more ", write(one, 0));
    say(b"  1 more ", write(one, 1));
    say_read(b"  read ", one);
    say(b"  one less than that ", write(one, MOST - 1));
    say(b"    what one can do ", ready(one));
    say(b"  2 more ", write(one, 2));
    say(b"  1 more ", write(one, 1));
    say_read(b"  read ", one);
    say(b"    what one can do ", ready(one));
    say(b"  2^64 - 1, which is no number ", write(one, u64::MAX));
    say_read(b"  read ", one);
}
/// What `poll` says of a descriptor: whether one can read and write.
fn ready(descriptor: u64) -> i64 {
    const IN_AND_OUT: u64 = 1 | 4;
    let mut one = descriptor | IN_AND_OUT << 32;
    let at_once = [0u64; 2];
    must(call(
        PPOLL,
        [&raw mut one as u64, 1, at_once.as_ptr() as u64],
    ));
    (one >> 48) as i64
}
fn lengths_and_places() {
    const MUNMAP: u64 = number(11, 215);
    let one = at_once(6, 0);
    let mut some = [UNKNOWN; 2];
    let at = some.as_mut_ptr() as u64;
    title(b"fewer than 8 bytes");
    for (words, len) in [(&b"  0 "[..], 0), (b"  4 ", 4), (b"  7 ", 7)] {
        say(words, call(READ, [one, at, len]));
        say(b"    to write ", call(WRITE, [one, at, len]));
    }
    say(b"  nothing is written ", (some == [UNKNOWN; 2]).into());
    title(b"room for more than 8");
    say(b"  16 ", call(READ, [one, at, 16]));
    say(b"    it gives ", some[0] as i64);
    say(b"    the rest is as before ", (some[1] == UNKNOWN).into());
    title(b"more than 8 to write, each of them with a 1 in front");
    let more = [1u64; 512];
    let there = more.as_ptr() as u64;
    for (words, from, len) in [
        (&b"  9 "[..], there, 9),
        (b"  16 ", there, 16),
        (b"  4096 ", there, 4096),
        // Its length is wrong before its place is.
        (b"  9 from nowhere ", NOWHERE, 9),
    ] {
        say(words, call(WRITE, [one, from, len]));
    }
    say_read(b"  the number is as before ", one);
    title(b"places");
    let page = PAGE as u64;
    let pages = must(call(MMAP, [0, 2 * page, 3, 0x22, u64::MAX, 0]));
    must(call(MUNMAP, [pages + page, page]));
    must(write(one, 9));
    for (words, place) in [
        (&b"  from nowhere "[..], NOWHERE),
        (b"  from no address ", 0),
        (b"  from the kernel ", KERNELS),
        (b"  half of it is in a hole ", pages + page - 4),
    ] {
        say(words, call(WRITE, [one, place, 8]));
    }
    say_read(b"  the number is as before ", one);
    say(b"  from an odd address ", call(WRITE, [one, pages + 1, 8]));
    say(
        b"  nothing is in it, and it goes nowhere ",
        call(READ, [one, NOWHERE, 8]),
    );
    let read_only = READ_ONLY.as_ptr() as u64;
    for (words, place) in [
        (&b"  to nowhere "[..], NOWHERE),
        (b"  to the kernel ", KERNELS),
        (b"  where one may only read ", read_only),
    ] {
        must(write(one, 2));
        say(words, call(READ, [one, place, 8]));
        say_read(b"    what is left of the number ", one);
    }
    say(b"    written there ", changed_where_one_may_only_read());
}
/// A list of so many pieces for `readv` and `writev`, one behind the other from `at` on. One of `u64::MAX` bytes is 8 bytes that aren't there.
fn pieces<const N: usize>(mut at: u64, lens: [u64; N]) -> [[u64; 2]; N] {
    lens.map(|len| {
        if len == u64::MAX {
            return [NOWHERE, 8];
        }
        let piece = [at, len];
        at += len;
        piece
    })
}
/// `writev` is one write for each piece, and `readv` is one read into all of them.
fn in_pieces() {
    const GONE: u64 = u64::MAX;
    const LISTS: [(&[u8], &[u64]); 13] = [
        (b"  no piece ", &[]),
        (b"  0 ", &[0]),
        (b"  0 and 0 ", &[0, 0]),
        (b"  8 ", &[8]),
        (b"  9 ", &[9]),
        (b"  4 and 4 ", &[4, 4]),
        (b"  4 and 3 ", &[4, 3]),
        (b"  7 and 9 ", &[7, 9]),
        (b"  8 and 1 ", &[8, 1]),
        (b"  8 and 8 ", &[8, 8]),
        (b"  0 and 8 ", &[0, 8]),
        (b"  8, and 8 from nowhere ", &[8, GONE]),
        (b"  4, and 8 from nowhere ", &[4, GONE]),
    ];
    let one = at_once(0, 0);
    let list = |at: u64, lens: &[u64]| match *lens {
        [first] => pieces(at, [first, 0]),
        [first, second] => pieces(at, [first, second]),
        _ => pieces(at, [0, 0]),
    };
    title(b"writev, of 1 and then 2");
    let numbers = [1u64, 2, 3];
    for (words, lens) in LISTS {
        let all = list(numbers.as_ptr() as u64, lens);
        let count = lens.len() as u64;
        say(words, call(WRITEV, [one, all.as_ptr() as u64, count]));
        say_read(b"    read ", one);
    }
    title(b"writev, and the second has no room");
    let numbers = [MOST, 1];
    let all = pieces(numbers.as_ptr() as u64, [8, 8]);
    say(b"  8 and 8 ", call(WRITEV, [one, all.as_ptr() as u64, 2]));
    say_read(b"    read ", one);
    title(b"writev, and the second is no number");
    let numbers = [5, u64::MAX];
    let all = pieces(numbers.as_ptr() as u64, [8, 8]);
    say(b"  8 and 8 ", call(WRITEV, [one, all.as_ptr() as u64, 2]));
    say_read(b"    read ", one);
    title(b"readv, of 0x0102030405060708");
    const GIVES: u64 = 0x0102_0304_0506_0708;
    for (words, lens) in LISTS {
        must(write(one, GIVES));
        let mut into = [UNKNOWN; 3];
        let all = list(into.as_mut_ptr() as u64, lens);
        let count = lens.len() as u64;
        say(words, call(READV, [one, all.as_ptr() as u64, count]));
        say(b"    it gives ", into[0] as i64);
        let rest = into[1] == UNKNOWN && into[2] == UNKNOWN;
        say(b"    the rest is as before ", rest.into());
        say_read(b"    read ", one);
    }
}
fn who_has_it() {
    title(b"a second descriptor has the same number");
    let one = at_once(1, 0);
    let second = must(call(DUP, [one]));
    must(write(second, 1));
    say_read(b"  read ", one);
    close(one);
    must(write(second, 5));
    say_read(b"  the first one is closed ", second);
    title(b"a child has the same number");
    let child = fork();
    if child == 0 {
        must(write(second, 8));
        exit(0)
    }
    ended(child, 0);
    say_read(b"  read ", second);
}

fn waits() {
    let one = must(call(EVENTFD2, [0, 0]));
    // Without these two, somebody would wait here for ever.
    must(write(one, 1));
    must(read(one, &mut 0));
    title(b"nothing is in it, and a child writes");
    // It may be before its parent waits, or after that.
    let child = fork();
    if child == 0 {
        must(write(one, 0));
        must(write(one, 3));
        exit(0)
    }
    say_read(b"  read ", one);
    ended(child, 0);
    let child = fork();
    if child == 0 {
        must(write(one, 4));
        exit(0)
    }
    say(b"  poll ", poll_for_ever(one, 1));
    say_read(b"    read ", one);
    ended(child, 0);
    title(b"it's full, and a child reads");
    must(write(one, MOST));
    let child = fork();
    if child == 0 {
        must(read(one, &mut 0));
        exit(0)
    }
    say(b"  write ", write(one, 2));
    ended(child, 0);
    say_read(b"    read ", one);
    must(write(one, MOST));
    let child = fork();
    if child == 0 {
        must(read(one, &mut 0));
        exit(0)
    }
    say(b"  poll ", poll_for_ever(one, 4));
    ended(child, 0);
    two_readers();
    signals(one);
}
/// Waits until one can do that, and says what that is.
fn poll_for_ever(descriptor: u64, asked: u64) -> i64 {
    let mut one = descriptor | asked << 32;
    must(call(PPOLL, [&raw mut one as u64, 1, 0]));
    (one >> 48) as i64
}
fn two_readers() {
    for (words, flags, first) in [
        (
            &b"two children wait, and get one each: EFD_SEMAPHORE, and 2"[..],
            EFD_SEMAPHORE,
            2,
        ),
        (b"two children wait: 5, and later 5 again", 0, 5),
    ] {
        title(words);
        let one = must(call(EVENTFD2, [0, flags]));
        let children = [(); 2].map(|()| {
            let child = fork();
            if child == 0 {
                let mut number = 0;
                must(read(one, &mut number));
                exit(number)
            }
            child
        });
        must(write(one, first));
        if flags == 0 {
            // The first one has taken all of it.
            until(|| poll(one) == 0);
            must(write(one, first));
        }
        for child in children {
            say(b"  one has read ", (end_of(child) >> 8).into());
        }
        say(b"  poll ", poll(one));
        close(one);
    }
}
fn signals(one: u64) {
    const SA_RESTART: u64 = 0x1000_0000;
    title(b"a handler hears a signal again and again");
    let counts = Counts::new();
    block_only(NONE_AT_ALL);
    counts.action(0).set(SIGUSR1);
    let caller = Caller::new(SIGUSR1);
    let mut number = UNKNOWN;
    let answer = read(one, &mut number);
    caller.enough();
    say(b"  read, without SA_RESTART ", answer);
    must(write(one, MOST));
    let caller = Caller::new(SIGUSR1);
    let answer = write(one, 1);
    caller.enough();
    say(b"  write ", answer);
    must(read(one, &mut number));
    counts.action(SA_RESTART).set(SIGUSR1);
    let child = fork();
    if child == 0 {
        // Its parent hears some more first.
        counts.wait_for_more(20);
        must(write(one, 7));
        exit(0)
    }
    let caller = Caller::new(SIGUSR1);
    let answer = read(one, &mut number);
    // The child needs those signals, also if `read` hasn't waited for it.
    ended(child, 0);
    caller.enough();
    say(b"  read, with SA_RESTART ", answer);
    say(b"    it gives ", number as i64);
    let numbers = [1, MOST];
    let all = pieces(numbers.as_ptr() as u64, [8, 8]);
    let caller = Caller::new(SIGUSR1);
    let answer = call(WRITEV, [one, all.as_ptr() as u64, 2]);
    caller.enough();
    say_must(b"  writev of 1, and of too much ", answer);
    must(read(one, &mut number));
    say(b"    it has added ", number as i64);
}
fn stops() {
    let one = must(call(EVENTFD2, [0, 0]));
    // Without these two, somebody would wait here for ever.
    must(write(one, 1));
    must(read(one, &mut 0));
    title(b"somebody stops it again and again, and it goes on each time");
    let child = fork();
    if child == 0 {
        let mut number = 0;
        must(read(one, &mut number));
        exit(number)
    }
    for _ in 0..10 {
        stop_and_go(child)
    }
    must(write(one, 6));
    say(b"  it has read ", (end_of(child) >> 8).into());
}

/// It takes the number, and no flags.
fn old() {
    const EVENTFD: u64 = 284;
    let answer = call(EVENTFD, [5, 2]);
    say(b"5, and what would be a wrong flag ", answer.min(0));
    let one = must(answer);
    let has = must(call(FCNTL, [one, F_GETFL]));
    say(b"  it waits ", (has & O_NONBLOCK == 0).into());
    let on_exec = must(call(FCNTL, [one, F_GETFD]));
    say(b"  a new program has it ", (on_exec == 0).into());
    say_read(b"  read ", one);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            the_call();
            numbers();
            lengths_and_places();
            in_pieces();
            no_places();
            who_has_it();
        }
        b"waits" => waits(),
        b"stops" => stops(),
        b"old" => {
            only_on_x86();
            old()
        }
        _ => no_such_part(),
    }
}
