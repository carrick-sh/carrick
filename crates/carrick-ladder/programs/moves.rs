#![no_std]
#![no_main]

//! mremap(2): what it refuses, and what is where once it has moved something. The page says neither which mistake wins nor what a hole
//! in the old place does. Real Linux has answered that.
//!
//! **One question isn't here, because Linux has changed its mind.** With `MREMAP_FIXED` and the same length, 7.0 moves a range of
//! several mappings, and 6.12 answers EFAULT, as the page says. `docs/linux.md` says what carrick does.

mod shared;
use shared::*;

const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}
const MUNMAP: u64 = number(11, 215);
const MREMAP: u64 = number(25, 216);
const PRLIMIT64_AS: u64 = 9;

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const READ_ONLY_PAGE: u64 = 1;
const READ_WRITE: u64 = 3;
const PRIVATE: u64 = 0x2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;

/// mremap(2) has the names.
const MAY_MOVE: u64 = 1;
const TO: u64 = 2;
const DONT_UNMAP: u64 = 4;
/// Linux has no such flag.
const WRONG: u64 = 8;

#[track_caller]
fn map(at: u64, pages: u64, rights: u64, more: u64) -> u64 {
    let flags = PRIVATE | ANONYMOUS | more;
    must(call(MMAP, [at, pages * P, rights, flags, u64::MAX, 0]))
}
#[track_caller]
fn unmap(at: u64, pages: u64) {
    must(call(MUNMAP, [at, pages * P]));
}
#[track_caller]
fn protect(at: u64, pages: u64, rights: u64) {
    must(call(MPROTECT, [at, pages * P, rights]));
}
/// So many places in a row, with nothing in them and nothing beside them.
#[track_caller]
fn room(pages: u64) -> u64 {
    let at = map(0, pages + 2, NONE, 0);
    unmap(at, pages + 2);
    at + P
}
/// One mapping, whose pages begin with `a`, `b`, `c` and so on. There is a hole on each side.
#[track_caller]
fn area(pages: u64) -> u64 {
    let at = map(room(pages), pages, READ_WRITE, FIXED);
    fill(at, pages, b'a');
    at
}
fn fill(at: u64, pages: u64, first: u8) {
    for page in 0..pages {
        // SAFETY: each caller has mapped them, and may write there.
        unsafe { ((at + page * P) as *mut u8).write_volatile(first + page as u8) }
    }
}
fn move_it(at: u64, old: u64, new: u64, flags: u64, to: u64) -> i64 {
    call(MREMAP, [at, old, new, flags, to])
}
/// The answer, but if it is an address, only whether that is the old one (0) or another one (1).
fn moved(answer: i64, at: u64) -> i64 {
    if answer < 0 {
        answer
    } else {
        (answer as u64 != at).into()
    }
}

/// What is in each page: its letter, `0` for a new one, or `-` if nobody may read there. The kernel says whether one may, and then
/// this program looks itself.
fn see(words: &[u8], at: u64, pages: u64) {
    let mut line = [0; 100];
    line[..words.len()].copy_from_slice(words);
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [out, into] = ends.map(u64::from);
    for page in 0..pages {
        let from = at + page * P;
        let found = if call(WRITE, [into, from, 1]) == 1 {
            // SAFETY: the kernel has just read there, and nobody has changed it since.
            match unsafe { (from as *const u8).read_volatile() } {
                0 => b'0',
                letter => letter,
            }
        } else {
            b'-'
        };
        line[words.len() + page as usize] = found;
    }
    must(call(CLOSE, [out]));
    must(call(CLOSE, [into]));
    title(&line[..words.len() + pages as usize]);
}
/// A child writes there. 0 if it could, and otherwise the signal that has ended it.
fn say_write(words: &[u8], at: u64) {
    let child = fork();
    if child == 0 {
        // SAFETY: if that isn't allowed, this child ends, and that's what is asked.
        unsafe { (at as *mut u8).write_volatile(b'!') }
        exit(0)
    }
    say(words, end_of(child).into());
}

fn refusals() {
    title(b"one page of four");
    let at = area(4);
    for (words, answer) in [
        (&b"  inside a page "[..], move_it(at + 1, P, P, 0, 0)),
        (b"  a new length of 0 ", move_it(at, P, 0, MAY_MOVE, 0)),
        (
            b"  a flag that Linux doesn't know ",
            move_it(at, P, P, WRONG, 0),
        ),
        (
            b"  to a place, and it may not move ",
            move_it(at, P, P, TO, at + 2 * P),
        ),
        (
            b"  not unmapped, and it may not move ",
            move_it(at, P, P, DONT_UNMAP, 0),
        ),
        (
            b"  not unmapped, and longer ",
            move_it(at, P, 2 * P, MAY_MOVE | DONT_UNMAP, 0),
        ),
        (
            b"  an old length of 0, of memory of one's own ",
            move_it(at, 0, P, MAY_MOVE, 0),
        ),
        (
            b"  to a place inside the old one ",
            move_it(at, 2 * P, 2 * P, MAY_MOVE | TO, at + P),
        ),
        (b"  to itself ", move_it(at, P, P, MAY_MOVE | TO, at)),
        (
            b"  to a place inside a page ",
            move_it(at, P, P, MAY_MOVE | TO, at + 2 * P + 1),
        ),
        (
            b"  to the kernel's half ",
            move_it(at, P, P, MAY_MOVE | TO, KERNELS),
        ),
        (
            b"  longer than all memory ",
            move_it(at, P, 1 << 60, MAY_MOVE, 0),
        ),
    ] {
        say(words, answer);
    }
    see(b"  all is as it was: ", at, 4);
    title(b"two mistakes at once");
    say(
        b"  inside a page, and a wrong flag ",
        move_it(at + 1, P, P, WRONG, 0),
    );
    say(
        b"  inside a page, and nothing is there ",
        move_it(NOWHERE, P, P, 0, 0),
    );
    say(
        b"  a new length of 0, and nothing is there ",
        move_it(room(1), P, 0, 0, 0),
    );
    title(b"a hole in the second of four pages");
    unmap(at + P, 1);
    say(
        b"  the hole itself, longer ",
        move_it(at + P, P, 2 * P, MAY_MOVE, 0),
    );
    say(b"  the hole itself, as long ", move_it(at + P, P, P, 0, 0));
    say(
        b"  longer, over the hole ",
        move_it(at, 3 * P, 5 * P, MAY_MOVE, 0),
    );
    say(
        b"  as long, over the hole ",
        moved(move_it(at, 3 * P, 3 * P, 0, 0), at),
    );
    say(
        b"  shorter, over the hole ",
        moved(move_it(at, 4 * P, P, 0, 0), at),
    );
    see(b"  then there is ", at, 4);
}
fn where_it_is() {
    title(b"longer, and there is room behind it");
    let at = map(room(8), 2, READ_WRITE, FIXED);
    fill(at, 2, b'a');
    say(b"  it moves ", moved(move_it(at, 2 * P, 4 * P, 0, 0), at));
    see(b"  there is ", at, 4);
    title(b"longer, and something is behind it");
    map(at + 4 * P, 1, READ_ONLY_PAGE, FIXED);
    say(b"  it may not move ", move_it(at, 4 * P, 5 * P, 0, 0));
    let answer = move_it(at, 4 * P, 5 * P, MAY_MOVE, 0);
    say(b"  it may, and moves ", moved(answer, at));
    see(b"  there is ", must(answer), 5);
    see(b"  at the old place, and behind it ", at, 5);

    title(b"shorter: a page and a byte of four pages");
    let at = area(4);
    say(b"  it moves ", moved(move_it(at, 4 * P, P + 1, 0, 0), at));
    see(b"  there is ", at, 4);

    title(b"as long, and it may move");
    let at = area(2);
    say(
        b"  it moves ",
        moved(move_it(at, 2 * P, 2 * P, MAY_MOVE, 0), at),
    );
    see(b"  there is ", at, 2);

    title(b"a page out of the middle, longer");
    let at = area(4);
    let answer = move_it(at + P, P, 2 * P, MAY_MOVE, 0);
    say(b"  it moves ", moved(answer, at + P));
    see(b"  there is ", must(answer), 2);
    see(b"  at the old place ", at, 4);

    title(b"a page that nobody has touched, longer");
    let at = map(room(2), 1, READ_WRITE, FIXED);
    map(at + P, 1, READ_ONLY_PAGE, FIXED);
    let answer = move_it(at, P, 2 * P, MAY_MOVE, 0);
    say(b"  it moves ", moved(answer, at));
    see(b"  there is ", must(answer), 2);
}
fn to_a_place() {
    title(b"over others");
    let (at, others) = (area(2), area(4));
    fill(others, 4, b'1');
    let to = others + P;
    say(
        b"  it is there ",
        is(move_it(at, 2 * P, 2 * P, MAY_MOVE | TO, to), to),
    );
    see(b"  there is ", others, 4);
    see(b"  at the old place ", at, 2);

    title(b"and shorter");
    let (at, to) = (area(4), area(3));
    fill(to, 3, b'1');
    say(
        b"  it is there ",
        is(move_it(at, 4 * P, 2 * P, MAY_MOVE | TO, to), to),
    );
    see(b"  there is ", to, 3);
    see(b"  at the old place ", at, 4);

    title(b"and longer");
    let (at, to) = (area(2), area(4));
    fill(to, 4, b'1');
    say(
        b"  it is there ",
        is(move_it(at, 2 * P, 3 * P, MAY_MOVE | TO, to), to),
    );
    see(b"  there is ", to, 4);
    see(b"  at the old place ", at, 2);

    title(b"and nothing is at the old place");
    let (at, to) = (area(2), area(2));
    fill(to, 2, b'1');
    unmap(at, 1);
    say(b"  the answer ", move_it(at, P, P, MAY_MOVE | TO, to));
    see(b"  there is ", to, 2);
}
fn it_stays_too() {
    title(b"not unmapped");
    let at = area(2);
    let answer = move_it(at, 2 * P, 2 * P, MAY_MOVE | DONT_UNMAP, 0);
    say(b"  it moves ", moved(answer, at));
    see(b"  there is ", must(answer), 2);
    see(b"  at the old place ", at, 2);
    title(b"not unmapped, and over others");
    let (at, to) = (area(2), area(3));
    fill(to, 3, b'1');
    let flags = MAY_MOVE | DONT_UNMAP | TO;
    say(
        b"  it is there ",
        is(move_it(at, 2 * P, 2 * P, flags, to), to),
    );
    see(b"  there is ", to, 3);
    see(b"  at the old place ", at, 2);
}
fn rights() {
    title(b"longer, and one may only read it");
    let at = area(2);
    protect(at, 2, READ_ONLY_PAGE);
    map(at + 2 * P, 1, NONE, FIXED);
    let to = must(move_it(at, 2 * P, 3 * P, MAY_MOVE, 0));
    see(b"  there is ", to, 3);
    say_write(b"  a write to the old part ends with ", to);
    say_write(b"  and to the new part ", to + 2 * P);

    title(b"longer, and nobody has any right");
    let at = area(1);
    protect(at, 1, NONE);
    map(at + P, 1, READ_WRITE, FIXED);
    let to = must(move_it(at, P, 2 * P, MAY_MOVE, 0));
    see(b"  there is ", to, 2);
    protect(to, 2, READ_WRITE);
    see(b"  and with rights ", to, 2);

    title(b"two mappings, because one may not write to the second page");
    let at = area(4);
    protect(at + P, 1, READ_ONLY_PAGE);
    say(
        b"  as long ",
        moved(move_it(at, 4 * P, 4 * P, MAY_MOVE, 0), at),
    );
    say(b"  longer ", move_it(at, 4 * P, 5 * P, MAY_MOVE, 0));
    let to = room(5);
    say(
        b"  longer, to a place ",
        move_it(at, 4 * P, 5 * P, MAY_MOVE | TO, to),
    );
    say(b"  shorter ", moved(move_it(at, 4 * P, P, 0, 0), at));
    see(b"  there is ", at, 4);
}
fn neighbours() {
    title(b"four calls of mmap side by side, and then all four longer");
    let at = room(6);
    for page in 0..4 {
        map(at + page * P, 1, READ_WRITE, FIXED);
    }
    fill(at, 4, b'a');
    say(b"  it moves ", moved(move_it(at, 4 * P, 5 * P, 0, 0), at));
    see(b"  there is ", at, 5);
    title(b"cut in two by mprotect, and back again");
    let at = map(room(6), 4, READ_WRITE, FIXED);
    fill(at, 4, b'a');
    protect(at + P, 1, NONE);
    say(
        b"  while it is cut, longer ",
        move_it(at, 4 * P, 5 * P, 0, 0),
    );
    protect(at + P, 1, READ_WRITE);
    say(b"  afterwards ", moved(move_it(at, 4 * P, 5 * P, 0, 0), at));
    see(b"  there is ", at, 5);
}
/// What a parent moves stays where it was for its child.
fn beside_a_child() {
    title(b"a parent moves two pages, and its child has them too");
    let at = area(2);
    let (go, back) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        go.reader().wait();
        see(b"  the child has ", at, 2);
        back.writer().close();
        exit(0)
    }
    let to = must(move_it(at, 2 * P, 2 * P, MAY_MOVE | TO, room(2)));
    fill(to, 1, b'x');
    go.writer().close();
    back.reader().wait();
    ended(child, 0);
    see(b"  the parent, which has written to the first one, ", to, 2);
    see(b"  and at the old place ", at, 2);
}
/// getrlimit(2): how much a process may have mapped.
fn over_the_limit() {
    title(b"64 MiB are allowed, and nearly all of it is mapped");
    const ALL: u64 = 64 << 20;
    let limit = [ALL, ALL];
    must(call(PRLIMIT64, [0, PRLIMIT64_AS, limit.as_ptr() as u64, 0]));
    let mut most = 0;
    for bit in (0..15).rev() {
        let pages = most | 1 << bit;
        let answer = call(MMAP, [0, pages * P, NONE, PRIVATE | ANONYMOUS, u64::MAX, 0]);
        if answer > 0 {
            unmap(answer as u64, pages);
            most = pages;
        }
    }
    let at = map(0, most - 1, NONE, 0);
    let len = (most - 1) * P;
    let answer = move_it(at, len, len + P, MAY_MOVE, 0);
    say(b"  one page more ", (answer > 0).into());
    let at = must(answer);
    say(
        b"  another one ",
        move_it(at, len + P, len + 2 * P, MAY_MOVE, 0),
    );
    let page = at + len;
    say(
        b"  one of them moves ",
        moved(move_it(page, P, P, MAY_MOVE, 0), page),
    );
    say(
        b"  one of them becomes two ",
        move_it(page, P, 2 * P, MAY_MOVE, 0),
    );
    say(
        b"  one page less ",
        moved(move_it(at, len + P, len, 0, 0), at),
    );
    say(
        b"  and one more again ",
        (move_it(at, len, len + P, MAY_MOVE, 0) > 0).into(),
    );
}

fn main(_: Start) {
    refusals();
    where_it_is();
    to_a_place();
    it_stays_too();
    rights();
    neighbours();
    beside_a_child();
    over_the_limit();
}
