#![no_std]
#![no_main]

//! mremap(2), and what neither its page nor `moves` says: which mistake wins, how much has to be promised, and what moves out of a heap
//! or a stack. Real Linux has answered that.

mod shared;
use shared::*;

const BRK: u64 = number(12, 214);
const MREMAP: u64 = number(25, 216);

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const READ_ONLY_PAGE: u64 = 1;
const READ_WRITE: u64 = 3;
/// `PROT_GROWSDOWN`.
const GROWS_DOWN: u64 = 0x100_0000;
const PRIVATE: u64 = 0x2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const NO_RESERVE: u64 = 0x4000;
/// No computer that runs this has so much memory. The user half has four times as much.
const TOO_MUCH: u64 = 1 << 45;
/// The first address behind the user half, but for a page that Linux keeps free on x86-64.
const END: u64 = number((1 << 47) - P, 1 << 48);

/// Nothing is there, and there is room behind it for `TOO_MUCH`.
const LOW: u64 = 1 << 40;

/// mremap(2) has the names.
const MAY_MOVE: u64 = 1;
const TO: u64 = 1 | 2;
const DONT_UNMAP: u64 = 1 | 4;

#[track_caller]
fn map(at: u64, pages: u64, rights: u64, more: u64) -> u64 {
    let flags = PRIVATE | ANONYMOUS | more;
    must(call(MMAP, [at, pages * P, rights, flags, u64::MAX, 0]))
}
#[track_caller]
fn unmap(at: u64, len: u64) {
    must(call(MUNMAP, [at, len]));
}
#[track_caller]
fn protect(at: u64, pages: u64, rights: u64) {
    must(call(MPROTECT, [at, pages * P, rights]));
}
/// So many places in a row, with nothing in them and nothing beside them.
#[track_caller]
fn room(pages: u64) -> u64 {
    let at = map(0, pages + 2, NONE, 0);
    unmap(at, (pages + 2) * P);
    at + P
}
/// One mapping, whose pages begin with `first` and the letters after it. There is a hole on each side.
#[track_caller]
fn area(pages: u64, first: u8) -> u64 {
    let at = map(room(pages), pages, READ_WRITE, FIXED);
    fill(at, pages, first);
    at
}
fn fill(at: u64, pages: u64, first: u8) {
    for page in 0..pages {
        write(at + page * P, first + page as u8)
    }
}
fn write(at: u64, letter: u8) {
    // SAFETY: each caller has mapped it, and may write there.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
fn move_it(at: u64, old: u64, new: u64, flags: u64, to: u64) -> i64 {
    call(MREMAP, [at, old, new, flags, to])
}
/// The error, or only that there is none.
fn error(answer: i64) -> i64 {
    answer.min(0)
}

fn which_mistake_wins() {
    title(b"nothing is there, and the new place is wrong too");
    let nothing = room(2);
    let to = area(1, b'1');
    for (words, answer) in [
        (&b"  to itself "[..], move_it(nothing, P, P, TO, nothing)),
        (b"  inside a page ", move_it(nothing, P, P, TO, to + 1)),
        (b"  too low ", move_it(nothing, P, P, TO, P)),
        (
            b"  in the kernel's half ",
            move_it(nothing, P, P, TO, KERNELS),
        ),
        (
            b"  and it isn't unmapped, and gets longer ",
            move_it(nothing, P, 2 * P, DONT_UNMAP, 0),
        ),
        (
            b"  1 EiB is wanted ",
            move_it(nothing, P, 1 << 60, MAY_MOVE, 0),
        ),
        (
            b"  1 EiB is wanted at a place ",
            move_it(nothing, P, 1 << 60, TO, to),
        ),
    ] {
        say(words, answer)
    }
    title(b"two pages, and the new place is wrong");
    let at = area(2, b'a');
    for (words, answer) in [
        (&b"  too low "[..], move_it(at, 2 * P, 2 * P, TO, P)),
        (b"  address 0 ", move_it(at, 2 * P, 2 * P, TO, 0)),
        (
            b"  its end is outside ",
            move_it(at, 2 * P, 2 * P, TO, END - P),
        ),
        (
            b"  it's over what is cut off ",
            move_it(at, 2 * P, P, TO, at + P),
        ),
        (
            b"  an old length of 0, and it's inside a page ",
            move_it(at, 0, P, TO, to + 1),
        ),
        (
            b"  an old length of 0, and it's too low ",
            move_it(at, 0, P, TO, P),
        ),
        (
            b"  an old length of 0, and it's right ",
            move_it(at, 0, P, TO, to),
        ),
        (
            b"  a new length that no program can have, and it's right ",
            move_it(at, 2 * P, 1 << 60, TO, to),
        ),
    ] {
        say(words, answer)
    }
    see(b"  all is as it was ", at, 2);
    // Not what is at the new place now: Linux has made room there before some of these answers.
    title(b"a very long range");
    for (words, old, new, flags) in [
        (&b"  1 EiB to a page "[..], 1 << 60, P, 0),
        (b"  1 EiB to 1 EiB ", 1 << 60, 1 << 60, 0),
        (b"  and it may move ", 1 << 60, 1 << 60, MAY_MOVE),
        (b"  and it isn't unmapped ", 1 << 60, 1 << 60, DONT_UNMAP),
        (b"  1 EiB to 2 EiB ", 1 << 60, 1 << 61, MAY_MOVE),
        (b"  two pages to 1 EiB ", 2 * P, 1 << 60, 0),
        (b"  and they may move ", 2 * P, 1 << 60, MAY_MOVE),
        (b"  all addresses to 1 EiB ", u64::MAX, 1 << 60, MAY_MOVE),
        (b"  to all addresses ", 2 * P, u64::MAX, MAY_MOVE),
        (
            b"  to all but a page ",
            2 * P,
            0u64.wrapping_sub(P),
            MAY_MOVE,
        ),
        (b"  all addresses to a page ", u64::MAX, P, 0),
        (
            b"  all addresses to two pages, and it may move ",
            u64::MAX,
            2 * P,
            MAY_MOVE,
        ),
    ] {
        say(words, error(move_it(at, old, new, flags, 0)))
    }
    see(b"  then there is ", at, 2);
}
/// The last page isn't mapped here: that is where some kernels put the stack.
fn over_the_end() {
    title(b"from two pages to one page behind the user half");
    let at = area(2, b'a');
    let all = END - at + P;
    let to = room(2);
    for (words, new, flags) in [
        (&b"  as long "[..], all, 0),
        (b"  longer ", all + P, 0),
        (b"  longer, and it may move ", all + P, MAY_MOVE),
        (b"  shorter ", P, 0),
        (b"  shorter, and to a place ", P, TO),
        (b"  not unmapped ", all, DONT_UNMAP),
    ] {
        say(words, error(move_it(at, all, new, flags, to)))
    }
    see(b"  then there is ", at, 2);
}
/// `MREMAP_DONTUNMAP` without `MREMAP_FIXED`: where does it go?
fn a_hint() {
    title(b"not unmapped, with a hint");
    let at = area(2, b'a');
    let not_unmapped = |hint: u64| move_it(at, 2 * P, 2 * P, DONT_UNMAP, hint);
    say(b"  inside a page ", not_unmapped(room(2) + 1));
    say(b"  over the old place ", not_unmapped(at + P));
    say(b"  in the kernel's half ", not_unmapped(KERNELS));
    say(b"  too low ", not_unmapped(P));
    see(b"  all is as it was ", at, 2);
    say(b"  0, which is none ", error(not_unmapped(0)));
    see(b"  then there is ", at, 2);
    fill(at, 2, b'a');
    let hint = room(2);
    say(
        b"  a free place, and it goes there ",
        is(not_unmapped(hint), hint),
    );
    see(b"  there is ", hint, 2);
    see(b"  and at the old place ", at, 2);
    fill(at, 2, b'c');
    let there = not_unmapped(hint);
    say(
        b"  a place where something is, and it goes there ",
        is(there, hint),
    );
    see(b"  there is ", must(there), 2);
    see(b"  and at the hint ", hint, 2);
}
/// A new place, and what is cut off isn't all one mapping.
fn what_is_cut_off() {
    title(b"to a place, and shorter: a hole is in what is cut off");
    let (at, to) = (area(4, b'a'), room(2));
    unmap(at + 2 * P, P);
    say(b"  it is there ", is(move_it(at, 4 * P, 2 * P, TO, to), to));
    see(b"  there is ", to, 2);
    see(b"  at the old place ", at, 4);
    title(b"and two mappings are");
    let (at, to) = (area(4, b'a'), room(2));
    protect(at + 3 * P, 1, READ_ONLY_PAGE);
    say(b"  it is there ", is(move_it(at, 4 * P, 2 * P, TO, to), to));
    see(b"  there is ", to, 2);
    see(b"  at the old place ", at, 4);
    title(b"a page and a byte become a page, at a place");
    let (at, to) = (area(2, b'a'), room(2));
    say(b"  it is there ", is(move_it(at, P + 1, P, TO, to), to));
    see(b"  there is ", to, 2);
    see(b"  at the old place ", at, 2);
}
/// It gets as long as the hole behind it. Then it's one with what is there, and all of that can get longer or move.
fn up_to_the_next() {
    title(b"longer, up to a mapping that is like it");
    let at = area(4, b'a');
    unmap(at + 2 * P, P);
    say(b"  the answer ", is(move_it(at, 2 * P, 3 * P, 0, 0), at));
    see(b"  there is ", at, 4);
    say(
        b"  all four, and one more ",
        is(move_it(at, 4 * P, 5 * P, 0, 0), at),
    );
    let to = must(move_it(at, 5 * P, 6 * P, TO, room(6)));
    see(b"  all five go to a place ", to, 6);
    title(b"longer, and the last page of it is in another mapping");
    let at = area(3, b'a');
    protect(at + 2 * P, 1, READ_ONLY_PAGE);
    for (words, flags, to) in [
        (&b"  where it is "[..], 0, 0),
        (b"  and it may move ", MAY_MOVE, 0),
        (b"  and to a place ", TO, room(4)),
    ] {
        say(words, move_it(at, 3 * P, 4 * P, flags, to))
    }
    see(b"  all is as it was ", at, 3);
}
/// How much is promised to a mapping: only what is new counts, and only by itself.
fn too_much() {
    title(b"longer than any memory");
    let longer = |at: u64| {
        let answer = move_it(at, P, TOO_MUCH, MAY_MOVE, 0);
        if answer > 0 {
            unmap(answer as u64, TOO_MUCH)
        }
        error(answer)
    };
    say(b"  one may write to it ", longer(area(1, b'a')));
    let at = area(1, b'a');
    protect(at, 1, READ_ONLY_PAGE);
    say(b"  one could, and may only read it now ", longer(at));
    say(
        b"  one could never write to it ",
        longer(map(0, 1, READ_ONLY_PAGE, 0)),
    );
    say(
        b"  nobody has promised anything ",
        longer(map(0, 1, READ_WRITE, NO_RESERVE)),
    );
    let at = area(2, b'a');
    say(b"  to a place ", move_it(at, 2 * P, TOO_MUCH, TO, LOW));
    see(b"  at the old place ", at, 2);

    title(b"a page that one may only read moves as it is, and then one may write");
    let much = map(0, 1, READ_ONLY_PAGE, 0);
    let much = must(move_it(much, P, TOO_MUCH, MAY_MOVE, 0));
    let to = must(move_it(much, TOO_MUCH, TOO_MUCH, DONT_UNMAP, 0));
    say(b"  it's as long at two places ", (to != much).into());
    say(
        b"  to all of it ",
        call(MPROTECT, [to, TOO_MUCH, READ_WRITE]),
    );
    say(b"  to a page of it ", call(MPROTECT, [to, P, READ_WRITE]));
    let not_unmapped = move_it(much, TOO_MUCH, TOO_MUCH, DONT_UNMAP, 1 << 45);
    say(b"  a hint of 32 TiB ", error(not_unmapped));
    unmap(much, TOO_MUCH);
    unmap(to, TOO_MUCH);
}
/// The end of the heap is a number. It's no matter to it what is mapped there.
fn heap() {
    let ends = |end: u64| call(BRK, [end]) as u64;
    let start = ends(0).next_multiple_of(P);
    title(b"a heap of four pages");
    say(
        b"  it ends there ",
        (ends(start + 4 * P) == start + 4 * P).into(),
    );
    fill(start, 4, b'a');
    say(
        b"  all of it, two pages longer ",
        is(move_it(start, 4 * P, 6 * P, 0, 0), start),
    );
    see(b"  there is ", start, 7);
    say(b"  it still ends there ", (ends(0) == start + 4 * P).into());
    say(
        b"  it can grow ",
        (ends(start + 5 * P) == start + 5 * P).into(),
    );
    unmap(start + 4 * P, 2 * P);
    say(
        b"  and without them ",
        (ends(start + 5 * P) == start + 5 * P).into(),
    );
    ends(start + 4 * P);
    let to = must(move_it(start + P, 2 * P, 2 * P, TO, room(2)));
    see(b"  two pages out of its middle: ", to, 2);
    see(b"  what it has now ", start, 4);
    say(
        b"  it can grow ",
        (ends(start + 5 * P) == start + 5 * P).into(),
    );
    say(b"  and shrink ", (ends(start + P) == start + P).into());
    see(b"  what it has then ", start, 5);
    say(
        b"  and grow again ",
        (ends(start + 4 * P) == start + 4 * P).into(),
    );
    see(b"  what it has then ", start, 5);
}
/// A page of the first stack that nobody uses.
fn stack() {
    let here = 0u8;
    let at = (&raw const here as u64 & !(P - 1)) - 64 * P;
    title(b"a page of the first stack");
    // The stack grows as far as somebody has touched it.
    for page in (0..64).rev() {
        write(at + page * P, b's')
    }
    let to = must(move_it(at + 8 * P, P, P, DONT_UNMAP, 0));
    see(b"  not unmapped: ", to, 1);
    see(b"  at the old place ", at + 8 * P, 1);
    let down = |at: u64| call(MPROTECT, [at, P, READ_WRITE | GROWS_DOWN]);
    say(b"  PROT_GROWSDOWN at the new place ", down(to));
    say(b"  and in a mapping of one's own ", down(area(1, b'a')));
    let to = must(move_it(at + 8 * P, P, P, TO, room(1)));
    see(b"  moved: ", to, 1);
    // Everything up to its limit of 8 MiB is its own, and nobody gets the places right below that.
    let below = at - (8 << 20) - (512 << 10);
    say(b"  far below it ", move_it(below, P, P, 0, 0));
    // Not what is at the old place now: Linux lets its stack grow there again, and carrick maps all of it at once.
}
/// Each of the two writes to what both had, after a move.
fn beside_a_child() {
    title(b"a parent moves two pages that its child has too, and both write");
    let at = area(2, b'a');
    let to = room(2);
    let (go, back) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        go.reader().wait();
        see(b"  the child has ", at, 2);
        write(at + P, b'c');
        see(b"  and then ", at, 2);
        back.writer().close();
        exit(0)
    }
    must(move_it(at, 2 * P, 2 * P, TO, to));
    write(to, b'p');
    go.writer().close();
    back.reader().wait();
    ended(child, 0);
    see(b"  the parent has ", to, 2);
}

fn main(_: Start) {
    which_mistake_wins();
    over_the_end();
    a_hint();
    what_is_cut_off();
    up_to_the_next();
    too_much();
    beside_a_child();
    heap();
    stack();
}
