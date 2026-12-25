#![no_std]
#![no_main]

//! mremap(2), and what neither its page nor `moves` says: which mistake wins, how much has to be promised, and what moves out of a heap
//! or a stack. Real Linux has answered that.
//!
//! `remaps limits` asks what a process with a limit on its memory may still do.
//!
//! `remaps shared` asks what memory does that several may write to. It has an end of its own, and an old length of 0 gives it a second
//! place, also if there is a limit.

mod shared;
use shared::*;

const BRK: u64 = number(12, 214);
const MREMAP: u64 = number(25, 216);
const PRLIMIT64: u64 = number(302, 261);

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

/// setrlimit(2) has the names.
const RLIMIT_DATA: u64 = 2;
const RLIMIT_AS: u64 = 9;
const RLIM_INFINITY: u64 = u64::MAX;

/// This process may have so many bytes, by one of the two.
fn allow(which: u64, most: u64) {
    let new = [most, RLIM_INFINITY];
    must(call(PRLIMIT64, [0, which, &raw const new as u64, 0]));
}
/// How many pages it has by now, as this limit counts them: one less than the lowest that lets it have one more.
fn has(which: u64) -> u64 {
    let (mut low, mut high) = (1, 1 << 34);
    while low < high {
        let middle = (low + high) / 2;
        allow(which, middle * P);
        let one = call(MMAP, [0, P, READ_WRITE, PRIVATE | ANONYMOUS, u64::MAX, 0]);
        if one < 0 {
            low = middle + 1
        } else {
            unmap(one as u64, P);
            high = middle
        }
    }
    allow(which, RLIM_INFINITY);
    low - 1
}
/// It may have so many pages more than it has, or fewer.
fn leaves(which: u64, more: i64) {
    let most = has(which).checked_add_signed(more);
    allow(which, most.expect("it has as many") * P)
}
/// In a process of its own, whose limits and memory are nobody else's. It has only this one limit.
fn apart(what: impl Fn(u64)) {
    for (words, which) in [
        (&b"  RLIMIT_AS"[..], RLIMIT_AS),
        (b"  RLIMIT_DATA", RLIMIT_DATA),
    ] {
        title(words);
        let child = fork();
        if child == 0 {
            what(which);
            exit(0)
        }
        ended(child, 0)
    }
}
fn say_error(words: &[u8], answer: i64) {
    say(words, error(answer))
}
/// Three pages with these rights, and a hole on each side.
fn three(rights: u64) -> u64 {
    map(room(3), 3, rights, FIXED)
}
fn limits() {
    title(b"no page is left, and three go to a place");
    apart(|which| {
        let (at, to) = (three(READ_WRITE), room(4));
        leaves(which, 0);
        say_error(b"    as many ", move_it(at, 3 * P, 3 * P, TO, to));
        say_error(b"    one more ", move_it(to, 3 * P, 4 * P, TO, at));
        say_error(b"    one less ", move_it(to, 3 * P, 2 * P, TO, at));
        say_error(
            b"    and one more again ",
            move_it(at, 2 * P, 3 * P, TO, to),
        );
    });
    title(b"it has two pages more than it may");
    apart(|which| {
        let (at, reads, to) = (three(READ_WRITE), three(READ_ONLY_PAGE), room(4));
        leaves(which, -2);
        say_error(
            b"    as many go to a place ",
            move_it(at, 3 * P, 3 * P, TO, to),
        );
        say_error(b"    as many stay ", move_it(to, 3 * P, 3 * P, 0, 0));
        say_error(b"    one less ", move_it(to, 3 * P, 2 * P, 0, 0));
        say_error(b"    one more ", move_it(to, 2 * P, 3 * P, MAY_MOVE, 0));
        say_error(
            b"    one more to read ",
            move_it(reads, 3 * P, 4 * P, MAY_MOVE, 0),
        );
    });
    title(b"three of them stay mapped");
    apart(|which| {
        let (writes, reads, none) = (three(READ_WRITE), three(READ_ONLY_PAGE), three(NONE));
        let copy = |at: u64| move_it(at, 3 * P, 3 * P, DONT_UNMAP, 0);
        leaves(which, 2);
        say_error(b"    two are left ", copy(writes));
        leaves(which, 3);
        say_error(b"    three are left ", copy(writes));
        say_error(b"    none is left ", copy(writes));
        say_error(b"    they can only be read ", copy(reads));
        say_error(b"    nobody may do anything there ", copy(none));
    });
    title(b"no page is left, and something is at the new place");
    apart(|which| {
        for (words, rights) in [
            (&b"    it can be written"[..], READ_WRITE),
            (b"    it can be read", READ_ONLY_PAGE),
        ] {
            title(words);
            allow(which, RLIM_INFINITY);
            let (at, more) = (three(READ_WRITE), three(READ_WRITE));
            let to = map(room(8), 8, rights, FIXED);
            leaves(which, 0);
            let stay = DONT_UNMAP | TO;
            say_error(
                b"      three stay mapped ",
                move_it(at, 3 * P, 3 * P, stay, to),
            );
            say_error(
                b"      three become five ",
                move_it(more, 3 * P, 5 * P, TO, to + 3 * P),
            )
        }
    });
    title(b"no page is left, and the new place is too low");
    apart(|which| {
        let at = three(READ_WRITE);
        leaves(which, 0);
        say(b"    as many ", move_it(at, 3 * P, 3 * P, TO, P));
        say(b"    one more ", move_it(at, 3 * P, 4 * P, TO, P));
        say(
            b"    they stay mapped ",
            move_it(at, 3 * P, 3 * P, DONT_UNMAP, P),
        );
        leaves(which, 3);
        say(
            b"    and three are left ",
            move_it(at, 3 * P, 3 * P, DONT_UNMAP, P),
        );
    });
    title(b"no page is left, and two mappings are wanted");
    apart(|which| {
        let at = three(READ_WRITE);
        protect(at + P, 1, READ_ONLY_PAGE);
        leaves(which, 0);
        say(b"    one more ", move_it(at, 3 * P, 4 * P, MAY_MOVE, 0));
    });
    title(b"two pages leave the first stack");
    apart(|which| {
        let here = 0u8;
        let at = (&raw const here as u64 & !(P - 1)) - 64 * P;
        // The stack grows as far as somebody has touched it.
        for page in (0..64).rev() {
            write(at + page * P, b's')
        }
        let before = has(which);
        let [first, second] = [8, 16].map(|page| {
            let to = room(4);
            must(move_it(at + page * P, 2 * P, 2 * P, TO, to));
            to
        });
        let fewer = before as i64 - has(which) as i64;
        say(b"    so many has it less ", fewer);
        let grow = |at: u64| move_it(at, 2 * P, 4 * P, 0, 0);
        leaves(which, 1);
        say_error(b"    one is left, and two become four ", grow(first));
        leaves(which, 2);
        say_error(b"    two are left ", grow(second))
    });
}

/// Shared pages, with a hole on each side. Behind the last one the memory ends.
#[track_caller]
fn shared(pages: u64) -> u64 {
    const SHARED: u64 = 0x1;
    let flags = SHARED | ANONYMOUS | FIXED;
    let args = [room(pages), pages * P, READ_WRITE, flags, u64::MAX, 0];
    let at = must(call(MMAP, args));
    fill(at, pages, b'a');
    at
}
/// So many pages from `at` on get a second place, wherever that is.
fn again(words: &[u8], at: u64, pages: u64) -> u64 {
    let to = move_it(at, 0, pages * P, MAY_MOVE, 0);
    say(words, error(to));
    let to = must(to);
    see(b"    there is ", to, pages);
    to
}
/// A child looks there. 0 if it could, and otherwise the signal that has ended it.
fn say_read(words: &[u8], at: u64) {
    let child = fork();
    if child == 0 {
        // SAFETY: if that isn't allowed, this child ends, and that's what is asked.
        unsafe { (at as *const u8).read_volatile() };
        exit(0)
    }
    // Not whether it left a core: that depends on the machine.
    say(words, (end_of(child) & 0x7f).into());
}
/// The same, and it writes.
fn say_write(words: &[u8], at: u64) {
    let child = fork();
    if child == 0 {
        write(at, b'!');
        exit(0)
    }
    say(words, (end_of(child) & 0x7f).into());
}
fn shared_memory() {
    title(b"a second place for three shared pages");
    let at = shared(3);
    let first = again(b"  two of them ", at, 2);
    again(b"  from the second one on ", at + P, 2);
    let to = again(b"  and longer than there is ", at + P, 4);
    say_read(b"    behind the end ", to + 2 * P);
    write(at, b'x');
    write(first + P, b'y');
    see(b"  one is written here and one there: ", at, 3);
    see(b"    there is ", first, 2);
    unmap(at, 3 * P);
    see(b"  the first place goes, and there is ", first, 2);

    title(b"to a place");
    let at = shared(3);
    let to = room(3);
    say(
        b"  nothing is there ",
        is(move_it(at, 0, 2 * P, TO, to), to),
    );
    see(b"    there is ", to, 3);
    let to = area(3, b'1');
    let answer = move_it(at + P, 0, P, TO, to + P);
    say(b"  something is there ", is(answer, to + P));
    see(b"    there is ", to, 3);
    say(
        b"  its own second page ",
        is(move_it(at, 0, P, TO, at + P), at + P),
    );
    see(b"    there is ", at, 3);
    say(
        b"  from the second page to the first two ",
        move_it(at + P, 0, 2 * P, TO, at),
    );
    say(b"  too low ", move_it(at, 0, P, TO, P));
    say(b"  inside a page ", move_it(at, 0, P, TO, to + 1));

    title(b"it can't get one");
    let at = shared(3);
    for (words, answer) in [
        (&b"  it may not move "[..], move_it(at, 0, 2 * P, 0, 0)),
        (b"  and is only a page ", move_it(at + 2 * P, 0, P, 0, 0)),
        (b"  it isn't unmapped ", move_it(at, 0, P, DONT_UNMAP, 0)),
        (b"  inside a page ", move_it(at + 1, 0, P, MAY_MOVE, 0)),
        (b"  a new length of 0 ", move_it(at, 0, 0, MAY_MOVE, 0)),
        (b"  1 EiB ", move_it(at, 0, 1 << 60, MAY_MOVE, 0)),
        (b"  nothing is there ", move_it(room(1), 0, P, MAY_MOVE, 0)),
    ] {
        say(words, answer)
    }
    see(b"  all is as it was ", at, 3);

    title(b"what goes along");
    let at = shared(2);
    protect(at, 1, READ_ONLY_PAGE);
    let to = again(b"  the first page can only be read ", at, 2);
    say_write(b"    so nobody may write to the second one there ", to + P);
    say_write(b"    but one may at the old place ", at + P);

    title(b"it gets longer");
    let at = shared(1);
    let to = must(move_it(at, P, 3 * P, MAY_MOVE, 0));
    say_read(b"  the first page ", to);
    say_read(b"  the second one ", to + P);
    let at = shared(3);
    unmap(at + P, 2 * P);
    let to = must(move_it(at, P, 3 * P, MAY_MOVE, 0));
    see(b"  it was longer before, and there is ", to, 3);
    let next = room(2);
    let answer = move_it(to + P, P, P, TO, next);
    say(b"  the second page moves ", is(answer, next));
    see(b"    there is ", next, 2);
    say(
        b"    and gets longer ",
        error(move_it(next, P, 2 * P, 0, 0)),
    );
    see(b"    there is ", next, 2);

    title(b"it wants two pages more, and may not have so many");
    apart(|which| {
        let (at, to) = (shared(2), area(2, b'1'));
        leaves(which, 1);
        say_error(b"    one is left ", move_it(at, 0, 2 * P, MAY_MOVE, 0));
        leaves(which, 2);
        say_error(b"    two are left ", move_it(at, 0, 2 * P, MAY_MOVE, 0));
        leaves(which, 0);
        say_error(
            b"    none is left, and two are at the new place ",
            move_it(at, 0, 2 * P, TO, to),
        );
        leaves(which, -1);
        say_error(b"    it has one too many ", move_it(at, 0, 2 * P, 0, 0));
        say_error(b"    and too low ", move_it(at, 0, P, TO, P));
        say_error(b"    at its own place ", move_it(at, 0, P, TO, at));
    });
}

fn main(start: Start) {
    match start.part {
        b"" => {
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
        b"limits" => limits(),
        b"shared" => {
            no_core_dumps();
            shared_memory()
        }
        _ => no_such_part(),
    }
}
