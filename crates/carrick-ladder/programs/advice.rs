#![no_std]
#![no_main]

//! madvise(2): which advice there is, which of two mistakes wins, and what is left in memory afterwards, also in a child. The page
//! doesn't say that the work is done on both sides of a hole, nor that an unknown advice is wrong even for a length of 0.
//!
//! `advice stays` asks what becomes of memory that a child is not to have, and `advice children` about all four that change what a `fork`
//! copies. `advice data` throws away what this program has written into its own data. `advice rare` asks about pages that have to stay in
//! memory and those that are brought in early, and `advice cuts` which advice for a part of a mapping makes several of it.
//!
//! **Some advice isn't here.** Guard pages (102 and 103) came with Linux 6.13. Whether huge pages and pages that are alike can be had
//! (12 to 15, 25) depends on how a Linux was built. And 100 and 101 are for breaking a machine's memory on purpose.
//!
//! **Two answers don't follow from the page.** `WILLNEED` for memory without a file is 0, and the page has EBADF for "something that isn't
//! a file". And `advice rare` needs a page that it may lock: root always may, and others up to a limit.

mod shared;
use shared::*;

const MADVISE: u64 = number(28, 233);
const MLOCK: u64 = number(149, 228);
const MREMAP: u64 = number(25, 216);

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const SHARED_ANONYMOUS: u64 = 0x21;
/// Only at this place, which has to be free. mmap(2) and mremap(2) have the names of these and of the next ones.
const FIXED_NOREPLACE: u64 = 0x10_0000;
const MAY_MOVE: u64 = 1;
const DONT_UNMAP: u64 = 4;

/// madvise(2) has the names.
const DONTNEED: u64 = 4;
const FREE: u64 = 8;
const SEQUENTIAL: u64 = 2;
const RANDOM: u64 = 1;
const DONTFORK: u64 = 10;
const DOFORK: u64 = 11;
const DONTDUMP: u64 = 16;
const DODUMP: u64 = 17;
const WIPEONFORK: u64 = 18;
const KEEPONFORK: u64 = 19;
const POPULATE_READ: u64 = 22;
const POPULATE_WRITE: u64 = 23;
const DONTNEED_LOCKED: u64 = 24;
/// No program can have a page after this one: a CPU with x86-64 would misread an address behind it.
const LAST: u64 = number(0x7fff_ffff_e000, 0xffff_ffff_f000);
/// Linux has no such advice.
const WRONG: u64 = 77;

#[track_caller]
fn map(at: u64, pages: u64, flags: u64) -> u64 {
    must(call(MMAP, [at, pages * P, READ_WRITE, flags, u64::MAX, 0]))
}
/// So many pages of one mapping, which begin with `a`, `b`, `c` and so on. There is a hole on each side.
#[track_caller]
fn area(pages: u64) -> u64 {
    let at = map(0, pages + 2, PRIVATE_ANONYMOUS) + P;
    unmap(at - P, 1);
    unmap(at + pages * P, 1);
    for page in 0..pages {
        write(at + page * P, b'a' + page as u8);
    }
    at
}
#[track_caller]
fn unmap(at: u64, pages: u64) {
    must(call(MUNMAP, [at, pages * P]));
}
#[track_caller]
fn protect(at: u64, pages: u64, rights: u64) {
    must(call(MPROTECT, [at, pages * P, rights]));
}
fn write(at: u64, what: u8) {
    // SAFETY: each caller has mapped it, and may write there.
    unsafe { (at as *mut u8).write_volatile(what) }
}
fn advise(at: u64, len: u64, advice: u64) -> i64 {
    call(MADVISE, [at, len, advice])
}
/// Gets one page more, wherever that is. The answer is 0, or the error: only what is all one mapping can do that.
fn grows(at: u64, pages: u64) -> i64 {
    call(MREMAP, [at, pages * P, (pages + 1) * P, MAY_MOVE, 0]).min(0)
}
/// As [`see`], but a new child looks.
fn a_child_sees(words: &[u8], at: u64, pages: u64) {
    let child = fork();
    if child == 0 {
        see(words, at, pages);
        exit(0)
    }
    ended(child, 0);
}

fn which_there_is() {
    title(b"each advice, for a page");
    // `NORMAL`, `WILLNEED`, `COLD`, `PAGEOUT`, and what is named above.
    for advice in [
        0,
        RANDOM,
        SEQUENTIAL,
        3,
        DONTNEED,
        FREE,
        DOFORK,
        DONTDUMP,
        DODUMP,
        KEEPONFORK,
        20,
        21,
        DONTNEED_LOCKED,
    ] {
        let at = area(1);
        say(b"  of ", advice as i64);
        say(b"    ", advise(at, P, advice));
        // After `FREE`, Linux may have taken the page away or not.
        if advice != FREE {
            see(b"    there is ", at, 1);
        }
        unmap(at, 1);
    }
    title(b"advice that Linux doesn't know");
    for advice in [5, 6, 7, WRONG, u64::from(u32::MAX), HIGH | WRONG] {
        say(b"  of ", advice as i64);
        say(b"    ", advise(area(1), P, advice));
    }
    say(
        b"only the low half of the number counts ",
        advise(area(1), P, HIGH),
    );
    title(b"it's for the second of three pages, and all are one mapping afterwards");
    for advice in [0, 3, DONTNEED, FREE, DOFORK, DODUMP, KEEPONFORK, 20, 21] {
        let at = area(3);
        say(b"  of ", advice as i64);
        say(b"    ", advise(at + P, P, advice));
        say(b"    one mremap of all ", grows(at, 3));
    }
}
fn which_mistake_wins() {
    title(b"DONTNEED for two pages");
    let at = area(2);
    say(b"  a length of 0 ", advise(at, 0, DONTNEED));
    say(b"  inside a page ", advise(at + 1, P, DONTNEED));
    say(
        b"  inside a page, and a length of 0 ",
        advise(at + 1, 0, DONTNEED),
    );
    say(
        b"  whole pages, up to an end that goes round ",
        advise(at, u64::MAX - P + 1, DONTNEED),
    );
    say(
        b"  a length that goes round to 0 ",
        advise(at, u64::MAX - P + 2, DONTNEED),
    );
    see(b"  there is ", at, 2);
    say(b"  a length of 1 ", advise(at, 1, DONTNEED));
    see(b"  there is ", at, 2);
    say(
        b"  NORMAL from the second page to the kernel's half ",
        advise(at + P, KERNELS - at, 0),
    );
    say(b"  the kernel's half ", advise(KERNELS, P, DONTNEED));
    say(
        b"  the kernel's half, and a length of 0 ",
        advise(KERNELS, 0, DONTNEED),
    );
    title(b"unknown advice for two pages");
    say(b"  a length of 0 ", advise(at, 0, WRONG));
    say(b"  the kernel's half ", advise(KERNELS, P, WRONG));
    unmap(at, 2);
    title(b"nothing is there");
    say(b"  a length of 0 ", advise(at, 0, DONTNEED));
    say(b"  a page ", advise(at, P, DONTNEED));
    say(b"  unknown advice ", advise(at, P, WRONG));
    say(
        b"  unknown advice, and a length of 0 ",
        advise(at, 0, WRONG),
    );
    say(b"  WILLNEED ", advise(at, P, 3));
}
fn what_is_left() {
    title(b"DONTNEED");
    let at = area(4);
    say(
        b"  for the second of four pages ",
        advise(at + P, P, DONTNEED),
    );
    see(b"  there is ", at, 4);
    write(at + P, b'x');
    see(b"  and once somebody has written there ", at, 4);
    protect(at, 1, ONLY_READ);
    say(
        b"  one may only read the first one ",
        advise(at, P, DONTNEED),
    );
    protect(at + 2 * P, 1, NONE);
    say(
        b"  nobody has any right to the third ",
        advise(at + 2 * P, P, DONTNEED),
    );
    see(b"  there is ", at, 4);
    protect(at, 4, READ_WRITE);
    see(b"  and with rights ", at, 4);
    title(b"DONTNEED over a hole");
    let at = area(4);
    unmap(at + P, 1);
    say(b"  the answer ", advise(at, 4 * P, DONTNEED));
    see(b"  there is ", at, 4);
    // A stack may be there or not.
    title(b"DOFORK for the last page that there can be, and what is behind it");
    say(b"  the answer ", advise(LAST, 2 * P, DOFORK));
    title(b"FREE, and then somebody writes to the first of two pages");
    let at = area(2);
    say(b"  the answer ", advise(at, 2 * P, FREE));
    write(at, b'x');
    see(b"  there is ", at, 1);
    title(b"COLD, WILLNEED and PAGEOUT change nothing");
    let at = area(3);
    for advice in [20, 3, 21] {
        say(b"  the answer ", advise(at, 3 * P, advice));
    }
    see(b"  there is ", at, 3);
}
/// Pages of the first stack that nobody uses, and what is below it.
fn of_the_stack() {
    let here = 0u8;
    let at = (&raw const here as u64 & !(P - 1)) - 64 * P;
    title(b"the first stack");
    // It grows as far as somebody has touched it.
    for page in (0..64).rev() {
        write(at + page * P, b's')
    }
    say(
        b"  DONTNEED for the second of four pages ",
        advise(at + P, P, DONTNEED),
    );
    see(b"  there is ", at, 4);
    // Everything up to its limit of 8 MiB is its own, and nobody gets the places right below that.
    let below = at - (8 << 20) - (512 << 10);
    say(b"  DONTNEED far below it ", advise(below, P, DONTNEED));
    say(b"  NORMAL there ", advise(below, P, 0));
}
fn a_page_that_has_to_stay() {
    title(b"DONTNEED for a page that has to stay in memory: mlock(2)");
    let at = area(3);
    must(call(MLOCK, [at + P, P]));
    say(b"  that one alone ", advise(at + P, P, DONTNEED));
    see(b"  there is ", at, 3);
    say(b"  all three ", advise(at, 3 * P, DONTNEED));
    see(b"  there is ", at, 3);
}
fn in_memory_before_it_is_used() {
    title(b"POPULATE_WRITE");
    let at = area(1);
    say(b"  a page ", advise(at, P, POPULATE_WRITE));
    see(b"  there is ", at, 1);
    let at = area(3);
    protect(at, 1, ONLY_READ);
    say(b"  one may only read there ", advise(at, P, POPULATE_WRITE));
    say(b"  POPULATE_READ there ", advise(at, P, POPULATE_READ));
    protect(at, 1, NONE);
    say(
        b"  POPULATE_READ, and nobody has any right ",
        advise(at, P, POPULATE_READ),
    );
    unmap(at + P, 1);
    say(b"  over a hole ", advise(at + P, 2 * P, POPULATE_WRITE));
    protect(at, 1, READ_WRITE);
    see(b"  there is ", at, 3);
}
fn with_a_child() {
    title(b"DONTNEED in a parent, and its child has the page too");
    let at = area(2);
    let (go, back) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        go.reader().wait();
        see(b"  the child has ", at, 2);
        back.writer().close();
        exit(0)
    }
    say(b"  the answer ", advise(at, P, DONTNEED));
    go.writer().close();
    back.reader().wait();
    ended(child, 0);
    see(b"  the parent ", at, 2);

    title(b"shared memory");
    let at = map(0, 2, SHARED_ANONYMOUS);
    write(at, b'a');
    write(at + P, b'b');
    say(b"  FREE ", advise(at, P, FREE));
    say(b"  DONTNEED ", advise(at, 2 * P, DONTNEED));
    see(b"  there is ", at, 2);
    a_child_sees(b"  a child has ", at, 2);
    title(b"private memory, a hole, and shared memory");
    let at = area(3);
    unmap(at + P, 2);
    map(at + 2 * P, 1, SHARED_ANONYMOUS | FIXED_NOREPLACE);
    say(b"  FREE ", advise(at, 3 * P, FREE));
}

/// `DONTFORK`: a child doesn't get it.
fn what_stays() {
    title(b"DONTFORK for the second of three pages");
    let at = area(3);
    say(b"  the answer ", advise(at + P, P, DONTFORK));
    a_child_sees(b"  a child has ", at, 3);
    see(b"  its parent ", at, 3);
    say(b"  one mremap of all ", grows(at, 3));
    say(b"  DOFORK ", advise(at + P, P, DOFORK));
    a_child_sees(b"  a child has ", at, 3);
    say(b"  one mremap of all ", grows(at, 3));

    title(b"DONTFORK for two pages, and then other rights");
    let at = area(2);
    say(b"  the answer ", advise(at, 2 * P, DONTFORK));
    protect(at, 2, NONE);
    protect(at, 1, READ_WRITE);
    see(b"  there is ", at, 2);
    a_child_sees(b"  a child has ", at, 2);

    title(b"DONTFORK, and then it gets longer");
    let at = area(1);
    say(b"  the answer ", advise(at, P, DONTFORK));
    let at = must(call(MREMAP, [at, P, 9 * P, MAY_MOVE, 0]));
    see(b"  there is ", at, 9);
    a_child_sees(b"  a child has ", at, 9);

    title(b"DONTFORK, and then it moves and leaves zeros behind");
    let at = area(1);
    say(b"  the answer ", advise(at, P, DONTFORK));
    let to = must(call(MREMAP, [at, P, P, MAY_MOVE | DONT_UNMAP, 0]));
    see(b"  there is ", to, 1);
    a_child_sees(b"  a child has ", to, 1);
    see(b"  at the old place there is ", at, 1);
    a_child_sees(b"  a child has ", at, 1);

    title(b"DONTFORK over a hole");
    let at = area(3);
    unmap(at + P, 1);
    say(b"  the answer ", advise(at, 3 * P, DONTFORK));
    a_child_sees(b"  a child has ", at, 3);

    title(b"DONTFORK for shared memory");
    let at = map(0, 2, SHARED_ANONYMOUS);
    write(at, b'a');
    write(at + P, b'b');
    say(b"  the answer ", advise(at, P, DONTFORK));
    a_child_sees(b"  a child has ", at, 2);

    title(b"what a child has there of its own");
    let at = area(3);
    say(b"  the answer ", advise(at + P, 2 * P, DONTFORK));
    let child = fork();
    if child == 0 {
        say(b"  its first page gets longer ", grows_here(at));
        map(at + 2 * P, 1, PRIVATE_ANONYMOUS | FIXED_NOREPLACE);
        see(b"  the child has ", at, 3);
        write(at + P, b'x');
        write(at + 2 * P, b'y');
        a_child_sees(b"  and its own child ", at, 3);
        exit(0)
    }
    ended(child, 0);
    see(b"  the parent ", at, 3);
}
/// One page becomes two, if there is nothing behind it. The answer is 0, or the error.
fn grows_here(at: u64) -> i64 {
    call(MREMAP, [at, P, 2 * P, 0, 0]).min(0)
}

/// Two pages, each of which begins with a letter.
#[repr(align(4096))]
struct Letters(
    #[expect(dead_code, reason = "read and written by its address only")] [u8; 2 * PAGE],
);
/// They are in this program's file.
static mut OWN: Letters = Letters({
    let mut bytes = [0; 2 * PAGE];
    bytes[0] = b'd';
    bytes[PAGE] = b'e';
    bytes
});
fn what_a_file_has() {
    title(b"two pages of this program's own data");
    let at = (&raw mut OWN) as u64;
    see(b"  there is ", at, 2);
    say(b"  FREE ", advise(at, P, FREE));
    write(at, b'x');
    write(at + P, b'y');
    see(b"  and once somebody has written there ", at, 2);
    say(b"  FREE ", advise(at, P, FREE));
    say(b"  DONTNEED for the first ", advise(at, P, DONTNEED));
    see(b"  there is ", at, 2);
    a_child_sees(b"  a child has ", at, 2);
    write(at, b'z');
    see(b"  and once somebody has written there again ", at, 2);
    say(b"  DONTNEED for both ", advise(at, 2 * P, DONTNEED));
    see(b"  there is ", at, 2);
}

/// What `which_there_is` leaves out: here it isn't one mapping any more.
fn what_cuts_a_mapping() {
    title(b"it's for the second of three pages");
    for advice in [RANDOM, SEQUENTIAL, DONTDUMP] {
        let at = area(3);
        say(b"  of ", advice as i64);
        say(b"    ", advise(at + P, P, advice));
        say(b"    one mremap of all ", grows(at, 3));
    }
}

/// What changes how a `fork` copies.
fn what_a_child_gets() {
    title(b"DONTFORK, WIPEONFORK and nothing");
    let at = area(3);
    say(b"  the answer ", advise(at, P, DONTFORK));
    say(b"  the answer ", advise(at + P, P, WIPEONFORK));
    a_child_sees(b"  a child has ", at, 3);
    see(b"  its parent ", at, 3);
    say(b"  DOFORK ", advise(at, P, DOFORK));
    say(b"  KEEPONFORK ", advise(at + P, P, KEEPONFORK));
    a_child_sees(b"  a child has ", at, 3);

    title(b"WIPEONFORK over a hole");
    let at = area(3);
    unmap(at + P, 1);
    say(b"  the answer ", advise(at, 3 * P, WIPEONFORK));
    a_child_sees(b"  a child has ", at, 3);
    let child = fork();
    if child == 0 {
        write(at, b'x');
        see(b"  a child that has written has ", at, 3);
        a_child_sees(b"  and its own child ", at, 3);
        exit(0)
    }
    ended(child, 0);

    title(b"WIPEONFORK of shared memory");
    let at = map(0, 1, SHARED_ANONYMOUS);
    say(b"  the answer ", advise(at, P, WIPEONFORK));
}

fn main(start: Start) {
    match start.part {
        b"" => {
            which_there_is();
            which_mistake_wins();
            what_is_left();
            of_the_stack();
            with_a_child();
        }
        b"children" => what_a_child_gets(),
        b"stays" => what_stays(),
        b"data" => what_a_file_has(),
        b"cuts" => what_cuts_a_mapping(),
        b"rare" => {
            a_page_that_has_to_stay();
            in_memory_before_it_is_used();
        }
        _ => no_such_part(),
    }
}
