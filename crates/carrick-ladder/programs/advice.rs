#![no_std]
#![no_main]

//! madvise(2): which advice there is, which of two mistakes wins, and what is left in memory afterwards, also in a child. The page
//! doesn't say that the work is done on both sides of a hole, nor that an unknown advice is wrong even for a length of 0.
//!
//! `advice children` asks about the four that change what a `fork` copies, and `advice rare` about pages that have to stay in memory
//! and those that are brought in early.
//!
//! **Some advice isn't here.** Guard pages (102 and 103) came with Linux 6.13. Whether huge pages and pages that are alike can be had
//! (12 to 15, 25) depends on how a Linux was built. And 100 and 101 are for breaking a machine's memory on purpose.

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
const MADVISE: u64 = number(28, 233);
const MLOCK: u64 = number(149, 228);

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;

/// madvise(2) has the names.
const DONTNEED: u64 = 4;
const FREE: u64 = 8;
const DONTFORK: u64 = 10;
const DOFORK: u64 = 11;
const DONTDUMP: u64 = 16;
const DODUMP: u64 = 17;
const WIPEONFORK: u64 = 18;
const KEEPONFORK: u64 = 19;
const POPULATE_READ: u64 = 22;
const POPULATE_WRITE: u64 = 23;
/// Linux has no such advice.
const WRONG: u64 = 77;

/// So many pages of one mapping, which begin with `a`, `b`, `c` and so on. There is a hole on each side.
#[track_caller]
fn area(pages: u64) -> u64 {
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let args = [
        0,
        (pages + 2) * P,
        READ_WRITE,
        PRIVATE_ANONYMOUS,
        u64::MAX,
        0,
    ];
    let at = must(call(MMAP, args)) + P;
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
/// The same, but a new child looks.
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
    // `NORMAL`, `RANDOM`, `SEQUENTIAL`, `WILLNEED`, and what is named above. 20 and 21 are `COLD` and `PAGEOUT`.
    for advice in [0, 1, 2, 3, DONTNEED, FREE, DONTDUMP, DODUMP, 20, 21] {
        let at = area(1);
        say(b"  of ", advice as i64);
        say(b"    ", advise(at, P, advice));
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
}
fn which_mistake_wins() {
    title(b"DONTNEED for two pages");
    let at = area(2);
    say(b"  a length of 0 ", advise(at, 0, DONTNEED));
    say(b"  inside a page ", advise(at + 1, P, DONTNEED));
    say(
        b"  longer than there are addresses ",
        advise(at, u64::MAX, DONTNEED),
    );
    say(
        b"  a length that goes round to 0 ",
        advise(at, u64::MAX - P + 2, DONTNEED),
    );
    see(b"  there is ", at, 2);
    say(b"  a length of 1 ", advise(at, 1, DONTNEED));
    see(b"  there is ", at, 2);
    say(b"  the kernel's half ", advise(KERNELS, P, DONTNEED));
    title(b"unknown advice for two pages");
    say(b"  a length of 0 ", advise(at, 0, WRONG));
    say(b"  inside a page ", advise(at + 1, P, WRONG));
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
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, 2 * P, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    let at = must(call(MMAP, args));
    write(at, b'a');
    write(at + P, b'b');
    say(b"  FREE ", advise(at, P, FREE));
    say(b"  DONTNEED ", advise(at, 2 * P, DONTNEED));
    see(b"  there is ", at, 2);
    a_child_sees(b"  a child has ", at, 2);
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
    const SHARED_ANONYMOUS: u64 = 0x21;
    let at = must(call(
        MMAP,
        [0, P, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0],
    ));
    say(b"  the answer ", advise(at, P, WIPEONFORK));
}

fn main(start: Start) {
    match start.part {
        b"" => {
            which_there_is();
            which_mistake_wins();
            what_is_left();
            with_a_child();
        }
        b"children" => what_a_child_gets(),
        b"rare" => {
            a_page_that_has_to_stay();
            in_memory_before_it_is_used();
        }
        _ => no_such_part(),
    }
}
