#![no_std]
#![no_main]

//! mmap(2): which of its flags don't go together. `mapflags file` asks that with a file, and what else can be wrong with one. `maps` and
//! `mmap` have the other refusals.
//!
//! **What the page doesn't say:** large pages without a file are one to Linux. So they know `MAP_SHARED_VALIDATE`, and small ones don't.
//! Nothing but a program's own small pages can grow downwards. And of two mistakes, which one wins.

mod shared;
use shared::*;

const P: u64 = PAGE as u64;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;

const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
/// Shared, and a flag that nobody knows is a mistake.
const VALIDATE: u64 = 3;
const DROPPABLE: u64 = 8;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const GROWSDOWN: u64 = 0x100;
/// It means nothing to anybody.
const UNKNOWN: u64 = 0x200;
const LOCKED: u64 = 0x2000;
const HUGETLB: u64 = 0x4_0000;
const SYNC: u64 = 0x8_0000;
/// For `mmap` of memory without a file.
const NO_FILE: u64 = u64::MAX;

/// More than any machine has, and less than a program has addresses.
const MUCH: u64 = 1 << 45;
/// So much fits there, and nothing of this program is there or behind it.
const FREE: u64 = 1 << 44;

/// openat(2). Its number is the same for both CPUs.
const HERE: u64 = -100i64 as u64;
fn open(path: &core::ffi::CStr) -> u64 {
    must(call(OPENAT, [HERE, path.as_ptr() as u64, 0]))
}

pub fn main(start: Start) {
    match start.part {
        b"" => flags(),
        b"file" => {
            file_flags(&start);
            no_address_left(&start)
        }
        _ => no_such_part(),
    }
}

/// A page of its own at [`FREE`], with a letter in it.
fn one() {
    must(call(
        MMAP,
        [FREE, P, READ_WRITE, PRIVATE | ANONYMOUS | FIXED, NO_FILE, 0],
    ));
    // SAFETY: it's ours, and may be written.
    unsafe { (FREE as *mut u8).write_volatile(b'a') }
}
/// Each at a fixed place that has a page already. Of large ones it asks for more than any machine has.
fn at_a_page(words: &[u8], pages: u64, flags: u64, offset: u64) {
    one();
    let flags = flags | ANONYMOUS | FIXED;
    say(
        words,
        call(MMAP, [FREE, pages, READ_WRITE, flags, NO_FILE, offset]).min(0),
    );
    see(b"    what was there: ", FREE, 1);
}
/// It leaves out what Linux 6.12 does, and carrick doesn't yet: small pages of a program's own that grow downwards, and those that may be
/// dropped.
fn flags() {
    for (words, pages, large) in [
        (&b"small pages:"[..], P, 0),
        (b"large pages:", MUCH, HUGETLB),
    ] {
        title(words);
        let ask = |words: &[u8], flags| at_a_page(words, pages, large | flags, 0);
        ask(b"  shared, or an unknown flag is a mistake ", VALIDATE);
        ask(b"  the same with an unknown flag ", VALIDATE | UNKNOWN);
        ask(b"  the same with MAP_SYNC ", VALIDATE | SYNC);
        ask(b"  the same, to grow downwards ", VALIDATE | GROWSDOWN);
        ask(b"  the same with both ", VALIDATE | UNKNOWN | GROWSDOWN);
        ask(b"  shared, with an unknown flag ", SHARED | UNKNOWN);
        ask(b"  shared, with MAP_SYNC ", SHARED | SYNC);
        ask(b"  shared, to grow downwards ", SHARED | GROWSDOWN);
        ask(b"  its own, with an unknown flag ", PRIVATE | UNKNOWN);
        ask(b"  its own, with MAP_SYNC ", PRIVATE | SYNC);
        ask(b"  to be dropped, and to grow ", DROPPABLE | GROWSDOWN);
        ask(b"  neither, to grow downwards ", GROWSDOWN);
    }
    title(b"only a small one:");
    at_a_page(b"  to be dropped, and locked ", P, DROPPABLE | LOCKED, 0);
    title(b"only large pages:");
    let ask = |words: &[u8], flags, offset| at_a_page(words, MUCH, HUGETLB | flags, offset);
    ask(b"  its own, to grow downwards ", PRIVATE | GROWSDOWN, 0);
    ask(b"  to be dropped ", DROPPABLE, 0);
    ask(b"  its own, from inside one ", PRIVATE, P);
    ask(b"  shared, from inside one ", SHARED, P);
    ask(b"  the same, or an unknown flag is a mistake ", VALIDATE, P);
}

/// `MAP_SYNC` with the other kinds isn't here: mmap(2) says that they ignore it, and some file systems refuse it all the same, ext4 for
/// one.
fn file_flags(start: &Start) {
    let file = open(start.path);
    let ask = |words: &[u8], rights, flags, descriptor| {
        say(
            words,
            call(MMAP, [FREE, P, rights, flags | FIXED, descriptor, 0]).min(0),
        )
    };
    title(b"a file, shared, or an unknown flag is a mistake, with bit");
    for bit in 4..32 {
        // Its number, with two digits.
        let words = [b' ', b' ', b'0' + bit / 10, b'0' + bit % 10, b' '];
        ask(&words, ONLY_READ, VALIDATE | 1 << bit, file);
        // Nothing is there for the next one.
        must(call(MUNMAP, [FREE, P]));
    }
    ask(b"to be dropped ", ONLY_READ, DROPPABLE, file);
    mistakes(start, 1);
}
/// What comes first of these: a flag, how somebody has opened it, and what it is.
fn mistakes(start: &Start, pages: u64) {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [out, into] = ends.map(u64::from);
    let (file, folder) = (open(start.path), open(c"/"));
    for (words, flags) in [
        (&b"to grow downwards:"[..], GROWSDOWN),
        (b"with an unknown flag:", UNKNOWN),
        (b"with both:", GROWSDOWN | UNKNOWN),
    ] {
        title(words);
        for (words, rights, descriptor) in [
            (&b"  a file to read "[..], ONLY_READ, file),
            (b"  a file to write ", READ_WRITE, file),
            (b"  a folder to read ", ONLY_READ, folder),
            (b"  a pipe's end to read ", ONLY_READ, out),
            (b"  a pipe's end to write ", ONLY_READ, into),
        ] {
            title(words);
            for (words, kind) in [
                (&b"    its own "[..], PRIVATE),
                (b"    shared ", SHARED),
                (b"    shared, or an unknown flag is a mistake ", VALIDATE),
            ] {
                let asked = [FREE, pages * P, rights, kind | flags | FIXED, descriptor, 0];
                say(words, call(MMAP, asked).min(0))
            }
        }
    }
}
/// The process has more addresses than it may have, so each new one is too many.
fn no_address_left(start: &Start) {
    const RLIMIT_AS: u64 = 9;
    one();
    let new = [P, P];
    must(call(PRLIMIT64, [0, RLIMIT_AS, new.as_ptr() as u64, 0]));
    title(b"no address is left, and two more are wanted:");
    mistakes(start, 3);
    see(b"what was there: ", FREE, 1);
}
