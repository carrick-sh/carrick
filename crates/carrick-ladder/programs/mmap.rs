#![no_std]
#![no_main]

//! mmap(2) for memory that a program shares with its children. `mmap limits` asks how that counts for the two limits on memory of
//! getrlimit(2), and `mmap descriptors` about mappings of what a descriptor leads to. `maps` has the other refusals, `mappings` has
//! memory of a program's own.
//!
//! **What the page doesn't say:** shared memory needs a promise for all its length, whatever its rights. If there is no room for
//! that at a fixed place, what was there is gone all the same, but not if a limit says no. Memory that is shared is never data, also
//! if it may be written. And of two mistakes, which one wins.

mod shared;
use shared::*;

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;

const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const NORESERVE: u64 = 0x4000;
/// For `mmap` of memory without a file.
const NO_FILE: u64 = u64::MAX;

fn map(at: u64, len: u64, rights: u64, flags: u64) -> i64 {
    call(MMAP, [at, len, rights, flags | ANONYMOUS, NO_FILE, 0])
}
fn protect(at: u64, len: u64, rights: u64) -> i64 {
    call(MPROTECT, [at, len, rights])
}
#[track_caller]
fn unmap(at: u64, len: u64) {
    must(call(MUNMAP, [at, len]));
}
fn put(at: u64, letter: u8) {
    // SAFETY: a page of ours. If it may not be written, the program ends, and that's an answer too.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
/// Does this in a child, and waits for its end.
#[track_caller]
fn in_a_child(does: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    ended(child, 0)
}

pub fn main(start: Start) {
    match start.part {
        b"" => {
            family();
            promises()
        }
        b"limits" => {
            in_a_child(no_data_left);
            in_a_child(no_address_left)
        }
        b"descriptors" => {
            descriptors(&start);
            in_a_child(|| no_data_left_for_a_file(&start));
            in_a_child(|| no_address_left_for_a_file(&start))
        }
        _ => no_such_part(),
    }
}

fn family() {
    title(b"two pages of shared memory, and two of its own:");
    let at = must(map(0, 2 * P, READ_WRITE, SHARED));
    let own = must(map(0, 2 * P, READ_WRITE, PRIVATE));
    for place in [at, own] {
        put(place, b'a')
    }
    in_a_child(|| {
        see(b"  a child finds ", at, 2);
        for place in [at, own] {
            put(place, b'c');
            put(place + P, b'n')
        }
    });
    see(b"  its parent finds, where it's shared, ", at, 2);
    see(b"  and where it isn't ", own, 2);
    in_a_child(|| {
        unmap(at, P);
        say(
            b"  a child that may only read ",
            protect(at + P, P, ONLY_READ),
        );
    });
    put(at + P, b'p');
    see(b"  its parent goes on writing: ", at, 2);
    in_a_child(|| in_a_child(|| put(at, b'g')));
    see(b"  a child's child has written: ", at, 2);

    let ignored = [0, P, READ_WRITE, SHARED | ANONYMOUS, 99, 5 * P];
    let ignored = must(call(MMAP, ignored));
    see(b"with a descriptor that isn't open: ", ignored, 1);
}

/// More than any machine has, and less than a program has addresses.
const MUCH: u64 = 1 << 45;
/// So much fits there, and nothing of this program is there or behind it.
const FREE: u64 = 1 << 44;

/// Each asks for more than there is, and touches nothing of it.
fn promises() {
    let ask = |words: &[u8], rights, flags| {
        let at = map(0, MUCH, rights, SHARED | flags);
        say(words, at.min(0));
        if at > 0 {
            say(
                b"  and then to write ",
                protect(at as u64, MUCH, READ_WRITE),
            );
            unmap(at as u64, MUCH)
        }
    };
    ask(b"much without rights ", NONE, 0);
    ask(b"much to read ", ONLY_READ, 0);
    ask(b"much to write ", READ_WRITE, 0);
    ask(b"much to read, without a promise ", ONLY_READ, NORESERVE);
    for (words, kind) in [
        (b"at a fixed place, shared  ", SHARED),
        (b"at a fixed place, its own ", PRIVATE),
    ] {
        must(map(FREE, P, READ_WRITE, PRIVATE | FIXED));
        put(FREE, b'a');
        say(words, map(FREE, MUCH, READ_WRITE, kind | FIXED));
        see(b"  what was there: ", FREE, 1);
        unmap(FREE, P)
    }
}

/// How much may be mapped, and how much of that may be data.
const RLIMIT_AS: u64 = 9;
const RLIMIT_DATA: u64 = 2;

fn may_have(which: u64, bytes: u64) {
    let new = [bytes, u64::MAX];
    must(call(PRLIMIT64, [0, which, new.as_ptr() as u64, 0]));
}
/// From now on it may have as many pages as it has, and none more. Nobody says how many that are, but there is a lowest limit at
/// which it gets one more. It has some already, because 0 may be no limit at all.
fn no_more(which: u64) {
    let (mut low, mut high) = (2, 1 << 34);
    while low < high {
        let middle = (low + high) / 2;
        may_have(which, middle * P);
        let one = map(0, P, READ_WRITE, PRIVATE);
        if one < 0 {
            low = middle + 1
        } else {
            unmap(one as u64, P);
            high = middle
        }
    }
    may_have(which, (low - 1) * P)
}
/// An error, or 0. An address is another one each time.
fn answer(words: &[u8], at: i64) -> i64 {
    say(words, at.min(0));
    at
}
/// Two pages of its own at [`FREE`], with a letter in the first.
fn two() {
    must(map(FREE, 2 * P, READ_WRITE, PRIVATE | FIXED));
    put(FREE, b'a')
}

fn no_data_left() {
    two();
    no_more(RLIMIT_DATA);
    title(b"no page is left that could be written:");
    answer(b"  one of its own ", map(0, P, READ_WRITE, PRIVATE));
    answer(b"  a shared one ", map(0, P, READ_WRITE, SHARED));
    let reads = answer(b"  a shared one to read ", map(0, 2 * P, ONLY_READ, SHARED));
    let reads = must(reads);
    say(b"  and then to write ", protect(reads, 2 * P, READ_WRITE));
    let fixed = |at, kind| map(at, 2 * P, READ_WRITE, kind | FIXED);
    answer(
        b"  2 shared ones in place of 2 of its own ",
        fixed(FREE, SHARED),
    );
    title(b"those 2 don't count any more:");
    answer(b"  2 of its own ", map(0, 2 * P, READ_WRITE, PRIVATE));
    answer(b"  and one more ", map(0, P, READ_WRITE, PRIVATE));
    answer(
        b"  2 of its own in place of 2 shared ones ",
        fixed(reads, PRIVATE),
    );
}

fn no_address_left() {
    two();
    no_more(RLIMIT_AS);
    title(b"no address is left:");
    answer(b"  a shared page ", map(0, P, READ_WRITE, SHARED));
    answer(b"  one for nothing ", map(0, P, NONE, SHARED));
    answer(
        b"  one that is neither shared nor its own ",
        map(0, P, READ_WRITE, 0),
    );
    answer(b"  none at all ", map(0, 0, READ_WRITE, SHARED));
    answer(
        b"  at half a page ",
        map(FREE + 1, P, READ_WRITE, SHARED | FIXED),
    );
    answer(
        b"  far more than there is, in place of 2 ",
        map(FREE, MUCH, READ_WRITE, SHARED | FIXED),
    );
    see(b"  what was there: ", FREE, 1);
    answer(
        b"  2 shared ones in place of 2 ",
        map(FREE, 2 * P, READ_WRITE, SHARED | FIXED),
    );
    see(b"  what is there now: ", FREE, 1);
}

/// openat(2). Its number is the same for both CPUs.
const O_PATH: u64 = 0o1000_0000;
const HERE: u64 = -100i64 as u64;

fn open(path: &core::ffi::CStr, how: u64) -> u64 {
    must(call(OPENAT, [HERE, path.as_ptr() as u64, how]))
}
/// A descriptor that isn't open.
const MISSING: u64 = 99;
/// The end of what is mapped has to be a number that the kernel can write down.
const FILES_END: u64 = 1 << 63;

/// The file is this program's own. Nobody writes to it.
fn descriptors(start: &Start) {
    let file = open(start.path, 0);
    let named = open(start.path, O_PATH);
    let folder = open(c"/", 0);
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let [out, into] = ends.map(u64::from);

    let ask = |words: &[u8], rights, flags, descriptor, offset| {
        let at = call(MMAP, [0, P, rights, flags, descriptor, offset]);
        say(words, at.min(0));
        at
    };
    title(b"to read:");
    for (words, descriptor) in [
        (&b"  a file "[..], file),
        (b"  a file that is only named ", named),
        (b"  a folder ", folder),
        (b"  a pipe's end to read ", out),
        (b"  a pipe's end to write ", into),
        (b"  nothing ", MISSING),
    ] {
        ask(words, ONLY_READ, PRIVATE, descriptor, 0);
    }
    title(b"shared, and to write:");
    for (words, descriptor) in [
        (&b"  a file that is open to read "[..], file),
        (b"  a folder ", folder),
        (b"  a pipe's end to read ", out),
        (b"  a pipe's end to write ", into),
    ] {
        ask(words, READ_WRITE, SHARED, descriptor, 0);
    }
    title(b"a file that is open to read:");
    let own = ask(b"  to write, and its own ", READ_WRITE, PRIVATE, file, 0);
    let same = ask(b"  shared, and to read ", ONLY_READ, SHARED, file, 0);
    say(b"  and then to write ", protect(must(same), P, READ_WRITE));
    put(must(own), b'w');
    // SAFETY: both are mapped, and may be read.
    let first = [own, same].map(|at| unsafe { (at as *const u8).read_volatile() });
    say(b"  written to its own: ", first[0].into());
    say(b"  the file has ", first[1].into());
    title(b"offsets:");
    let far = ask(
        b"  behind the end of a file ",
        ONLY_READ,
        PRIVATE,
        file,
        MUCH,
    );
    see(b"  what is there: ", must(far), 1);
    let end = |pages: u64| 0u64.wrapping_sub(pages * P);
    for (words, descriptor, offset) in [
        (&b"  inside a page of a file "[..], file, 1),
        (b"  inside a page of nothing ", MISSING, 1),
        (
            b"  the last page that a file could have ",
            file,
            FILES_END - 2 * P,
        ),
        (b"  one behind that ", file, FILES_END - P),
        (b"  the last page of all, of a pipe ", out, end(2)),
        (b"  one behind that ", out, end(1)),
    ] {
        ask(words, ONLY_READ, PRIVATE, descriptor, offset);
    }
}

fn no_data_left_for_a_file(start: &Start) {
    let file = open(start.path, 0);
    two();
    no_more(RLIMIT_DATA);
    title(b"no page is left that could be written:");
    let of_file = |rights, kind| call(MMAP, [0, P, rights, kind, file, 0]);
    answer(b"  a file's, and its own ", of_file(READ_WRITE, PRIVATE));
    let reads = answer(b"  the same only to read ", of_file(ONLY_READ, PRIVATE));
    say(b"  and then to write ", protect(must(reads), P, READ_WRITE));
    answer(
        b"  a file's, shared, and to read ",
        of_file(ONLY_READ, SHARED),
    );
}

fn no_address_left_for_a_file(start: &Start) {
    let file = open(start.path, 0);
    let folder = open(c"/", 0);
    two();
    no_more(RLIMIT_AS);
    title(b"no address is left:");
    let ask = |words: &[u8], rights, kind, descriptor, offset| {
        answer(
            words,
            call(
                MMAP,
                [FREE, 3 * P, rights, kind | FIXED, descriptor, offset],
            ),
        );
    };
    ask(
        b"  a file, over 2 pages and a hole ",
        ONLY_READ,
        PRIVATE,
        file,
        0,
    );
    ask(
        b"  a file that is open to read, shared, and to write ",
        READ_WRITE,
        SHARED,
        file,
        0,
    );
    ask(b"  a folder ", ONLY_READ, PRIVATE, folder, 0);
    ask(b"  nothing ", ONLY_READ, PRIVATE, MISSING, 0);
    ask(
        b"  one page behind the last that a file could have ",
        ONLY_READ,
        PRIVATE,
        file,
        FILES_END - 3 * P,
    );
    see(b"  what was there: ", FREE, 1);
    answer(
        b"  a file in place of the 2 ",
        call(MMAP, [FREE, 2 * P, ONLY_READ, PRIVATE | FIXED, file, 0]),
    );
}
