#![no_std]
#![no_main]

//! mmap(2) of a file: private and shared, its last page and the pages behind it, who may write, what a `fork` shares, and which mistake
//! comes first. `/pages` has a letter for each of its pages, `aaaa…`, `bbbb…`, `cccc…`, and then 100 times `d`.
//!
//! Then what a loader does: one long mapping with others over it, a place that is reserved and trimmed, and a mapping of which a part
//! may only be read later.

mod shared;
mod shared_files;
use shared::*;
use shared_files::*;

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;
const READ_RUN: u64 = 5;
/// mmap(2)
const SHARED: u64 = 0x1;
const PRIVATE: u64 = 0x2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const DENYWRITE: u64 = 0x800;
/// No file has this number.
const MISSING: u64 = 99;
/// How many bytes the last page of `/pages` has.
const REST: u64 = 100;

fn map(at: u64, len: u64, rights: u64, flags: u64, file: u64, offset: u64) -> i64 {
    call(MMAP, [at, len, rights, flags, file, offset])
}
/// So many pages of `/pages` from this one on.
#[track_caller]
fn pages(file: u64, first: u64, count: u64, rights: u64, kind: u64) -> u64 {
    must(map(0, count * P, rights, kind, file, first * P))
}
#[track_caller]
fn unmap(at: u64, count: u64) {
    must(call(MUNMAP, [at, count * P]));
}
fn protect(at: u64, count: u64, rights: u64) -> i64 {
    call(MPROTECT, [at, count * P, rights])
}
fn write(at: u64, letter: u8) {
    // SAFETY: each caller may write there, or is a child that wants to know.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
/// A child does this. 0 if it could, and otherwise the signal that has ended it.
fn say_child(words: &[u8], what: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        what();
        exit(0)
    }
    // Not whether it left a core: that depends on the machine.
    say(words, (end_of(child) & 0x7f).into());
}
fn say_touch(words: &[u8], at: u64) {
    say_child(words, || {
        // SAFETY: if nothing is there, this child ends, and that's what is asked.
        unsafe { (at as *const u8).read_volatile() };
    })
}
fn say_write(words: &[u8], at: u64) {
    say_child(words, || write(at, b'!'))
}
/// How many bytes from here on aren't 0, up to the end of the page.
fn not_zero(at: u64) -> i64 {
    let mut count = 0;
    for byte in at..(at + 1).next_multiple_of(P) {
        // SAFETY: each caller has mapped the page and may read it.
        count += i64::from(unsafe { (byte as *const u8).read_volatile() } != 0);
    }
    count
}

fn refusals(file: u64) {
    title(b"what can't be mapped");
    let folder = must(open(c"/same", 0));
    let place = must(open(c"/pages", O_PATH));
    let null = must(open(c"/dev/null", 0));
    let empty = must(open(c"/empty", 0));
    let pipe = Pipe::new();
    for (words, which) in [
        (&b"  a folder "[..], folder),
        (b"  a pipe ", pipe.out()),
        (b"  the null device ", null),
        (b"  what is open only as a path ", place),
        (b"  not open ", MISSING),
        (b"  -1 ", u64::MAX),
    ] {
        say(words, map(0, P, ONLY_READ, PRIVATE, which, 0));
    }
    pipe.close();
    title(b"mistakes with a file");
    let to_write = READ_WRITE;
    for (words, len, rights, flags, which, offset) in [
        (&b"  no bytes "[..], 0, ONLY_READ, PRIVATE, file, 0),
        (b"  neither private nor shared ", P, ONLY_READ, 0, file, 0),
        (b"  from inside a page ", P, ONLY_READ, PRIVATE, file, 1),
        (
            b"  shared, to write, and open for reading ",
            P,
            to_write,
            SHARED,
            file,
            0,
        ),
        (
            b"  offset and length are too much together ",
            2 * P,
            ONLY_READ,
            PRIVATE,
            file,
            P.wrapping_neg(),
        ),
        (b"  too long ", u64::MAX - P, ONLY_READ, PRIVATE, file, 0),
        (
            b"  no bytes, and not open ",
            0,
            ONLY_READ,
            PRIVATE,
            MISSING,
            0,
        ),
        (
            b"  from inside a page, and not open ",
            P,
            ONLY_READ,
            PRIVATE,
            MISSING,
            1,
        ),
        (b"  no kind, and not open ", P, ONLY_READ, 0, MISSING, 0),
        (
            b"  no bytes, of a folder ",
            0,
            ONLY_READ,
            PRIVATE,
            folder,
            0,
        ),
        (
            b"  shared, to write, of a folder ",
            P,
            to_write,
            SHARED,
            folder,
            0,
        ),
        (
            b"  without a file, and a descriptor that isn't open ",
            P,
            ONLY_READ,
            PRIVATE | ANONYMOUS,
            MISSING,
            0,
        ),
    ] {
        let answer = map(0, len, rights, flags, which, offset);
        say(words, answer.min(0));
        if answer > 0 {
            unmap(answer as u64, len.div_ceil(P));
        }
    }
    title(b"what is no mistake");
    for (words, len, rights, flags, which, offset) in [
        (
            &b"  private, to write, and open for reading "[..],
            P,
            to_write,
            PRIVATE,
            file,
            0,
        ),
        (b"  one byte ", 1, ONLY_READ, PRIVATE, file, 0),
        (b"  behind the end ", P, ONLY_READ, PRIVATE, file, 64 * P),
        (b"  an empty file ", P, ONLY_READ, PRIVATE, empty, 0),
        (
            b"  MAP_DENYWRITE ",
            P,
            ONLY_READ,
            PRIVATE | DENYWRITE,
            file,
            0,
        ),
        (b"  code ", P, READ_RUN, PRIVATE, file, 0),
    ] {
        let at = must(map(0, len, rights, flags, which, offset));
        title(words);
        unmap(at, 1);
    }
    for each in [folder, place, null, empty] {
        must(call(CLOSE, [each]));
    }
}
fn what_is_there(file: u64) {
    title(b"six pages of a file that has less than four");
    for (words, kind) in [(&b"  private"[..], PRIVATE), (b"  shared", SHARED)] {
        title(words);
        let at = pages(file, 0, 6, ONLY_READ, kind);
        see(b"    there is ", at, 6);
        say(
            b"    bytes in the last page that aren't 0 ",
            not_zero(at + 3 * P),
        );
        say(
            b"    and behind the file's end ",
            not_zero(at + 3 * P + REST),
        );
        say_touch(b"    a look at the last page ends with ", at + 4 * P - 1);
        say_touch(b"    a look at the page behind it ends with ", at + 4 * P);
        say_write(b"    a write to the first page ends with ", at);
        unmap(at, 6);
    }
    let empty = must(open(c"/empty", 0));
    let at = must(map(0, P, ONLY_READ, PRIVATE, empty, 0));
    say_touch(b"  a look at an empty file ends with ", at);
    unmap(at, 1);
    must(call(CLOSE, [empty]));

    title(b"from the third page on, in any order");
    let at = pages(file, 2, 2, ONLY_READ, PRIVATE);
    see(b"  the second one first: ", at + P, 1);
    see(b"  there is ", at, 2);
    unmap(at, 2);

    title(b"closed, and still there");
    let other = must(open(c"/pages", 0));
    let at = pages(other, 0, 1, ONLY_READ, PRIVATE);
    must(call(CLOSE, [other]));
    see(b"  there is ", at, 1);
    unmap(at, 1);
}
fn writes(file: u64) {
    title(b"a private mapping that one may write");
    let at = pages(file, 0, 5, READ_WRITE, PRIVATE);
    let beside = pages(file, 0, 4, ONLY_READ, SHARED);
    see(b"  there is ", at, 4);
    write(at, b'A');
    // Nobody has read this one before.
    let fresh = pages(file, 1, 1, READ_WRITE, PRIVATE);
    write(fresh, b'B');
    write(at + 3 * P + REST, b'!');
    see(b"  after two writes there is ", at, 4);
    see(
        b"  a page that was written before anybody read it: ",
        fresh,
        1,
    );
    say(
        b"  and the rest of that one is the file's ",
        not_zero(fresh) - (P as i64 - 1),
    );
    say(
        b"  behind the end of the file, bytes that aren't 0 ",
        not_zero(at + 3 * P + REST),
    );
    see(b"  the file itself has ", beside, 4);
    say(b"  and behind its end ", not_zero(beside + 3 * P + REST));
    say_write(
        b"  a write to the page behind the last one ends with ",
        at + 4 * P,
    );
    unmap(fresh, 1);

    title(b"mprotect");
    say(
        b"  the shared one, to write ",
        protect(beside, 4, READ_WRITE),
    );
    say(b"  the shared one, to run ", protect(beside, 1, READ_RUN));
    say(
        b"  the private one, only to read ",
        protect(at, 1, ONLY_READ),
    );
    say_write(b"  a write there ends with ", at);
    see(b"  what was written stays: ", at, 1);
    say(b"  and to write again ", protect(at, 1, READ_WRITE));
    write(at, b'C');
    see(b"  there is ", at, 1);
    let only_read = pages(file, 1, 1, ONLY_READ, PRIVATE);
    see(b"  a private one that one may only read: ", only_read, 1);
    say(b"  to write ", protect(only_read, 1, READ_WRITE));
    write(only_read, b'D');
    see(b"  there is ", only_read, 1);
    see(b"  the file itself has ", beside, 4);
    unmap(only_read, 1);
    unmap(at, 5);
    unmap(beside, 4);
}
fn a_child(file: u64) {
    title(b"a fork");
    let private = pages(file, 0, 3, READ_WRITE, PRIVATE);
    let shared = pages(file, 0, 3, ONLY_READ, SHARED);
    write(private, b'P');
    let (go, back) = (Pipe::new(), Pipe::new());
    let child = fork();
    if child == 0 {
        go.reader().wait();
        see(b"  the child has ", private, 3);
        write(private, b'c');
        write(private + 2 * P, b'c');
        see(b"  and after its writes ", private, 3);
        see(b"  shared, it has ", shared, 3);
        back.writer().close();
        exit(0)
    }
    write(private + P, b'P');
    go.writer().close();
    back.reader().wait();
    ended(child, 0);
    see(b"  the parent has ", private, 3);
    see(b"  shared, it has ", shared, 3);
    unmap(private, 3);
    unmap(shared, 3);
}
/// The kernel copies to and from pages that nobody has touched yet.
fn the_kernel_does_it(file: u64) {
    title(b"read into a mapping of the same file");
    let at = pages(file, 0, 5, READ_WRITE, PRIVATE);
    must(call(LSEEK, [file, P as i64 as u64, 0]));
    say(
        b"  a page of `b` over the first one ",
        call(READ, [file, at, P]),
    );
    see(b"  there is ", at, 4);
    say(
        b"  a page over the page behind the last one ",
        call(PREAD64, [file, at + 4 * P, P, 0]),
    );
    let only_read = pages(file, 0, 6, ONLY_READ, PRIVATE);
    say(
        b"  where one may only read ",
        call(PREAD64, [file, only_read, P, 0]),
    );
    say(b"  a byte of the page behind the last one, to a pipe ", {
        let pipe = Pipe::new();
        let answer = pipe.offer(only_read + 4 * P);
        pipe.close();
        answer
    });
    say(
        b"  a path from a page behind the last one ",
        call(OPENAT, [AT_FDCWD, only_read + 4 * P, 0, 0]),
    );
    unmap(at, 5);
    unmap(only_read, 6);
}
/// What the loaders of C libraries do. glibc on x86-64 takes the first way, and on arm64 the second one.
fn as_a_loader(file: u64) {
    title(b"a mapping much longer than the file, and others over it");
    let at = pages(file, 0, 16, ONLY_READ, PRIVATE | DENYWRITE);
    let code = map(
        at + P,
        2 * P,
        READ_RUN,
        PRIVATE | FIXED | DENYWRITE,
        file,
        P,
    );
    say(
        b"  the second and the third page as code ",
        is(code, at + P),
    );
    let data = map(
        at + 5 * P,
        2 * P,
        READ_WRITE,
        PRIVATE | FIXED | DENYWRITE,
        file,
        2 * P,
    );
    say(b"  the last two once more, to write ", is(data, at + 5 * P));
    let zeros = map(
        at + 7 * P,
        3 * P,
        READ_WRITE,
        PRIVATE | FIXED | ANONYMOUS,
        u64::MAX,
        0,
    );
    say(b"  zeros behind them ", is(zeros, at + 7 * P));
    see(b"  there is ", at, 16);
    write(at + 6 * P + REST, b'!');
    write(at + 9 * P, b'!');
    say(
        b"  the first of the last two, only to read again ",
        protect(at + 5 * P, 1, ONLY_READ),
    );
    say_write(b"  a write there ends with ", at + 5 * P);
    say_write(b"  and to the next page ", at + 6 * P);
    see(b"  there is ", at, 16);
    unmap(at, 16);

    title(b"a place without rights, cut to size");
    let all = must(map(0, 16 * P, NONE, PRIVATE | ANONYMOUS, u64::MAX, 0));
    let at = all + 3 * P;
    let text = map(at, 8 * P, READ_RUN, PRIVATE | FIXED | DENYWRITE, file, 0);
    say(b"  the file inside it ", is(text, at));
    unmap(all, 3);
    unmap(at + 8 * P, 5);
    say(
        b"  a gap without rights in the middle ",
        protect(at + 2 * P, 4, NONE),
    );
    let data = map(
        at + 6 * P,
        2 * P,
        READ_WRITE,
        PRIVATE | FIXED | DENYWRITE,
        file,
        2 * P,
    );
    say(b"  data behind it ", is(data, at + 6 * P));
    see(b"  there is, with a page on each side, ", at - P, 10);
    unmap(at, 8);

    title(b"written, and then a part of it only to read");
    let at = pages(file, 0, 4, READ_WRITE, PRIVATE);
    write(at, b'1');
    write(at + 2 * P, b'3');
    say(
        b"  the first two pages, only to read ",
        protect(at, 2, ONLY_READ),
    );
    say_write(b"  a write to the first page ends with ", at);
    say_write(b"  to the second one ", at + P);
    say_write(b"  to the third one ", at + 2 * P);
    see(b"  there is ", at, 4);
    unmap(at, 4);
}

fn main(_: Start) {
    no_core_dumps();
    let file = must(open(c"/pages", 0));
    refusals(file);
    what_is_there(file);
    writes(file);
    a_child(file);
    the_kernel_does_it(file);
    as_a_loader(file);
}
