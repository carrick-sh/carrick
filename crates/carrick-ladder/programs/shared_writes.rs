#![no_std]
#![no_main]

//! A shared mapping of a file that may be written: mmap(2), msync(2), ftruncate(2). It asks in `/a`, a tree in memory with room for 1 MiB.
//!
//! **What the pages don't say:** which errors come first, when a write through a mapping gives the file a new time ("will be updated … after a write to
//! the mapped region"), and what happens if the tree has no room for a page that a mapping makes.
//!
//! Each process that may end by a fault is a child. A file was last written in 1970 before each question about that time, so the program needn't
//! sleep for it. It sleeps twice for the time of the last change, which nobody can set, for longer than the clock of a tree stands still.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const P: u64 = PAGE as u64;
const READS: u64 = 1;
const WRITES: u64 = 2;
const SHARES: u64 = 1;
const PRIVATE: u64 = 2;
const VALIDATES: u64 = 3;
const ANONYMOUS: u64 = 0x20;
const MAY_MOVE: u64 = 1;
const ASYNC: u64 = 1;
const INVALIDATES: u64 = 2;
const SYNC: u64 = 4;
const O_APPEND: u64 = 0o2000;
const MREMAP: u64 = number(25, 216);
const MSYNC: u64 = number(26, 227);
const FTRUNCATE: u64 = number(77, 46);
const PWRITE64: u64 = number(18, 68);
const UNLINKAT: u64 = number(263, 35);
const FSYNC: u64 = number(74, 82);
const UTIMENSAT: u64 = number(280, 88);
const NANOSLEEP: u64 = number(35, 101);
const FILE: &CStr = c"/a/file";

/// A new file of so many pages, all of them a hole.
fn new(pages: u64) -> u64 {
    call(UNLINKAT, [AT_FDCWD, FILE.as_ptr() as u64, 0]);
    let file = must(open(FILE, O_CREAT | O_EXCL | O_RDWR));
    must(call(FTRUNCATE, [file, pages * P]));
    file
}
fn close(file: u64) {
    must(call(CLOSE, [file]));
}
fn maps(file: u64, pages: u64, rights: u64, kind: u64) -> i64 {
    call(MMAP, [0, pages * P, rights, kind, file, 0])
}
fn mapped(file: u64, pages: u64) -> u64 {
    must(maps(file, pages, READS | WRITES, SHARES))
}
fn unmaps(at: u64, pages: u64) {
    must(call(MUNMAP, [at, pages * P]));
}
/// An address, or the error.
fn is_there(answer: i64) -> i64 {
    answer.min(0)
}
fn write(at: u64, letter: u8) {
    // SAFETY: one of our pages, or whoever does this is a child that may end by it.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
fn read(at: u64) -> u8 {
    // SAFETY: as above.
    unsafe { (at as *const u8).read_volatile() }
}
/// What is at this place of the file, for whoever reads it.
fn say_byte(words: &[u8], file: u64, at: u64) {
    let mut letter = OLD;
    let many = must(call(PREAD64, [file, &raw mut letter as u64, 1, at]));
    say(words, if many == 1 { letter.into() } else { -1 });
}
/// How a child ends that does this: 0 if it came through, or the number of the signal.
fn in_a_child(does: impl FnOnce()) -> i64 {
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    i64::from(end_of(child) & 0x7f)
}

fn who_may() {
    title(b"who may:");
    close(new(1));
    for (words, how) in [
        (&b"  open to read "[..], 0),
        (b"  open to write ", O_WRONLY),
        (b"  open for both ", O_RDWR),
        (b"  open for both, and to append ", O_RDWR | O_APPEND),
    ] {
        let file = must(open(FILE, how));
        title(words);
        say(
            b"    shared, to read ",
            is_there(maps(file, 1, READS, SHARES)),
        );
        say(
            b"    shared, to write ",
            is_there(maps(file, 1, WRITES, SHARES)),
        );
        say(
            b"    the same with a check of the flags ",
            is_there(maps(file, 1, WRITES, VALIDATES)),
        );
        say(
            b"    private, to write ",
            is_there(maps(file, 1, WRITES, PRIVATE)),
        );
        let at = maps(file, 1, READS, SHARES);
        if at > 0 {
            let answer = call(MPROTECT, [at as u64, P, READS | WRITES]);
            say(b"    it may be read, and shall be written ", answer);
        }
        close(file)
    }
}
fn who_sees_what() {
    title(b"who sees what:");
    let file = new(4);
    let (one, other) = (mapped(file, 4), mapped(file, 4));
    say(b"  a hole has ", read(one).into());
    write(one, b'a');
    say_byte(b"  `read` finds ", file, 0);
    say(b"  another mapping has ", read(other).into());
    must(call(PWRITE64, [file, b"b".as_ptr() as u64, 1, P]));
    say(
        b"  what `write` has written is there ",
        read(one + P).into(),
    );
    say(
        b"  a child ends with ",
        in_a_child(|| write(one + 2 * P, b'c')),
    );
    say(b"  and has written ", read(other + 2 * P).into());
    let own = must(maps(file, 4, READS | WRITES, PRIVATE));
    write(own, b'd');
    say_byte(b"  a private one leaves the file as it was ", file, 0);
    write(one + P, b'e');
    say(
        b"  and sees what it hasn't written itself ",
        read(own + P).into(),
    );
    close(file);
    write(one + 3 * P, b'f');
    say(
        b"  the file is closed, and the other one has ",
        read(other + 3 * P).into(),
    );
    let file = must(open(FILE, 0));
    say_byte(b"  whoever opens it again finds ", file, 3 * P);
    close(file);
    for at in [one, other, own] {
        unmaps(at, 4)
    }
}
fn where_it_ends() {
    title(b"where the file ends:");
    let file = new(1);
    must(call(FTRUNCATE, [file, P + 100]));
    let at = mapped(file, 4);
    say(
        b"  behind its last byte ",
        in_a_child(|| write(at + P + 200, b'a')),
    );
    say(
        b"  behind its last page ",
        in_a_child(|| write(at + 2 * P, b'a')),
    );
    say(b"  the same to read ", in_a_child(|| _ = read(at + 2 * P)));
    let pipe = Pipe::new();
    say(b"  the kernel reads there ", pipe.offer(at + 2 * P));
    let size = Stat::opened(file).map_or(-1, |stat| stat.size);
    say(b"  the file is as long as before ", is(size, P + 100));
    write(at, b'b');
    must(call(FTRUNCATE, [file, 0]));
    say(
        b"  nothing is left of it, and a write ends with ",
        in_a_child(|| write(at, b'c')),
    );
    must(call(FTRUNCATE, [file, 4 * P]));
    say(b"  it's longer again, and has ", read(at).into());
    say(
        b"  a write behind the old end ends with ",
        in_a_child(|| write(at + 3 * P, b'd')),
    );
    say_byte(b"  and the file has ", file, 3 * P);
    unmaps(at, 4);
    pipe.close();
    close(file)
}
fn a_full_tree() {
    const MANY: u64 = 1024;
    title(b"a tree that is full:");
    let file = new(MANY);
    let at = mapped(file, MANY);
    title(b"  a mapping of more than it has room for is there");
    let ended = in_a_child(|| {
        for page in 0..MANY {
            write(at + page * P, b'a')
        }
    });
    say(b"  a program that writes to all of it ends with ", ended);
    // The last page is a hole for certain.
    let last = at + (MANY - 1) * P;
    say(
        b"  one that only reads a hole ",
        in_a_child(|| _ = read(last)),
    );
    let zeros = must(call(OPENAT, [AT_FDCWD, FILE.as_ptr() as u64, 0]));
    say(b"  `read` into a hole ", call(READ, [zeros, last, 1]));
    say_byte(b"  `read` from a hole ", file, (MANY - 1) * P);
    must(call(FTRUNCATE, [file, P]));
    must(call(FTRUNCATE, [file, MANY * P]));
    say(
        b"  there is room again, and a write ends with ",
        in_a_child(|| write(last, b'z')),
    );
    say_byte(b"  the file has ", file, (MANY - 1) * P);
    close(zeros);
    unmaps(at, MANY);
    close(file)
}
/// When the file was written, in seconds since 1970.
fn written(file: u64) -> i64 {
    match Stat::opened(file) {
        Ok(stat) => stat.written[0],
        Err(why) => stop(b"  `fstat` says ", why),
    }
}
/// Says by hand when the file was read and written, in seconds since 1970.
fn set_times(file: u64, read: i64, written: i64) {
    let times = [read, 0, written, 0];
    must(call(UTIMENSAT, [file, 0, times.as_ptr() as u64, 0]));
}
/// Whether the file counts as written when it does this: 1 if so. Before that it was last written in 1970, so nobody has to wait for a clock.
fn say_written(words: &[u8], file: u64, does: impl FnOnce()) {
    set_times(file, 0, 0);
    does();
    say(words, (written(file) != 0).into());
}
/// Whether the file counts as changed when it does this: 1 if so. Nobody can set that time, so the program sleeps.
fn say_changed(words: &[u8], file: u64, does: impl FnOnce()) {
    let changed = || match Stat::opened(file) {
        Ok(stat) => stat.changed,
        Err(why) => stop(b"  `fstat` says ", why),
    };
    let before = changed();
    let some = [0i64, 20_000_000];
    must(call(NANOSLEEP, [some.as_ptr() as u64, 0]));
    does();
    say(words, (changed() > before).into());
}
fn its_times() {
    title(b"whether it has a new time of its last write:");
    let file = new(4);
    let at = mapped(file, 4);
    say_written(b"  nothing happens ", file, || ());
    say_written(b"  the first write to a page ", file, || write(at, b'a'));
    say_written(b"  a hole that is only read ", file, || {
        _ = read(at + 2 * P)
    });
    say_written(b"  a write by the kernel ", file, || {
        must(call(GETRANDOM, [at + 3 * P, 1, 0]));
    });
    say_written(b"  `msync` ", file, || {
        must(call(MSYNC, [at, 4 * P, SYNC]));
    });
    say_written(b"  `fsync` ", file, || {
        must(call(FSYNC, [file]));
    });
    let own = must(maps(file, 4, READS | WRITES, PRIVATE));
    say_written(b"  a write to a private mapping ", file, || {
        write(own, b'b')
    });
    let other = mapped(file, 4);
    say_written(b"  the first write through another mapping ", file, || {
        write(other, b'c')
    });
    write(other + P, b'd');
    set_times(file, 5, 7);
    say(b"  after a write, a time set by hand is ", written(file));
    unmaps(at, 4);
    say(b"  and once a mapping has gone ", written(file));
    unmaps(other, 4);
    unmaps(own, 4);
    close(file);

    title(b"whether it has a new time of its last change:");
    let file = new(2);
    let at = mapped(file, 2);
    say_changed(b"  a hole that is only read ", file, || _ = read(at + P));
    say_changed(b"  the first write to a page ", file, || write(at, b'a'));
    unmaps(at, 2);
    close(file)
}
fn more_places() {
    title(b"`mremap`:");
    let file = new(2);
    let at = mapped(file, 1);
    write(at, b'a');
    let second = must(call(MREMAP, [at, 0, P, MAY_MOVE]));
    write(second, b'b');
    say(
        b"  an old length of 0 makes a second one, and the first has ",
        read(at).into(),
    );
    let longer = must(call(MREMAP, [at, P, 4 * P, MAY_MOVE]));
    write(longer + P, b'c');
    say_byte(b"  it's longer, and the file has ", file, P);
    say(
        b"  behind the file's end ",
        in_a_child(|| write(longer + 2 * P, b'd')),
    );
    close(file);
    unmaps(longer, 4);
    unmaps(second, 1)
}
fn msync() {
    title(b"`msync`:");
    let file = new(2);
    let at = mapped(file, 4);
    for (words, flags) in [
        (&b"  no flag "[..], 0),
        (b"  MS_ASYNC ", ASYNC),
        (b"  MS_SYNC ", SYNC),
        (b"  both ", ASYNC | SYNC),
        (b"  MS_INVALIDATE ", INVALIDATES),
        (b"  MS_SYNC and MS_INVALIDATE ", SYNC | INVALIDATES),
        (b"  one that nobody knows ", 8),
    ] {
        say(words, call(MSYNC, [at, P, flags]))
    }
    say(b"  inside of a page ", call(MSYNC, [at + 1, P, SYNC]));
    say(b"  and both flags ", call(MSYNC, [at + 1, P, ASYNC | SYNC]));
    say(b"  a length of 0 ", call(MSYNC, [at, 0, SYNC]));
    say(b"  a length of 1 ", call(MSYNC, [at, 1, SYNC]));
    say(
        b"  more than there are addresses ",
        call(MSYNC, [at, u64::MAX - P, SYNC]),
    );
    say(
        b"  behind the file's end ",
        call(MSYNC, [at + 2 * P, P, SYNC]),
    );
    let own = must(call(
        MMAP,
        [0, P, READS | WRITES, PRIVATE | ANONYMOUS, u64::MAX, 0],
    ));
    say(b"  memory of its own ", call(MSYNC, [own, P, SYNC]));
    must(call(MPROTECT, [own, P, 0]));
    say(b"  that nobody may read ", call(MSYNC, [own, P, SYNC]));
    unmaps(at + P, 1);
    say(b"  a hole in the middle ", call(MSYNC, [at, 4 * P, SYNC]));
    say(
        b"  the same, and it needn't wait ",
        call(MSYNC, [at, 4 * P, ASYNC]),
    );
    say(b"  only a hole ", call(MSYNC, [at + P, P, SYNC]));
    unmaps(at, 4);
    close(file)
}
pub fn main(_: Start) {
    no_core_dumps();
    who_may();
    who_sees_what();
    where_it_ends();
    a_full_tree();
    its_times();
    more_places();
    msync();
    exit(0)
}
