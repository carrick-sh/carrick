#![no_std]
#![no_main]

//! read(2), pread(2), readv(2) and lseek(2) of a file: where one reads, what its end is, who has the same place in it, and which mistake
//! comes first. `/pages` has a letter for each of its pages, `aaaa…`, `bbbb…`, `cccc…`, and then 100 times `d`.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

/// How long `/pages` is.
const SIZE: u64 = 3 * PAGE as u64 + 100;
const DUP: u64 = number(32, 23);
const READV: u64 = number(19, 65);
/// lseek(2): from the beginning, from here, from the end, and to the next data or hole.
const WHENCE: [(&[u8], u64); 5] = [
    (b"  from the beginning ", 0),
    (b"  from here ", 1),
    (b"  from the end ", 2),
    (b"  data ", 3),
    (b"  a hole ", 4),
];

fn opened(path: &CStr) -> u64 {
    must(open(path, 0))
}
fn seek(file: u64, place: i64, whence: u64) -> i64 {
    call(LSEEK, [file, place as u64, whence])
}
/// The next byte, by its number, or the answer if there is none.
fn next(file: u64) -> i64 {
    let mut byte = [0u8];
    match call(READ, [file, byte.as_mut_ptr() as u64, 1]) {
        1 => byte[0].into(),
        other => other,
    }
}

fn seeks() {
    let file = opened(c"/pages");
    title(b"lseek from 10: place 20");
    for (words, whence) in WHENCE {
        must(seek(file, 10, 0));
        say(words, seek(file, 20, whence));
    }
    title(b"lseek from 10: place -20");
    for (words, whence) in WHENCE {
        must(seek(file, 10, 0));
        say(words, seek(file, -20, whence));
        say(b"    and then it is at ", seek(file, 0, 1));
    }
    title(b"lseek to the end of the file");
    for (words, whence) in WHENCE {
        must(seek(file, SIZE as i64, 0));
        say(words, seek(file, 0, whence));
    }
    say(b"  data at the end ", seek(file, SIZE as i64, 3));
    say(b"  a hole at the end ", seek(file, SIZE as i64, 4));
    say(
        b"  a hole at the last byte ",
        seek(file, SIZE as i64 - 1, 4),
    );

    title(b"behind the end");
    say(b"  lseek ", seek(file, 1 << 40, 0));
    say(b"  read ", next(file));
    say(b"  and it is at ", seek(file, 0, 1));
    title(b"wrong ones");
    say(b"  no such whence ", seek(file, 0, 5));
    say(
        b"  so far from here that it's no number ",
        seek(file, i64::MAX, 1),
    );
    must(call(CLOSE, [file]));
    say(b"  no such file, and no such whence ", seek(file, 0, 5));
    // Where a folder ends, and what is a hole in it, depends on the file system that Docker has: ZFS knows both. So nobody asks that.
    title(b"an empty file");
    let empty = opened(c"/empty");
    say(b"  data ", seek(empty, 0, 3));
    say(b"  a hole ", seek(empty, 0, 4));
    say(b"  read ", next(empty));
    must(call(CLOSE, [empty]));
}

/// What isn't a file with bytes in it.
fn others() {
    let pipe = Pipe::new();
    let null = opened(c"/dev/null");
    let folder = opened(c"/same");
    let place = must(open(c"/pages", O_PATH));
    // Mode 3 is neither reading nor writing: open(2).
    let neither = must(open(c"/pages", 3));
    let mut byte = [0u8; 8];
    let to = byte.as_mut_ptr() as u64;
    for (words, file) in [
        (&b"a pipe"[..], pipe.out()),
        (b"/dev/null", null),
        (b"a folder", folder),
        (b"opened as a place only", place),
        (b"opened for nothing", neither),
        (b"not open", 99),
    ] {
        title(words);
        // A pipe's read of a byte would wait.
        if file != pipe.out() {
            say(b"  read ", call(READ, [file, to, 1]));
            say(b"  lseek ", seek(file, 7, 0));
        }
        say(b"  read without room ", call(READ, [file, to, 0]));
        say(b"  lseek from here ", seek(file, 0, 1));
        say(b"  lseek, no such whence ", seek(file, 0, 5));
        say(b"  pread64 ", call(PREAD64, [file, to, 1, 0]));
        say(
            b"  pread64 at -1 ",
            call(PREAD64, [file, to, 1, -1i64 as u64]),
        );
        say(b"  pread64 without room ", call(PREAD64, [file, to, 0, 0]));
    }
    for file in [null, folder, place, neither] {
        must(call(CLOSE, [file]));
    }
    pipe.close();
}

fn reads() {
    let file = opened(c"/pages");
    let page = PAGE as u64;
    // Three pages, and the middle one goes.
    let room = must(call(MMAP, [0, 3 * page, 3, 0x22, -1i64 as u64, 0]));
    must(call(MUNMAP, [room + page, page]));
    // SAFETY: this page is there, and nobody keeps it while the kernel writes to it.
    let bytes = || unsafe { core::slice::from_raw_parts_mut(room as *mut u8, PAGE) };
    title(b"read");
    bytes().fill(OLD);
    must(seek(file, 3 * page as i64, 0));
    say(b"  more than there is ", call(READ, [file, room, page]));
    say(b"  bytes that it has written ", changed(bytes()));
    say(b"  at the end ", call(READ, [file, room, page]));
    say(
        b"  at the end, to where nothing is ",
        call(READ, [file, room + page, 1]),
    );
    must(seek(file, 0, 0));
    say(
        b"  to where nothing is ",
        call(READ, [file, room + page, 1]),
    );
    say(
        b"  no room, where nothing is ",
        call(READ, [file, room + page, 0]),
    );
    say(b"  and it is still at ", seek(file, 0, 1));
    say(
        b"  half of it to where nothing is ",
        call(READ, [file, room + page - 100, 200]),
    );
    say(b"  and then it is at ", seek(file, 0, 1));
    say(
        b"  a length below 0 ",
        call(READ, [file, room, -1i64 as u64]),
    );
    say(
        b"  a length below 0, and not open ",
        call(READ, [99, room, -1i64 as u64]),
    );

    title(b"read to where no program can have anything");
    let folder = opened(c"/same");
    for (words, file, place) in [
        (&b"  a file"[..], file, 5),
        (b"  a file, at its end", file, SIZE as i64),
        (b"  a folder", folder, 0),
        (b"  not open", 99, 0),
    ] {
        title(words);
        let ask = |words: &[u8], to: u64, len: u64| {
            // Where nothing is open there is no place either.
            _ = seek(file, place, 0);
            say(words, call(READ, [file, to, len]));
        };
        ask(b"    a byte ", KERNELS, 1);
        ask(b"    no byte ", KERNELS, 0);
        ask(b"    a length below 0 ", KERNELS, i64::MIN as u64);
        ask(
            b"    a length below 0, to a good place ",
            room,
            i64::MIN as u64,
        );
    }
    must(call(CLOSE, [folder]));
    // Whether `lseek` goes there depends on the file system that Docker has, so nobody asks that.
    title(b"near the last place that there is");
    let last = i64::MAX as u64;
    let far = |at: u64, len: u64| call(PREAD64, [file, room, len, at]);
    say(b"  pread64 at the last one, a byte ", far(last, 1));
    say(b"  no byte ", far(last, 0));
    say(b"  one before it, a byte ", far(last - 1, 1));
    say(b"  one before it, two bytes ", far(last - 1, 2));
    say(b"  at half of it ", far(1 << 62, 1));

    title(b"pread64");
    must(seek(file, 5, 0));
    let at = |place: u64, len: u64| {
        bytes().fill(OLD);
        let answer = call(PREAD64, [file, room, len, place]);
        say(b"    it says ", answer);
        if answer > 0 {
            say(b"    the first is ", bytes()[0].into());
        }
        say(b"    bytes that it has written ", changed(bytes()));
    };
    title(b"  in the second page");
    at(page, 10);
    title(b"  the last 100");
    at(3 * page, page);
    title(b"  at the end");
    at(SIZE, 1);
    title(b"  far behind it");
    at(1 << 40, 1);
    say(b"  and it is still at ", seek(file, 0, 1));
    say(
        b"  at -1, to where nothing is ",
        call(PREAD64, [file, room + page, 1, -1i64 as u64]),
    );

    title(b"readv");
    must(seek(file, page as i64 - 2, 0));
    let mut parts = [[OLD; 4]; 2];
    let [one, two] = parts.each_mut().map(|part| part.as_mut_ptr() as u64);
    let list = [[one, 3], [0, 0], [two, 3]];
    say(
        b"  into two parts, and an empty one between them ",
        call(READV, [file, list.as_ptr() as u64, 3]),
    );
    for part in parts {
        title(&part[..3]);
        say(b"    bytes that it has written ", changed(&part));
    }
    let list = [[one, 3], [room + page, 3], [two, 3]];
    say(
        b"  the second one is where nothing is ",
        call(READV, [file, list.as_ptr() as u64, 3]),
    );
    say(b"  and then it is at ", seek(file, 0, 1));
    say(b"  no parts ", call(READV, [file, list.as_ptr() as u64, 0]));
    say(
        b"  1025 parts ",
        call(READV, [file, list.as_ptr() as u64, 1025]),
    );
    must(call(CLOSE, [file]));
    must(call(MUNMAP, [room, page]));
    must(call(MUNMAP, [room + 2 * page, page]));
}

fn shares() {
    title(b"who has the same place in a file");
    let file = opened(c"/greeting");
    let same = must(call(DUP, [file]));
    let other = opened(c"/greeting");
    say(b"  a letter ", next(file));
    say(b"  one by a copy of the number ", next(same));
    say(b"  one by another open ", next(other));
    let child = fork();
    if child == 0 {
        say(b"  one by a child ", next(file));
        must(seek(same, 10, 0));
        exit(0)
    }
    ended(child, 0);
    say(b"  the child has gone to ", seek(file, 0, 1));
    let said = Pipe::new();
    let parent = fork();
    if parent == 0 {
        let file = opened(c"/greeting");
        for _ in 0..4 {
            next(file);
        }
        let gone = Pipe::new();
        if fork() == 0 {
            // Nobody else has the other end, so this waits until the parent has ended.
            gone.reader().wait();
            said.writer().give(next(file));
            exit(0)
        }
        exit(0)
    }
    ended(parent, 0);
    say(
        b"  a child reads on where its parent was, who has read 4 and is gone ",
        said.reader().take(),
    );
    must(call(CLOSE, [file]));
    say(b"  the first number is closed ", next(same));
    must(call(CLOSE, [same]));
    must(call(CLOSE, [other]));
}

fn main(_: Start) {
    seeks();
    others();
    reads();
    shares();
}
