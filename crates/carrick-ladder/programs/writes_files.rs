#![no_std]
#![no_main]

//! Bytes go into files, and files get shorter and longer: write(2), writev(2), pwrite(2), ftruncate(2), truncate(2), `O_APPEND` and `O_TRUNC` of open(2),
//! fsync(2), and the limit on a file's length in setrlimit(2). `/a` is a tree in memory with room for 1 MiB, and the root can only be read.
//!
//! **What the pages don't say:** which mistake comes first where there are two. Which of the calls that change nothing still move a file's times. That a
//! write which has room for a part of its bytes, or finds only a part of them in the program's memory, says so and is no mistake. And what comes of a place that
//! no file reaches.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const WRITEV: u64 = number(20, 66);
const PWRITE64: u64 = number(18, 68);
const TRUNCATE: u64 = number(76, 45);
const FTRUNCATE: u64 = number(77, 46);
const FSYNC: u64 = number(74, 82);
const FDATASYNC: u64 = number(75, 83);
const UTIMENSAT: u64 = number(280, 88);
const MKDIRAT: u64 = number(258, 34);
const O_APPEND: u64 = 0o2000;
const SET: u64 = 0;
const CUR: u64 = 1;
const RLIMIT_FSIZE: u64 = 1;
const SIGXFSZ: u64 = 25;
const SIG_IGN: u64 = 1;
const PROT_READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const RT_SIGPROCMASK: u64 = number(14, 135);
const RT_SIGTIMEDWAIT: u64 = number(128, 137);
const FCNTL: u64 = number(72, 25);
const F_DUPFD: u64 = 0;
const F_SETFL: u64 = 4;
const FARTHEST: u64 = i64::MAX as u64;

const FILE: &CStr = c"/a/f";
const FOLDER: &CStr = c"/a/d";

fn write(file: u64, bytes: &[u8]) -> i64 {
    call(WRITE, [file, bytes.as_ptr() as u64, bytes.len() as u64])
}
fn pwrite(file: u64, bytes: &[u8], at: u64) -> i64 {
    let (from, len) = (bytes.as_ptr() as u64, bytes.len() as u64);
    call(PWRITE64, [file, from, len, at])
}
fn seek(file: u64, by: u64, from: u64) -> i64 {
    call(LSEEK, [file, by, from])
}
fn cut(file: u64, len: u64) -> i64 {
    call(FTRUNCATE, [file, len])
}
fn truncate(path: &CStr, len: u64) -> i64 {
    call(TRUNCATE, [path.as_ptr() as u64, len])
}
fn close(file: u64) {
    must(call(CLOSE, [file]));
}
/// One that is empty, or is made so.
#[track_caller]
fn anew(flags: u64) -> u64 {
    must(open(FILE, O_CREAT | O_TRUNC | flags))
}
#[track_caller]
fn size() -> i64 {
    match Stat::of(AT_FDCWD, FILE, 0) {
        Ok(stat) => stat.size,
        Err(error) => stop(b"  nothing is there: ", error),
    }
}
/// The first eight bytes of what is in, as one number with a digit for each, so that a line can say it. Bytes that aren't there are 9, and a zero is 0.
fn digits(file: u64) -> i64 {
    let mut bytes = [b'9'; 8];
    must(call(PREAD64, [file, bytes.as_mut_ptr() as u64, 8, 0]));
    let digit = |byte: u8| if byte == 0 { 0 } else { i64::from(byte - b'0') };
    bytes.iter().fold(0, |all, byte| all * 10 + digit(*byte))
}
/// Whether this has moved when the file was written: 1 or 0.
#[track_caller]
fn moves<T>(does: impl FnOnce() -> T) -> i64 {
    let old = [11i64, 0, 12, 0];
    let (path, old) = (FILE.as_ptr() as u64, &raw const old as u64);
    must(call(UTIMENSAT, [AT_FDCWD, path, old, 0]));
    does();
    match Stat::of(AT_FDCWD, FILE, 0) {
        Ok(stat) => (stat.written[0] != 12).into(),
        Err(error) => stop(b"  nothing is there: ", error),
    }
}
/// Two pages, and nothing behind them. The last bytes that there are come right before what this gives back.
fn edge() -> u64 {
    let flags = PRIVATE_ANONYMOUS;
    let at = call(
        MMAP,
        [0, 3 * PAGE as u64, PROT_READ_WRITE, flags, NOFILE, 0],
    );
    let end = must(at) + 2 * PAGE as u64;
    must(call(MUNMAP, [end, PAGE as u64]));
    for nth in 1..=PAGE as u64 {
        // SAFETY: these pages are ours, and nobody else knows of them.
        unsafe { ((end - nth) as *mut u8).write(b'7') }
    }
    end
}
const NOFILE: u64 = u64::MAX;

fn one_behind_the_other() {
    title(b"one behind the other:");
    let file = anew(O_RDWR);
    say(b"  five bytes ", write(file, b"12345"));
    say(b"  two more ", write(file, b"67"));
    say(b"  its size ", size());
    say(b"  the place is now ", seek(file, 0, CUR));
    say(
        b"  nothing is left to read ",
        call(READ, [file, NOWHERE, 0]),
    );
    say(b"  back to ", seek(file, 2, SET));
    say(b"  over what is there ", write(file, b"88"));
    say(b"  what is in ", digits(file));
    say(b"  behind the end ", seek(file, 9, SET));
    say(b"  its size, as before, ", size());
    say(b"  a byte there ", write(file, b"1"));
    say(b"  its size ", size());
    say(b"  what is in ", digits(file));
    let other = must(open(FILE, O_WRONLY));
    say(b"  another one begins at ", seek(other, 0, CUR));
    say(b"  a byte by that one ", write(other, b"5"));
    say(b"  what is in ", digits(file));
    say(b"  that one only writes ", call(READ, [other, NOWHERE, 1]));
    let twin = must(call(DUP, [file]));
    say(b"  a dup writes ", write(twin, b"6"));
    say(b"  and the place is ", seek(file, 0, CUR));
    for file in [file, other, twin] {
        close(file)
    }
}

fn at_a_place() {
    title(b"at a place:");
    let file = anew(O_RDWR);
    must(write(file, b"12345678"));
    say(b"  two bytes ", pwrite(file, b"99", 2));
    say(b"  the place is still ", seek(file, 0, CUR));
    say(b"  what is in ", digits(file));
    say(b"  behind the end ", pwrite(file, b"1", 20));
    say(b"  its size ", size());
    say(b"  before the beginning ", pwrite(file, b"1", -1i64 as u64));
    say(
        b"  the same, and no such descriptor ",
        pwrite(99, b"1", -1i64 as u64),
    );
    say(b"  no such descriptor ", pwrite(99, b"1", 0));
    let pipe = Pipe::new().writer();
    say(b"  into a pipe ", pwrite(pipe.0, b"1", 0));
    pipe.close();
    close(file);

    title(b"at the end, O_APPEND:");
    let file = anew(O_RDWR | O_APPEND);
    say(b"  it begins at ", seek(file, 0, CUR));
    let other = must(open(FILE, O_RDWR));
    must(write(other, b"123"));
    say(b"  behind what another one wrote ", write(file, b"4"));
    say(b"  the place is now ", seek(file, 0, CUR));
    say(b"  back to ", seek(file, 0, SET));
    say(b"  and at the end again ", write(file, b"5"));
    say(b"  the place is now ", seek(file, 0, CUR));
    say(b"  back to ", seek(file, 1, SET));
    say(
        b"  at a place, and at the end all the same ",
        pwrite(file, b"6", 0),
    );
    say(b"  the place is still ", seek(file, 0, CUR));
    say(b"  what is in ", digits(file));
    close(file);
    close(other);
}

fn which_bytes() {
    title(b"bytes that aren't there:");
    let end = edge();
    let file = anew(O_RDWR);
    say(b"  none of them ", call(WRITE, [file, NOWHERE, 8]));
    say(b"  six of eight ", call(WRITE, [file, end - 6, 8]));
    say(b"  the place is now ", seek(file, 0, CUR));
    say(b"  its size ", size());
    say(b"  in the kernel's half ", call(WRITE, [file, KERNELS, 8]));
    say(b"  nothing, from nowhere ", call(WRITE, [file, NOWHERE, 0]));
    let two = [end - 2, 2, end - 1, 4];
    say(
        b"  two buffers, 2 and 1 of 4 ",
        call(WRITEV, [file, &raw const two as u64, 2]),
    );
    say(b"  its size ", size());
    say(
        b"  a page and a hole ",
        call(WRITE, [file, end - PAGE as u64, 2 * PAGE as u64]),
    );
    say(b"  its size ", size());
    close(file);

    title(b"whether the file was written:");
    let file = must(open(FILE, O_RDWR));
    say(b"  by a byte ", moves(|| write(file, b"1")));
    say(b"  by nothing ", moves(|| write(file, b"")));
    say(
        b"  by bytes that aren't there ",
        moves(|| call(WRITE, [file, NOWHERE, 1])),
    );
    say(b"  by making it longer ", moves(|| cut(file, 10_000)));
    say(b"  by leaving it as long ", moves(|| cut(file, 10_000)));
    say(b"  the same by its path ", moves(|| truncate(FILE, 10_000)));
    say(b"  longer by its path ", moves(|| truncate(FILE, 10_001)));
    say(
        b"  by O_TRUNC ",
        moves(|| close(must(open(FILE, O_RDWR | O_TRUNC)))),
    );
    say(
        b"  by O_TRUNC of an empty one ",
        moves(|| close(must(open(FILE, O_RDWR | O_TRUNC)))),
    );
    say(b"  by a length below 0 ", moves(|| cut(file, -1i64 as u64)));
    close(file);
}

fn who_may() {
    title(b"which files:");
    let file = anew(O_RDWR);
    must(write(file, b"123"));
    let reads = must(open(FILE, 0));
    say(b"  one that only reads ", write(reads, b"1"));
    say(
        b"  the same, and bytes that aren't there ",
        call(WRITE, [reads, KERNELS, 1]),
    );
    say(b"  the same, at a place ", pwrite(reads, b"1", 0));
    say(
        b"  the same, at no place ",
        pwrite(reads, b"1", -1i64 as u64),
    );
    say(b"  cut it ", cut(reads, 1));
    say(b"  cut it to a length below 0 ", cut(reads, -1i64 as u64));
    let place = must(open(FILE, O_PATH));
    say(b"  one of O_PATH ", write(place, b"1"));
    say(b"  cut it ", cut(place, 1));
    say(b"  sync it ", call(FSYNC, [place]));
    let folder = must(open(FOLDER, O_DIRECTORY));
    say(b"  a folder ", write(folder, b"1"));
    say(b"  cut it ", cut(folder, 1));
    say(b"  sync it ", call(FSYNC, [folder]));
    let pipe = Pipe::new().writer();
    say(b"  cut a pipe ", cut(pipe.0, 1));
    say(b"  sync it ", call(FSYNC, [pipe.0]));
    say(b"  and only its data ", call(FDATASYNC, [pipe.0]));
    pipe.close();
    let null = must(open(c"/dev/null", O_RDWR));
    say(b"  a device, at a place ", pwrite(null, b"12", 5));
    say(
        b"  the same, from nowhere ",
        call(PWRITE64, [null, KERNELS, 2, 5]),
    );
    say(b"  cut a device ", cut(null, 1));
    say(b"  sync it ", call(FSYNC, [null]));
    say(b"  cut no descriptor ", cut(99, 1));
    say(b"  the same to a length below 0 ", cut(99, -1i64 as u64));
    say(b"  sync no descriptor ", call(FSYNC, [99]));
    say(b"  sync a file ", call(FSYNC, [file]));
    say(b"  one that only reads ", call(FSYNC, [reads]));
    say(b"  only its data ", call(FDATASYNC, [file]));
    say(b"  nothing was written ", digits(file));
    for file in [file, reads, place, folder, null] {
        close(file)
    }
}

/// Each way to get a descriptor of a file: it writes one byte, or it's EBADF.
fn ways() {
    title(b"each way to a descriptor:");
    must(call(CLOSE, [anew(O_RDWR)]));
    let tries = |words: &[u8], flags| {
        let file = must(open(FILE, flags));
        say(words, write(file, b"1"));
        close(file)
    };
    tries(b"  to read ", 0);
    tries(b"  to write ", O_WRONLY);
    tries(b"  both ", O_RDWR);
    tries(b"  neither, which is 3 ", 3);
    tries(b"  O_PATH ", O_PATH);
    tries(b"  O_PATH, to write ", O_PATH | O_WRONLY);
    tries(b"  O_APPEND, to read ", O_APPEND);
    tries(b"  O_APPEND, to write ", O_APPEND | O_WRONLY);
    for (words, flags) in [
        (&b"  one that reads "[..], 0),
        (b"  one that writes ", O_WRONLY),
    ] {
        say(words, 1);
        let file = must(open(FILE, flags));
        let twin = must(call(DUP, [file]));
        say(b"  its dup ", write(twin, b"1"));
        let other = must(call(FCNTL, [file, F_DUPFD, 20]));
        say(b"  its F_DUPFD ", write(other, b"1"));
        say(b"  F_SETFL to both ", call(FCNTL, [file, F_SETFL, O_RDWR]));
        say(b"  then ", write(file, b"1"));
        say(
            b"  F_SETFL to O_APPEND ",
            call(FCNTL, [file, F_SETFL, O_APPEND]),
        );
        must(call(LSEEK, [file, 0, SET]));
        say(b"  then ", write(file, b"1"));
        say(b"  the dup stands at the end too ", is_at_the_end(twin));
        let child = fork();
        if child == 0 {
            say(b"  in a child ", write(twin, b"1"));
            exit(0)
        }
        ended(child, 0);
        for file in [file, twin, other] {
            close(file)
        }
    }
    say(b"  all that went in ", size());
    let comm = c"/proc/self/comm";
    for (words, flags) in [
        (&b"  a file of /proc, to read "[..], 0),
        (b"  to write ", O_WRONLY),
        (b"  O_PATH ", O_PATH),
    ] {
        let file = must(open(comm, flags));
        say(words, write(file, b"1"));
        close(file)
    }
}
#[track_caller]
fn is_at_the_end(file: u64) -> i64 {
    (seek(file, 0, CUR) == size()).into()
}

fn lengths() {
    title(b"how long it is:");
    let file = anew(O_RDWR);
    must(write(file, b"12345678"));
    say(b"  shorter ", cut(file, 3));
    say(b"  its size ", size());
    say(b"  the place is still ", seek(file, 0, CUR));
    say(b"  longer ", cut(file, 6));
    say(b"  what is in ", digits(file));
    say(b"  a byte at the old place ", write(file, b"4"));
    say(b"  what is in ", digits(file));
    say(b"  its size ", size());
    say(b"  by its path ", truncate(FILE, 2));
    say(b"  its size ", size());
    say(b"  below 0 ", cut(file, -1i64 as u64));
    say(b"  O_TRUNC ", opens(open(FILE, O_WRONLY | O_TRUNC)));
    say(b"  its size ", size());
    say(b"  the place is still ", seek(file, 0, CUR));
    must(write(file, b"5"));
    say(b"  a byte there, and its size ", size());
    say(
        b"  O_TRUNC and O_APPEND ",
        opens(open(FILE, O_RDWR | O_TRUNC | O_APPEND)),
    );
    say(b"  its size ", size());
    close(file);

    title(b"by a path:");
    say(b"  a folder ", truncate(FOLDER, 1));
    say(b"  a folder below 0 ", truncate(FOLDER, -1i64 as u64));
    say(b"  nothing is there ", truncate(c"/a/no", 1));
    say(b"  the same below 0 ", truncate(c"/a/no", -1i64 as u64));
    say(b"  a device ", truncate(c"/dev/null", 0));
    say(b"  a file and a slash ", truncate(c"/a/f/", 1));
    say(b"  no path ", truncate(c"", 1));
    say(b"  a path from nowhere ", call(TRUNCATE, [NOWHERE, 1]));
    say(b"  the root ", truncate(c"/", 1));
}

/// The numbers that no file reaches. Only the answers that are mistakes stand here, because how long a file may be is the tree's own.
fn too_far() {
    title(b"too far:");
    let file = anew(O_RDWR);
    say(
        b"  a place that is the last one, and two bytes ",
        pwrite(file, b"11", FARTHEST),
    );
    say(b"  the same, and none ", pwrite(file, b"", FARTHEST));
    say(b"  there, and one byte ", pwrite(file, b"1", FARTHEST));
    say(b"  its size ", size());
    close(file);
}

fn limit(len: u64) {
    let new = [len, u64::MAX];
    must(call(PRLIMIT64, [0, RLIMIT_FSIZE, &raw const new as u64, 0]));
}
fn at_the_limit() {
    title(b"RLIMIT_FSIZE:");
    no_core_dumps();
    must(call(CLOSE, [anew(O_RDWR)]));
    let child = fork();
    if child == 0 {
        let file = must(open(FILE, O_RDWR));
        limit(4);
        must(write(file, b"123456"));
        write(file, b"1");
        exit(3)
    }
    say(
        b"  a child wrote behind it, and ended with ",
        end_of(child).into(),
    );
    say(b"  its size ", size());
    let child = fork();
    if child == 0 {
        let ignores = [SIG_IGN, 0, 0, 0];
        let ignores = &raw const ignores as u64;
        must(call(RT_SIGACTION, [SIGXFSZ, ignores, 0, 8]));
        limit(6);
        let file = must(open(FILE, O_RDWR));
        say(
            b"  eight bytes, and six have room ",
            write(file, b"12345678"),
        );
        say(b"  one more ", write(file, b"1"));
        say(b"  none more ", write(file, b""));
        say(b"  one more from nowhere ", call(WRITE, [file, NOWHERE, 1]));
        say(b"  over what is there ", pwrite(file, b"99", 0));
        say(b"  behind the limit ", pwrite(file, b"1", 9));
        say(b"  up to the limit ", cut(file, 6));
        say(b"  longer ", cut(file, 7));
        say(b"  longer by its path ", truncate(FILE, 7));
        limit(2);
        say(
            b"  longer than a lower limit already, and shorter ",
            cut(file, 5),
        );
        say(b"  before that limit ", pwrite(file, b"777", 0));
        say(b"  what is in ", digits(file));
        let end = must(open(FILE, O_RDWR | O_APPEND));
        say(b"  at the end ", write(end, b"1"));
        exit(0)
    }
    ended(child, 0);
    let child = fork();
    if child == 0 {
        let set = 1u64 << (SIGXFSZ - 1);
        let set = &raw const set as u64;
        must(call(RT_SIGPROCMASK, [0, set, 0, 8]));
        limit(1);
        let file = must(open(FILE, O_RDWR));
        say(
            b"  behind a limit, and SIGXFSZ may wait ",
            pwrite(file, b"1", 9),
        );
        let mut told = [0i32; 32];
        let to = told.as_mut_ptr() as u64;
        let zero = [0u64; 2];
        let zero = &raw const zero as u64;
        say(b"  it waits ", call(RT_SIGTIMEDWAIT, [set, to, zero, 8]));
        say(b"  its code ", told[2].into());
        let me = call(GETPID, []);
        say(
            b"  the writer has sent it ",
            (i64::from(told[4]) == me).into(),
        );
        say(b"  longer ", cut(file, 20));
        say(
            b"  one more waits ",
            call(RT_SIGTIMEDWAIT, [set, to, zero, 8]),
        );
        exit(0)
    }
    ended(child, 0);
}

fn without_room() {
    title(b"the tree is full:");
    const MUCH: u64 = 3 << 20;
    let flags = PRIVATE_ANONYMOUS;
    let much = must(call(MMAP, [0, MUCH, PROT_READ_WRITE, flags, NOFILE, 0]));
    let file = anew(O_RDWR);
    say(b"  a part of 3 MiB ", call(WRITE, [file, much, MUCH]));
    say(b"  the place is now ", seek(file, 0, CUR));
    say(b"  one more ", write(file, b"1"));
    say(b"  over what is there ", pwrite(file, b"1", 0));
    say(b"  longer, without a byte ", cut(file, 2 << 20));
    say(b"  a byte there ", pwrite(file, b"1", (2 << 20) - 1));
    say(b"  shorter by a page ", cut(file, (1 << 20) - PAGE as u64));
    say(
        b"  and a page again ",
        call(
            PWRITE64,
            [file, much, 2 * PAGE as u64, (1 << 20) - PAGE as u64],
        ),
    );
    say(b"  its size ", size());
    close(file);
}

pub fn main(_: Start) {
    must(call(MKDIRAT, [AT_FDCWD, FOLDER.as_ptr() as u64, 0o755]));
    one_behind_the_other();
    at_a_place();
    which_bytes();
    who_may();
    ways();
    lengths();
    too_far();
    at_the_limit();
    without_room();
}
