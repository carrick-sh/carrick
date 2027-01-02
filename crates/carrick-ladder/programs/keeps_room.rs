#![no_std]
#![no_main]

//! Room is kept for the bytes of a file before they come: fallocate(2), with and without `FALLOC_FL_KEEP_SIZE`. And where a file has bytes and where it has
//! a hole: lseek(2) with `SEEK_DATA` and `SEEK_HOLE`. `/a` is a tree in memory with room for 1 MiB.
//!
//! **What the pages don't say:** which mistake comes first. Whether room without bytes is a hole. What a file has after there wasn't enough room for
//! all. What comes of room behind the end when the file is cut. Whether the limit on a file's length counts. And which of the calls moves a file's
//! times or the place in it.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const FALLOCATE: u64 = number(285, 47);
const PWRITE64: u64 = number(18, 68);
const FTRUNCATE: u64 = number(77, 46);
const FSTATFS: u64 = number(138, 44);
const UTIMENSAT: u64 = number(280, 88);
const UNLINKAT: u64 = number(263, 35);
const MEMFD_CREATE: u64 = number(319, 279);
const PROT_READ: u64 = 1;
const MAP_SHARED: u64 = 1;
const SET: u64 = 0;
const CUR: u64 = 1;
const DATA: u64 = 3;
const HOLE: u64 = 4;
const KEEP_SIZE: u64 = 1;
const RLIMIT_FSIZE: u64 = 1;
const SIGXFSZ: u64 = 25;
const SIG_IGN: u64 = 1;
const ONE: u64 = PAGE as u64;
const ALL: u64 = 1 << 20;
const FARTHEST: u64 = i64::MAX as u64;
const FILE: &CStr = c"/a/f";

/// The order of the arguments is the page's: the file, how, from where, and how much.
fn keeps(file: u64, how: u64, from: u64, len: u64) -> i64 {
    call(FALLOCATE, [file, how, from, len])
}
fn pwrite(file: u64, bytes: &[u8], at: u64) -> i64 {
    let (from, len) = (bytes.as_ptr() as u64, bytes.len() as u64);
    call(PWRITE64, [file, from, len, at])
}
fn seek(file: u64, by: u64, from: u64) -> i64 {
    call(LSEEK, [file, by, from])
}
fn close(file: u64) {
    must(call(CLOSE, [file]));
}
#[track_caller]
fn anew() -> u64 {
    must(open(FILE, O_CREAT | O_TRUNC | O_RDWR))
}
#[track_caller]
fn about(file: u64) -> Stat {
    match Stat::opened(file) {
        Ok(stat) => stat,
        Err(error) => stop(b"  fstat says ", error),
    }
}
/// How long it is, and how many pages it has. `st_blocks` counts 512 bytes each.
#[track_caller]
fn has(file: u64) {
    let stat = about(file);
    say(b"    its size ", stat.size);
    say(b"    its pages ", stat.blocks / 8);
}
/// So many pages of the tree are free: statfs(2), `f_bavail`. It's the fifth number, and the words in front of it are as long on both CPUs.
#[track_caller]
fn free(file: u64) {
    let mut about = [0u64; 15];
    must(call(FSTATFS, [file, about.as_mut_ptr() as u64]));
    say(b"    free in the tree ", about[4] as i64);
}
/// From this place on: where the next bytes are, and where the next hole.
fn finds(words: &[u8], file: u64, from: u64) {
    title(words);
    say(b"    bytes ", seek(file, from, DATA));
    say(b"    a hole ", seek(file, from, HOLE));
}
fn byte_at(file: u64, at: u64) -> i64 {
    let mut byte = [9u8];
    match call(PREAD64, [file, byte.as_mut_ptr() as u64, 1, at]) {
        1 => byte[0].into(),
        other => -1000 - other,
    }
}

fn what_it_takes() {
    title(b"fallocate, and what comes first:");
    let file = anew();
    let reads = must(open(FILE, 0));
    let writes = must(open(FILE, O_WRONLY));
    let place = must(open(FILE, O_PATH));
    let folder = must(open(c"/a", O_DIRECTORY));
    let null = must(open(c"/dev/null", O_RDWR));
    let mut pipe = [0u32; 2];
    must(call(PIPE2, [pipe.as_mut_ptr() as u64, 0]));
    let [reads_pipe, writes_pipe] = pipe.map(u64::from);
    let memfd = must(call(MEMFD_CREATE, [c"x".as_ptr() as u64, 0]));
    const BELOW: u64 = -1i64 as u64;
    const UNKNOWN: u64 = 0x100;
    for (words, file, how, from, len) in [
        (&b"  no bytes "[..], file, 0, 0, 0),
        (b"  less than none ", file, 0, 0, BELOW),
        (b"  from below 0 ", file, 0, BELOW, ONE),
        (b"  a number that is no file ", NOBODY, 0, 0, ONE),
        (b"  that, and no bytes ", NOBODY, 0, 0, 0),
        (
            b"  that, and a flag that nobody knows ",
            NOBODY,
            UNKNOWN,
            0,
            ONE,
        ),
        (b"  a flag that nobody knows ", file, UNKNOWN, 0, ONE),
        (b"  that, and no bytes ", file, UNKNOWN, 0, 0),
        (b"  only to read ", reads, 0, 0, ONE),
        (b"  that, and no bytes ", reads, 0, 0, 0),
        (
            b"  that, and a flag that nobody knows ",
            reads,
            UNKNOWN,
            0,
            ONE,
        ),
        (b"  that, and too far ", reads, 0, FARTHEST, ONE),
        (b"  O_PATH ", place, 0, 0, ONE),
        (b"  a folder ", folder, 0, 0, ONE),
        (b"  a device ", null, 0, 0, ONE),
        (b"  a device, too far ", null, 0, FARTHEST, ONE),
        (b"  the end of a pipe that reads ", reads_pipe, 0, 0, ONE),
        (b"  the end of a pipe that writes ", writes_pipe, 0, 0, ONE),
        (b"  that, too far ", writes_pipe, 0, FARTHEST, ONE),
        (b"  too far ", file, 0, FARTHEST, ONE),
        (
            b"  too far, and the size stays ",
            file,
            KEEP_SIZE,
            FARTHEST,
            ONE,
        ),
        (b"  to the last place ", file, KEEP_SIZE, FARTHEST - 1, 1),
        (b"  only to write ", writes, 0, 0, 1),
        (b"  a file without a folder ", memfd, 0, 0, ONE),
    ] {
        say(words, keeps(file, how, from, len));
    }
    title(b"  and the two files then");
    has(file);
    has(memfd);
    for file in [file, reads, writes, place, folder, null, memfd] {
        close(file)
    }
}

fn room() {
    title(b"room in an empty file:");
    let file = anew();
    free(file);
    say(b"  for 10 bytes from 5000 on ", keeps(file, 0, 5000, 10));
    has(file);
    free(file);
    say(b"  a byte there ", byte_at(file, 5009));
    say(b"  behind it ", byte_at(file, 5010));
    finds(b"  from the start", file, 0);
    finds(b"  from that page on", file, ONE);
    say(
        b"  two pages more, and its size stays ",
        keeps(file, KEEP_SIZE, 2 * ONE, 2 * ONE),
    );
    has(file);
    free(file);
    say(
        b"  room in front of its end, which stays ",
        keeps(file, 0, 0, 1),
    );
    has(file);
    say(
        b"  a byte is written into the third page ",
        pwrite(file, b"1", 2 * ONE),
    );
    has(file);
    say(b"  in front of it ", byte_at(file, 2 * ONE - 1));
    finds(b"  from the start", file, 0);
    title(b"  it's cut to the length that it has");
    must(call(FTRUNCATE, [file, 2 * ONE + 1]));
    has(file);
    title(b"  it gets longer");
    must(call(FTRUNCATE, [file, 6 * ONE]));
    has(file);
    title(b"  it gets as short as it can be");
    must(call(FTRUNCATE, [file, 0]));
    has(file);
    free(file);
    close(file)
}

fn bytes_stay() {
    title(b"room where there are bytes already:");
    let file = anew();
    must(pwrite(file, b"123", ONE - 1));
    say(b"  for four pages ", keeps(file, 0, 0, 4 * ONE));
    has(file);
    for (words, at) in [
        (&b"  the first byte "[..], ONE - 1),
        (b"  the last ", ONE + 1),
        (b"  behind it ", ONE + 2),
    ] {
        say(words, byte_at(file, at));
    }
    say(b"  the place in the file ", seek(file, 0, CUR));
    close(file)
}

fn the_times() {
    title(b"what moves the time when it was written, and the one when it was changed:");
    for (words, how, from, len) in [
        (&b"  new room "[..], 0, 0, ONE),
        (b"  the same again ", 0, 0, ONE),
        (b"  and its size stays ", KEEP_SIZE, 0, ONE),
        (
            b"  new room behind the end, and its size stays ",
            KEEP_SIZE,
            4 * ONE,
            ONE,
        ),
        (b"  more than there is ", 0, 0, 2 * ALL),
    ] {
        let file = must(open(FILE, O_CREAT | O_RDWR));
        let old = [11i64, 0, 12, 0];
        must(call(
            UTIMENSAT,
            [AT_FDCWD, FILE.as_ptr() as u64, &raw const old as u64, 0],
        ));
        let before = about(file).changed;
        // The clock of the files goes on in steps.
        while {
            let other = must(open(c"/a/other", O_CREAT | O_RDWR));
            must(pwrite(other, b"1", 0));
            let now = about(other).changed;
            close(other);
            now == before
        } {
            must(call(SCHED_YIELD, []));
        }
        say(words, keeps(file, how, from, len));
        let after = about(file);
        say(b"    written ", (after.written[0] != 12).into());
        say(b"    changed ", (after.changed != before).into());
        close(file)
    }
    must(call(UNLINKAT, [AT_FDCWD, c"/a/other".as_ptr() as u64, 0]));
}

fn too_much() {
    title(b"more than there is:");
    let file = anew();
    must(pwrite(file, b"1", 3 * ONE));
    must(keeps(file, KEEP_SIZE, 6 * ONE, 1));
    has(file);
    free(file);
    say(
        b"  a page more than the tree has ",
        keeps(file, 0, 0, ALL + ONE),
    );
    has(file);
    free(file);
    say(
        b"  a page more than is free ",
        keeps(file, 0, 10 * ONE, ALL - ONE),
    );
    has(file);
    say(b"  more than any machine has ", keeps(file, 0, 0, 1 << 50));
    has(file);
    say(b"  all that there is ", keeps(file, 0, 0, ALL));
    has(file);
    free(file);
    say(b"  a byte more ", pwrite(file, b"1", ALL));
    say(
        b"  a byte where there is room ",
        pwrite(file, b"1", ALL - 1),
    );
    say(b"  room where there is some ", keeps(file, 0, 0, ALL));
    close(file)
}

fn with_a_limit() {
    title(b"with a limit of 5000 bytes on a file's length:");
    let file = anew();
    let ignored = [SIG_IGN, 0, 0, 0];
    must(call(
        RT_SIGACTION,
        [SIGXFSZ, &raw const ignored as u64, 0, 8],
    ));
    let limit = [5000u64, 5000];
    must(call(
        PRLIMIT64,
        [0, RLIMIT_FSIZE, &raw const limit as u64, 0],
    ));
    say(b"  as long as that ", keeps(file, 0, 0, 5000));
    say(b"  a byte more ", keeps(file, 0, 0, 5001));
    has(file);
    say(
        b"  a byte more, and its size stays ",
        keeps(file, KEEP_SIZE, 0, 5001),
    );
    say(
        b"  a page behind it, and its size stays ",
        keeps(file, KEEP_SIZE, 2 * ONE, 1),
    );
    has(file);
    close(file);
    // Whoever isn't deaf to the signal.
    let child = fork();
    if child == 0 {
        let usual = [0u64; 4];
        must(call(RT_SIGACTION, [SIGXFSZ, &raw const usual as u64, 0, 8]));
        let file = must(open(FILE, O_RDWR));
        keeps(file, 0, 0, 5001);
        exit(5)
    }
    say(b"  a child does it, and its end is ", end_of(child).into())
}

fn holes() {
    title(b"bytes and holes:");
    let file = anew();
    finds(b"  an empty file", file, 0);
    must(call(FTRUNCATE, [file, 8 * ONE]));
    finds(b"  a hole as long as the file", file, 0);
    must(pwrite(file, b"1", 2 * ONE + 7));
    must(pwrite(file, b"1", 5 * ONE));
    for (words, from) in [
        (&b"  from 0 on"[..], 0),
        (b"  from a place in the first page on", 2 * ONE + 9),
        (b"  from the end of that page on", 3 * ONE),
        (b"  from the last byte on", 8 * ONE - 1),
        (b"  from the end on", 8 * ONE),
        (b"  from below 0 on", -1i64 as u64),
        (b"  from the last place on", FARTHEST),
    ] {
        finds(words, file, from);
    }
    must(seek(file, 3, SET));
    title(b"  the place in the file was 3");
    say(b"    a mistake ", seek(file, 8 * ONE, DATA));
    say(b"    then it's ", seek(file, 0, CUR));
    say(b"    bytes ", seek(file, 0, DATA));
    say(b"    then it's ", seek(file, 0, CUR));
    title(b"  a whole page of zeros is written");
    must(pwrite(file, &[0; PAGE], 7 * ONE));
    finds(b"  from the last page on", file, 7 * ONE);
    title(b"  somebody reads a hole");
    let hole = 6 * ONE;
    must(byte_at(file, hole));
    finds(b"  from there on", file, hole);
    title(b"  somebody reads it in a mapping");
    // Nobody could write through this one.
    let reads = must(open(FILE, 0));
    let at = must(call(MMAP, [0, ONE, PROT_READ, MAP_SHARED, reads, hole]));
    // SAFETY: the page is there, and it's only looked at.
    unsafe { (at as *const u8).read_volatile() };
    finds(b"  from there on", file, hole);
    has(file);
    for (words, path, flags) in [
        (&b"  a folder in memory"[..], c"/a", O_DIRECTORY),
        (b"  /dev/null", c"/dev/null", O_RDWR),
        (b"  /dev/zero", c"/dev/zero", O_RDWR),
        (b"  a file of /proc", c"/proc/self/stat", 0),
    ] {
        finds(words, must(open(path, flags)), 0);
    }
    close(file)
}

pub fn main(_: Start) {
    what_it_takes();
    room();
    bytes_stay();
    the_times();
    too_much();
    holes();
    with_a_limit()
}
