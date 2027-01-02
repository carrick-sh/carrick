#![no_std]
#![no_main]

//! What changes a file's rights, its owner and its times: chmod(2), chown(2) and utimensat(2). Which times of a file and of its folder move when somebody
//! makes, empties or removes it. And what `cp` and `tar` ask of a file beside that: listxattr(2), ioctl_ficlone(2). `/a` is a tree in memory, and the root
//! can only be read.
//!
//! **What the pages don't say:** which mistake comes first where there are two. That a chown that changes nothing still takes away what lets a file run as its
//! owner. And that an `O_TRUNC` moves the times of a file that was empty before.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const FCHMODAT: u64 = number(268, 53);
const FCHMOD: u64 = number(91, 52);
const FCHMODAT2: u64 = 452;
const FCHOWNAT: u64 = number(260, 54);
const FCHOWN: u64 = number(93, 55);
const UTIMENSAT: u64 = number(280, 88);
const LISTXATTR: u64 = number(194, 11);
const LLISTXATTR: u64 = number(195, 12);
const FLISTXATTR: u64 = number(196, 13);
const SYNC: u64 = number(162, 81);
const CLOCK_NANOSLEEP: u64 = number(230, 115);
const CLOCK_GETTIME: u64 = number(228, 113);
const CLOCK_REALTIME_COARSE: u64 = 5;
const O_APPEND: u64 = 0o2000;
const FICLONE: u64 = 0x40049409;
const SAME: u64 = u32::MAX as u64;
const UTIME_NOW: i64 = 0x3fffffff;
const UTIME_OMIT: i64 = 0x3ffffffe;

const FILE: &CStr = c"/a/f";
const FOLDER: &CStr = c"/a/d";

fn makes(path: &CStr) {
    must(opens(open(path, O_CREAT | O_RDWR)));
}
fn mkdir(path: &CStr) -> i64 {
    call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o755])
}
fn unlink(path: &CStr, flags: u64) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, flags])
}
fn chmod(path: &CStr, mode: u64) -> i64 {
    call(FCHMODAT, [AT_FDCWD, path.as_ptr() as u64, mode])
}
fn chown(path: &CStr, user: u64, group: u64) -> i64 {
    call(FCHOWNAT, [AT_FDCWD, path.as_ptr() as u64, user, group, 0])
}
#[track_caller]
fn at(path: &CStr) -> Stat {
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => stat,
        Err(error) => stop(b"  nothing is there: ", error),
    }
}
#[track_caller]
fn mode(path: &CStr) -> i64 {
    (at(path).mode & 0o7777).into()
}

fn rights() {
    title(b"rights:");
    say(b"  all of them, for a file ", chmod(FILE, 0o177777));
    say(b"  it may ", mode(FILE));
    say(b"  and for a folder ", chmod(FOLDER, 0o177777));
    say(b"  it may ", mode(FOLDER));
    say(b"  no right at all ", chmod(FILE, 0));
    say(b"  it may ", mode(FILE));
    say(b"  root opens it ", opens(open(FILE, O_RDWR)));
    say(b"  nothing is there ", chmod(c"/a/no", 0));
    say(b"  a file and a slash ", chmod(c"/a/f/", 0));
    say(b"  no path ", chmod(c"", 0));
    say(
        b"  a path from nowhere ",
        call(FCHMODAT, [AT_FDCWD, NOWHERE, 0]),
    );
    say(b"  in the root ", chmod(c"/", 0o755));
    say(b"  nothing is there, in the root ", chmod(c"/no", 0o755));

    title(b"by a descriptor:");
    let file = must(open(FILE, 0));
    say(b"  one that only reads ", call(FCHMOD, [file, 0o640]));
    say(b"  it may ", mode(FILE));
    let folder = must(open(FOLDER, O_DIRECTORY));
    say(b"  a folder ", call(FCHMOD, [folder, 0o700]));
    say(b"  it may ", mode(FOLDER));
    let place = must(open(FILE, O_PATH));
    say(b"  one of O_PATH ", call(FCHMOD, [place, 0o600]));
    say(b"  none ", call(FCHMOD, [99, 0o600]));

    title(b"fchmodat2:");
    let path = FILE.as_ptr() as u64;
    let nothing = c"".as_ptr() as u64;
    let two = |folder, path, mode, flags| call(FCHMODAT2, [folder, path, mode, flags]);
    say(b"  without flags ", two(AT_FDCWD, path, 0o604, 0));
    say(b"  it may ", mode(FILE));
    say(
        b"  AT_SYMLINK_NOFOLLOW ",
        two(AT_FDCWD, path, 0o605, AT_SYMLINK_NOFOLLOW),
    );
    say(b"  it may ", mode(FILE));
    say(
        b"  one of O_PATH and AT_EMPTY_PATH ",
        two(place, nothing, 0o606, AT_EMPTY_PATH),
    );
    say(b"  it may ", mode(FILE));
    say(b"  without AT_EMPTY_PATH ", two(place, nothing, 0o606, 0));
    say(
        b"  a flag that there isn't, and nothing is there ",
        two(AT_FDCWD, c"/a/no".as_ptr() as u64, 0, 1),
    );
    for file in [file, folder, place] {
        must(call(CLOSE, [file]));
    }
}

fn owners() {
    title(b"owners:");
    must(chmod(FILE, 0o6755));
    say(b"  another user ", chown(FILE, 3, SAME));
    let stat = at(FILE);
    say(b"  its user ", stat.user.into());
    say(b"  its group ", stat.group.into());
    say(b"  it may ", mode(FILE));
    must(chmod(FILE, 0o6745));
    say(b"  another group ", chown(FILE, SAME, 4));
    let stat = at(FILE);
    say(b"  its user ", stat.user.into());
    say(b"  its group ", stat.group.into());
    say(b"  its group can't run it, and it may ", mode(FILE));
    must(chmod(FILE, 0o6755));
    say(b"  the same ones ", chown(FILE, SAME, SAME));
    say(b"  it may ", mode(FILE));
    must(chmod(FOLDER, 0o6755));
    say(b"  a folder's ", chown(FOLDER, 3, 4));
    say(b"  it may ", mode(FOLDER));
    must(chown(FOLDER, 0, 0));
    say(b"  nothing is there ", chown(c"/a/no", 0, 0));
    say(b"  in the root ", chown(c"/", 0, 0));
    say(
        b"  a flag that there isn't, and nothing is there ",
        call(FCHOWNAT, [AT_FDCWD, c"/a/no".as_ptr() as u64, 0, 0, 1]),
    );
    let file = must(open(FILE, 0));
    say(b"  by a descriptor ", call(FCHOWN, [file, 0, 0]));
    let stat = at(FILE);
    say(b"  its user ", stat.user.into());
    say(b"  its group ", stat.group.into());
    must(call(CLOSE, [file]));
    let place = must(open(FILE, O_PATH));
    say(b"  one of O_PATH ", call(FCHOWN, [place, 1, 1]));
    let nothing = c"".as_ptr() as u64;
    say(
        b"  the same and AT_EMPTY_PATH ",
        call(FCHOWNAT, [place, nothing, 1, 1, AT_EMPTY_PATH]),
    );
    say(b"  its user ", at(FILE).user.into());
    must(call(CLOSE, [place]));
}

fn utimens(path: &CStr, times: [i64; 4]) -> i64 {
    sets(AT_FDCWD, path.as_ptr() as u64, &raw const times as u64, 0)
}
fn sets(folder: u64, path: u64, times: u64, flags: u64) -> i64 {
    call(UTIMENSAT, [folder, path, times, flags])
}
fn times() {
    title(b"times:");
    say(b"  two of them ", utimens(FILE, [11, 12, 13, 14]));
    let stat = at(FILE);
    for (words, number) in [
        (&b"  read at "[..], stat.read[0]),
        (b"  and nanoseconds ", stat.read[1]),
        (b"  written at ", stat.written[0]),
        (b"  and nanoseconds ", stat.written[1]),
    ] {
        say(words, number)
    }
    say(
        b"  before 1970 ",
        utimens(FILE, [-5, 999_999_999, 21, UTIME_OMIT]),
    );
    let stat = at(FILE);
    say(b"  read at ", stat.read[0]);
    say(b"  and nanoseconds ", stat.read[1]);
    say(b"  written at, as before, ", stat.written[0]);
    say(
        b"  only the second one, and now ",
        utimens(FILE, [7, UTIME_OMIT, 7, UTIME_NOW]),
    );
    let stat = at(FILE);
    say(b"  read at, as before, ", stat.read[0]);
    say(b"  written lately ", (stat.written[0] > 1 << 30).into());
    let path = FILE.as_ptr() as u64;
    say(b"  none is now ", sets(AT_FDCWD, path, 0, 0));
    say(b"  read lately ", (at(FILE).read[0] > 1 << 30).into());

    title(b"which mistake is first:");
    let no = c"/a/no".as_ptr() as u64;
    let bad = [0, 1_000_000_000, 0, 0i64];
    let bad = &raw const bad as u64;
    let neither = [0, UTIME_OMIT, 0, UTIME_OMIT];
    let neither = &raw const neither as u64;
    say(b"  nothing is there ", sets(AT_FDCWD, no, 0, 0));
    say(
        b"  nothing is there, and nothing would change ",
        sets(AT_FDCWD, no, neither, 1),
    );
    say(
        b"  nothing is there, and no such nanosecond ",
        sets(AT_FDCWD, no, bad, 0),
    );
    say(b"  no such nanosecond ", sets(AT_FDCWD, path, bad, 0));
    say(b"  no such flag either ", sets(AT_FDCWD, no, bad, 1));
    say(
        b"  no such flag, and times from nowhere ",
        sets(AT_FDCWD, no, NOWHERE, 1),
    );
    say(
        b"  in the root, and no such nanosecond ",
        sets(AT_FDCWD, c"/".as_ptr() as u64, bad, 0),
    );
    say(
        b"  in the root ",
        sets(AT_FDCWD, c"/".as_ptr() as u64, 0, 0),
    );

    title(b"without a path:");
    let file = must(open(FILE, 0));
    let place = must(open(FILE, O_PATH));
    say(b"  a descriptor ", sets(file, 0, 0, 0));
    say(b"  and a flag ", sets(file, 0, 0, AT_SYMLINK_NOFOLLOW));
    say(b"  one of O_PATH ", sets(place, 0, 0, 0));
    say(b"  none ", sets(99, 0, 0, 0));
    say(b"  the working folder ", sets(AT_FDCWD, 0, 0, 0));
    let nothing = c"".as_ptr() as u64;
    say(
        b"  an empty one of O_PATH ",
        sets(place, nothing, 0, AT_EMPTY_PATH),
    );
    say(
        b"  an empty one without the flag ",
        sets(file, nothing, 0, 0),
    );
    must(call(CLOSE, [file]));
    must(call(CLOSE, [place]));
}

/// A file gets the time of the kernel's last tick. So this waits until there was one after this time, and the next change says another one.
fn a_tick_after([seconds, nanoseconds]: [i64; 2]) {
    let mut now = [0i64; 2];
    loop {
        must(call(
            CLOCK_GETTIME,
            [CLOCK_REALTIME_COARSE, &raw mut now as u64],
        ));
        if (now[0], now[1]) > (seconds, nanoseconds) {
            return;
        }
        let a_while = [0i64, 1_000_000];
        must(call(CLOCK_NANOSLEEP, [1, 0, &raw const a_while as u64, 0]));
    }
}
/// Which times of this path `act` moves: 1 for when it was read, 2 for when it was written, and 4 for when it was changed.
#[track_caller]
fn moves(words: &[u8], path: &CStr, act: impl FnOnce() -> i64) {
    must(utimens(path, [1, 0, 1, 0]));
    let before = at(path);
    a_tick_after(before.changed);
    must(act());
    let now = at(path);
    let moved = [
        (before.read, now.read),
        (before.written, now.written),
        (before.changed, now.changed),
    ];
    let which = moved.iter().zip([1, 2, 4]);
    say(
        words,
        which
            .map(|((was, is), bit)| bit * i64::from(was != is))
            .sum(),
    )
}
fn moved() {
    title(b"which times of a file move:");
    moves(b"  a chmod ", FILE, || chmod(FILE, 0o644));
    moves(b"  a chmod to the same ", FILE, || chmod(FILE, 0o644));
    moves(b"  a chown ", FILE, || chown(FILE, 0, 0));
    moves(b"  a chown to the same ", FILE, || chown(FILE, SAME, SAME));
    moves(b"  O_TRUNC ", FILE, || opens(open(FILE, O_TRUNC | O_RDWR)));
    moves(b"  O_TRUNC of who only reads ", FILE, || {
        opens(open(FILE, O_TRUNC))
    });
    moves(b"  O_CREAT of what is there ", FILE, || {
        opens(open(FILE, O_CREAT | O_RDWR))
    });
    moves(b"  a name beside it ", FILE, || mkdir(c"/a/d/other"));
    must(unlink(c"/a/d/other", 0x200));
    let file = must(open(c"/a/d/open", O_CREAT | O_RDWR));
    let before = match Stat::opened(file) {
        Ok(stat) => stat.changed,
        Err(error) => stop(b"  an open file says ", error),
    };
    a_tick_after(before);
    must(unlink(c"/a/d/open", 0));
    match Stat::opened(file) {
        Ok(stat) => say(b"  an unlink changes it ", (stat.changed != before).into()),
        Err(error) => say(b"  an unlink, and it says ", error),
    }
    must(call(CLOSE, [file]));

    title(b"which times of a folder move:");
    moves(b"  a new file ", FOLDER, || {
        opens(open(c"/a/d/f", O_CREAT | O_RDWR))
    });
    moves(b"  O_CREAT of what is there ", FOLDER, || {
        opens(open(c"/a/d/f", O_CREAT | O_RDWR))
    });
    moves(b"  its file changes ", FOLDER, || chmod(c"/a/d/f", 0));
    moves(b"  an unlink ", FOLDER, || unlink(c"/a/d/f", 0));
    moves(b"  a new folder ", FOLDER, || mkdir(c"/a/d/e"));
    moves(b"  a rmdir ", FOLDER, || unlink(c"/a/d/e", 0x200));
}

fn lists() {
    title(b"extended attributes:");
    let mut some = [OLD; 16];
    let room = some.as_mut_ptr() as u64;
    let path = FILE.as_ptr() as u64;
    say(b"  listxattr ", call(LISTXATTR, [path, room, 16]));
    say(b"  llistxattr ", call(LLISTXATTR, [path, 0, 0]));
    say(
        b"  nothing is there ",
        call(LISTXATTR, [c"/a/no".as_ptr() as u64, room, 16]),
    );
    let file = must(open(FILE, O_RDWR));
    say(b"  flistxattr ", call(FLISTXATTR, [file, room, 16]));
    say(b"  none ", call(FLISTXATTR, [99, room, 16]));
    say(b"  written ", changed(&some));

    title(b"FICLONE:");
    makes(c"/a/to");
    let to = must(open(c"/a/to", O_RDWR));
    let clones = |from: u64, to: u64| call(IOCTL, [to, FICLONE, from]);
    say(b"  one file to another ", clones(file, to));
    say(b"  from nobody ", clones(99, to));
    let reads = must(open(c"/a/to", 0));
    say(b"  to one that only reads ", clones(file, reads));
    let appends = must(open(c"/a/to", O_WRONLY | O_APPEND));
    say(b"  to one that appends ", clones(file, appends));
    let place = must(open(FILE, O_PATH));
    say(b"  from one of O_PATH ", clones(place, to));
    let folder = must(open(FOLDER, O_DIRECTORY));
    say(b"  from a folder ", clones(folder, to));
    let other = must(open(c"/proc/self/stat", 0));
    say(b"  from another tree ", clones(other, to));
    for file in [file, to, reads, appends, place, folder, other] {
        must(call(CLOSE, [file]));
    }
    must(unlink(c"/a/to", 0));
    title(b"and the rest:");
    say(b"  sync ", call(SYNC, []));
}

/// Each CPU has the calls that take a folder. The older ones are only here.
#[cfg(target_arch = "x86_64")]
fn older() {
    let path = FILE.as_ptr() as u64;
    let (chmod, chown, lchown) = (90, 92, 94);
    let (utime, utimes, futimesat) = (132, 235, 261);
    title(b"the older calls:");
    say(b"  chmod ", call(chmod, [path, 0o4711]));
    say(b"  it may ", mode(FILE));
    say(b"  chown ", call(chown, [path, 8, 9]));
    say(b"  lchown ", call(lchown, [path, SAME, 10]));
    let stat = at(FILE);
    say(b"  its user ", stat.user.into());
    say(b"  its group ", stat.group.into());
    let two = [21i64, 22];
    say(b"  utime ", call(utime, [path, &raw const two as u64]));
    let stat = at(FILE);
    say(b"  read at ", stat.read[0]);
    say(b"  written at ", stat.written[0]);
    let four = [31i64, 32, 33, 34];
    let four = &raw const four as u64;
    say(b"  utimes ", call(utimes, [path, four]));
    let stat = at(FILE);
    say(b"  read at ", stat.read[0]);
    say(b"  and nanoseconds ", stat.read[1]);
    let bad = [0i64, 1_000_000, 0, 0];
    let bad = &raw const bad as u64;
    let no = c"/a/no".as_ptr() as u64;
    say(b"  no such microsecond, nor path ", call(utimes, [no, bad]));
    say(b"  futimesat ", call(futimesat, [AT_FDCWD, path, 0]));
    let file = must(open(FILE, 0));
    say(b"  without a path ", call(futimesat, [file, 0, four]));
    must(call(CLOSE, [file]));
    say(b"  written at ", at(FILE).written[0]);
    say(
        b"  nothing is there ",
        call(futimesat, [AT_FDCWD, no, four]),
    );
}
#[cfg(target_arch = "aarch64")]
fn older() {}

pub fn main(_: Start) {
    makes(FILE);
    must(mkdir(FOLDER));
    rights();
    owners();
    times();
    moved();
    lists();
    older()
}
