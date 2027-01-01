#![no_std]
#![no_main]

//! What makes a name and what takes one away: mkdir(2), rmdir(2), unlink(2), and open(2) with `O_CREAT`. `/a` is a tree in memory, and the root can only
//! be read.
//!
//! **What the pages don't say:** which mistake comes first where there are two. What `.`, `..` and `/` are at the end of a path. And which times of the
//! folder move.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const FCHMODAT: u64 = number(268, 53);
const FCHOWNAT: u64 = number(260, 54);
const UMASK: u64 = number(95, 166);
const AT_REMOVEDIR: u64 = 0x200;

fn mkdir(path: &CStr) -> i64 {
    call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o7777])
}
fn rmdir(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, AT_REMOVEDIR])
}
fn unlink(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0])
}
/// A file with all the rights that one can ask for.
fn makes(path: &CStr, flags: u64) -> i64 {
    let flags = O_CREAT | flags;
    opens(call(
        OPENAT,
        [AT_FDCWD, path.as_ptr() as u64, flags, 0o7777],
    ))
}
fn go(path: &CStr) {
    must(call(CHDIR, [path.as_ptr() as u64]));
}
fn mode(path: &CStr) -> i64 {
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => (stat.mode & 0o7777).into(),
        Err(error) => error,
    }
}
fn group(path: &CStr) -> i64 {
    Stat::of(AT_FDCWD, path, 0).map_or_else(|error| error, |stat| stat.group.into())
}
fn links(path: &CStr) -> i64 {
    Stat::of(AT_FDCWD, path, 0).map_or_else(|error| error, |stat| stat.links as i64)
}

/// In `/a/t` there is a file `f`, a folder `d` and one that isn't empty, `full`.
fn with_some(one: impl FnOnce() -> i64) -> i64 {
    must(mkdir(c"/a/t"));
    go(c"/a/t");
    must(makes(c"f", O_RDWR));
    must(mkdir(c"d"));
    must(mkdir(c"full"));
    must(makes(c"full/x", O_RDWR));
    let answer = one();
    go(c"/a");
    // Any of them may have gone, or be something else now.
    for path in [c"t/f", c"t/full/x", c"t/new"] {
        unlink(path);
    }
    for path in [c"t/d", c"t/full", c"t/new"] {
        rmdir(path);
    }
    must(rmdir(c"t"));
    answer
}
/// 256 bytes, and a name has 255 at most.
const TOO_LONG: [u8; 257] = {
    let mut path = [b'n'; 257];
    path[256] = 0;
    path
};
fn paths() {
    // SAFETY: a zero is at its end.
    let too_long = unsafe { CStr::from_bytes_with_nul_unchecked(&TOO_LONG) };
    for (words, path) in [
        (&b"a new name:"[..], c"new"),
        (b"a new name and a slash:", c"new/"),
        (b"a file:", c"f"),
        (b"a file and a slash:", c"f/"),
        (b"a folder:", c"d"),
        (b"a folder and a slash:", c"d/"),
        (b"a folder that isn't empty:", c"full"),
        (b"this folder:", c"."),
        (b"this folder and a slash:", c"./"),
        (b"a folder itself:", c"d/."),
        (b"the folder above:", c".."),
        (b"above a folder:", c"d/.."),
        (b"the root:", c"/"),
        (b"in no folder:", c"no/x"),
        (b"in a file:", c"f/x"),
        (b"no path:", c""),
        (b"a name that is too long:", too_long),
    ] {
        title(words);
        say(b"  mkdir ", with_some(|| mkdir(path)));
        say(b"  rmdir ", with_some(|| rmdir(path)));
        say(b"  unlink ", with_some(|| unlink(path)));
        say(b"  O_CREAT ", with_some(|| makes(path, O_RDWR)));
        say(
            b"  O_CREAT and O_EXCL ",
            with_some(|| makes(path, O_RDWR | O_EXCL)),
        );
        say(
            b"  O_CREAT and O_DIRECTORY ",
            with_some(|| makes(path, O_DIRECTORY)),
        );
    }
    title(b"a path from nowhere:");
    say(b"  mkdir ", call(MKDIRAT, [AT_FDCWD, NOWHERE, 0o755]));
    say(b"  unlink ", call(UNLINKAT, [AT_FDCWD, NOWHERE, 0]));
    say(
        b"  unlink with a flag that there isn't ",
        call(UNLINKAT, [AT_FDCWD, NOWHERE, 1]),
    );
    say(
        b"  in a folder that isn't open ",
        call(MKDIRAT, [99, c"x".as_ptr() as u64, 0o755]),
    );
}

/// Nobody can make anything in the root, nor in `/proc`. `/a` and `/dev/shm` are trees of their own.
fn elsewhere() {
    for (words, path) in [
        (&b"a new name in the root:"[..], c"/new"),
        (b"a folder of the root:", c"/dev"),
        (b"where a tree begins:", c"/a"),
        (b"where another one begins:", c"/dev/shm"),
        (b"a new name in /proc:", c"/proc/new"),
        (b"a file of /proc:", c"/proc/self/stat"),
    ] {
        title(words);
        say(b"  mkdir ", mkdir(path));
        say(b"  rmdir ", rmdir(path));
        say(b"  unlink ", unlink(path));
        say(b"  O_CREAT and O_EXCL ", makes(path, O_EXCL));
    }
}

fn rights() {
    for (words, mask) in [
        (&b"a umask of 0:"[..], 0),
        (b"a umask of 022:", 0o22),
        (b"a umask of 0777:", 0o777),
    ] {
        title(words);
        must(call(UMASK, [mask]));
        must(makes(c"/a/file", O_RDWR));
        say(b"  a file may ", mode(c"/a/file"));
        must(mkdir(c"/a/folder"));
        say(b"  a folder may ", mode(c"/a/folder"));
        must(unlink(c"/a/file"));
        must(rmdir(c"/a/folder"));
    }
    title(b"in a folder that gives its group:");
    must(call(UMASK, [0o22]));
    must(mkdir(c"/a/g"));
    let g = c"/a/g".as_ptr() as u64;
    must(call(FCHOWNAT, [AT_FDCWD, g, 5, 7, 0]));
    must(call(FCHMODAT, [AT_FDCWD, g, 0o2755]));
    must(makes(c"/a/g/file", O_RDWR));
    say(b"  a file's group ", group(c"/a/g/file"));
    say(b"  it may ", mode(c"/a/g/file"));
    must(call(MKDIRAT, [AT_FDCWD, c"/a/g/folder".as_ptr() as u64, 0]));
    say(b"  a folder's group ", group(c"/a/g/folder"));
    say(b"  it may ", mode(c"/a/g/folder"));
    must(call(FCHMODAT, [AT_FDCWD, g, 0o755]));
    must(makes(c"/a/g/other", O_RDWR));
    say(b"  and if it gives it no more ", group(c"/a/g/other"));
    title(b"a file that nobody may write:");
    let path = c"/a/g/mine".as_ptr() as u64;
    let flags = O_CREAT | O_EXCL | O_RDWR;
    say(
        b"  whoever makes it may ",
        opens(call(OPENAT, [AT_FDCWD, path, flags, 0o444])),
    );
    for path in [c"/a/g/file", c"/a/g/other", c"/a/g/mine"] {
        must(unlink(path));
    }
    must(rmdir(c"/a/g/folder"));
    must(rmdir(c"/a/g"));
}

fn counts() {
    title(b"the links of a folder:");
    must(mkdir(c"/a/p"));
    say(b"  an empty one ", links(c"/a/p"));
    must(mkdir(c"/a/p/one"));
    must(makes(c"/a/p/file", 0));
    say(b"  with a folder and a file ", links(c"/a/p"));
    let file = must(open(c"/a/p/file", O_RDWR));
    let folder = must(open(c"/a/p/one", O_DIRECTORY));
    must(unlink(c"/a/p/file"));
    must(rmdir(c"/a/p/one"));
    say(b"  without them ", links(c"/a/p"));
    let left = |file| Stat::opened(file).map_or_else(|error| error, |stat| stat.links as i64);
    say(b"  of a file that is still open ", left(file));
    say(b"  of a folder that is still open ", left(folder));
    say(
        b"  a file there ",
        call(
            OPENAT,
            [folder, c"x".as_ptr() as u64, O_CREAT | O_RDWR, 0o644],
        ),
    );
    say(
        b"  a folder there ",
        call(MKDIRAT, [folder, c"x".as_ptr() as u64, 0o755]),
    );
    must(call(CLOSE, [file]));
    must(call(CLOSE, [folder]));
    must(makes(c"/a/p/file", 0));
    say(b"  the name is free again ", links(c"/a/p/file"));
    must(unlink(c"/a/p/file"));
    must(rmdir(c"/a/p"));
}

/// Each CPU has the calls that take a folder. The older ones are only here.
#[cfg(target_arch = "x86_64")]
fn older() {
    let one = |call_of: u64, path: &CStr| call(call_of, [path.as_ptr() as u64, 0o755]);
    let (make, remove, creat, unlink) = (83, 84, 85, 87);
    title(b"the older calls:");
    say(b"  mkdir ", one(make, c"/a/o"));
    say(b"  again ", one(make, c"/a/o"));
    say(b"  it may ", mode(c"/a/o"));
    say(b"  creat ", opens(one(creat, c"/a/o/f")));
    say(b"  again ", opens(one(creat, c"/a/o/f")));
    say(b"  of a folder ", one(creat, c"/a/o"));
    let file = must(one(creat, c"/a/o/f"));
    let mut byte = 0u8;
    say(
        b"  a read of what it opens ",
        call(READ, [file, &raw mut byte as u64, 1]),
    );
    must(call(CLOSE, [file]));
    say(b"  rmdir of one that isn't empty ", one(remove, c"/a/o"));
    say(b"  unlink of it ", one(unlink, c"/a/o"));
    say(b"  unlink ", one(unlink, c"/a/o/f"));
    say(b"  rmdir ", one(remove, c"/a/o"));
    say(b"  again ", one(remove, c"/a/o"));
}
#[cfg(target_arch = "aarch64")]
fn older() {}

pub fn main(_: Start) {
    must(call(UMASK, [0o22]));
    paths();
    elsewhere();
    rights();
    counts();
    older()
}
