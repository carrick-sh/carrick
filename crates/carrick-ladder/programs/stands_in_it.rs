#![no_std]
#![no_main]

//! A program is in a folder that has no name any more, and so are its children: rmdir(2), and `CLONE_FS` in clone(2). `/a` is a tree in memory. All of the
//! folder goes with the last one that leaves it, and here that is each time the program's own end.
//!
//! **What the pages don't say:** what a program hears that looks around in such a folder. And that a child which never was changes nothing.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const AT_REMOVEDIR: u64 = 0x200;
const CLONE_FS: u64 = 0x200;
const CLONE_PIDFD: u64 = 0x1000;

fn mkdir(path: &CStr) -> i64 {
    call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o755])
}
fn rmdir(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, AT_REMOVEDIR])
}
/// How many bytes the way to here has, with the zero at its end.
fn way() -> i64 {
    let mut way = [0u8; 64];
    call(GETCWD, [way.as_mut_ptr() as u64, 64])
}
fn looks_around() {
    say(b"  getcwd ", way());
    let stat = Stat::of(AT_FDCWD, c".", 0);
    say(
        b"  names of it ",
        stat.map_or_else(|error| error, |stat| stat.links as i64),
    );
    say(b"  a new folder in it ", mkdir(c"new"));
    say(b"  the one above ", opens(open(c"..", O_PATH)));
}

pub fn main(_: Start) {
    must(mkdir(c"/a/one"));
    must(mkdir(c"/a/one/two"));
    must(call(CHDIR, [c"/a/one/two".as_ptr() as u64]));
    say(b"rmdir of where it is ", rmdir(c"/a/one/two"));
    say(b"and of the one above ", rmdir(c"/a/one"));
    title(b"in a folder without a name:");
    looks_around();

    title(b"a child that is there too, and that never was:");
    let flags = CLONE_FS | CLONE_PIDFD | SIGCHLD;
    say(b"  clone ", call(CLONE, [flags, 0, NOWHERE, 0, 0]));
    looks_around();

    title(b"one that was, and has ended:");
    let child = must(call(CLONE, [CLONE_FS | SIGCHLD, 0, 0, 0, 0]));
    if child == 0 {
        looks_around();
        exit(0)
    }
    ended(child, 0);
    looks_around();
}
