#![no_std]
#![no_main]

//! What a folder says that somebody has removed while a process was in it: open(2), stat(2), mkdir(2), chdir(2), getcwd(2) and getdents(2). `/a` is a tree
//! in memory.
//!
//! **What the pages don't say:** `..` goes on. It leads to the folder above, also if that one has been removed since, and if it has moved, to where it
//! is now. Only a new name has no place in a folder that has gone.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const AT_REMOVEDIR: u64 = 0x200;

fn make(path: &CStr) -> i64 {
    call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o755])
}
fn remove(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, AT_REMOVEDIR])
}
fn go(path: &CStr) -> i64 {
    call(CHDIR, [path.as_ptr() as u64])
}
fn folder(path: &CStr) -> i64 {
    opens(open(path, O_DIRECTORY))
}
#[track_caller]
fn at(path: &CStr) -> Stat {
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => stat,
        Err(error) => stop(b"  nothing is there: ", error),
    }
}
#[track_caller]
fn same(one: &CStr, other: &CStr) -> i64 {
    (at(one).inode == at(other).inode).into()
}
#[track_caller]
fn links(path: &CStr) -> i64 {
    at(path).links as i64
}
/// 1 if there is a path to here, or the error.
fn has_a_path() -> i64 {
    let mut path = [0u8; 64];
    call(GETCWD, [path.as_mut_ptr() as u64, 64]).min(1)
}
/// How many bytes of names there are in the folder where the process is.
fn lists() -> i64 {
    let file = must(open(c".", O_DIRECTORY));
    let mut some = Memory([0u8; 512]);
    let bytes = call(GETDENTS64, [file, some.0.as_mut_ptr() as u64, 512]);
    must(call(CLOSE, [file]));
    bytes
}

pub fn main(_: Start) {
    for path in [c"/a/x", c"/a/x/y", c"/a/x/y/z"] {
        must(make(path));
    }
    must(go(c"/a/x/y/z"));

    title(b"the folder has gone:");
    must(remove(c"/a/x/y/z"));
    say(b"  open . ", folder(c"."));
    say(b"  its links ", links(c"."));
    say(b"  a list of it ", lists());
    say(b"  getcwd ", has_a_path());
    say(b"  a folder in it ", make(c"new"));
    say(b"  a file in it ", opens(open(c"new", O_CREAT | O_RDWR)));
    say(b"  what isn't there ", opens(open(c"new", 0)));
    say(b"  rmdir of . ", remove(c"."));
    say(b"  rmdir of it by its old name ", remove(c"/a/x/y/z"));
    say(b"  .. is the folder above ", same(c"..", c"/a/x/y"));
    say(b"  a folder beside it ", make(c"../beside"));
    say(b"  and that is there ", folder(c"/a/x/y/beside"));
    must(remove(c"/a/x/y/beside"));

    title(b"the one above has gone too:");
    must(remove(c"/a/x/y"));
    say(b"  open .. ", folder(c".."));
    say(b"  its links ", links(c".."));
    say(b"  a folder beside the first ", make(c"../new"));
    say(b"  ../.. is the next one ", same(c"../..", c"/a/x"));
    say(b"  a folder there ", make(c"../../new"));
    must(remove(c"/a/x/new"));

    title(b"and the next one:");
    must(remove(c"/a/x"));
    say(b"  open ../.. ", folder(c"../.."));
    say(b"  ../../.. is the tree's root ", same(c"../../..", c"/a"));
    say(b"  chdir to .. ", go(c".."));
    say(b"  getcwd there ", has_a_path());
    say(b"  chdir to .. again ", go(c".."));
    say(b"  and again ", go(c".."));
    say(b"  getcwd there ", has_a_path());
    say(b"  and that is the tree's root ", same(c".", c"/a"));

    title(b"the folder above has moved:");
    for path in [c"/a/p", c"/a/p/c", c"/a/q"] {
        must(make(path));
    }
    must(go(c"/a/p/c"));
    must(remove(c"/a/p/c"));
    let (from, to) = (c"/a/p".as_ptr() as u64, c"/a/q/p".as_ptr() as u64);
    must(call(RENAMEAT2, [AT_FDCWD, from, AT_FDCWD, to, 0]));
    say(b"  .. is where it is now ", same(c"..", c"/a/q/p"));
    say(
        b"  and ../.. is the one above that ",
        same(c"../..", c"/a/q"),
    );

    title(b"the name is there again:");
    must(make(c"/a/q/p/c"));
    say(b"  that is this folder ", same(c".", c"/a/q/p/c"));
    say(b"  a folder in this one ", make(c"new"));
}
