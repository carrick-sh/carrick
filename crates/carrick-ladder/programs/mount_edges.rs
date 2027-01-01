#![no_std]
#![no_main]

//! What the calls about names say where one file system ends and another begins: rename(2), rmdir(2), unlink(2), mkdir(2), link(2), open(2) and
//! getcwd(2). `/a` is a tree in memory, and so is `/a/in/b` inside of it. `/a/in` is a folder of the first one.
//!
//! **What the pages don't say:** which mistake comes first if there are several. A name that should go to another file system is EXDEV, whether it
//! is there or not, but a folder that is missing on the way is ENOENT. `link` looks for the file first. And a folder with a mount in it may get another
//! name: the mount goes along.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const RENAMEAT2: u64 = number(316, 276);
const CHDIR: u64 = number(80, 49);
const AT_REMOVEDIR: u64 = 0x200;
const NOREPLACE: u64 = 1;

/// Where the second tree is.
const MOUNT: &CStr = c"/a/in/b";

fn make(path: &CStr) -> i64 {
    call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o755])
}
fn remove(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, AT_REMOVEDIR])
}
fn unlink(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0])
}
fn rename_as(from: &CStr, to: &CStr, flags: u64) -> i64 {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    call(RENAMEAT2, [AT_FDCWD, from, AT_FDCWD, to, flags])
}
fn rename(from: &CStr, to: &CStr) -> i64 {
    rename_as(from, to, 0)
}
fn link(from: &CStr, to: &CStr) -> i64 {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    call(LINKAT, [AT_FDCWD, from, AT_FDCWD, to, 0])
}
fn new_file(path: &CStr) -> i64 {
    opens(open(path, O_CREAT | O_EXCL | O_RDWR))
}
#[track_caller]
fn at(path: &CStr) -> Stat {
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => stat,
        Err(error) => stop(b"  nothing is there: ", error),
    }
}
/// 1 if they are on one file system.
#[track_caller]
fn together(one: &CStr, other: &CStr) -> i64 {
    (at(one).device == at(other).device).into()
}
/// Where the process is, as getcwd(2) says it.
fn where_am_i(words: &[u8]) {
    let mut path = [0u8; 64];
    let len = must(call(GETCWD, [path.as_mut_ptr() as u64, 64])) as usize;
    let (path, _) = path.split_at_mut(len);
    // Its last byte is a zero.
    path[len - 1] = b'\n';
    call(WRITE, [1, words.as_ptr() as u64, words.len() as u64]);
    call(WRITE, [1, path.as_ptr() as u64, len as u64]);
}

pub fn main(_: Start) {
    title(b"two trees in memory, one in the other:");
    say(
        b"  the folder between them is on the first ",
        together(c"/a", c"/a/in"),
    );
    say(b"  the second is another ", together(c"/a/in", MOUNT));
    say(b"  its root may do ", (at(MOUNT).mode & 0o7777).into());
    for path in [c"/a/file", c"/a/in/b/inside"] {
        is(new_file(path), 1);
    }
    is(make(c"/a/in/folder"), 0);

    title(b"the second tree's own name:");
    say(b"  rmdir ", remove(MOUNT));
    say(b"  unlink ", unlink(MOUNT));
    say(b"  mkdir ", make(MOUNT));
    say(b"  open to make it ", opens(open(MOUNT, O_CREAT | O_RDWR)));
    say(
        b"  open to make it, and only if it's free ",
        new_file(MOUNT),
    );
    say(b"  another name beside it ", rename(MOUNT, c"/a/in/c"));
    say(b"  its own name ", rename(MOUNT, MOUNT));
    say(
        b"  a name in the first tree's root ",
        rename(MOUNT, c"/a/c"),
    );
    say(
        b"  a name on a third file system ",
        rename(MOUNT, c"/dev/shm/c"),
    );
    say(b"  a folder gets the name ", rename(c"/a/in/folder", MOUNT));
    say(b"  a file gets it ", rename(c"/a/file", MOUNT));
    say(b"  what isn't there gets it ", rename(c"/a/nothing", MOUNT));
    say(
        b"  a folder gets it, if it's free ",
        rename_as(c"/a/in/folder", MOUNT, NOREPLACE),
    );
    say(b"  a second name for a file ", link(c"/a/file", MOUNT));

    title(b"from one tree into the other:");
    let inside = c"/a/in/b/new";
    say(b"  a file ", rename(c"/a/file", inside));
    say(b"  a folder ", rename(c"/a/in/folder", inside));
    say(b"  what isn't there ", rename(c"/a/nothing", inside));
    say(
        b"  onto what is there, if it's free ",
        rename_as(c"/a/file", c"/a/in/b/inside", NOREPLACE),
    );
    say(
        b"  into a folder that isn't there ",
        rename(c"/a/file", c"/a/in/b/no/new"),
    );
    say(b"  to a dot ", rename(c"/a/file", c"/a/in/b/."));
    say(b"  a second name ", link(c"/a/file", inside));
    say(b"  for what isn't there ", link(c"/a/nothing", inside));
    say(
        b"  the folder that has the second tree, into that ",
        rename(c"/a/in", inside),
    );
    say(
        b"  through the second tree and out again ",
        rename(c"/a/file", c"/a/in/b/../file"),
    );
    say(b"  the file is there ", opens(open(c"/a/in/file", 0)));

    title(b"the folder that it is in:");
    say(b"  rmdir ", remove(c"/a/in"));
    is(call(CHDIR, [MOUNT.as_ptr() as u64]), 0);
    where_am_i(b"  somebody is in ");
    say(b"  it gets another name ", rename(c"/a/in", c"/a/out"));
    where_am_i(b"  and now in ");
    say(
        b"  what was inside is there ",
        opens(open(c"/a/out/b/inside", 0)),
    );
    say(
        b"  and not at the old name ",
        opens(open(c"/a/in/b/inside", 0)),
    );
    say(
        b"  one up is the folder's file ",
        opens(open(c"../file", 0)),
    );
    say(
        b"  rmdir of the second tree by its new name ",
        remove(c"/a/out/b"),
    );

    title(b"the first tree and the root:");
    for (words, path) in [(&b"  the tree "[..], c"/a"), (b"  the root ", c"/")] {
        title(words);
        say(b"    rmdir ", remove(path));
        say(b"    unlink ", unlink(path));
        say(
            b"    another name on its own file system ",
            rename(path, c"/other"),
        );
        say(b"    a name in the tree ", rename(path, c"/a/other"));
    }
}
