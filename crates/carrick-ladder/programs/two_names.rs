#![no_std]
#![no_main]

//! rename(2) where both names belong to one file already.
//!
//! **What the page says:** then it does nothing, and says that it went well. So both names stay. Here are all ways to come to that, with the
//! flags too, and what it does instead if the two names are only links to one file.
//!
//! With `exchange`: only the two names that get each other's place. Nobody has needed that flag so far, so it's a case of its own (#5826).

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const RENAMEAT2: u64 = number(316, 276);
const AT_REMOVEDIR: u64 = 0x200;
const NOREPLACE: u64 = 1;
const EXCHANGE: u64 = 2;

const ONE: &CStr = c"one";
const TWO: &CStr = c"two";
const THIRD: &CStr = c"folder/three";

fn rename(from: &CStr, to: &CStr, flags: u64) -> i64 {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    call(RENAMEAT2, [AT_FDCWD, from, AT_FDCWD, to, flags])
}
fn remove(path: &CStr, flags: u64) {
    must(call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, flags]));
}
/// How many names it has by now, and nothing if this one is gone.
fn names(path: &CStr) -> i64 {
    Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW).map_or(0, |stat| stat.links as i64)
}
fn all() {
    for (words, path) in [
        (&b"    names of one "[..], ONE),
        (b"    names of two ", TWO),
        (b"    names of the third ", THIRD),
    ] {
        say(words, names(path));
    }
}

fn exchanges() {
    say(
        b"  each gets the other's place ",
        rename(ONE, THIRD, EXCHANGE),
    );
    all();
    for path in [ONE, TWO, THIRD] {
        remove(path, 0);
    }
}
fn renames() {
    say(b"  in one folder ", rename(ONE, TWO, 0));
    all();
    say(b"  in two folders ", rename(ONE, THIRD, 0));
    all();
    say(b"  a name and itself ", rename(ONE, ONE, 0));
    say(b"  if the new one is free ", rename(ONE, TWO, NOREPLACE));
    say(
        b"  a name and itself, if that is free ",
        rename(ONE, ONE, NOREPLACE),
    );
    title(b"folders:");
    say(b"  a folder and itself ", rename(c"folder", c"folder", 0));
    say(
        b"  by another way ",
        rename(c"folder", c"folder/../folder", 0),
    );
    say(
        b"  by a stroke behind it ",
        rename(c"folder", c"folder/", 0),
    );

    title(b"a link to the file, and the file:");
    must(call(
        SYMLINKAT,
        [ONE.as_ptr() as u64, AT_FDCWD, c"link".as_ptr() as u64],
    ));
    say(b"  the file gets the link's name ", rename(TWO, c"link", 0));
    all();
    match Stat::of(AT_FDCWD, c"link", AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => say(b"  what has that name is of the kind ", stat.kind()),
        Err(error) => say(b"  nothing has that name ", error),
    }
    for path in [ONE, THIRD, c"link"] {
        remove(path, 0);
    }
}

pub fn main(start: Start) {
    let base = c"/dev/shm/two_names";
    let make = |path: &CStr| must(call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o755]));
    let link = |to: &CStr| {
        must(call(
            LINKAT,
            [
                AT_FDCWD,
                ONE.as_ptr() as u64,
                AT_FDCWD,
                to.as_ptr() as u64,
                0,
            ],
        ))
    };
    make(base);
    must(call(CHDIR, [base.as_ptr() as u64]));
    make(c"folder");
    must(opens(open(ONE, O_CREAT | O_EXCL | O_RDWR)));
    link(TWO);
    link(THIRD);

    title(b"two names of one file:");
    match start.part {
        b"exchange" => exchanges(),
        _ => renames(),
    }
    remove(c"folder", AT_REMOVEDIR);
    remove(base, AT_REMOVEDIR);
}
