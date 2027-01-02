#![no_std]
#![no_main]

//! A list of a folder that has shown only `.`, or `.` and `..`, when a file is made there: getdents64(2), readdir(3).
//!
//! **What the pages don't say:** whether the rest of the list shows that file. readdir(3) says that it may or may not. So this asks for the place at
//! which Linux decides it: at the open, at the first read, or at the first name that isn't a dot. In the last part of each title the list had come to
//! its end, and is read once more.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const AT_REMOVEDIR: u64 = 0x200;
const BASE: &CStr = c"/dev/shm/list_dots";
/// One entry with a name of up to four bytes takes so many: getdents64(2).
const ENTRY: u64 = 24;

fn on(n: u64, path: &CStr, with: u64) -> i64 {
    call(n, [AT_FDCWD, path.as_ptr() as u64, with])
}
/// How many entries a read with room for so many has given, and whether `new` was one of them.
fn read(folder: u64, room: u64) -> (i64, bool) {
    let mut entries = Memory([0u8; 240]);
    let to = entries.0.as_mut_ptr() as u64;
    let len = must(call(GETDENTS64, [folder, to, room * ENTRY]));
    let all = entries.0[..len as usize].chunks(ENTRY as usize);
    // The name begins 19 bytes behind the entry.
    let is_new = all
        .filter_map(|entry| entry.get(19..23))
        .any(|name| name == b"new\0");
    ((len / ENTRY) as i64, is_new)
}
/// A file is made after a read with room for so many entries. 0 is none at all.
fn made_after(words: &[u8], room: u64) {
    let folder = must(open(BASE, O_DIRECTORY));
    let first = if room > 0 { read(folder, room).0 } else { 0 };
    if first != room as i64 {
        stop(b"  the first read has given so many names ", first)
    }
    shows(words, folder)
}
fn made_after_the_end(words: &[u8]) {
    let folder = must(open(BASE, O_DIRECTORY));
    while read(folder, 10).0 > 0 {}
    shows(words, folder)
}
/// How often the rest of the list shows the new file.
fn shows(words: &[u8], folder: u64) {
    let new = c"/dev/shm/list_dots/new";
    must(opens(open(new, O_CREAT | O_EXCL | O_RDWR)));
    let mut times = 0;
    for _ in 0..10 {
        let (count, is_new) = read(folder, 1);
        if count == 0 {
            break;
        }
        times += i64::from(is_new)
    }
    say(words, times);
    must(on(UNLINKAT, new, 0));
    must(call(CLOSE, [folder]));
}

pub fn main(_: Start) {
    must(on(MKDIRAT, BASE, 0o755));
    title(b"a file is made in an empty folder, and the rest of its list shows it so often:");
    made_after(b"  the folder is open ", 0);
    made_after(b"  the list has shown . ", 1);
    made_after(b"  . and .. ", 2);
    made_after_the_end(b"  all ");
    let files = [c"/dev/shm/list_dots/a", c"/dev/shm/list_dots/b"];
    for file in files {
        must(opens(open(file, O_CREAT | O_EXCL | O_RDWR)));
    }
    title(b"the same with two files in there:");
    made_after(b"  the folder is open ", 0);
    made_after(b"  the list has shown . ", 1);
    made_after(b"  . and .. ", 2);
    made_after(b"  the first name too ", 3);
    made_after_the_end(b"  all ");
    for file in files {
        must(on(UNLINKAT, file, 0));
    }
    must(on(UNLINKAT, BASE, AT_REMOVEDIR));
}
