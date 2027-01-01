#![no_std]
#![no_main]

//! What becomes of the files of an image when somebody writes to them, in a container whose root can be written. Docker lays what a
//! container writes over its image. This asks open(2), mmap(2), ftruncate(2), rename(2) and unlink(2) there.
//!
//! **What no page says:** the first open for writing leaves a file's number as it was. Whoever had it open before reads the new bytes, but
//! finds the old ones in memory, also in a mapping that is made only then. That last one is a part of its own.
//!
//! **Not everywhere the same:** whether a folder of the image can get another name. Linux 7.0 on GitHub's machines gives it one, and Linux
//! 6.12 on one of ours says EXDEV. The machine's kernel decides whether overlays may rename folders: `docs/linux.md`, "Container images". So both are right here, and no
//! record can ask for one of them.
//!
//! It leaves its changes where they are. If another run ever found them, it would say something else.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const PWRITE64: u64 = number(18, 68);
const FTRUNCATE: u64 = number(77, 46);
const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const AT_REMOVEDIR: u64 = 0x200;

const P: u64 = PAGE as u64;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;

const FROM_THE_IMAGE: &CStr = c"/etc/passwd";

fn write_at(file: u64, from: u64, bytes: &[u8]) -> i64 {
    let (at, len) = (bytes.as_ptr() as u64, bytes.len() as u64);
    call(PWRITE64, [file, at, len, from])
}
/// The byte there, or the error. -1000 if the file ends before it.
fn byte_at(file: u64, from: u64) -> i64 {
    let mut byte = 0u8;
    match call(PREAD64, [file, &raw mut byte as u64, 1, from]) {
        1 => byte.into(),
        0 => -1000,
        error => error,
    }
}
#[track_caller]
fn map(file: u64, rights: u64, kind: u64) -> u64 {
    must(call(MMAP, [0, P, rights, kind, file, 0]))
}
fn get(at: u64) -> i64 {
    // SAFETY: a mapping of ours, and its file has that byte.
    unsafe { (at as *const u8).read_volatile() }.into()
}
fn put(at: u64, letter: u8) {
    // SAFETY: a mapping of ours that may be written.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
fn remove(path: &CStr, flags: u64) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, flags])
}
fn make_folder(path: &CStr) -> i64 {
    call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o755])
}
fn rename(from: &CStr, to: &CStr) -> i64 {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    call(RENAMEAT2, [AT_FDCWD, from, AT_FDCWD, to, 0])
}
#[track_caller]
fn at(path: &CStr) -> Stat {
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => stat,
        Err(error) => stop(b"  nothing is there: ", error),
    }
}
/// 1 if both are the same file, by number and device.
fn same(one: &Stat, other: &Stat) -> i64 {
    (one.inode == other.inode && one.device == other.device).into()
}

pub fn main(start: Start) {
    match start.part {
        b"" => {
            writes_to_it();
            names();
            own()
        }
        b"mapped-later" => mapped_later(),
        _ => no_such_part(),
    }
}

/// Carrick will say something else here, on purpose: this case's facts have the reason.
fn mapped_later() {
    title(b"a file of the image, open for reading:");
    let old = must(open(FROM_THE_IMAGE, 0));
    say(b"  it begins with ", byte_at(old, 0));
    let file = must(open(FROM_THE_IMAGE, O_RDWR));
    say(b"somebody else writes one byte ", write_at(file, 0, b"N"));
    say(b"  whoever had it open reads ", byte_at(old, 0));
    say(
        b"  and finds in a mapping made only now ",
        get(map(old, ONLY_READ, SHARED)),
    );
}

fn writes_to_it() {
    title(b"a file of the image, open for reading and mapped:");
    let before = at(FROM_THE_IMAGE);
    let old = must(open(FROM_THE_IMAGE, 0));
    let [shared, private] = [SHARED, PRIVATE].map(|kind| map(old, ONLY_READ, kind));
    let untouched = map(old, ONLY_READ, SHARED);
    say(b"  it begins with ", byte_at(old, 0));
    say(b"  in memory ", get(shared));
    say(b"  in memory for this program alone ", get(private));

    title(b"somebody opens it for writing:");
    let file = must(open(FROM_THE_IMAGE, O_RDWR));
    say(b"  it's the same file ", same(&before, &at(FROM_THE_IMAGE)));
    say(b"and writes one byte ", write_at(file, 0, b"N"));
    say(b"  it's the same file ", same(&before, &at(FROM_THE_IMAGE)));
    say(b"  whoever had it open reads ", byte_at(old, 0));
    say(b"  and finds in memory ", get(shared));
    say(b"  in memory for this program alone ", get(private));
    say(b"  where nobody had touched it ", get(untouched));
    say(
        b"  whoever writes maps ",
        get(map(file, READ_WRITE, SHARED)),
    );

    say(b"it gets two bytes ", call(FTRUNCATE, [file, 2]));
    let Ok(now) = Stat::opened(old) else {
        stop(b"  no fstat ", 0)
    };
    say(b"  whoever had it open hears of so many ", now.size);
    say(b"  reads behind the end ", byte_at(old, 2));
    say(b"  and finds in memory ", get(shared));
    say(b"  its name goes ", remove(FROM_THE_IMAGE, 0));
    say(b"  and whoever had it open reads ", byte_at(old, 0));
    say(
        b"  and a new one is made ",
        opens(open(FROM_THE_IMAGE, O_CREAT | O_EXCL | O_RDWR)),
    );
    say(b"  it has so many bytes ", at(FROM_THE_IMAGE).size);
}

/// It gets one and has its old one back, or it hears EXDEV.
#[track_caller]
fn gets_another_name(folder: &CStr) {
    const EXDEV: i64 = -18;
    const ENOENT: i64 = -2;
    let before = at(folder);
    match rename(folder, c"/elsewhere") {
        0 => {
            if same(&before, &at(c"/elsewhere")) != 1 {
                stop(b"  it's another folder now ", 0)
            }
            if open(folder, 0) != ENOENT {
                stop(b"  its old name is still there ", 1)
            }
            must(rename(c"/elsewhere", folder));
        }
        EXDEV => (),
        other => stop(b"  no machine has said this yet: ", other),
    }
    title(b"    it gets one, or EXDEV")
}
fn names() {
    title(b"a folder of the image:");
    let before = at(c"/etc");
    say(b"  gets a new folder ", make_folder(c"/etc/new"));
    say(b"  it's the same one ", same(&before, &at(c"/etc")));
    title(b"  another name, for one with something in it and for an empty one:");
    for folder in [c"/var", c"/tmp"] {
        gets_another_name(folder)
    }
    say(
        b"  another name for a new one ",
        rename(c"/etc/new", c"/elsewhere"),
    );
    let before = at(c"/bin/true");
    say(
        b"  for a file of the image ",
        rename(c"/bin/true", c"/bin/false"),
    );
    say(
        b"  that's the same file ",
        same(&before, &at(c"/bin/false")),
    );
    say(
        b"  a folder with something in it goes ",
        remove(c"/var/cache", AT_REMOVEDIR),
    );
    say(
        b"  what is in it goes ",
        remove(c"/var/cache/apt", AT_REMOVEDIR),
    );
    say(
        b"  now the folder goes ",
        remove(c"/var/cache", AT_REMOVEDIR),
    );
    say(b"  it's made again ", make_folder(c"/var/cache"));
    say(
        b"  what was in it is there ",
        opens(open(c"/var/cache/apt", 0)),
    );
    say(
        b"  it's empty, so it goes again ",
        remove(c"/var/cache", AT_REMOVEDIR),
    );
}

fn own() {
    title(b"a new file, mapped twice, once for this program alone:");
    let file = must(open(c"/mine", O_CREAT | O_EXCL | O_RDWR));
    is(write_at(file, 0, &[b'a'; 1000]), 1000);
    let [shared, private] = [SHARED, PRIVATE].map(|kind| map(file, READ_WRITE, kind));
    put(private + 500, b'M');
    say(b"  it gets 200 bytes ", call(FTRUNCATE, [file, 200]));
    say(b"  its own byte behind the end ", get(private + 500));
    say(b"  the file's there ", get(shared + 500));
    put(shared + 500, b's');
    say(
        b"  one is written there, and the file gets 1000 bytes ",
        call(FTRUNCATE, [file, 1000]),
    );
    say(b"  its own byte ", get(private + 500));
    say(b"  the file has ", byte_at(file, 500));
}
