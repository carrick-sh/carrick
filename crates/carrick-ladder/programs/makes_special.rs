#![no_std]
#![no_main]

//! What mknod(2) makes: named pipes, devices, sockets and plain files. `/a` is a tree in memory, and the root can only be read.
//!
//! **What the page doesn't say:** what becomes of a mode's other bits, what a pipe or a file does with the number of a device, and which mistake comes
//! first where there are two. Whether a device opens is asked by `devices`, and what `open` does with a pipe by `named_pipes`.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const MKNODAT: u64 = number(259, 33);
const UNLINKAT: u64 = number(263, 35);
const FCHMODAT: u64 = number(268, 53);
const FCHOWNAT: u64 = number(260, 54);
const UMASK: u64 = number(95, 166);
const AT_REMOVEDIR: u64 = 0x200;
const PIPE: u64 = 0o010_000;
const CHARACTERS: u64 = 0o020_000;
const FOLDER: u64 = 0o040_000;
const BLOCKS: u64 = 0o060_000;
const FILE: u64 = 0o100_000;
const SOCKET: u64 = 0o140_000;
/// Nobody has one with this number: 1234:56789, as makedev(3) puts it together.
const NUMBER: u64 = 0x0dd4_d2d5;

fn node(path: &CStr, mode: u64, device: u64) -> i64 {
    call(MKNODAT, [AT_FDCWD, path.as_ptr() as u64, mode, device])
}
fn unlink(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0])
}
fn mkdir(path: &CStr) {
    must(call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o755]));
}
fn rmdir(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, AT_REMOVEDIR])
}
/// Makes one, says what is there then, and removes it.
fn one(mode: u64, device: u64) {
    let path = c"/a/one";
    let answer = node(path, mode, device);
    say(b"  mknod ", answer);
    match Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => {
            say(b"  its kind ", stat.kind());
            say(b"  it may ", (stat.mode & 0o7777).into());
            say(b"  its device ", stat.which as i64);
            say(b"  its size ", stat.size);
            say(b"  its links ", stat.links as i64);
            must(unlink(path));
        }
        Err(error) => say(b"  nothing is there ", error),
    }
}
fn kinds() {
    for (words, kind) in [
        (&b"no kind:"[..], 0),
        (b"a pipe:", PIPE),
        (b"characters:", CHARACTERS),
        (b"kind 3:", 0o030_000),
        (b"a folder:", FOLDER),
        (b"kind 5:", 0o050_000),
        (b"blocks:", BLOCKS),
        (b"kind 7:", 0o070_000),
        (b"a file:", FILE),
        (b"kind 9:", 0o110_000),
        (b"a link:", 0o120_000),
        (b"kind 11:", 0o130_000),
        (b"a socket:", SOCKET),
        (b"kind 13:", 0o150_000),
        (b"kind 14:", 0o160_000),
        (b"kind 15:", 0o170_000),
    ] {
        title(words);
        one(kind | 0o7777, NUMBER);
    }
    title(b"a pipe, and bits above a mode's 16:");
    one(PIPE | 0o644 | 1 << 16 | 1 << 31, 0);
    title(b"a device, and bits above its number's 32:");
    one(CHARACTERS | 0o600, 1 << 32 | NUMBER);
    title(b"a device with the largest number:");
    one(BLOCKS | 0o600, 0xffff_ffff);
    title(b"a device without a number:");
    one(CHARACTERS | 0o600, 0);
}
fn rights() {
    for (words, mask) in [
        (&b"a umask of 0:"[..], 0),
        (b"a umask of 027:", 0o27),
        (b"a umask of 0777:", 0o777),
    ] {
        title(words);
        must(call(UMASK, [mask]));
        one(PIPE | 0o7777, 0);
    }
    must(call(UMASK, [0o22]));
    title(b"in a folder that gives its group:");
    mkdir(c"/a/g");
    let g = c"/a/g".as_ptr() as u64;
    must(call(FCHOWNAT, [AT_FDCWD, g, 5, 7, 0]));
    must(call(FCHMODAT, [AT_FDCWD, g, 0o2755]));
    must(node(c"/a/g/pipe", PIPE | 0o644, 0));
    match Stat::of(AT_FDCWD, c"/a/g/pipe", 0) {
        Ok(stat) => {
            say(b"  its group ", stat.group.into());
            say(b"  it may ", (stat.mode & 0o7777).into());
        }
        Err(error) => say(b"  nothing is there ", error),
    }
    must(unlink(c"/a/g/pipe"));
    must(rmdir(c"/a/g"));
}
/// 256 bytes, and a name has 255 at most.
const TOO_LONG: [u8; 257] = {
    let mut path = [b'n'; 257];
    path[256] = 0;
    path
};
/// In `/a/t` there is a pipe `p` and a folder `d`.
fn paths() {
    // SAFETY: a zero is at its end.
    let too_long = unsafe { CStr::from_bytes_with_nul_unchecked(&TOO_LONG) };
    mkdir(c"/a/t");
    must(call(CHDIR, [c"/a/t".as_ptr() as u64]));
    mkdir(c"d");
    must(node(c"p", PIPE | 0o644, 0));
    for (words, path) in [
        (&b"a new name:"[..], c"new"),
        (b"a new name and a slash:", c"new/"),
        (b"a pipe:", c"p"),
        (b"a pipe and a slash:", c"p/"),
        (b"a folder:", c"d"),
        (b"a folder and a slash:", c"d/"),
        (b"this folder:", c"."),
        (b"the folder above:", c".."),
        (b"above a folder:", c"d/.."),
        (b"the root:", c"/"),
        (b"in no folder:", c"no/x"),
        (b"in a pipe:", c"p/x"),
        (b"no path:", c""),
        (b"a name that is too long:", too_long),
        (b"a new name in the root:", c"/new"),
        (b"a folder of the root:", c"/dev"),
        (b"where a tree begins:", c"/a"),
        (b"a new name in /proc:", c"/proc/new"),
        (b"a file of /proc:", c"/proc/self/stat"),
    ] {
        title(words);
        for (words, kind) in [
            (&b"  a pipe "[..], PIPE),
            (b"  a file ", FILE),
            (b"  a device ", CHARACTERS),
            (b"  a folder ", FOLDER),
            (b"  no kind that there is ", 0o030_000),
        ] {
            say(words, node(path, kind | 0o644, 0));
            unlink(c"new");
        }
    }
    title(b"a path from nowhere:");
    say(b"  a pipe ", call(MKNODAT, [AT_FDCWD, NOWHERE, PIPE, 0]));
    say(
        b"  a folder ",
        call(MKNODAT, [AT_FDCWD, NOWHERE, FOLDER, 0]),
    );
    say(
        b"  no kind that there is ",
        call(MKNODAT, [AT_FDCWD, NOWHERE, 0o030_000, 0]),
    );
    say(
        b"  in a folder that isn't open ",
        call(MKNODAT, [99, c"x".as_ptr() as u64, PIPE, 0]),
    );
    must(unlink(c"p"));
    must(rmdir(c"d"));
    must(call(CHDIR, [c"/a".as_ptr() as u64]));
    must(rmdir(c"t"));
}
/// A socket's name is no way to open it, and nobody has a device with this number.
fn opens_them() {
    for (words, kind) in [
        (&b"a socket that nobody listens at:"[..], SOCKET),
        (b"a plain file:", FILE),
    ] {
        title(words);
        let path = c"/a/it";
        must(node(path, kind | 0o644, 0));
        say(b"  to read ", opens(open(path, 0)));
        say(b"  to write ", opens(open(path, O_WRONLY)));
        say(b"  as a folder ", opens(open(path, O_DIRECTORY)));
        say(b"  only its path ", opens(open(path, O_PATH)));
        say(
            b"  with O_CREAT and O_EXCL ",
            opens(open(path, O_CREAT | O_EXCL | O_RDWR)),
        );
        must(unlink(path));
    }
}
/// What a folder's list says about each: the byte before the name, in getdents64(2).
fn listed() {
    title(b"what the folder's list says they are:");
    mkdir(c"/a/l");
    let folder = must(open(c"/a/l", O_DIRECTORY));
    for (words, kind) in [
        (&b"  a pipe "[..], PIPE),
        (b"  characters ", CHARACTERS),
        (b"  blocks ", BLOCKS),
        (b"  a file ", FILE),
        (b"  a socket ", SOCKET),
    ] {
        must(node(c"/a/l/x", kind | 0o644, 0));
        must(call(LSEEK, [folder, 0, 0]));
        let mut list = Memory([0u8; 256]);
        let len = must(call(GETDENTS64, [folder, list.0.as_mut_ptr() as u64, 256])) as usize;
        let mut at = 0;
        while at < len {
            let size = usize::from(list.0[at + 16]);
            if list.0[at + 19] == b'x' {
                say(words, list.0[at + 18].into());
            }
            at += size;
        }
        must(unlink(c"/a/l/x"));
    }
    must(call(CLOSE, [folder]));
    must(rmdir(c"/a/l"));
}
/// Only x86-64 has the call without a folder.
#[cfg(target_arch = "x86_64")]
fn older() {
    title(b"the older call:");
    let mknod = |mode: u64| call(133, [c"/a/o".as_ptr() as u64, mode, 0]);
    say(b"  a pipe ", mknod(PIPE | 0o644));
    say(b"  again ", mknod(PIPE | 0o644));
    say(b"  a folder ", mknod(FOLDER | 0o755));
    must(unlink(c"/a/o"));
}
#[cfg(target_arch = "aarch64")]
fn older() {}

pub fn main(_: Start) {
    must(call(UMASK, [0]));
    kinds();
    rights();
    paths();
    opens_them();
    listed();
    older()
}
