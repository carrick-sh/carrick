#![no_std]
#![no_main]

//! The devices that each container has in `/dev`, and what mknod(2) makes: null(4), full(4), random(4). `/a` is a tree in memory in which no device
//! opens, as Docker mounts one.
//!
//! **What the pages don't say:** what a position in them is, that `/dev/null` takes bytes from nowhere, that `/dev/full` refuses a write of nothing too,
//! and which mistake is first if a device may not open and isn't there either.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKNODAT: u64 = number(259, 33);
const UNLINKAT: u64 = number(263, 35);
const FTRUNCATE: u64 = number(77, 46);
const O_APPEND: u64 = 0o2000;
const TCGETS: u64 = 0x5401;
const CHARACTERS: u64 = 0o020000;
const P: u64 = PAGE as u64;

const DEVICES: [(&[u8], &CStr); 5] = [
    (b"/dev/null:", c"/dev/null"),
    (b"/dev/zero:", c"/dev/zero"),
    (b"/dev/full:", c"/dev/full"),
    (b"/dev/random:", c"/dev/random"),
    (b"/dev/urandom:", c"/dev/urandom"),
];

fn read(file: u64, bytes: &mut [u8]) -> i64 {
    call(READ, [file, bytes.as_mut_ptr() as u64, bytes.len() as u64])
}
fn one(words: &[u8], path: &CStr) {
    title(words);
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => {
            say(b"  its kind ", stat.kind());
            say(b"  who may do what ", (stat.mode & 0o7777).into());
            say(b"  its major number ", (stat.which >> 8) as i64);
            say(b"  its minor number ", (stat.which & 0xff) as i64);
            say(b"  its size ", stat.size);
        }
        Err(error) => say(b"  it isn't there ", error),
    }
    let file = must(open(path, O_RDWR));
    let mut bytes = [OLD; 64];
    say(b"  it reads ", read(file, &mut bytes));
    say(
        b"  and that's all zeros ",
        bytes.iter().all(|byte| *byte == 0).into(),
    );
    say(
        b"  nothing of it was written ",
        i64::from(changed(&bytes) == 0),
    );
    say(b"  a read to nowhere ", call(READ, [file, NOWHERE, 8]));
    say(
        b"  it takes ",
        call(WRITE, [file, bytes.as_ptr() as u64, 64]),
    );
    say(b"  a write from nowhere ", call(WRITE, [file, NOWHERE, 8]));
    say(b"  a write of nothing ", call(WRITE, [file, NOWHERE, 0]));
    say(b"  seek to 7 ", call(LSEEK, [file, 7, 0]));
    say(b"  where it is then ", call(LSEEK, [file, 0, 1]));
    say(b"  seek from its end ", call(LSEEK, [file, 0, 2]));
    let place = bytes.as_mut_ptr() as u64;
    say(b"  a read at 100 ", call(PREAD64, [file, place, 4, 100]));
    say(b"  another size ", call(FTRUNCATE, [file, 0]));
    say(b"  it's a terminal ", call(IOCTL, [file, TCGETS, place]));
    say(b"  to map it ", maps(file));
    must(call(CLOSE, [file]));
    for (words, flags) in [
        (&b"  O_WRONLY and O_TRUNC "[..], O_WRONLY | O_TRUNC),
        (b"  O_WRONLY and O_APPEND ", O_WRONLY | O_APPEND),
        (b"  O_CREAT and O_RDWR ", O_CREAT | O_RDWR),
        (b"  O_CREAT and O_EXCL ", O_CREAT | O_EXCL),
        (b"  O_DIRECTORY ", O_DIRECTORY),
    ] {
        say(words, opens(open(path, flags)));
    }
}
/// What its first byte is in a private mapping, or the error.
fn maps(file: u64) -> i64 {
    let at = call(MMAP, [0, P, 3, 2, file, 0]);
    if at < 0 {
        return at;
    }
    // SAFETY: a mapping of ours.
    let byte = unsafe { (at as *const u8).read_volatile() };
    must(call(MUNMAP, [at as u64, P]));
    byte.into()
}

fn node(path: &CStr, mode: u64, major: u64, minor: u64) -> i64 {
    let which = major << 8 | minor;
    call(MKNODAT, [AT_FDCWD, path.as_ptr() as u64, mode, which])
}
fn made() {
    title(b"mknod:");
    say(
        b"  a zero in /dev ",
        node(c"/dev/mine", CHARACTERS | 0o666, 1, 5),
    );
    say(b"  it opens ", opens(open(c"/dev/mine", O_RDWR)));
    say(
        b"  the same in /a ",
        node(c"/a/mine", CHARACTERS | 0o666, 1, 5),
    );
    say(b"  it opens ", opens(open(c"/a/mine", 0)));
    say(b"  only its path ", opens(open(c"/a/mine", O_PATH)));
    match Stat::of(AT_FDCWD, c"/a/mine", 0) {
        Ok(stat) => say(b"  its minor number ", (stat.which & 0xff) as i64),
        Err(error) => say(b"  it isn't there ", error),
    }
    say(
        b"  a device that nobody has, in /a ",
        node(c"/a/none", CHARACTERS | 0o666, 99, 9),
    );
    say(b"  it opens ", opens(open(c"/a/none", 0)));
    say(
        b"  a name that is taken ",
        node(c"/a/mine", CHARACTERS, 1, 3),
    );
    say(b"  a plain file ", node(c"/a/file", 0o100644, 0, 0));
    say(
        b"  no kind is a plain file too ",
        node(c"/a/plain", 0o644, 0, 0),
    );
    say(b"  it opens ", opens(open(c"/a/plain", O_RDWR)));
    say(b"  a folder ", node(c"/a/folder", 0o040755, 0, 0));
    say(b"  a link ", node(c"/a/link", 0o120777, 0, 0));
    say(
        b"  a kind that there isn't ",
        node(c"/a/other", 0o150000, 0, 0),
    );
    say(
        b"  in a folder that isn't there ",
        node(c"/a/no/x", 0o100644, 0, 0),
    );
    let gone = call(UNLINKAT, [AT_FDCWD, c"/dev/mine".as_ptr() as u64, 0]);
    say(b"  the one in /dev goes ", gone);
}

pub fn main(_: Start) {
    for (words, path) in DEVICES {
        one(words, path)
    }
    made()
}
