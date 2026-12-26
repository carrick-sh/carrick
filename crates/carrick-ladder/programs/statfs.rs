#![no_std]
#![no_main]

//! statfs(2) and fstatfs(2): which file system something is on. The page has the errors, but not which comes first, nor what a pipe says.
//!
//! How large a file system is and how much of it is free, everybody knows only of their own. So of those numbers this only asks whether
//! they go together. What kind it is, is nobody's business here either, but for a pipe's: that is the same everywhere.

mod shared;
use shared::*;

const STATFS: u64 = number(137, 43);
const FSTATFS: u64 = number(138, 44);
/// No file has this number.
const MISSING: u64 = 99;
/// Where this process is.
const AT_FDCWD: u64 = -100i64 as u64;
/// Only the place of a file, and not what is in it.
const O_PATH: u64 = 0o10_000_000;

const ROOT: &[u8] = b"/\0";
const FOLDER: &[u8] = b"/etc\0";
const DEVICE: &[u8] = b"/dev/null\0";
const NOTHING: &[u8] = b"/nothing\0";
const EMPTY: &[u8] = b"\0";
const BELOW_A_DEVICE: &[u8] = b"/dev/null/x\0";

/// `struct statfs`, in numbers of 8 bytes. It's the same on both CPUs.
type Said = [u64; 15];
const UNSAID: Said = [0xa5a5_a5a5_a5a5_a5a5; 15];
/// Where each is in there.
const TYPE: usize = 0;
const BLOCK: usize = 1;
const BLOCKS: usize = 2;
const FREE: usize = 3;
const FOR_USERS: usize = 4;
const FILES: usize = 5;
const FREE_FILES: usize = 6;
const LONGEST_NAME: usize = 8;
const FRAGMENT: usize = 9;
const FLAGS: usize = 10;
const SPARE: usize = 11;
/// `ST_RDONLY`.
const READ_ONLY_FLAG: u64 = 1;

fn statfs(path: *const u8, to: u64) -> i64 {
    call(STATFS, [path as u64, to])
}
fn fstatfs(fd: u64, to: u64) -> i64 {
    call(FSTATFS, [fd, to])
}
#[track_caller]
fn open(path: *const u8, flags: u64) -> u64 {
    must(call(OPENAT, [AT_FDCWD, path as u64, flags]))
}
/// Its answer, and what it has written.
#[track_caller]
fn said(asks: impl FnOnce(u64) -> i64) -> Said {
    let mut said = UNSAID;
    must(asks(&raw mut said as u64));
    said
}
/// All but how much is free, because somebody else may be writing.
fn is_the_same(one: Said, other: Said) -> i64 {
    let moves = [FREE, FOR_USERS, FILES, FREE_FILES];
    let mut all = 0..one.len();
    all.all(|n| moves.contains(&n) || one[n] == other[n]).into()
}

fn mistakes(own: *const u8) {
    let mut place = UNSAID;
    let to = &raw mut place as u64;
    let read_only = READ_ONLY.as_ptr() as u64;
    title(b"statfs");
    say(b"  nothing is there ", statfs(NOTHING.as_ptr(), to));
    say(b"  an empty path ", statfs(EMPTY.as_ptr(), to));
    say(b"  below a device ", statfs(BELOW_A_DEVICE.as_ptr(), to));
    say(b"  no path ", statfs(NOWHERE as *const u8, to));
    say(
        b"  nothing is there, and no place ",
        statfs(NOTHING.as_ptr(), NOWHERE),
    );
    say(
        b"  neither path nor place ",
        statfs(NOWHERE as *const u8, NOWHERE),
    );
    say(b"  no place ", statfs(ROOT.as_ptr(), NOWHERE));
    say(b"  a place of the kernel ", statfs(ROOT.as_ptr(), KERNELS));
    say(
        b"  a place that one may only read ",
        statfs(ROOT.as_ptr(), read_only),
    );
    say(b"  has anybody written ", (place != UNSAID).into());

    title(b"fstatfs");
    let file = open(own, 0);
    say(b"  not open ", fstatfs(MISSING, to));
    say(b"  the largest number ", fstatfs(u64::MAX, to));
    say(b"  not open, and no place ", fstatfs(MISSING, NOWHERE));
    say(b"  no place ", fstatfs(file, NOWHERE));
    say(
        b"  a place that one may only read ",
        fstatfs(file, read_only),
    );
    say(b"  has anybody written ", (place != UNSAID).into());
    must(call(CLOSE, [file]));
}
fn the_root(own: *const u8) {
    let root = said(|to| statfs(ROOT.as_ptr(), to));
    title(b"the root");
    say(b"  a block ", root[BLOCK] as i64);
    say(b"  a fragment ", root[FRAGMENT] as i64);
    say(b"  the longest name ", root[LONGEST_NAME] as i64);
    say(b"  only to read ", (root[FLAGS] & READ_ONLY_FLAG) as i64);
    say(b"  it has a kind ", (root[TYPE] != 0).into());
    say(b"  it has blocks ", (root[BLOCKS] != 0).into());
    say(b"  not more are free ", (root[FREE] <= root[BLOCKS]).into());
    say(b"  nor for others ", (root[FOR_USERS] <= root[FREE]).into());
    say(
        b"  not more files are free than there are ",
        (root[FREE_FILES] <= root[FILES]).into(),
    );
    say(
        b"  the rest is 0 ",
        root[SPARE..].iter().all(|n| *n == 0).into(),
    );

    title(b"the same");
    for (words, path) in [
        (&b"  a folder in it "[..], FOLDER.as_ptr()),
        (b"  this program ", own),
    ] {
        say(words, is_the_same(root, said(|to| statfs(path, to))));
        for (words, flags) in [(&b"    open "[..], 0), (b"    only its place ", O_PATH)] {
            let fd = open(path, flags);
            say(words, is_the_same(root, said(|to| fstatfs(fd, to))));
            must(call(CLOSE, [fd]));
        }
        let fd = open(path, 0);
        say(
            b"    with an upper half ",
            is_the_same(root, said(|to| fstatfs(fd | HIGH, to))),
        );
        must(call(CLOSE, [fd]));
    }
    // Docker has its devices somewhere else.
    let device = open(DEVICE.as_ptr(), 0);
    let by_its_path = said(|to| statfs(DEVICE.as_ptr(), to));
    say(
        b"  a device that is open ",
        is_the_same(by_its_path, said(|to| fstatfs(device, to))),
    );
}
fn a_pipe() {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let pipe = said(|to| fstatfs(ends[0].into(), to));
    title(b"a pipe");
    for (words, which) in [
        (&b"  its kind "[..], TYPE),
        (b"  a block ", BLOCK),
        (b"  blocks ", BLOCKS),
        (b"  free ", FREE),
        (b"  for others ", FOR_USERS),
        (b"  files ", FILES),
        (b"  free files ", FREE_FILES),
        (b"  the longest name ", LONGEST_NAME),
        (b"  a fragment ", FRAGMENT),
        (b"  only to read ", FLAGS),
    ] {
        let number = pipe[which];
        say(
            words,
            if which == FLAGS {
                number & READ_ONLY_FLAG
            } else {
                number
            } as i64,
        );
    }
    say(
        b"  the rest is 0 ",
        pipe[SPARE..].iter().all(|n| *n == 0).into(),
    );
    say(
        b"  its other end is the same ",
        (pipe == said(|to| fstatfs(ends[1].into(), to))).into(),
    );
    let output = said(|to| fstatfs(1, to));
    say(
        b"  what this is written to is the same ",
        (pipe == output).into(),
    );
    // Whoever starts it gives it no input, and then that is the null device.
    let input = said(|to| fstatfs(0, to));
    say(
        b"  the input is of the same kind ",
        (pipe[TYPE] == input[TYPE]).into(),
    );
}
/// A link at the end is followed too, so it's as with stat(2) and not as with lstat(2).
fn links() {
    let root = said(|to| statfs(ROOT.as_ptr(), to));
    let mut place = UNSAID;
    let to = &raw mut place as u64;
    title(b"links");
    for (words, path) in [
        (&b"  to a file "[..], &b"/links/file\0"[..]),
        (b"  to a folder ", b"/links/folder\0"),
        (b"  to a folder, and a slash ", b"/links/folder/\0"),
    ] {
        say(
            words,
            is_the_same(root, said(|to| statfs(path.as_ptr(), to))),
        );
    }
    for (words, path) in [
        (&b"  to nothing "[..], &b"/links/nothing\0"[..]),
        (b"  to itself ", b"/links/itself\0"),
        (b"  to a file, and a slash ", b"/links/file/\0"),
    ] {
        say(words, statfs(path.as_ptr(), to));
    }
    const NO_FOLLOW: u64 = number(0o400_000, 0o100_000);
    let link = open(b"/links/nothing\0".as_ptr(), O_PATH | NO_FOLLOW);
    say(
        b"  the place of a link ",
        is_the_same(root, said(|to| fstatfs(link, to))),
    );
}

fn main(start: Start) {
    let own = start.path.as_ptr().cast();
    match start.part {
        b"" => {
            mistakes(own);
            the_root(own);
            a_pipe();
        }
        b"links" => links(),
        _ => no_such_part(),
    }
}
