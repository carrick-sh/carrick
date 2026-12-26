#![no_std]
#![no_main]

//! fchdir(2): a process goes to a folder that it has open. The page has the errors, and doesn't say what `O_PATH` changes, nor what a
//! descriptor of something else is. Real Linux has answered that.
//!
//! It asks about `/`, `/etc`, `/dev/null` and the program's own file, because everybody has these. EACCES isn't here, because root
//! may go anywhere.

mod shared;
use shared::*;

const FCHDIR: u64 = number(81, 50);
const GETCWD: u64 = number(79, 17);
/// No file has this number.
const MISSING: u64 = 99;
/// Where this process is.
const AT_FDCWD: u64 = -100i64 as u64;
/// Only the place of a file, and not what is in it.
const O_PATH: u64 = 0o10_000_000;
const O_DIRECTORY: u64 = number(0o200_000, 0o40_000);

const ROOT: &[u8] = b"/\0";
const FOLDER: &[u8] = b"/etc\0";
const DEVICE: &[u8] = b"/dev/null\0";
const UP: &[u8] = b"..\0";
/// It's in that folder, and nowhere else.
const INSIDE: &[u8] = b"hosts\0";

fn fchdir(fd: u64) -> i64 {
    call(FCHDIR, [fd])
}
#[track_caller]
fn open(path: *const u8, flags: u64) -> u64 {
    must(call(OPENAT, [AT_FDCWD, path as u64, flags]))
}
/// 1 if the process is there. That says the path, and not only its length.
fn is_at(folder: &[u8]) -> i64 {
    let mut path = [OLD; 64];
    let len = must(call(GETCWD, [path.as_mut_ptr() as u64, 64])) as usize;
    (&path[..len] == folder).into()
}
/// Whether a path that begins here leads to the file that only that folder has.
fn opens_inside() -> i64 {
    let answer = call(OPENAT, [AT_FDCWD, INSIDE.as_ptr() as u64, 0]);
    if answer >= 0 {
        must(call(CLOSE, [answer as u64]));
        return 0;
    }
    answer
}

fn main(start: Start) {
    let own = start.path.as_ptr().cast();
    must(call(CHDIR, [ROOT.as_ptr() as u64]));
    title(b"no folder");
    say(b"  not open ", fchdir(MISSING));
    say(b"  the largest number ", fchdir(u64::MAX));
    say(b"  where the process is ", fchdir(AT_FDCWD));
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    say(b"  a pipe ", fchdir(ends[0].into()));
    say(b"  a device ", fchdir(open(DEVICE.as_ptr(), 0)));
    say(b"  its place ", fchdir(open(DEVICE.as_ptr(), O_PATH)));
    say(b"  a program ", fchdir(open(own, 0)));
    say(b"  its place ", fchdir(open(own, O_PATH)));
    say(b"  still at the root ", is_at(ROOT));

    title(b"a folder");
    let folder = open(FOLDER.as_ptr(), O_DIRECTORY);
    let root = open(ROOT.as_ptr(), O_PATH);
    say(b"  open ", fchdir(folder));
    say(b"  there ", is_at(FOLDER));
    say(b"  a file inside ", opens_inside());
    say(b"  a mistake ", fchdir(MISSING));
    say(b"  still there ", is_at(FOLDER));
    say(b"  back by its place ", fchdir(root));
    say(b"  at the root ", is_at(ROOT));
    say(b"  no such file ", opens_inside());
    say(b"  with an upper half ", fchdir(folder | HIGH));
    say(b"  there ", is_at(FOLDER));
    must(call(CHDIR, [UP.as_ptr() as u64]));
    say(b"  up from there ", is_at(ROOT));

    title(b"its place, and closed after that");
    let place = open(FOLDER.as_ptr(), O_PATH);
    say(b"  go ", fchdir(place));
    must(call(CLOSE, [place]));
    say(b"  there ", is_at(FOLDER));
    say(b"  a file inside ", opens_inside());

    title(b"a child goes its own way");
    let child = fork();
    if child == 0 {
        exit(match (fchdir(root), is_at(ROOT)) {
            (0, 1) => 7,
            _ => 8,
        })
    }
    ended(child, 7);
    say(b"  its parent is there ", is_at(FOLDER));
}
