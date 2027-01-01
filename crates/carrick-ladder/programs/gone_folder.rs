#![no_std]
#![no_main]

//! What a program hears whose working folder has been removed: rmdir(2), getcwd(2), path_resolution(7). `/dev/shm/gone/here` goes first, and
//! then `/dev/shm/gone`, with the program still inside.
//!
//! **What the pages don't say:** the folder is still there for whoever is in it. What only looks at `.` or goes to `..` goes well, also when the
//! one above is gone too. But its list is ENOENT, and nothing can be made in it. Whoever goes up from there comes back to a folder with a name.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const FCHDIR: u64 = number(81, 50);
const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const RENAMEAT2: u64 = number(316, 276);
const UTIMENSAT: u64 = number(280, 88);
const FCHMODAT: u64 = number(268, 53);
const MKNODAT: u64 = number(259, 33);
const EXECVE: u64 = number(59, 221);
const AT_REMOVEDIR: u64 = 0x200;
const S_IFIFO: u64 = 0o010000;

const ABOVE: &CStr = c"/dev/shm/gone";
const HERE: &CStr = c"/dev/shm/gone/here";
const OUTSIDE: &CStr = c"/dev/shm/gone_file";

fn on(n: u64, path: &CStr, with: u64) -> i64 {
    call(n, [AT_FDCWD, path.as_ptr() as u64, with])
}
fn from_to(n: u64, from: &CStr, to: &CStr) -> i64 {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    call(n, [AT_FDCWD, from, AT_FDCWD, to, 0])
}
fn goes(path: &CStr) -> i64 {
    call(CHDIR, [path.as_ptr() as u64])
}
/// How many names the folder behind this descriptor lists, or the error.
fn names(folder: u64) -> i64 {
    let mut entries = [0u64; 64];
    let len = call(GETDENTS64, [folder, entries.as_mut_ptr() as u64, 512]);
    if len < 0 {
        return len;
    }
    let (mut at, mut all) = (0, 0);
    while at < len as usize {
        // The length of an entry is 16 bytes behind its begin: getdents64(2).
        at += (entries[at / 8 + 2] & 0xffff) as usize;
        all += 1;
    }
    all
}
/// The folder itself is open all the time, as `folder`.
fn asks(folder: u64) {
    let mut path = [0u8; 64];
    say(b"  getcwd ", call(GETCWD, [path.as_mut_ptr() as u64, 64]));
    for (words, path) in [(&b"  stat of . "[..], c"."), (b"  stat of .. ", c"..")] {
        match Stat::of(AT_FDCWD, path, 0) {
            Ok(stat) => say(words, stat.links as i64),
            Err(error) => say(words, error),
        }
    }
    say(b"  open . ", opens(open(c".", O_DIRECTORY)));
    say(b"  open .. ", opens(open(c"..", O_DIRECTORY)));
    say(b"  open a name ", opens(open(c"name", 0)));
    say(
        b"  open a name from the descriptor ",
        opens(open_from(folder, c"name", 0)),
    );
    say(b"  names in it ", names(folder));
    say(b"  may one read . ", on(FACCESSAT, c".", 4));

    say(b"  make a file ", opens(open(c"name", O_CREAT | O_RDWR)));
    say(
        b"  make a file by .. ",
        opens(open(c"../name", O_CREAT | O_RDWR)),
    );
    say(b"  mkdir ", on(MKDIRAT, c"name", 0o755));
    say(b"  mknod ", on(MKNODAT, c"name", S_IFIFO | 0o644));
    say(
        b"  symlink ",
        call(
            SYMLINKAT,
            [OUTSIDE.as_ptr() as u64, AT_FDCWD, c"name".as_ptr() as u64],
        ),
    );
    say(b"  link ", from_to(LINKAT, OUTSIDE, c"name"));
    say(b"  rename into it ", from_to(RENAMEAT2, OUTSIDE, c"name"));
    say(b"  rename out of it ", from_to(RENAMEAT2, c"name", OUTSIDE));
    say(b"  unlink ", on(UNLINKAT, c"name", 0));
    say(b"  rmdir of . ", on(UNLINKAT, c".", AT_REMOVEDIR));
    say(
        b"  rmdir of ../here ",
        on(UNLINKAT, c"../here", AT_REMOVEDIR),
    );
    say(b"  execve ", call(EXECVE, [c"name".as_ptr() as u64, 0, 0]));
    say(b"  chmod of . ", on(FCHMODAT, c".", 0o711));
    say(b"  utimensat of . ", on(UTIMENSAT, c".", 0));

    say(b"  chdir to . ", goes(c"."));
    say(b"  fchdir ", call(FCHDIR, [folder]));
}

pub fn main(_: Start) {
    must(opens(open(OUTSIDE, O_CREAT | O_EXCL | O_RDWR)));
    must(on(MKDIRAT, ABOVE, 0o755));
    must(on(MKDIRAT, HERE, 0o755));
    must(goes(HERE));
    let folder = must(open(c".", O_DIRECTORY));

    title(b"its working folder is removed:");
    say(b"  rmdir ", on(UNLINKAT, HERE, AT_REMOVEDIR));
    asks(folder);
    title(b"another one gets its name:");
    must(on(UNLINKAT, c"../name", 0));
    must(on(MKDIRAT, HERE, 0o755));
    say(b"  make a file ", opens(open(c"name", O_CREAT | O_RDWR)));
    say(
        b"  make one in ../here ",
        opens(open(c"../here/name", O_CREAT | O_RDWR)),
    );
    must(on(UNLINKAT, c"../here/name", 0));
    must(on(UNLINKAT, HERE, AT_REMOVEDIR));
    title(b"the folder above is removed too:");
    say(b"  rmdir ", on(UNLINKAT, ABOVE, AT_REMOVEDIR));
    asks(folder);
    say(b"  chdir to .. ", goes(c".."));
    let mut path = [0u8; 64];
    say(b"  getcwd ", call(GETCWD, [path.as_mut_ptr() as u64, 64]));
    say(b"  chdir to .. ", goes(c".."));
    say(b"  getcwd ", call(GETCWD, [path.as_mut_ptr() as u64, 64]));
    must(on(UNLINKAT, OUTSIDE, 0));
}
