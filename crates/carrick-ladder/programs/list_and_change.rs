#![no_std]
#![no_main]

//! A folder that changes while somebody has it open: getdents64(2), readdir(3), lseek(2). Each list is read one entry at a time.
//!
//! 1. **Each name that comes is renamed at once,** as a small script for renaming does it. It has to come to an end, and each file is shown by the
//!    name that it had. The page of readdir(3) promises neither, and a list that also shows all that is new would go on for ever.
//! 2. A file is made after the folder has been opened, and a name goes before the list has come to it. Then the list begins anew.
//! 3. A folder is moved and then removed while somebody works in it. `..` leads to where it was last.
//!
//! What a list shows of a name that is made or goes meanwhile is up to the file system. So only the part `what` says that.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const AT_REMOVEDIR: u64 = 0x200;
const SEEK_SET: u64 = 0;

/// How many files there are when a list begins: `a` and those behind it.
const FILES: usize = 16;
/// A list that shows more than this has no end.
const MANY: usize = 1000;

fn on(n: u64, path: &CStr, with: u64) -> i64 {
    call(n, [AT_FDCWD, path.as_ptr() as u64, with])
}
fn rename(from: &CStr, to: &CStr) {
    let (from, to) = (from.as_ptr() as u64, to.as_ptr() as u64);
    must(call(RENAMEAT2, [AT_FDCWD, from, AT_FDCWD, to, 0]));
}
fn make(name: &CStr) {
    must(opens(open(name, O_CREAT | O_EXCL | O_RDWR)));
}
/// A name of one letter.
struct Letter([u8; 2]);
impl Letter {
    fn of(letter: u8) -> Letter {
        Letter([letter, 0])
    }
    fn name(&self) -> &CStr {
        CStr::from_bytes_with_nul(&self.0).unwrap_or(c"")
    }
}
fn letters() -> impl Iterator<Item = u8> {
    b'a'..b'a' + FILES as u8
}
/// One entry. Its name begins 19 bytes behind the entry: getdents64(2).
struct Entry([u8; 32]);
impl Entry {
    /// `None` at the end.
    fn next(folder: u64) -> Option<Entry> {
        // Room for one: 19 bytes, a name of up to four and a zero, which makes 24.
        let mut entry = [0u8; 32];
        let len = must(call(GETDENTS64, [folder, entry.as_mut_ptr() as u64, 32]));
        (len > 0).then_some(Entry(entry))
    }
    fn name(&self) -> &CStr {
        CStr::from_bytes_until_nul(&self.0[19..]).unwrap_or(c"")
    }
    fn is_a_dot(&self) -> bool {
        self.0[19] == b'.'
    }
    /// The letter, if it's one of the first names.
    fn letter(&self) -> Option<u8> {
        (self.0[20] == 0 && !self.is_a_dot()).then_some(self.0[19])
    }
}
/// How often the rest of the list shows each letter.
fn rest(folder: u64, shown: &mut [i64; 256]) {
    for _ in 0..MANY {
        let Some(entry) = Entry::next(folder) else {
            return;
        };
        if let Some(letter) = entry.letter() {
            shown[letter as usize] += 1
        }
    }
    say(b"this list has no end ", MANY as i64);
}
/// Removes all that is in the folder. Its list may miss something while that happens, so it begins anew until it's empty.
fn empties() {
    let folder = must(open(c".", O_DIRECTORY));
    for _ in 0..MANY {
        must(call(LSEEK, [folder, 0, SEEK_SET]));
        let mut is_empty = true;
        while let Some(entry) = Entry::next(folder) {
            if !entry.is_a_dot() {
                is_empty = false;
                must(on(UNLINKAT, entry.name(), 0));
                break;
            }
        }
        if is_empty {
            break;
        }
    }
    must(call(CLOSE, [folder]));
}
/// A name that nobody has: `n` and three digits.
fn new_name(n: usize) -> [u8; 5] {
    let digit = |by: usize| b'0' + (n / by % 10) as u8;
    [b'n', digit(100), digit(10), digit(1), 0]
}

fn renames_each(says_what: bool) {
    let folder = must(open(c".", O_DIRECTORY));
    let (mut steps, mut by_its_name, mut ended) = (0, [0i64; 256], false);
    while steps < MANY {
        let Some(entry) = Entry::next(folder) else {
            ended = true;
            break;
        };
        if let Some(letter) = entry.letter() {
            by_its_name[letter as usize] += 1
        }
        if !entry.is_a_dot() {
            let new = new_name(steps);
            rename(entry.name(), CStr::from_bytes_with_nul(&new).unwrap_or(c""))
        }
        steps += 1
    }
    let once = letters().filter(|letter| by_its_name[*letter as usize] == 1);
    let once = once.count();
    if says_what {
        say(b"  new names that it shows ", (steps - FILES - 2) as i64)
    } else {
        say(b"  it ends ", i64::from(ended));
        say(b"  files shown once by their first name ", once as i64);
    }
    must(call(CLOSE, [folder]));
}
fn changes_meanwhile(says_what: bool) {
    let folder = must(open(c".", O_DIRECTORY));
    make(c"z");
    let mut shown = [0; 256];
    // Some have come, whatever comes first, and some haven't.
    for _ in 0..FILES / 2 {
        if let Some(letter) = Entry::next(folder).and_then(|entry| entry.letter()) {
            shown[letter as usize] += 1
        }
    }
    let goes = letters().find(|letter| shown[*letter as usize] == 0);
    let goes = goes.unwrap_or(0);
    must(on(UNLINKAT, Letter::of(goes).name(), 0));
    rest(folder, &mut shown);
    let once = |shown: &[i64; 256]| {
        let mut all = letters().filter(|letter| *letter != goes);
        all.all(|letter| shown[letter as usize] == 1)
    };
    if says_what {
        say(b"  made after the open ", shown[b'z' as usize]);
        say(b"  removed before it came ", shown[goes as usize]);
    } else {
        say(b"  all others are shown once ", i64::from(once(&shown)));
    }
    must(call(LSEEK, [folder, 0, SEEK_SET]));
    let mut shown = [0; 256];
    rest(folder, &mut shown);
    if !says_what {
        say(b"  anew: the one that was made ", shown[b'z' as usize]);
        say(b"  anew: the one that was removed ", shown[goes as usize]);
        say(
            b"  anew: all others are shown once ",
            i64::from(once(&shown)),
        );
    }
    must(call(CLOSE, [folder]));
}
fn is_at(path: &CStr, ino: u64) -> i64 {
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => i64::from(stat.inode == ino),
        Err(error) => error,
    }
}
fn ino(path: &CStr) -> u64 {
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => stat.inode,
        Err(error) => must(error),
    }
}
/// `here` moves into `to`, and is removed there.
fn goes_up() {
    for name in [c"here", c"to"] {
        must(on(MKDIRAT, name, 0o755));
    }
    let (first, last) = (ino(c"."), ino(c"to"));
    must(call(CHDIR, [c"here".as_ptr() as u64]));
    rename(c"../here", c"../to/here");
    say(b"  moved: .. is the new one ", is_at(c"..", last));
    must(on(UNLINKAT, c"../here", AT_REMOVEDIR));
    say(b"  removed: .. is the new one ", is_at(c"..", last));
    say(b"  removed: .. is the first one ", is_at(c"..", first));
    say(
        b"  removed: ../.. is the first one ",
        is_at(c"../..", first),
    );
    say(
        b"  make a file by .. ",
        opens(open(c"../name", O_CREAT | O_EXCL | O_RDWR)),
    );
    say(b"  chdir to .. ", call(CHDIR, [c"..".as_ptr() as u64]));
    say(b"  . is the new one ", is_at(c".", last));
    must(on(UNLINKAT, c"name", 0));
    must(call(CHDIR, [c"..".as_ptr() as u64]));
    must(on(UNLINKAT, c"to", AT_REMOVEDIR));
}

pub fn main(start: Start) {
    let base = match start.part {
        b"" | b"what" => c"/dev/shm/list_and_change",
        b"root" => c"/a_folder",
        _ => no_such_part(),
    };
    let says_what = start.part == b"what";
    must(on(MKDIRAT, base, 0o755));
    must(call(CHDIR, [base.as_ptr() as u64]));
    let begins = || letters().for_each(|letter| make(Letter::of(letter).name()));
    title(b"each name that comes is renamed:");
    begins();
    renames_each(says_what);
    empties();
    title(b"a file is made, and one goes:");
    begins();
    changes_meanwhile(says_what);
    empties();
    if !says_what {
        title(b"its working folder is moved and removed:");
        goes_up()
    }
    must(call(CHDIR, [c"/".as_ptr() as u64]));
    must(on(UNLINKAT, base, AT_REMOVEDIR));
}
