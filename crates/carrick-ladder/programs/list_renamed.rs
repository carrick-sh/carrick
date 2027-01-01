#![no_std]
#![no_main]

//! What a list of a folder shows if its names change while somebody reads it: getdents64(2), readdir(3). One entry is read at a time, and in the
//! middle files get other names, go and come.
//!
//! **Whoever wasn't touched should be there once,** and the first part asks for that, on a tmpfs and on the root. The page of readdir(3) leaves
//! the rest open, and it does differ. A tmpfs shows its newest name first. So a file that gets another name before the list has come to it is never
//! shown, under neither name. On a disk the same list may show one twice. The part `what` says what a tmpfs does.
//!
//! **What no page says:** if another file is put in the place of the very one that a tmpfs would show next, as somebody does who writes a file anew
//! and then gives it the old one's name, its list goes back, and shows files twice that nobody has touched. The part `next` asks for that.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const AT_REMOVEDIR: u64 = 0x200;

/// How many files there are when the list begins, `a` and those behind it.
const FILES: usize = 16;

/// How often the list has shown each name of one letter.
struct Shown([i64; 256]);
impl Shown {
    fn of(&self, name: u8) -> i64 {
        self.0[name as usize]
    }
    /// Reads one entry. False at the end.
    fn next(&mut self, folder: u64) -> bool {
        // Room for one entry: 19 bytes, a letter and a zero, and then up to a multiple of 8.
        let mut entry = [0u8; 32];
        if must(call(GETDENTS64, [folder, entry.as_mut_ptr() as u64, 32])) == 0 {
            return false;
        }
        // `.` counts for both of the folders, and nobody asks for it.
        self.0[entry[19] as usize] += 1;
        true
    }
}
/// A name of one letter.
fn name(letter: u8) -> [u8; 2] {
    [letter, 0]
}
fn rename(from: u8, to: u8) {
    let (from, to) = (name(from), name(to));
    must(call(
        RENAMEAT2,
        [
            AT_FDCWD,
            from.as_ptr() as u64,
            AT_FDCWD,
            to.as_ptr() as u64,
            0,
        ],
    ));
}
fn remove(letter: u8) {
    must(call(UNLINKAT, [AT_FDCWD, name(letter).as_ptr() as u64, 0]));
}
fn make(letter: u8) {
    let name = name(letter);
    let name = CStr::from_bytes_with_nul(&name).unwrap_or(c"");
    must(opens(open(name, O_CREAT | O_EXCL | O_RDWR)));
}

pub fn main(start: Start) {
    let base = match start.part {
        b"" | b"what" | b"next" => c"/dev/shm/list_renamed",
        b"root" => c"/a_folder",
        _ => no_such_part(),
    };
    must(call(MKDIRAT, [AT_FDCWD, base.as_ptr() as u64, 0o755]));
    must(call(CHDIR, [base.as_ptr() as u64]));
    let letters = || b'a'..b'a' + FILES as u8;
    // The last one is made first, so a tmpfs lists them by the alphabet, as somebody does who sorts them.
    letters().rev().for_each(make);
    let folder = must(open(c".", O_DIRECTORY));
    let mut shown = Shown([0; 256]);
    // So many that there are some of each kind, whether `.` and `..` come first or not.
    for _ in 0..FILES / 2 {
        shown.next(folder);
    }
    // Where they stand is up to the file system. On a tmpfs the first one is next, and all parts but one leave it alone.
    let mut others = letters().filter(|letter| shown.of(*letter) == 0);
    let next = others.next().unwrap_or(0);
    let [moves, goes, replaced, replaces] = [(); 4].map(|()| others.next().unwrap_or(0));
    let mut seen = letters().filter(|letter| shown.of(*letter) == 1);
    let [seen_moves, seen_replaces] = [(); 2].map(|()| seen.next().unwrap_or(0));
    drop((seen, others));
    let only_the_next = start.part == b"next";
    if only_the_next {
        rename(seen_replaces, next)
    } else {
        rename(seen_moves, b'0');
        rename(moves, b'1');
        remove(goes);
        rename(seen_replaces, replaced);
        rename(replaces, b'2');
        rename(b'2', replaces);
        make(b'3')
    }
    while shown.next(folder) {}

    if start.part == b"what" {
        say(
            b"shown, and then it got another name ",
            shown.of(seen_moves) + shown.of(b'0'),
        );
        say(b"another name first: the old one ", shown.of(moves));
        say(b"  the new one ", shown.of(b'1'));
        say(b"removed first ", shown.of(goes));
        say(b"its name went to another file ", shown.of(replaced));
        say(b"its name was away for a moment ", shown.of(replaces));
        say(b"a new one ", shown.of(b'3'));
    } else {
        let all_touched = [seen_moves, seen_replaces, moves, goes, replaced, replaces];
        let touched = if only_the_next {
            &[seen_replaces, next][..]
        } else {
            &all_touched
        };
        let (mut once, mut all) = (0, 0);
        for letter in letters().filter(|letter| !touched.contains(letter)) {
            all += 1;
            once += i64::from(shown.of(letter) == 1);
        }
        say(b"files that nobody has touched ", all);
        say(b"  they are shown once ", once);
    }
    must(call(CLOSE, [folder]));
    for letter in letters().chain(*b"0123") {
        // Some of them are gone.
        call(UNLINKAT, [AT_FDCWD, name(letter).as_ptr() as u64, 0]);
    }
    must(call(CHDIR, [c"/".as_ptr() as u64]));
    must(call(
        UNLINKAT,
        [AT_FDCWD, base.as_ptr() as u64, AT_REMOVEDIR],
    ));
}
