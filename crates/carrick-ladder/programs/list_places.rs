#![no_std]
#![no_main]

//! Where a list of a folder in memory ends, if somebody goes back to a place in it, and the folder has changed: getdents64(2), one name in each call,
//! lseek(2), rename(2), unlink(2). `list_and_change` asks what else a changing folder shows.
//!
//! **What the pages don't say:** a name that is new is shown if it was there at the first read. Going back to the beginning asks that anew, and going to a
//! place in the middle doesn't.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const LSEEK: u64 = number(8, 62);

/// A name of this program: one letter, and a number of three digits.
#[derive(Clone, Copy, PartialEq)]
struct Name([u8; 5]);
impl Name {
    fn new(letter: u8, number: u64) -> Name {
        let digit = |of: u64| b'0' + (number / of % 10) as u8;
        Name([letter, digit(100), digit(10), digit(1), 0])
    }
    fn at(&self) -> u64 {
        self.0.as_ptr() as u64
    }
}
fn has(name: Name) {
    let file = must(call(OPENAT, [AT_FDCWD, name.at(), O_CREAT | O_RDWR, 0o644]));
    must(call(CLOSE, [file]));
}
fn goes(name: Name) {
    must(call(UNLINKAT, [AT_FDCWD, name.at(), 0]));
}
fn renames(from: Name, to: Name) {
    must(call(RENAMEAT2, [AT_FDCWD, from.at(), AT_FDCWD, to.at(), 0]));
}
/// Goes into a new folder that has the files `f001` and so on.
fn stands_in(path: &CStr, files: u64) {
    must(call(MKDIRAT, [AT_FDCWD, path.as_ptr() as u64, 0o755]));
    must(call(CHDIR, [path.as_ptr() as u64]));
    for n in 1..=files {
        has(Name::new(b'f', n))
    }
}

/// The folder where the process is, open.
struct List(u64);
impl List {
    fn new() -> List {
        List(must(open(c".", O_DIRECTORY)))
    }
    /// The next name, and the place behind it. No more than one fits.
    fn next(&self) -> Option<(Name, u64)> {
        loop {
            let mut one = Memory([0u8; 32]);
            let to = one.0.as_mut_ptr() as u64;
            if must(call(GETDENTS64, [self.0, to, 32])) == 0 {
                return None;
            }
            // getdents64(2): two numbers of 8 bytes, the entry's length, its kind, and its name.
            let one = one.0;
            if one[19] != b'.' {
                let place = core::array::from_fn(|n| one[8 + n]);
                let place = u64::from_le_bytes(place);
                return Some((Name([one[19], one[20], one[21], one[22], 0]), place));
            }
        }
    }
    /// How many names are still to come.
    fn rest(&self) -> i64 {
        core::iter::from_fn(|| self.next()).count() as i64
    }
    /// How often this one is still to come.
    fn rest_has(&self, name: Name) -> i64 {
        let all = core::iter::from_fn(|| self.next());
        all.filter(|(its, _)| *its == name).count() as i64
    }
    fn goes_to(&self, place: u64) {
        must(call(LSEEK, [self.0, place, 0]));
    }
    fn close(self) {
        must(call(CLOSE, [self.0]));
    }
}

pub fn main(start: Start) {
    match start.part {
        b"" => places(),
        b"gone" => one_goes(),
        _ => no_such_part(),
    }
}
fn places() {
    let new = Name::new(b'n', 1);
    title(b"a name that comes after the open:");
    stands_in(c"/a/opened", 3);
    let list = List::new();
    has(new);
    say(b"  before the first read, it's shown ", list.rest_has(new));
    list.close();
    goes(new);
    let list = List::new();
    must(i64::from(list.next().is_none()).wrapping_neg());
    has(new);
    say(b"  after the first read, it's shown ", list.rest_has(new));
    say(b"  once more at the end ", list.rest_has(new));
    list.goes_to(0);
    say(b"  from the beginning again ", list.rest_has(new));
    list.close();
    goes(new);

    title(b"back to a place in the middle:");
    let list = List::new();
    let Some((_, place)) = list.next() else {
        stop(b"  there is no name: ", 0)
    };
    say(b"  the others ", list.rest());
    has(new);
    list.goes_to(place);
    say(b"  the others, and one is new ", list.rest());
    list.goes_to(0);
    say(b"  all of them ", list.rest());
    list.close();
    goes(new);

    title(b"what hasn't come yet:");
    let list = List::new();
    let Some((first, _)) = list.next() else {
        stop(b"  there is no name: ", 0)
    };
    let Some(other) = [1, 2]
        .map(|n| Name::new(b'f', n))
        .into_iter()
        .find(|it| *it != first)
    else {
        stop(b"  there is no other name: ", 0)
    };
    renames(other, new);
    say(b"  it has another name, and the others are ", list.rest());
    list.close();
}
/// The list stands right before a file that somebody removes. Each of the others may come once more or not, and that is up to the file system.
fn one_goes() {
    title(b"what hasn't come yet goes:");
    stands_in(c"/a/opened", 3);
    let list = List::new();
    must(i64::from(list.next().is_none()).wrapping_neg());
    goes(first_left(&list));
    say(b"  one of them has gone, and the others are ", list.rest());
    list.close();
}
/// One of the files that the list still has to show, but not the next one.
fn first_left(list: &List) -> Name {
    let Some((_, place)) = list.next() else {
        stop(b"  there is no name: ", 0)
    };
    let Some((name, _)) = list.next() else {
        stop(b"  there is no name: ", 0)
    };
    list.goes_to(place);
    name
}
