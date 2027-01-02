#![no_std]
#![no_main]

//! Two mappings lie side by side, and show two pages of one file that follow each other. Are they one mapping, if each comes from an open file of
//! its own? mmap(2) doesn't say.
//!
//! mremap(2) says it: what it makes longer has to be one mapping, or it's EFAULT.
//!
//! **Each time their rights have changed once, and back.** Linux 6.12 joins two neighbours from a container's image only then, also if both come from one open
//! file. With `memory` the file is one in `/dev/shm`, and the program asks about two that nobody has touched since as well.
//!
//! It also asks what remains of that after a `close`, and in a child.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MREMAP: u64 = number(25, 216);
const MAY_MOVE: u64 = 1;
const P: u64 = PAGE as u64;
const READS: u64 = 1;
const SHARES: u64 = 1;
const PRIVATE: u64 = 2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const FTRUNCATE: u64 = number(77, 46);
const MADE: &CStr = c"/dev/shm/opened_twice";

/// Which file it is, and whether the rights change before the question.
#[derive(Clone, Copy)]
struct Asks {
    path: &'static CStr,
    changes: bool,
    kind: u64,
}
impl Asks {
    /// Each time it's another open file.
    fn file(self) -> u64 {
        must(open(self.path, 0))
    }
    /// The file's page `nr` comes to the page `nr` of this place.
    fn shows(self, at: u64, nr: u64, file: u64) {
        let how = self.kind | FIXED;
        must(call(MMAP, [at + nr * P, P, READS, how, file, nr * P]));
    }
    /// Makes both pages longer by one.
    fn say_one(self, words: &[u8], at: u64) {
        if self.changes {
            must(call(MPROTECT, [at, P, 0]));
            must(call(MPROTECT, [at, P, READS]));
        }
        say_longer(words, at)
    }
}
fn close(file: u64) {
    must(call(CLOSE, [file]));
}
/// A place for four pages, and nothing is there.
fn place() -> u64 {
    let at = must(call(MMAP, [0, 4 * P, 0, PRIVATE | ANONYMOUS, u64::MAX, 0]));
    must(call(MUNMAP, [at, 4 * P]));
    at
}
fn say_longer(words: &[u8], at: u64) {
    let answer = call(MREMAP, [at, 2 * P, 3 * P, MAY_MOVE]);
    let (at, pages) = if answer < 0 {
        (at, 4)
    } else {
        (answer as u64, 3)
    };
    say(words, answer.min(0));
    must(call(MUNMAP, [at, pages * P]));
}

fn asks(it: Asks) {
    let (one, other) = (it.file(), it.file());

    let at = place();
    it.shows(at, 0, one);
    it.shows(at, 1, one);
    it.say_one(b"  from one open file ", at);

    let same = must(call(DUP, [one]));
    let at = place();
    it.shows(at, 0, one);
    it.shows(at, 1, same);
    it.say_one(b"  from it and its `dup` ", at);
    close(same);

    let at = place();
    it.shows(at, 0, one);
    it.shows(at, 1, other);
    it.say_one(b"  from two open files ", at);

    let at = place();
    it.shows(at, 1, other);
    it.shows(at, 0, one);
    it.say_one(b"  the second one first ", at);

    let at = place();
    it.shows(at, 0, one);
    close(one);
    let again = it.file();
    say(b"  its number is given again ", is(again as i64, one));
    it.shows(at, 1, again);
    it.say_one(b"  closed, and opened again ", at);

    let at = place();
    it.shows(at, 0, other);
    it.shows(at, 1, other);
    must(call(MPROTECT, [at, P, 0]));
    say_longer(b"  one may be read, the other one not ", at);

    let at = place();
    it.shows(at, 0, other);
    it.shows(at, 1, other);
    close(other);
    it.say_one(b"  closed after both ", at);

    let (one, other) = (it.file(), it.file());
    let at = place();
    it.shows(at, 0, one);
    let child = fork();
    if child == 0 {
        // The same open file, in another process.
        it.shows(at, 1, one);
        it.say_one(b"  a child goes on where its parent was ", at);
        exit(0)
    }
    ended(child, 0);
    it.shows(at, 1, other);
    it.say_one(b"  its parent takes the other open file ", at);
    for file in [one, other, again] {
        close(file)
    }
}
pub fn main(start: Start) {
    let is_in_memory = match start.part {
        b"" => false,
        b"memory" => true,
        _ => no_such_part(),
    };
    let path = if is_in_memory {
        MADE
    } else {
        c"/proc/self/exe"
    };
    if is_in_memory {
        let file = must(open(path, O_CREAT | O_EXCL | O_RDWR));
        must(call(FTRUNCATE, [file, 4 * P]));
        close(file)
    }
    for (kind, name) in [(PRIVATE, &b"private"[..]), (SHARES, b"shared")] {
        title(name);
        let it = |changes| Asks {
            path,
            changes,
            kind,
        };
        asks(it(true));
        if is_in_memory {
            title(b"  and nobody has changed their rights:");
            asks(it(false))
        }
    }
    exit(0)
}
