#![no_std]
#![no_main]

//! What a program does with files, in rounds that all cost the same. So whoever counts can say what one round costs. `/a` is a tree in memory.
//!
//! `file_costs KIND ROUNDS`, or all kinds with a hundred rounds each:
//!
//! - `open`: a file is opened and closed.
//! - `make`: a file is made, closed and removed.
//! - `write`: a page is written to where the file has one already.
//! - `grow`: a page is written to an empty file, and the file is cut to nothing again.
//! - `read`: that page is read.
//! - `across`: as much is read, from the middle of a page to the middle of the next one.
//! - `list`: a folder with five names is listed from its first one to its end.
//! - `long`: the same for a folder with so many names that three calls give them back.
//! - `rename`: a file goes into another folder, and comes back.
//! - `touch`: a page of a file is mapped, read and given back.
//!
//! Each round leaves all as it was.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const FTRUNCATE: u64 = number(77, 46);
const PWRITE64: u64 = number(18, 68);
const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const RENAMEAT2: u64 = number(316, 276);
const PROT_READ: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_FIXED: u64 = 0x10;

/// All of them, in this order.
const KINDS: [(&[u8], fn(u64)); 10] = [
    (b"open", opens_it),
    (b"make", makes),
    (b"write", writes),
    (b"grow", grows),
    (b"read", reads),
    (b"across", reads_across),
    (b"list", lists),
    (b"long", lists_many),
    (b"rename", renames),
    (b"touch", touches),
];

#[repr(C, align(4096))]
struct Page([u8; PAGE]);
/// What is written, and where what is read goes.
static mut HERE: Page = Page([b'x'; PAGE]);
/// A file is mapped here, in the middle of pages that stay. So its page needs no new page table.
static mut THERE: [Page; 3] = [const { Page([1; PAGE]) }; 3];

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
/// It has to be exactly that.
#[track_caller]
fn has_to_be(want: u64, answer: i64) {
    if answer != want as i64 {
        stop(b"  this should be another number: ", answer)
    }
}
fn opened(path: &CStr) -> u64 {
    must(open(path, O_RDWR))
}
fn close(file: u64) {
    must(call(CLOSE, [file]));
}
fn write_a_page(file: u64, place: u64) {
    let from = &raw const HERE as u64;
    let len = PAGE as u64;
    has_to_be(len, call(PWRITE64, [file, from, len, place]));
}

fn opens_it(rounds: u64) {
    for _ in 0..rounds {
        close(opened(c"/a/file"))
    }
}
fn makes(rounds: u64) {
    for _ in 0..rounds {
        close(must(open(c"/a/new", O_RDWR | O_CREAT | O_EXCL)));
        must(call(UNLINKAT, [AT_FDCWD, at(c"/a/new"), 0]));
    }
}
fn writes(rounds: u64) {
    let file = opened(c"/a/file");
    for _ in 0..rounds {
        write_a_page(file, 0)
    }
    close(file)
}
fn grows(rounds: u64) {
    let file = opened(c"/a/empty");
    for _ in 0..rounds {
        write_a_page(file, 0);
        must(call(FTRUNCATE, [file, 0]));
    }
    close(file)
}
fn reads(rounds: u64) {
    reads_from(0, rounds)
}
fn reads_across(rounds: u64) {
    reads_from(PAGE as u64 / 2, rounds)
}
fn reads_from(place: u64, rounds: u64) {
    let file = opened(c"/a/file");
    let (to, len) = (&raw mut HERE as u64, PAGE as u64);
    for _ in 0..rounds {
        has_to_be(len, call(PREAD64, [file, to, len, place]))
    }
    close(file)
}
fn lists(rounds: u64) {
    lists_in(c"/a/five", 1, rounds)
}
fn lists_many(rounds: u64) {
    lists_in(c"/a/many", 3, rounds)
}
/// So many calls give back names, and one more says that there are none.
fn lists_in(path: &CStr, calls: u64, rounds: u64) {
    let folder = must(open(path, O_DIRECTORY));
    let mut to = Memory([0u8; 1024]);
    let to = to.0.as_mut_ptr() as u64;
    for _ in 0..rounds {
        must(call(LSEEK, [folder, 0, 0]));
        for _ in 0..calls {
            if must(call(GETDENTS64, [folder, to, 1024])) == 0 {
                stop(b"  this folder has more names, and its list says ", 0)
            }
        }
        has_to_be(0, call(GETDENTS64, [folder, to, 1024]))
    }
    close(folder)
}
fn renames(rounds: u64) {
    let rename = |from, to| must(call(RENAMEAT2, [AT_FDCWD, at(from), AT_FDCWD, at(to), 0]));
    for _ in 0..rounds {
        rename(c"/a/five/1", c"/a/other");
        rename(c"/a/other", c"/a/five/1");
    }
}
fn touches(rounds: u64) {
    let file = opened(c"/a/file");
    let middle = &raw mut THERE as u64 + PAGE as u64;
    for page in 0..3 {
        // SAFETY: it's this program's own, and nobody else looks at it.
        unsafe { ((middle + (page - 1) * PAGE as u64) as *mut u8).write_volatile(2) }
    }
    for _ in 0..rounds {
        let flags = MAP_PRIVATE | MAP_FIXED;
        let mapped = call(MMAP, [middle, PAGE as u64, PROT_READ, flags, file, 0]);
        has_to_be(middle, mapped);
        // SAFETY: the file is mapped there, and it has a page.
        let first = unsafe { (middle as *const u8).read_volatile() };
        has_to_be(b'x'.into(), first.into());
        must(call(MUNMAP, [middle, PAGE as u64]));
    }
    close(file)
}

/// In the folder with many names there are so many, and the two that every folder has. Each takes 24 bytes of a list.
const MANY: u8 = 100;
fn make(path: &CStr) {
    close(must(open(path, O_RDWR | O_CREAT | O_EXCL)))
}
/// What the kinds need, once.
fn begins() {
    for folder in [c"/a/five", c"/a/many"] {
        must(call(MKDIRAT, [AT_FDCWD, at(folder), 0o755]));
    }
    for n in 0..MANY {
        let mut path = *b"/a/many/00\0";
        path[8] += n / 10;
        path[9] += n % 10;
        make(CStr::from_bytes_until_nul(&path).unwrap_or(c""))
    }
    for name in [
        c"/a/file",
        c"/a/empty",
        c"/a/five/1",
        c"/a/five/2",
        c"/a/five/3",
        c"/a/five/4",
        c"/a/five/5",
    ] {
        make(name)
    }
    let file = opened(c"/a/file");
    write_a_page(file, 0);
    write_a_page(file, PAGE as u64);
    close(file)
}
fn number_in(text: &CStr) -> u64 {
    let digits = text.to_bytes().iter();
    digits.fold(0, |all, digit| 10 * all + u64::from(digit - b'0'))
}

pub fn main(start: Start) {
    let mut words = start.arguments().skip(1);
    let wanted = words.next().map(CStr::to_bytes);
    let rounds = words.next().map_or(100, number_in);
    begins();
    let mut ran = 0;
    for (kind, does) in KINDS {
        if wanted.is_none_or(|wanted| wanted == kind) {
            does(rounds);
            ran += 1
        }
    }
    say(b"kinds of which every round went well: ", ran)
}
