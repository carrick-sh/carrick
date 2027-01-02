#![no_std]
#![no_main]

//! `MAP_POPULATE` and `MAP_LOCKED` of mmap(2), and with `populate advice` what madvise(2) has like them: the pages come in the call itself.
//! mincore(2) says which are there. `populate shared` has those of a file that others see, and `populate wiped` is about
//! `MADV_WIPEONFORK`, after the calls that change a mapping.
//!
//! **What the pages don't say:** which kind of touch brings a page. A private page that may be written comes as if somebody had written
//! there, so it's the program's own at once, also over a file. All others come as if somebody had read them. And it ends at the first
//! page that can't come, such as one behind the end of a file, and says nothing of it.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MREMAP: u64 = number(25, 216);
const MINCORE: u64 = number(27, 232);
const MADVISE: u64 = number(28, 233);
const PWRITE64: u64 = number(18, 68);
const FTRUNCATE: u64 = number(77, 46);
const UNLINKAT: u64 = number(263, 35);

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const ONLY_READ: u64 = 1;
const READ_WRITE: u64 = 3;
/// mmap(2) has the names.
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const LOCKED: u64 = 0x2000;
const NORESERVE: u64 = 0x4000;
const POPULATE: u64 = 0x8000;
const NONBLOCK: u64 = 0x1_0000;
/// madvise(2) has these.
const DOFORK: u64 = 11;
const DONTFORK: u64 = 10;
const WIPEONFORK: u64 = 18;
const KEEPONFORK: u64 = 19;
const POPULATE_READ: u64 = 22;
const POPULATE_WRITE: u64 = 23;

#[track_caller]
fn map(file: u64, pages: u64, rights: u64, flags: u64) -> u64 {
    must(call(MMAP, [0, pages * P, rights, flags, file, 0]))
}
/// New memory without a file.
#[track_caller]
fn zeros(pages: u64, rights: u64, flags: u64) -> u64 {
    map(u64::MAX, pages, rights, flags | ANONYMOUS)
}
fn put(at: u64, letter: u8) {
    // SAFETY: a mapping of ours that may be written.
    unsafe { (at as *mut u8).write_volatile(letter) }
}
fn protect(at: u64, pages: u64, rights: u64) {
    must(call(MPROTECT, [at, pages * P, rights]));
}
fn advise(at: u64, pages: u64, advice: u64) -> i64 {
    call(MADVISE, [at, pages * P, advice])
}
/// A sign for each page: 1 if it's in memory, 0 if it isn't, and `-` if nothing is mapped there.
fn there(words: &[u8], at: u64, pages: u64) {
    let mut line = [b' '; 100];
    line[..words.len()].copy_from_slice(words);
    for page in 0..pages {
        let mut said = 0u8;
        let answer = call(MINCORE, [at + page * P, P, &raw mut said as u64]);
        line[words.len() + page as usize] = match (answer, said & 1) {
            (0, 0) => b'0',
            (0, _) => b'1',
            _ => b'-',
        }
    }
    title(&line[..words.len() + pages as usize])
}
/// A file in memory, so long. Its name is gone at once. It has one page at its beginning, with an `f`, and behind it a hole.
#[track_caller]
fn new(path: &CStr, pages: u64) -> u64 {
    let file = must(open(path, O_CREAT | O_EXCL | O_RDWR));
    must(call(UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0]));
    must(call(FTRUNCATE, [file, pages * P]));
    writes(file, b'f');
    file
}
fn writes(file: u64, letter: u8) {
    must(call(PWRITE64, [file, &raw const letter as u64, 1, 0]));
}
fn blocks(file: u64) -> i64 {
    match Stat::opened(file) {
        Ok(stat) => stat.blocks,
        Err(why) => why,
    }
}
/// What a new child finds, and which pages are there.
fn in_a_child(at: u64, pages: u64) {
    let child = fork();
    if child == 0 {
        there(b"  a child's pages ", at, pages);
        see(b"  they hold ", at, pages);
        exit(0)
    }
    ended(child, 0)
}

fn by_mmap() {
    title(b"new memory of this program's own");
    for (words, rights, flags) in [
        (&b"  nothing asked "[..], READ_WRITE, 0),
        (b"  POPULATE ", READ_WRITE, POPULATE),
        (
            b"  POPULATE and NORESERVE ",
            READ_WRITE,
            POPULATE | NORESERVE,
        ),
        (b"  POPULATE and NONBLOCK ", READ_WRITE, POPULATE | NONBLOCK),
        (b"  NONBLOCK alone ", READ_WRITE, NONBLOCK),
        (b"  POPULATE, only to read ", ONLY_READ, POPULATE),
        (b"  POPULATE, without any right ", NONE, POPULATE),
        (b"  LOCKED ", READ_WRITE, LOCKED),
        (b"  LOCKED and NONBLOCK ", READ_WRITE, LOCKED | NONBLOCK),
        (
            b"  LOCKED, POPULATE and NONBLOCK ",
            READ_WRITE,
            LOCKED | POPULATE | NONBLOCK,
        ),
    ] {
        let at = zeros(3, rights, PRIVATE | flags);
        there(words, at, 3)
    }
    title(b"and with a child afterwards");
    let at = zeros(3, READ_WRITE, PRIVATE | POPULATE);
    in_a_child(at, 3);
    there(b"  its parent's ", at, 3);

    title(b"shared memory");
    there(b"  nothing asked ", zeros(3, READ_WRITE, SHARED), 3);
    there(b"  POPULATE ", zeros(3, READ_WRITE, SHARED | POPULATE), 3);
    there(
        b"  POPULATE, only to read ",
        zeros(3, ONLY_READ, SHARED | POPULATE),
        3,
    );

    title(b"over the second of three pages");
    let at = zeros(3, READ_WRITE, PRIVATE);
    must(call(
        MMAP,
        [
            at + P,
            P,
            READ_WRITE,
            PRIVATE | ANONYMOUS | FIXED | POPULATE,
            u64::MAX,
            0,
        ],
    ));
    there(b"  there is ", at, 3)
}
fn of_a_file() {
    title(b"a file of four pages with only the first one, mapped for this program alone");
    let file = new(c"/dev/shm/populate-private", 4);
    say(b"  its blocks ", blocks(file));
    let lazy = map(file, 4, READ_WRITE, PRIVATE);
    let eager = map(file, 4, READ_WRITE, PRIVATE | POPULATE);
    let reader = map(file, 4, ONLY_READ, PRIVATE | POPULATE);
    there(b"  POPULATE ", eager, 4);
    // Once the file says something else, only a page of the program's own still has what was there.
    writes(file, b'g');
    see(b"  the file changes, and there is ", eager, 4);
    see(b"  for a mapping only to read ", reader, 4);
    see(b"  without POPULATE ", lazy, 4);

    title(b"two pages more than the file has");
    let file = new(c"/dev/shm/populate-short", 2);
    let at = map(file, 4, READ_WRITE, PRIVATE | POPULATE);
    there(b"  there is ", at, 2);
}
fn by_advice() {
    title(b"each for three pages");
    for (words, advice) in [
        (&b"  READ "[..], POPULATE_READ),
        (b"  WRITE ", POPULATE_WRITE),
    ] {
        let at = zeros(3, READ_WRITE, PRIVATE);
        say(words, advise(at, 3, advice));
        there(b"    there is ", at, 3);
        say(b"    a length of 0 ", advise(at, 0, advice));
        say(b"    the kernel's half ", advise(KERNELS, 1, advice));
        let at = zeros(3, READ_WRITE, SHARED);
        say(b"    shared ", advise(at, 3, advice));
        there(b"    there is ", at, 3);

        let at = zeros(3, READ_WRITE, PRIVATE);
        must(call(MUNMAP, [at + P, P]));
        say(b"    over a hole ", advise(at, 3, advice));
        there(b"    there is ", at, 3);
        for (words, rights) in [
            (&b"    one without any right "[..], NONE),
            (b"    one only to read ", ONLY_READ),
        ] {
            let at = zeros(3, READ_WRITE, PRIVATE);
            protect(at + P, 1, rights);
            say(words, advise(at, 3, advice));
            there(b"    there is ", at, 3)
        }
        let at = map(new(c"/dev/shm/populate-advice", 2), 4, READ_WRITE, PRIVATE);
        say(b"    past the end of a file ", advise(at, 4, advice));
        there(b"    there is ", at, 2);
        let at = map(new(c"/dev/shm/populate-advice", 2), 2, ONLY_READ, PRIVATE);
        say(b"    a file, only to read ", advise(at, 2, advice));
        let file = new(c"/dev/shm/populate-advice", 2);
        let at = map(file, 2, READ_WRITE, PRIVATE);
        say(
            b"    a file, for this program alone ",
            advise(at, 2, advice),
        );
        writes(file, b'g');
        see(b"    the file changes, and there is ", at, 2)
    }
    title(b"what already is there stays");
    let at = zeros(2, READ_WRITE, PRIVATE);
    put(at, b'a');
    say(b"  WRITE ", advise(at, 2, POPULATE_WRITE));
    say(b"  READ ", advise(at, 2, POPULATE_READ));
    see(b"  there is ", at, 2);
}
/// What others see of a file is asked with a mapping that may write to it too.
fn of_a_shared_file() {
    title(b"a file of four pages with only the first one, shared");
    let file = new(c"/dev/shm/populate-shared", 4);
    there(b"  nothing asked ", map(file, 4, READ_WRITE, SHARED), 4);
    say(b"  its blocks ", blocks(file));
    let at = map(file, 4, READ_WRITE, SHARED | POPULATE);
    there(b"  POPULATE ", at, 4);
    say(b"  its blocks ", blocks(file));
    title(b"two pages more than the file has");
    for (words, advice) in [
        (&b"  READ "[..], POPULATE_READ),
        (b"  WRITE ", POPULATE_WRITE),
    ] {
        let file = new(c"/dev/shm/populate-shared", 2);
        let at = map(file, 4, READ_WRITE, SHARED);
        say(words, advise(at, 4, advice));
        there(b"    there is ", at, 2);
        say(b"    its blocks ", blocks(file));
        protect(at, 4, ONLY_READ);
        say(b"    only to read ", advise(at, 2, advice))
    }
    title(b"what can't be wiped");
    let at = map(file, 1, READ_WRITE, SHARED);
    say(b"  the answer ", advise(at, 1, WIPEONFORK));
    say(b"  KEEPONFORK ", advise(at, 1, KEEPONFORK))
}
fn wiped() {
    let letters = |pages: u64| {
        let at = zeros(pages, READ_WRITE, PRIVATE);
        for page in 0..pages {
            put(at + page * P, b'a' + page as u8)
        }
        at
    };
    title(b"WIPEONFORK for the second of three pages");
    let at = letters(3);
    say(b"  the answer ", advise(at + P, 1, WIPEONFORK));
    in_a_child(at, 3);
    there(b"  its parent's ", at, 3);
    see(b"  they hold ", at, 3);

    title(b"and then other rights");
    protect(at, 3, ONLY_READ);
    in_a_child(at, 3);
    title(b"without any right, until the child has some again");
    protect(at, 3, NONE);
    let child = fork();
    if child == 0 {
        protect(at, 3, READ_WRITE);
        see(b"  it finds ", at, 3);
        exit(0)
    }
    ended(child, 0);

    title(b"it moves, and gets longer");
    let at = letters(1);
    say(b"  the answer ", advise(at, 1, WIPEONFORK));
    let at = must(call(MREMAP, [at, P, 3 * P, 1, 0]));
    put(at + P, b'b');
    see(b"  there is ", at, 3);
    in_a_child(at, 3);

    title(b"DONTFORK too");
    let at = letters(3);
    say(
        b"  WIPEONFORK for the first two ",
        advise(at, 2, WIPEONFORK),
    );
    say(b"  DONTFORK for the last two ", advise(at + P, 2, DONTFORK));
    in_a_child(at, 3);
    say(b"  DOFORK for all ", advise(at, 3, DOFORK));
    in_a_child(at, 3);
    say(b"  KEEPONFORK for the first ", advise(at, 1, KEEPONFORK));
    in_a_child(at, 3);

    title(b"what can't be wiped");
    let file = new(c"/dev/shm/populate-wiped", 1);
    let at = map(file, 1, READ_WRITE, PRIVATE);
    say(
        b"  a file, for this program alone ",
        advise(at, 1, WIPEONFORK),
    );
    say(b"  KEEPONFORK ", advise(at, 1, KEEPONFORK));
    title(b"the first of three pages can, and the second is shared");
    let at = letters(3);
    must(call(
        MMAP,
        [
            at + P,
            P,
            READ_WRITE,
            SHARED | ANONYMOUS | FIXED,
            u64::MAX,
            0,
        ],
    ));
    put(at + P, b'b');
    say(b"  the answer ", advise(at, 3, WIPEONFORK));
    in_a_child(at, 3);

    title(b"more pages than lie in one page table");
    let at = zeros(1500, READ_WRITE, PRIVATE);
    for page in 0..1500 {
        put(at + page * P, b'm')
    }
    say(b"  the answer ", advise(at + P, 1498, WIPEONFORK));
    let child = fork();
    if child == 0 {
        // SAFETY: they are mapped, and may be read.
        let kept =
            (0..1500).filter(|page| unsafe { ((at + page * P) as *const u8).read_volatile() } != 0);
        say(b"  so many still hold something ", kept.count() as i64);
        exit(0)
    }
    ended(child, 0);
}

pub fn main(start: Start) {
    match start.part {
        b"" => {
            by_mmap();
            of_a_file()
        }
        b"advice" => by_advice(),
        b"shared" => of_a_shared_file(),
        b"wiped" => wiped(),
        _ => no_such_part(),
    }
}
