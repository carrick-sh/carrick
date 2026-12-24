#![no_std]
#![no_main]

//! mprotect(2): what a program may do with its pages. The page doesn't say what holds after a range that runs into a hole, nor which of
//! two mistakes wins. Real Linux has answered that.
//!
//! - `mprotect` asks about memory that a program has for itself.
//! - `mprotect kinds` asks about memory that grows downwards, and about memory that a child has together with its parent.
//! - `mprotect file` asks about a file that it may only read.
//!
//! Whether a page may be read, written or run is for a child to find out, because a page that may not be used ends whoever tries.
//! Whether a page can be run that may only be read is for the CPU to say, so nobody asks that here, and nobody asks for PROT_EXEC
//! alone. ENOMEM for too many ranges depends on the machine.

use core::ffi::CStr;

mod shared;
use shared::*;

const MUNMAP: u64 = number(11, 215);

const NONE: u64 = 0;
const READ: u64 = 1;
const WRITE: u64 = 2;
const EXEC: u64 = 4;
const PROT_SEM: u64 = 8;
const PROT_GROWSDOWN: u64 = 1 << 24;
const PROT_GROWSUP: u64 = 1 << 25;

const PRIVATE_ANONYMOUS: u64 = 0x22;
const SHARED_ANONYMOUS: u64 = 0x21;
/// So many pages, one after the other, that may be read and written.
fn pages(count: usize, kind: u64) -> u64 {
    let len = (count * PAGE) as u64;
    must(call(MMAP, [0, len, READ | WRITE, kind, u64::MAX, 0]))
}
fn unmap(at: u64, count: usize) {
    must(call(MUNMAP, [at, (count * PAGE) as u64]));
}
fn mprotect(at: u64, len: u64, rights: u64) -> i64 {
    call(MPROTECT, [at, len, rights])
}
/// Which page of a row that is.
fn page(at: u64, which: usize) -> u64 {
    at + (which * PAGE) as u64
}

/// What a child does with a page.
#[derive(Clone, Copy)]
enum Does {
    Read,
    Write,
    Run,
}
/// 0 if a child can do that, and otherwise the signal that has ended it.
fn a_child(does: Does, at: u64) -> i64 {
    let child = fork();
    if child == 0 {
        // SAFETY: the page is there, and it has `ret` wherever somebody runs it. If this isn't allowed, the child ends, as it should.
        unsafe {
            match does {
                Does::Read => _ = (at as *const u8).read_volatile(),
                Does::Write => (at as *mut u8).write_volatile(RETURNS[0]),
                Does::Run => core::mem::transmute::<u64, extern "C" fn()>(at)(),
            }
        }
        exit(0)
    }
    // Whether there is a core dump is for the machine to say. That is the bit 128.
    (end_of(child) & !128).into()
}
/// The CPU's way back from a function.
#[cfg(target_arch = "x86_64")]
const RETURNS: [u8; 4] = [0xc3; 4];
#[cfg(target_arch = "aarch64")]
const RETURNS: [u8; 4] = 0xd65f_03c0u32.to_le_bytes();
/// Every page here begins with a way back, so that somebody can run it. On arm64 the CPU has to hear of new code: it is written
/// before anybody has run anything there.
fn fill(at: u64, count: usize) {
    for which in 0..count {
        // SAFETY: the page is this program's own, and may be written.
        unsafe { (page(at, which) as *mut [u8; 4]).write_volatile(RETURNS) }
    }
}
/// What a child can do there. A page that can be run without the right to that isn't told here.
fn say_can(at: u64) {
    say(
        b"    a child reads, and ends with ",
        a_child(Does::Read, at),
    );
    say(b"    a child writes ", a_child(Does::Write, at));
}

fn each_right() {
    let at = pages(1, PRIVATE_ANONYMOUS);
    fill(at, 1);
    for (words, rights) in [
        (&b"PROT_READ "[..], READ),
        (b"PROT_NONE ", NONE),
        (b"PROT_READ and PROT_WRITE ", READ | WRITE),
        // "On some hardware architectures, PROT_WRITE implies PROT_READ." These two are such.
        (b"PROT_WRITE ", WRITE),
        (b"PROT_READ and PROT_SEM ", READ | PROT_SEM),
        (b"PROT_NONE again ", NONE),
        (b"PROT_READ and PROT_EXEC ", READ | EXEC),
        (b"all three ", READ | WRITE | EXEC),
        (b"what it has already ", READ | WRITE | EXEC),
    ] {
        say(words, mprotect(at, PAGE as u64, rights));
        say_can(at);
        if rights & EXEC != 0 {
            say(b"    a child runs it ", a_child(Does::Run, at));
        }
    }
    // SAFETY: it may be read again.
    let bytes = unsafe { (at as *const [u8; 4]).read_volatile() };
    say(
        b"  what was in it is still there ",
        (bytes == RETURNS).into(),
    );
    unmap(at, 1);
}
/// addr has to be at the beginning of a page. The length goes up to whole pages.
fn lengths() {
    let at = pages(3, PRIVATE_ANONYMOUS);
    let len = PAGE as u64;
    for (words, begin, size) in [
        (&b"no length "[..], at, 0),
        (b"1 byte ", at, 1),
        (b"a page and a byte ", at, len + 1),
        (b"3 pages ", at, 3 * len),
    ] {
        must(mprotect(at, 3 * len, READ | WRITE));
        say(words, mprotect(begin, size, READ));
        for (words, which) in [
            (&b"    a child writes to the first page "[..], 0),
            (b"    to the second ", 1),
            (b"    to the third ", 2),
        ] {
            say(words, a_child(Does::Write, page(at, which)));
        }
    }
    must(mprotect(at, 3 * len, READ | WRITE));
    title(b"an address in the middle of a page");
    say(b"  one byte ", mprotect(at + 1, 1, READ));
    say(b"  no length ", mprotect(at + 1, 0, READ));
    say(b"  half a page ", mprotect(at + len / 2, len / 2, READ));
    say_can(at);
    // A range that ends below 2^64 would go on through whatever is above, and that is another place each time.
    title(b"too long");
    for (words, size) in [
        (&b"  2^64 - 1 "[..], u64::MAX),
        (b"  2^64 - 4096 ", len.wrapping_neg()),
        (b"  up to address 0 ", at.wrapping_neg()),
    ] {
        say(words, mprotect(at, size, READ | WRITE));
    }
    title(b"no memory of this program");
    say(b"  address 0 ", mprotect(0, len, READ));
    say(b"  address 0, no length ", mprotect(0, 0, READ));
    let kernels = KERNELS & !(len - 1);
    say(b"  the kernel's memory ", mprotect(kernels, len, READ));
    say(
        b"  the kernel's memory, no length ",
        mprotect(kernels, 0, READ),
    );
    unmap(at, 3);
}
/// Only the page in the middle changes, and then all of them have the same again.
fn a_part() {
    let at = pages(3, PRIVATE_ANONYMOUS);
    let len = PAGE as u64;
    say(
        b"the middle one of three pages, PROT_READ ",
        mprotect(page(at, 1), len, READ),
    );
    for which in 0..3 {
        say(b"  a child writes to page ", which as i64);
        say(b"    and ends with ", a_child(Does::Write, page(at, which)));
    }
    say(
        b"all three at once, and they differ ",
        mprotect(at, 3 * len, READ | WRITE),
    );
    say(
        b"  a child writes to the middle one ",
        a_child(Does::Write, page(at, 1)),
    );
    unmap(at, 3);
}
/// "Apply the protection mode down to the beginning of a mapping that grows downward", or up to the end of one that grows upwards.
/// Linux has no mappings of the second kind on these CPUs.
fn up_to_the_end(kind: u64) {
    let len = PAGE as u64;
    for (words, grows) in [
        (
            &b"  the middle one, PROT_READ and PROT_GROWSDOWN "[..],
            PROT_GROWSDOWN,
        ),
        (
            b"  the middle one, PROT_READ and PROT_GROWSUP ",
            PROT_GROWSUP,
        ),
    ] {
        let at = pages(3, kind);
        say(words, mprotect(page(at, 1), len, READ | grows));
        for which in 0..3 {
            say(b"    a child writes to page ", which as i64);
            say(
                b"      and ends with ",
                a_child(Does::Write, page(at, which)),
            );
        }
        unmap(at, 3);
    }
}
/// The page doesn't say what becomes of the pages before a hole.
fn holes() {
    let len = PAGE as u64;
    let say_each = |at: u64| {
        say(
            b"    a child writes before the hole ",
            a_child(Does::Write, page(at, 0)),
        );
        say(b"    and behind it ", a_child(Does::Write, page(at, 2)));
    };
    let at = pages(3, PRIVATE_ANONYMOUS);
    unmap(page(at, 1), 1);
    title(b"two pages, and a hole between them");
    say(b"  all of it, PROT_READ ", mprotect(at, 3 * len, READ));
    say_each(at);
    must(mprotect(at, len, READ | WRITE));
    say(b"  from the hole on ", mprotect(page(at, 1), 2 * len, READ));
    say_each(at);
    say(b"  only the hole ", mprotect(page(at, 1), len, READ));
    say(b"  up to the hole ", mprotect(at, len, READ));
    say_each(at);
    unmap(at, 1);
    unmap(page(at, 2), 1);
}
/// Rights that there aren't, and which of two mistakes wins.
fn wrong_rights() {
    let at = pages(1, PRIVATE_ANONYMOUS);
    let len = PAGE as u64;
    title(b"each bit of the rights, with PROT_READ and PROT_WRITE");
    // The page doesn't have the bits 4 to 6, and what they are depends on the CPU.
    for bit in (3..4).chain(7..24).chain(26..34) {
        say(b"  bit ", bit);
        say(b"    ", mprotect(at, len, READ | WRITE | 1 << bit));
    }
    let both = PROT_GROWSUP | PROT_GROWSDOWN;
    say(
        b"PROT_GROWSUP and PROT_GROWSDOWN ",
        mprotect(at, len, READ | both),
    );
    const WRONG: u64 = 1 << 20;
    title(b"a wrong right");
    say(b"  no length ", mprotect(at, 0, READ | WRONG));
    say(b"  a wrong address ", mprotect(at + 1, len, READ | WRONG));
    say_can(at);
    unmap(at, 1);
    title(b"where nothing is");
    say(b"  a page ", mprotect(at, len, READ));
    say(b"  no length ", mprotect(at, 0, READ));
    say(b"  a wrong address ", mprotect(at + 1, len, READ));
    say(b"  a wrong right ", mprotect(at, len, READ | WRONG));
}
/// A child has a copy of its parent's rights, also for memory that both have together.
fn a_child_has_its_own(kind: u64) {
    let len = PAGE as u64;
    let at = pages(1, kind);
    let child = fork();
    if child == 0 {
        say(
            b"  a child takes its right to write ",
            mprotect(at, len, READ),
        );
        say_can(at);
        exit(0)
    }
    ended(child, 0);
    title(b"  its parent");
    say_can(at);
    must(mprotect(at, len, NONE));
    title(b"  a child of one that has no right there");
    say_can(at);
    unmap(at, 1);
}
static CONSTANT: [u8; PAGE] = [0; PAGE];
/// Every page of a program, also one with its code: "it is always permissible". The page has its bytes from a file, and the file is
/// as before.
fn what_the_program_came_with() {
    let len = PAGE as u64;
    let code = main as *const () as u64;
    let constant = &raw const CONSTANT as u64;
    for (words, at) in [
        (&b"the program's code"[..], code),
        (b"what it may only read", constant),
    ] {
        let at = at & !(len - 1);
        title(words);
        say(b"  a child writes ", a_child(Does::Write, at));
        let child = fork();
        if child == 0 {
            say(
                b"  another one gets the right ",
                mprotect(at, len, READ | WRITE | EXEC),
            );
            // SAFETY: nobody runs or reads the first byte of this page any more, or it is written as it was.
            unsafe {
                let first = (at as *const u8).read_volatile();
                (at as *mut u8).write_volatile(first)
            }
            title(b"  and writes");
            exit(0)
        }
        ended(child, 0);
        say(b"  its parent still can't ", a_child(Does::Write, at));
    }
}

/// The page's example for EACCES: nobody gets the right to write to a file that they have opened only for reading. A private copy of
/// it is their own.
fn files(path: &CStr) {
    const AT_FDCWD: u64 = -100i64 as u64;
    const MAP_SHARED: u64 = 1;
    const MAP_PRIVATE: u64 = 2;
    let len = PAGE as u64;
    let file = must(call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, 0]));
    for (words, kind) in [
        (&b"a file that is open for reading, shared "[..], MAP_SHARED),
        (b"private ", MAP_PRIVATE),
    ] {
        let at = must(call(MMAP, [0, len, READ, kind, file, 0]));
        title(words);
        for (words, rights) in [
            (&b"  PROT_READ and PROT_WRITE "[..], READ | WRITE),
            (b"  PROT_NONE ", NONE),
            (b"  PROT_WRITE ", WRITE),
            (b"  PROT_READ ", READ),
        ] {
            say(words, mprotect(at, len, rights));
            say_can(at);
        }
        unmap(at, 1);
    }
}

fn main(start: Start) {
    // As `no_core_dumps`, but this program does without. `prctl` comes a slice later than `mprotect`, and it only spares the machine work.
    call(PRCTL, [PR_SET_DUMPABLE, 0]);
    match start.part {
        b"" => {
            each_right();
            lengths();
            a_part();
            title(b"three pages that don't grow");
            up_to_the_end(PRIVATE_ANONYMOUS);
            holes();
            wrong_rights();
            title(b"a page of its own");
            a_child_has_its_own(PRIVATE_ANONYMOUS);
            what_the_program_came_with();
        }
        b"file" => files(start.path),
        b"kinds" => {
            const MAP_GROWSDOWN: u64 = 0x100;
            title(b"three pages that grow downwards");
            up_to_the_end(PRIVATE_ANONYMOUS | MAP_GROWSDOWN);
            title(b"a page that both have together");
            a_child_has_its_own(SHARED_ANONYMOUS);
        }
        _ => no_such_part(),
    }
}
