#![no_std]
#![no_main]

//! On arm64 a handler without `SA_RESTORER` goes back to a page that the kernel has given its program: `way_back.rs`. Here the program
//! has moved that page to another place, with mremap(2). No manual page says where the next handler goes back to.
//!
//! On x86-64 there is no such page, and already the first handler ends its program.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_files;
mod shared_signals;
use shared::*;
use shared_signals::*;

const MREMAP: u64 = number(25, 216);
/// getauxval(3): where the kernel's own pages for the program begin. Whoever leaves it out has only the one page.
const AT_SYSINFO_EHDR: u64 = 33;

/// Where the last handler was to go back to.
static BACK: AtomicU64 = AtomicU64::new(0);
/// The place from before the move, and the one behind it. 0 until the page has moved.
static OLD_PLACE: AtomicU64 = AtomicU64::new(0);
static NEW_PLACE: AtomicU64 = AtomicU64::new(0);
unsafe extern "C" {
    /// A handler: it brings `tells` its way back, and then takes it.
    fn begins();
}
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl begins",
    "begins:",
    "mov rdi, [rsp]",
    "sub rsp, 8",
    "call {tells}",
    "add rsp, 8",
    "ret",
    tells = sym tells,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl begins",
    "begins:",
    "stp x29, x30, [sp, #-16]!",
    "mov x0, x30",
    "bl {tells}",
    "ldp x29, x30, [sp], #16",
    "ret",
    tells = sym tells,
);
/// It speaks before the handler goes back, because nobody may come back from there.
extern "C" fn tells(back: u64) {
    BACK.store(back, SeqCst);
    let place = NEW_PLACE.load(SeqCst);
    if place != 0 {
        say(
            b"    its way back is in the new place ",
            (back == place).into(),
        );
        let place = OLD_PLACE.load(SeqCst);
        say(
            b"    its way back is in the old place ",
            (back == place).into(),
        )
    }
}
/// Moves the page of this address, and all that belongs to it. This is where the address is then, or nothing if Linux doesn't want it.
fn moves(old: u64, start: &Start) -> Option<u64> {
    const PAGE_LEN: u64 = PAGE as u64;
    /// More pages than belong to it on any Linux that we ask.
    const MOST: u64 = 16;
    const NO_ACCESS: u64 = 0;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const MAY_MOVE_TO: u64 = 3;
    let begins = start
        .about(AT_SYSINFO_EHDR)
        .unwrap_or(old & !(PAGE_LEN - 1));
    let room = [
        0,
        MOST * PAGE_LEN,
        NO_ACCESS,
        PRIVATE_ANONYMOUS,
        u64::MAX,
        0,
    ];
    let room = must(call(MMAP, room));
    // Nobody says how long it is. Linux may want to move all of it or nothing, so the longest comes first.
    let mut lengths = (1..=MOST).rev().map(|pages| pages * PAGE_LEN);
    let went =
        lengths.any(|len| call(MREMAP, [begins, len, len, MAY_MOVE_TO, room]) == room as i64);
    went.then_some(room + (old - begins))
}
fn say_end(words: &[u8], child: u64) {
    // Whether there is a core dump is for the machine to say. That is the bit 128.
    say(words, (end_of(child) & !128).into())
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    no_core_dumps();
    block_only(NONE_AT_ALL);
    Action::plain(begins as *const () as u64).set(SIGUSR1);
    title(b"a program without SA_RESTORER moves the page where its handlers go back");
    let child = fork();
    if child == 0 {
        send(SIGUSR1);
        let old = BACK.load(SeqCst);
        let new = moves(old, &start);
        say(b"  mremap has moved it ", new.is_some().into());
        let Some(new) = new else { exit(4) };
        OLD_PLACE.store(old, SeqCst);
        NEW_PLACE.store(new, SeqCst);
        title(b"  a handler of its child, which comes later");
        let child = fork();
        if child == 0 {
            send(SIGUSR1);
            exit(3)
        }
        say_end(b"    it ends with ", child);
        title(b"  a handler of its own");
        send(SIGUSR1);
        exit(3)
    }
    say_end(b"  it ends with ", child)
}
