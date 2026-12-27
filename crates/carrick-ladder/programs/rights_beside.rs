#![no_std]
#![no_main]

//! A thread touches one new page after the other, and another one takes the rights to all of them away at that moment. sigaction(2) knows two
//! reasons for SIGSEGV: SEGV_MAPERR, "address not mapped to object", and SEGV_ACCERR, "invalid permissions for mapped object". The memory
//! stays mapped all the time, so whatever comes first, only the second one is true. If another thread unmaps it, only the first one is.
//!
//! The handler gives the page back its rights, or maps a new one, and the thread goes on where it was. A round counts if the thread was in the
//! middle of the pages when it lost them. What it has touched before doesn't matter, so the answer never says how far it was.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_cpus;
mod shared_meet;
mod shared_signals;
use shared::*;
use shared_cpus::*;
use shared_meet::*;
use shared_signals::*;

const PAGES: u64 = 64;
const LEN: u64 = PAGES * PAGE as u64;
const NOTHING: u64 = 0;
const READ_ONLY: u64 = 1;
const READ_WRITE: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const FIXED: u64 = 0x10;
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
/// So many rounds have to count.
const OFTEN: u64 = 20;

/// How the pages go.
#[derive(Clone, Copy, PartialEq)]
enum Loses {
    /// Only these rights are left.
    Rights(u64),
    ThePages,
}
/// What the handler has to know: the page that the thread is about to touch, the right reason, and whether nothing is mapped any more.
static TOUCHES: AtomicU64 = AtomicU64::new(0);
static REASON: AtomicI64 = AtomicI64::new(0);
/// What it has found.
static FAULTS: AtomicU64 = AtomicU64::new(0);
static OTHER_REASONS: AtomicI64 = AtomicI64::new(0);
static OTHER_PLACES: AtomicI64 = AtomicI64::new(0);

extern "C" fn repairs(_: i32, info: *const Info, _: u64) {
    // SAFETY: the kernel has given it a whole one.
    let info = unsafe { &*info };
    // `si_addr` is where a sent signal says who has sent it.
    let at = u64::from(info.pid as u32) | u64::from(info.uid) << 32;
    let page = TOUCHES.load(SeqCst);
    FAULTS.fetch_add(1, SeqCst);
    let reason = REASON.load(SeqCst);
    OTHER_REASONS.fetch_add(i64::from(i64::from(info.code) != reason), SeqCst);
    OTHER_PLACES.fetch_add(i64::from(at != page), SeqCst);
    let len = PAGE as u64;
    if reason == i64::from(SEGV_ACCERR) {
        must(call(MPROTECT, [page, len, READ_WRITE]));
    } else {
        let flags = PRIVATE_ANONYMOUS | FIXED;
        must(call(MMAP, [page, len, READ_WRITE, flags, u64::MAX, 0]));
    }
}
const MPROTECT: u64 = number(10, 226);

/// The first of these pages. The thread has touched so many of them.
static DONE: AtomicU64 = AtomicU64::new(0);
extern "C" fn touches(first: u64) {
    takes_cpu(1);
    for page in 0..PAGES {
        let at = first + page * PAGE as u64;
        TOUCHES.store(at, SeqCst);
        // SAFETY: nobody else writes there, and the handler sees to it that the page is there.
        unsafe { (at as *mut u64).write_volatile(1) }
        DONE.store(page + 1, SeqCst)
    }
}
fn asks(words: &[u8], loses: Loses) {
    title(words);
    let reason = match loses {
        Loses::Rights(_) => SEGV_ACCERR,
        Loses::ThePages => SEGV_MAPERR,
    };
    REASON.store(reason.into(), SeqCst);
    until_met(OFTEN, 5, |round| {
        on_its_cpu(|| {
            let args = [0, LEN, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
            let first = must(call(MMAP, args));
            DONE.store(0, SeqCst);
            let before = FAULTS.load(SeqCst);
            let thread = Thread::new(touches, first);
            // Another place each time.
            until(|| DONE.load(SeqCst) > round % (PAGES / 2));
            let is_in_the_middle = DONE.load(SeqCst) < PAGES;
            match loses {
                Loses::Rights(left) => must(call(MPROTECT, [first, LEN, left])),
                Loses::ThePages => must(call(MUNMAP, [first, LEN])),
            };
            thread.join();
            must(call(MUNMAP, [first, LEN]));
            let has_met = is_in_the_middle && FAULTS.load(SeqCst) != before;
            u64::from(has_met)
        })
    });
    say(
        b"  so often SIGSEGV had another reason ",
        OTHER_REASONS.swap(0, SeqCst),
    );
    say(
        b"  so often it named another place ",
        OTHER_PLACES.swap(0, SeqCst),
    );
}

fn main(_: Start) {
    Action {
        handler: repairs as *const () as u64,
        flags: SA_SIGINFO | SA_RESTORER,
        restorer: back as *const () as u64,
        mask: 0,
    }
    .set(SIGSEGV);
    asks(
        b"nobody may touch the pages any more",
        Loses::Rights(NOTHING),
    );
    asks(
        b"nobody may write to them any more",
        Loses::Rights(READ_ONLY),
    );
    asks(b"nothing is there any more", Loses::ThePages);
}
