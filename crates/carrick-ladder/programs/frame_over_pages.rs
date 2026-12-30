#![no_std]
#![no_main]

//! A handler's frame may need more than one new page. Here it lies over the edge between two pages that nobody has written to, on both
//! CPUs, whatever its length. The edge is one of 2 MiB, so each side needs page tables of its own too.
//!
//! Real Linux says that the handler runs, that both pages are there then and weren't before, and that the program goes on.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const MINCORE: u64 = number(27, 232);
const SA_ONSTACK: u64 = 0x0800_0000;
const BOTH: u64 = 3;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const LARGE: u64 = 2 << 20;
/// So much of the second stack is above the edge. Each CPU's frame is longer.
const ABOVE: u64 = 256;
const BELOW: u64 = 64 << 10;

#[repr(C)]
struct Stack {
    start: u64,
    flags: u64,
    len: u64,
}

static EDGE: AtomicU64 = AtomicU64::new(0);
/// The page that the program may not touch yet.
static TOUCHED: AtomicU64 = AtomicU64::new(0);

fn is_there(page: u64) -> i64 {
    let mut there = 0u8;
    must(call(MINCORE, [page, PAGE as u64, &raw mut there as u64]));
    (there & 1).into()
}
fn say_both(edge: u64) {
    let below = edge - PAGE as u64;
    say(b"    the page below the edge ", is_there(below));
    say(b"    the page above it ", is_there(edge))
}
extern "C" fn mends(signal: i32, info: &Info, _: *mut u64) {
    let edge = EDGE.load(SeqCst);
    say(b"  the handler of signal ", signal.into());
    let at = info as *const Info as u64;
    // Its first bytes are a little before that.
    let is_below = (edge - BELOW..edge).contains(&at);
    say(b"    its frame begins below the edge ", is_below.into());
    say_both(edge);
    must(call(MPROTECT, [TOUCHED.load(SeqCst), PAGE as u64, BOTH]));
}
fn new_pages(len: u64, may: u64) -> u64 {
    must(call(MMAP, [0, len, may, PRIVATE_ANONYMOUS, u64::MAX, 0]))
}

fn main(_: Start) {
    let edge = (new_pages(3 * LARGE, BOTH) + LARGE).next_multiple_of(LARGE);
    EDGE.store(edge, SeqCst);
    let second = Stack {
        start: edge - BELOW,
        flags: 0,
        len: BELOW + ABOVE,
    };
    must(call(SIGALTSTACK, [&raw const second as u64, 0]));
    Action {
        handler: mends as *const () as u64,
        ..Action::heard(SA_ONSTACK)
    }
    .set(SIGSEGV);
    title(b"before");
    say_both(edge);
    let page = new_pages(PAGE as u64, 0);
    TOUCHED.store(page, SeqCst);
    title(b"it writes where it may not");
    // SAFETY: the page is this program's own, and its handler lets it write there.
    let is = unsafe {
        (page as *mut u8).write_volatile(7);
        (page as *const u8).read_volatile()
    };
    say(b"  it goes on, and the page has ", is.into())
}
