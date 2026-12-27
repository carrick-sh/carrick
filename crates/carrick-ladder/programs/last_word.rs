#![no_std]
#![no_main]

//! A thread's end is the first write to a page. clone(2), CLONE_CHILD_CLEARTID: "Clear (zero) the child thread ID at the location ... in
//! child memory when the child exits". That place is on a page that a `fork` has left with two processes, and nobody has written there
//! since. So the thread's process gets a copy of the page only then, and its parent sees nothing of it.

use core::sync::atomic::{AtomicU32, Ordering};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// Nothing else is on this page. So nobody writes to it by chance.
#[repr(align(65536))]
struct Alone(AtomicU32);
static WORD: Alone = Alone(AtomicU32::new(0));
/// Its first thread writes this before the `fork`, so the page is there by then.
const BEFORE: u32 = 7;

extern "C" fn only_ends(_: u64) {}
/// It only ever reads there.
fn waits_for_the_word() {
    const WAIT: u64 = 0;
    const EAGAIN: i64 = -11;
    while WORD.0.load(Ordering::Acquire) != 0 {
        let answer = call(FUTEX, [&raw const WORD.0 as u64, WAIT, BEFORE.into()]);
        if answer != EAGAIN && answer != 0 {
            stop(b"  it can't wait for its thread: ", answer)
        }
    }
}

fn main(_: Start) {
    title(b"a thread's last word is the first write to its page");
    WORD.0.store(BEFORE, Ordering::SeqCst);
    let child = fork();
    if child == 0 {
        let place = &raw const WORD.0 as u64;
        let flags = A_THREAD | CLONE_CHILD_CLEARTID;
        must(clone_does(flags, [0, place, 0], only_ends, 0));
        waits_for_the_word();
        exit(4)
    }
    say(b"  the end of its process ", end_of(child).into());
    say(
        b"  its parent still finds ",
        WORD.0.load(Ordering::SeqCst).into(),
    );
}
