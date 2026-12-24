//! FUTEX_WAKE says how many it woke, exactly, between two threads of a process.
//!
//! LTP's futex_wake02 waits until a helper thread is sleeping, then expects a wake count that reflects it. Here a
//! sibling waits, and the main thread asks to wake as many as there are. As long as the sibling isn't there yet, the
//! answer is 0 and it asks again. The first other answer must be 1, and the next one 0. The word never changes, so
//! only a wake can end the wait.

use conformance_probes::report;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::thread;

static WORD: AtomicU32 = AtomicU32::new(0);
static ENTERED: AtomicU32 = AtomicU32::new(0);

fn futex(op: i32, value: i32) -> i64 {
    let none = std::ptr::null::<libc::timespec>();
    let op = op | libc::FUTEX_PRIVATE_FLAG;
    unsafe { libc::syscall(libc::SYS_futex, WORD.as_ptr(), op, value, none) as i64 }
}

fn main() {
    let waiter = thread::spawn(|| {
        ENTERED.store(1, SeqCst);
        futex(libc::FUTEX_WAIT, 0)
    });
    let first = loop {
        match futex(libc::FUTEX_WAKE, i32::MAX) {
            0 => thread::yield_now(),
            woken => break woken,
        }
    };
    let second = futex(libc::FUTEX_WAKE, i32::MAX);
    report!(
        entered_wait = ENTERED.load(SeqCst) == 1,
        first_wake_returned = first,
        second_wake_returned = second,
        wait_returned = waiter.join().unwrap(),
    );
}
