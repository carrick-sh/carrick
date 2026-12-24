//! FUTEX_WAKE says how many it woke, exactly, also between two processes.
//!
//! `FUTEX_WAKE(word, 8)` on a shared word with one waiter must return 1. The old carrick could count a waiter twice that
//! had just been woken, and then LTP's `tst_checkpoint_wake`, which adds up what it gets, went past its goal and never
//! ended.
//!
//! In each of 100 rounds a child waits once. As long as it isn't there yet, the parent's wake returns 0 and it asks
//! again. The first other answer must be 1, and the next one 0. The word never changes, so only a wake can end the wait.

use conformance_probes::{Child, must, report};

const ROUNDS: usize = 100;

fn futex(word: *mut u32, op: i32, value: u32) -> i64 {
    let none = std::ptr::null::<libc::timespec>();
    unsafe { libc::syscall(libc::SYS_futex, word, op, value, none) as i64 }
}

fn main() {
    let word = unsafe {
        let (rw, shared) = (
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
        );
        libc::mmap(std::ptr::null_mut(), 4096, rw, shared, -1, 0)
    };
    assert!(word != libc::MAP_FAILED);
    let word = word.cast::<u32>();
    let (mut most, mut most_after, mut ended_well) = (0, 0, 0);
    for _ in 0..ROUNDS {
        let pid = unsafe { must(libc::fork()) };
        if pid == 0 {
            let woken = futex(word, libc::FUTEX_WAIT, 0) == 0;
            unsafe { libc::_exit(if woken { 0 } else { 1 }) };
        }
        assert!(pid > 0, "fork");
        let first = loop {
            match futex(word, libc::FUTEX_WAKE, 8) {
                0 => std::thread::yield_now(),
                woken => break woken,
            }
        };
        most = most.max(first);
        most_after = most_after.max(futex(word, libc::FUTEX_WAKE, 8));
        ended_well += usize::from(unsafe { Child::of(pid).ended() } == 0);
    }
    report!(
        max_wake_return = most,
        max_wake_return_after_it = most_after,
        children_woken = ended_well,
    );
}
