//! Waiting for a word in memory that several processes share: no `FUTEX_PRIVATE_FLAG`.
#![allow(dead_code, reason = "no program needs all of it")]

use conformance_probes::{errno, must};
use std::sync::atomic::AtomicU32;

const WAIT: i32 = 0;
const WAKE: i32 = 1;

/// Sleeps as long as the word is that, or for no time at all if it isn't. Whoever asks looks at the word again.
#[track_caller]
pub fn wait_while(word: &AtomicU32, is: u32) {
    if let Err(error) = wait_for(word, is, None) {
        let known = [libc::EAGAIN, libc::EINTR].contains(&error);
        assert!(known, "futex: errno {error}");
    }
}
/// The same with the longest time that it may take. What it says if it fails is the error.
pub fn wait_for(word: &AtomicU32, is: u32, at_most: Option<libc::timespec>) -> Result<(), i32> {
    let time = at_most.as_ref().map_or(core::ptr::null(), |time| time);
    let answer = unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), WAIT, is, time) };
    if answer == 0 { Ok(()) } else { Err(errno()) }
}
/// How many it has woken, of at most so many.
#[track_caller]
pub fn wake(word: &AtomicU32, at_most: i32) -> i64 {
    unsafe { must(libc::syscall(libc::SYS_futex, word.as_ptr(), WAKE, at_most)) }
}
