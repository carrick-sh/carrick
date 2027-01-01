//! Whoever waits for a word in shared memory first says so in another word of it. Then somebody else can tell when it sleeps there, and not
//! in a call before that one.

use super::{futex::wait_while, sleeps::until_it_sleeps};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

/// Sleeps until the word is no longer that.
pub fn waits(word: &AtomicU32, is: u32, says: &AtomicU32) {
    while word.load(SeqCst) == is {
        says.store(1, SeqCst);
        wait_while(word, is);
    }
}
/// Returns when this process sleeps in [`waits`]. `says` has to be 0 before that process begins.
pub fn until_it_waits(process: i32, says: &AtomicU32) {
    loop {
        // It has to have said so before we look.
        let said = says.load(SeqCst) == 1;
        until_it_sleeps(process, process);
        if said {
            return;
        }
    }
}
