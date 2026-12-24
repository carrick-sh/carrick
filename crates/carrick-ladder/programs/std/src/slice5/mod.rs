//! What several of slice 5's programs need. It isn't in the library, because each change there gives every other program new
//! bytes, and then their records count no more.
#![allow(dead_code, unused_imports, reason = "no program needs all of it")]

use conformance_probes::errno;

mod faults;
pub mod first;
mod signals;
pub use faults::*;
pub use signals::*;

/// What a call answers that can fail.
pub trait Answer: Copy {
    /// Whether it did: then it is -1, and `errno` says why.
    fn failed(self) -> bool;
}
macro_rules! answers {
    ($($number:ty)+) => {
        $(impl Answer for $number {
            fn failed(self) -> bool {
                self == -1
            }
        })+
    };
}
answers!(i32 i64 isize);

/// The answer of a call that has to go well before anything else here makes sense. If it doesn't, the program ends at
/// once and says so, whichever thread asks. Otherwise it might wait for ever for what now never comes.
#[track_caller]
pub fn must<T: Answer>(answer: T) -> T {
    if answer.failed() {
        let (why, at) = (errno(), core::panic::Location::caller());
        eprintln!("{}:{}: errno {why}", at.file(), at.line());
        unsafe { libc::_exit(101) }
    }
    answer
}
