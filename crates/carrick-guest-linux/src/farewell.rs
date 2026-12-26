//! What a thread does last, for those who still have its memory: set_tid_address(2).
//!
//! The list of the mutexes that it holds comes before this, and nobody has written that yet: `start.rs` only keeps where the list is.
use crate::{futex::Key, linux::LinuxThread};
use carrick_arch::{UserOp, UserVa};
use carrick_kernel::Exiting;
use carrick_linux_abi::FutexBits;
use carrick_mem::{AccessError, Sys};
use carrick_wire::wrong;

/// A 0 goes where the thread's number was, and one of those who sleep there is woken. That is how `pthread_join` hears of it.
///
/// Only if somebody else has this memory. It's no error if the place is bad: nobody is there who could hear of that. If there is no memory
/// for the page, the process ends, as it would if a program wrote there. Then nobody sleeps for ever.
///
/// Whoever sleeps there is found as without `FUTEX_PRIVATE_FLAG`, and no other sleeper is.
pub(crate) fn says_farewell<S: Sys>(me: &LinuxThread<S>, exiting: &mut Exiting<'_, S>) {
    let Some(place) = me.family.clears_at_its_end(&mut exiting.at()) else {
        return;
    };
    if !exiting.others_have_this_memory() && !wrong!(TheLastOneClearsItsNumber) {
        return;
    }
    if wrong!(NobodyHearsOfAThreadsEnd) {
        return;
    }
    let is_there = clears(exiting, place);
    if let Err(AccessError::NoMemory) = is_there {
        if !wrong!(AFarewellMayGoMissing) {
            exiting.has_no_memory()
        }
        return;
    }
    // Not at a multiple of 4, no program can sleep there.
    if !place.get().is_multiple_of(4) {
        return;
    }
    if let Some((whose, rights)) = exiting.whose(place)
        && let Some(key) =
            Key::from_whose(exiting.container(), exiting.space(), place, whose, rights)
    {
        let _nobody_asks = me.futexes().wake(&mut exiting.at(), key, FutexBits::ANY, 1);
    }
}
/// The 4 bytes from there on become 0, in one step if they are one number. Whoever joins a thread may give its memory back as soon as it
/// finds the 0, so nobody writes a second time.
///
/// They may lie across two numbers. Linux writes them all the same *(record: `set_tid_address`)*.
fn clears<S: Sys>(exiting: &mut Exiting<'_, S>, place: UserVa) -> Result<(), AccessError> {
    const LEN: u64 = 4;
    let into = place.get() % LEN;
    let bits = u32::try_from(into.saturating_mul(8)).unwrap_or(0);
    // What stays of the first number: its bytes before the place. And of the second: those behind.
    let before = 1u32.unbounded_shl(bits).wrapping_sub(1);
    let first = place.get().saturating_sub(into);
    let both = [(first, before), (first.saturating_add(LEN), !before)];
    let how_many = if into == 0 { 1 } else { 2 };
    for (at, stays) in both.into_iter().take(how_many) {
        let at = UserVa::new(at).ok_or(AccessError::Fault { done: 0 })?;
        let mut old = exiting.user_u32(at, UserOp::Load)?;
        loop {
            let new = old & stays;
            let was = exiting.user_u32(at, UserOp::CompareAndSwap { old, new })?;
            if was == old {
                break;
            }
            old = was
        }
    }
    Ok(())
}
