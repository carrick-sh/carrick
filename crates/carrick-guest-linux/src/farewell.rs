//! What a thread does last in its memory, for those who still have that: set_tid_address(2). It does so if it ends, and if it becomes another
//! program.
//!
//! The list of the mutexes that it holds comes before this, and nobody has written that yet: `start.rs` only keeps where the list is.
use crate::{futex::Key, linux::LinuxThread};
use carrick_arch::{Rights, UserOp, UserVa};
use carrick_kernel::{ContainerNr, Cx, Exiting, Kill, Sole};
use carrick_linux_abi::FutexBits;
use carrick_mem::{AccessError, SpaceNr, Sys, Whose};
use carrick_sync::{At, Drain};
use carrick_wire::wrong;

/// How a thread goes from its memory.
pub(crate) enum Leaves<'a, 'b, S: Sys> {
    ForGood(&'a mut Exiting<'b, S>),
    /// It's the only one left in its process.
    ForAnotherProgram(&'a mut Cx<'b, S>, &'a Sole),
}
impl<S: Sys> Leaves<'_, '_, S> {
    fn at(&mut self) -> At<'_, Drain> {
        match self {
            Leaves::ForGood(exiting) => exiting.at(),
            Leaves::ForAnotherProgram(cx, _) => cx.at.lend(),
        }
    }
    fn others_have_this_memory(&mut self) -> bool {
        match self {
            Leaves::ForGood(exiting) => exiting.others_have_this_memory(),
            Leaves::ForAnotherProgram(cx, _) => cx.space.others_have_it(&mut cx.at),
        }
    }
    fn container(&self) -> ContainerNr {
        match self {
            Leaves::ForGood(exiting) => exiting.container(),
            Leaves::ForAnotherProgram(cx, _) => cx.process().container().number(),
        }
    }
    fn space(&self) -> SpaceNr {
        match self {
            Leaves::ForGood(exiting) => exiting.space(),
            Leaves::ForAnotherProgram(cx, _) => cx.space.number(),
        }
    }
    fn whose(&mut self, at: UserVa) -> Option<(Whose, Rights)> {
        match self {
            Leaves::ForGood(exiting) => exiting.whose(at),
            Leaves::ForAnotherProgram(cx, _) => cx.space.whose(&mut cx.at, &cx.me, at),
        }
    }
    /// Bare: a word of the program's, that means something only to its personality.
    fn user_u32(&mut self, at: UserVa, op: UserOp) -> Result<u32, AccessError> {
        match self {
            Leaves::ForGood(exiting) => exiting.user_u32(at, op),
            Leaves::ForAnotherProgram(cx, sole) => cx.user_u32_sole(sole, at, op),
        }
    }
    fn has_no_memory(&mut self) {
        match self {
            Leaves::ForGood(exiting) => exiting.has_no_memory(),
            Leaves::ForAnotherProgram(cx, _) => cx.process().end(&mut cx.at, Kill::OutOfMemory),
        }
    }
}

/// A 0 goes where the thread's number was, and one of those who sleep there is woken. That is how `pthread_join` hears of it.
///
/// Only if somebody else has this memory. It's no error if the place is bad: nobody is there who could hear of that. If there is no memory
/// for the page, the process ends, as it would if a program wrote there. Then nobody sleeps for ever.
///
/// The number stays where nobody may write. Whoever sleeps there is woken all the same, if one can find it: in shared memory that one may read
/// *(record: `set_tid_address-unwritable`)*.
///
/// Whoever sleeps there is found as without `FUTEX_PRIVATE_FLAG`, and no other sleeper is.
pub(crate) fn says_farewell<S: Sys>(me: &LinuxThread<S>, leaves: &mut Leaves<'_, '_, S>) {
    let Some(place) = me.family.clears_at_its_end(&mut leaves.at()) else {
        return;
    };
    if !leaves.others_have_this_memory() && !wrong!(TheLastOneClearsItsNumber) {
        return;
    }
    if wrong!(NobodyHearsOfAThreadsEnd) {
        return;
    }
    if let Err(why) = clears(leaves, place) {
        let has_no_memory = matches!(why, AccessError::NoMemory) || wrong!(ABadPlaceEndsTheProcess);
        if has_no_memory && !wrong!(AFarewellMayGoMissing) {
            leaves.has_no_memory()
        }
        if wrong!(WhereNobodyWritesNobodyWakes) {
            return;
        }
    }
    // Not at a multiple of 4, no program can sleep there.
    if !place.get().is_multiple_of(4) {
        return;
    }
    if let Some((whose, rights)) = leaves.whose(place)
        && let Some(key) = Key::from_whose(leaves.container(), leaves.space(), place, whose, rights)
    {
        let _nobody_asks = me.futexes().wake(&mut leaves.at(), key, FutexBits::ANY);
    }
}
/// The 4 bytes from there on become 0, in one step if they are one number. Whoever joins a thread may give its memory back as soon as it
/// finds the 0, so nobody writes a second time.
///
/// They may lie across two numbers. Linux writes them all the same *(record: `set_tid_address`)*.
fn clears<S: Sys>(leaves: &mut Leaves<'_, '_, S>, place: UserVa) -> Result<(), AccessError> {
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
        let mut old = leaves.user_u32(at, UserOp::Load)?;
        loop {
            let new = old & stays;
            let was = leaves.user_u32(at, UserOp::CompareAndSwap { old, new })?;
            if was == old {
                break;
            }
            old = was
        }
    }
    Ok(())
}
