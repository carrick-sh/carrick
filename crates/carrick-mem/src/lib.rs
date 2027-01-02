//! Counted pointers, frames, address spaces, and the only way to touch user memory.
#![no_std]
// What comes later is a `todo!()` with a name, under an exemption that names it too.
#![deny(clippy::todo)]

mod collections;
mod counts;
mod file;
mod frames;
mod free_list;
mod heap;
mod image;
#[cfg(carrick_planted)]
pub mod later;
mod list;
mod live;
#[cfg(carrick_planted)]
pub mod mistakes;
mod most;
mod object;
mod owners;
mod ref_;
mod soon;
mod space;
mod stacks;
mod tables;
mod tally;
mod transfer;

pub use collections::*;
pub use file::{
    Cut, CutEnd, Grows, KeptRoom, Maps, NextBytes, NextPiece, Piece, Sought, TreeRoom, WriteAt,
    WriteEnd, WriteTurn, Written,
};
pub use frames::*;
pub use heap::Pieces;
pub use image::*;
pub use object::{KernelPage, LivePage, Mapped, MemObject, ObjectName, ObjectPlace, Source, Whose};
pub use owners::*;
pub use ref_::*;
pub use space::*;
pub use stacks::*;
pub use tables::*;
pub use tally::*;
pub use transfer::*;

use carrick_arch::{Arch, OwnerCount, Pages};
use carrick_sync::{At, ChangeL, Current, Drain, Platform};
#[cfg(carrick_planted)]
use carrick_wire::ForAPage;
use carrick_wire::{Count, Doing, Noted, Ticks, WallTime};
use core::sync::atomic::Ordering::SeqCst;

/// The one parameter of everything above `carrick-sync`: the machine underneath.
pub trait Sys: Platform {
    type A: Arch;
    /// So many threads hear in one hold of the lock that they have to go. Every other CPU may be waiting for that.
    ///
    /// A model has only a few threads, so its machine says 1. No feature of a crate decides that: cargo would switch it on for whatever it
    /// builds beside the models too, and other tests would run another kernel than the one that ships (#5442).
    const TOLD_AT_ONCE: usize = 16;
    /// So many who sleep by a key does somebody look at in one hold of their gate's lock, who wants to wake or to move some. A model's machine
    /// says 1 here too, and with 0 nothing builds that has a table of sleepers.
    const LOOKS_AT_ONCE: u32 = 64;
    /// Whoever drops the last count on something sees what all others did with it, because a [`Ref`] goes with `Release` and `Acquire`. But that count
    /// isn't loom's. So a model's machine says yes here, and then the last one asks once more for the locks that the others had, and loom knows it
    /// too. This changes nothing, and no other machine does it.
    const LOOKS_ONCE_MORE: bool = false;
    /// Where everything that allocates gets its memory, so that a test can count it all, and refuse
    /// any of it. There from before the first allocation until the machine stops.
    fn memory() -> &'static Memory<Self>;
    /// One more of these on this CPU. For tests that want exact numbers, so it's one addition.
    fn count(what: Count);
    /// Asked whenever somebody wants frames. If not, it's as if none were free. Only a test without a machine ever says
    /// no. On a machine, [`stumbles`](Platform::stumbles) does.
    fn may_allocate() -> bool {
        true
    }
    /// What the wall clock showed when the counter said that. The machine of a test without such a clock shows the counter.
    fn wall_at(then: Ticks) -> WallTime {
        WallTime(i64::try_from(then.0).unwrap_or(i64::MAX))
    }
    /// How many pages of an image one fault may bring: the one that somebody reads, and those around it. A power of two, and no
    /// more than a page table has. 1 brings no other, until programs have been measured with more (SLICE3.md, section 4, item 1).
    fn pages_at_once() -> Pages {
        Pages(1)
    }
    /// The running thread is in the middle of something long, such as a change of a gigabyte. This CPU does what others want of
    /// it, and then it's their turn. It may be another CPU on which this one goes on.
    ///
    /// Whoever calls it may have the `change` of its space, or the turn of a file that it writes, and nothing else that others wait for. So first the pages go that every
    /// CPU has let go of, and not after the wait. It says nothing of a kill: whoever goes on looks for one.
    fn pauses(at: &mut At<'_, ChangeL>);
    /// Lends `f` the running thread, which may have to wait until memory comes back. `None` if none runs on this CPU, as while
    /// the machine boots, and then nobody waits.
    fn with_me<R>(_: impl FnOnce(&Current<'_, Self>) -> R) -> Option<R> {
        None
    }
    /// What the running thread is about from now on, for tests that try each place of that:
    /// [`stumbles`](Platform::stumbles).
    fn is_about(_: Doing) {}
    /// For the same tests: what the running thread is about was a refusal of its CPU by an old entry, and so nothing at all.
    fn is_about_nothing() {}
    /// For the same tests: this has happened to the running thread.
    fn notes(_: Noted) {}
    /// For the same tests: the running thread does this for a page that its program needs.
    #[cfg(carrick_planted)]
    fn for_a_page(_: ForAPage) {}
    /// For the same tests: the running thread has just lacked memory, and is to stay there until somebody else has ended its process.
    fn stays_for_a_kill() -> bool {
        false
    }
    /// Called for each entry of a [`Map`] that somebody looks at, and for each page and each entry of a page table that a change
    /// goes over while it holds the lock on the tables. A checked kernel counts them, and so does a test's machine, to see how long a
    /// lock is held.
    fn step() {}
    /// Does this CPU have a lock of an object's [own](carrick_sync::is_apart)? A checked kernel says so, because then no page may
    /// lose its last count.
    fn has_an_object() -> bool {
        false
    }
    /// Called on the shared-list touch path right before claiming an empty slot, so a model can
    /// explore two threads racing on the slot's CAS.
    fn before_claim() {}
    /// Called on the shared-list touch path between claiming an empty slot and writing its page-table entry,
    /// so a model can explore interleavings at that boundary.
    fn between_claim_and_entry() {}
    /// Called whenever a page fault enters the exclusive `LayoutLock::write` repair path,
    /// so tests can assert a bound on exclusive fault holds.
    fn exclusive_touch() {}
    /// Called between chunks of copying an address space while `layout.is_forking` is true, so
    /// tests on a fake CPU can stop mid-fork.
    fn in_fork() {}
    /// Lends `f` this CPU's [`Pocket`]. No other CPU ever touches it, and `f` neither sleeps nor borrows it again. `None` if there are
    /// no pockets here, as on a test's machine.
    fn with_pocket<R>(_: impl FnOnce(&mut Pocket<Self>) -> R) -> Option<R> {
        None
    }
    /// How much may be in it.
    fn pocket_size() -> PocketSize {
        PocketSize::NONE
    }
    /// Does all that is on this CPU's list. A kernel rings the host's bell too, if something for the host was there.
    fn drains(at: &mut At<'_, Drain>) {
        // SAFETY: an errand gets a token that can't sleep.
        let _ = unsafe { Self::drain_list(|list| list.run(at)) };
    }
    /// What others want of this CPU, which has heard it now ([`CpuHead::pending`](carrick_arch::CpuHead::pending)).
    ///
    /// Bare: the bits of that word.
    fn take_pending() -> u32 {
        Self::A::cpu().pending.swap(0, SeqCst)
    }
    /// If this CPU has a thread of a process and somebody waits for how much that uses, it looks how much that is, and rings. Says when it looks
    /// again. A model's machine has no such time of its own.
    fn looks_at_the_work(_: &mut At<'_, Drain>) -> Option<Ticks> {
        None
    }
    /// Called between releasing `HeapL` after a [`Pocket`] refill and the CPU's own mark that it has
    /// one, so the loom model can force the mid-refill interleaving.
    fn before_pocket_fill() {}
    /// Called right after `Space::duplicate_with` finishes copying memory and before its closure
    /// runs, so tests on a fake CPU can stop at that boundary.
    fn after_copy() {}
    /// Called when [`MemObject::zeros`] allocates an object, with its pool address, so tests on a
    /// fake CPU can assert slot reuse.
    ///
    /// Bare: host pointer address of the `MemObject` slot, compared only for equality in tests.
    fn zero_object_at(_addr: usize) {}
    /// Called inside `clear_tid` right after waking a joiner, before the leaving thread exits, so
    /// tests on a fake CPU can unmap and reuse the stack while the leaving thread is still there.
    fn after_clear_tid() {}
    /// See `Arch::after_the_last_count`.
    fn after_the_last_count() {}
    /// See `Arch::before_a_limit_changes`.
    fn before_a_limit_changes() {}
    /// Called by `Members::tells_more` with the number of threads told in one hold of `MembersL`,
    /// so tests on a fake CPU can assert portion sizes.
    ///
    /// Bare: a count of threads told in one hold.
    fn told_in_one_hold(_count: usize) {}
    /// See `Arch::fewer_owners`.
    fn fewer_owners() -> Option<OwnerCount> {
        None
    }
    /// Drives a host page wait so fatal signals (not just kills) end it while caught signals leave
    /// the wait running and stay pending for the way out. Only present in planted builds until
    /// slice 9 brings real host-backed page waits.
    /// Only for a mistake: whether this CPU has nobody to run.
    #[cfg(carrick_planted)]
    fn sleeps(_: carrick_arch::CpuId) -> bool {
        false
    }
    #[cfg(carrick_planted)]
    fn wait_until_fatal<H: carrick_sync::MayWaitForever>(
        at: &mut At<'_, H>,
        me: &Current<'_, Self>,
        mut once: impl FnMut(
            &mut At<'_, H>,
            &Current<'_, Self>,
            carrick_sync::Until,
        ) -> Result<(), carrick_sync::Ended>,
    ) -> Result<(), carrick_sync::Killed> {
        match once(at, me, carrick_sync::Until::default()) {
            Ok(()) => Ok(()),
            Err(carrick_sync::Ended::Killed(why)) => Err(why),
            Err(carrick_sync::Ended::Attention(_) | carrick_sync::Ended::TimedOut) => {
                carrick_wire::stop("only a kill ends a wait for a page")
            }
        }
    }
}
/// So many steps ([`Sys::step`]) at most while somebody holds a spinlock. Most of the kernel's are one lock, so every other CPU may be
/// waiting meanwhile. Each object has a lock of its own ([`is_apart`](carrick_sync::is_apart)), and the same limit: whoever wants
/// that object waits. If the kernel's lock is held around it, its steps count for both. On a machine of today the limit is about 15 us.
/// The most that we know of is 4,885: a fork copies 64 of 524,288 descriptors.
pub const STEPS_IN_ONE_HOLD: u32 = 6_000;
/// So many of these steps is it to look at one who waits at a gate: that takes about 15 ns, and a step 2.5. So those who wait count towards
/// [`STEPS_IN_ONE_HOLD`] too.
pub const STEPS_OF_A_LOOK: u32 = 6;
