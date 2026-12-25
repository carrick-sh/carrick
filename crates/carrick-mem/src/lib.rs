//! Counted pointers, frames, address spaces, and the only way to touch user memory.
#![no_std]
// What comes later is a `todo!()` with a name, under an exemption that names it too.
#![deny(clippy::todo)]

mod collections;
mod frames;
mod free_list;
mod heap;
mod image;
mod list;
mod live;
#[cfg(carrick_planted)]
pub mod mistakes;
mod object;
mod ref_;
mod space;
mod stacks;
mod tables;
mod transfer;

pub use collections::*;
pub use frames::*;
pub use image::*;
pub use object::{Mapped, MemObject, Source};
pub use ref_::*;
pub use space::*;
pub use stacks::*;
pub use tables::*;
pub use transfer::*;

use carrick_arch::{Arch, Pages};
use carrick_sync::{Current, Platform};
use carrick_wire::{Count, Doing, Noted};

/// The one parameter of everything above `carrick-sync`: the machine underneath.
pub trait Sys: Platform {
    type A: Arch;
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
    /// How many pages of an image one fault may bring: the one that somebody reads, and those around it. A power of two, and no
    /// more than a page table has. 1 brings no other, until programs have been measured with more (SLICE3.md, section 4, item 1).
    fn pages_at_once() -> Pages {
        Pages(1)
    }
    /// Lends `f` the running thread, which may have to wait until memory comes back. `None` if none runs on this CPU, as while
    /// the machine boots, and then nobody waits. With it comes its program's space, if that program ends unless there is memory.
    fn with_me<R>(_: impl FnOnce(&Current<'_, Self>, Option<&Space<Self>>) -> R) -> Option<R> {
        None
    }
    /// What the running thread is about from now on, for tests that try each place of that:
    /// [`stumbles`](Platform::stumbles).
    fn is_about(_: Doing) {}
    /// For the same tests: this has happened to the running thread.
    fn notes(_: Noted) {}
    /// Called for each entry of a [`Map`] that somebody looks at. A checked kernel counts them, and so does a test's
    /// machine, to see how long a lock is held.
    fn step() {}
}
/// So many steps ([`Sys::step`]) at most while somebody holds a spinlock. For now all of the kernel's are one lock, so
/// every other CPU may be waiting meanwhile. On a machine of today it's about 15 us. The most that we know of is 4,885: a
/// fork copies 64 of 524,288 descriptors.
pub const STEPS_IN_ONE_HOLD: u32 = 6_000;
