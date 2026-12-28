//! What a container holds beside its programs' memories: frames with bytes in them that no program has mapped, such as those in a pipe.
use crate::{NoMemory, Pooled, Ref, Sys};
use carrick_arch::Pages;
use carrick_sync::{At, AtomU64, Drain, MayAllocate};
use carrick_wire::{check, index, must, wrong};
use core::sync::atomic::Ordering::Relaxed;

/// One for each container. Whoever holds frames for it has a [`Held`], and that alone changes the sum. Nothing else is found by the sum,
/// so nobody needs a lock or an order.
pub struct Tally<S: Sys> {
    /// So many frames.
    held: S::U64,
}
impl<S: Sys> Tally<S> {
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>) -> Result<Ref<Tally<S>>, NoMemory> {
        let held = S::U64::new(0);
        Ref::new(at, &S::memory().tallies, Tally { held })
    }
    /// How many frames are held now. It may be old as soon as this has answered.
    pub fn held(&self) -> Pages {
        Pages(index(self.held.load(Relaxed)))
    }
}
impl<S: Sys> Pooled for Tally<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        check(
            self.held() == Pages(0),
            "a container's frames are held by nobody",
        )
    }
}

/// So many frames are held here, by one owner. They count until each has gone, or this has.
pub struct Held<S: Sys> {
    by: Ref<Tally<S>>,
    here: Pages,
}
impl<S: Sys> Held<S> {
    /// None yet.
    pub fn nothing(by: Ref<Tally<S>>) -> Held<S> {
        Held { by, here: Pages(0) }
    }
    pub fn one_more(&mut self) {
        self.here.0 = self.here.0.saturating_add(1);
        self.by.held.add(1, Relaxed);
    }
    pub fn one_less(&mut self) {
        let left = self.here.0.checked_sub(1);
        self.here.0 = must(left, "a frame goes that nobody has counted");
        self.by.held.sub(1, Relaxed);
    }
}
impl<S: Sys> Drop for Held<S> {
    /// Its frames go with it.
    fn drop(&mut self) {
        if !wrong!(WhatIsHeldStaysCounted) {
            self.by.held.sub(self.here.0 as u64, Relaxed);
        }
    }
}
