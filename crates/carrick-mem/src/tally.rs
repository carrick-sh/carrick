//! How much memory a container uses: its programs' memories, and what it holds beside them. Those are frames that no program has mapped, such
//! as a pipe's pages and its threads' stacks in the kernel.
use crate::{Nr, Pooled, Ref, Sys, TakeError};
use carrick_arch::Pages;
use carrick_sync::{At, AtomU64, Drain, MayAllocate};
use carrick_wire::{check, index, must, wrong};
use core::{marker::PhantomData, sync::atomic::Ordering::Relaxed};

/// One for each container. Whoever holds frames for it has a [`Held`], and that alone changes how many are held beside the memories.
/// Nothing else is found by a number here, so nobody needs a lock or an order.
pub struct Tally<S: Sys> {
    /// So many frames are held beside the memories.
    held: S::U64,
    /// The [`Walk`] that `sum` belongs to.
    walk: S::U64,
    /// What that walk has found of this container so far. Only the walk itself writes to these two.
    sum: S::U64,
}
impl<S: Sys> Tally<S> {
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>) -> Result<Ref<Tally<S>>, TakeError> {
        let none_yet = Nr::new::<S>();
        let [held, walk, sum] = [0, none_yet.0, 0].map(S::U64::new);
        let tally = Tally { held, walk, sum };
        Ref::new(at, &S::memory().tallies, tally)
    }
    /// How many frames are held beside the memories. It may be old as soon as this has answered.
    pub fn held(&self) -> Pages {
        Pages(index(self.held.load(Relaxed)))
    }
}

/// How many frames are held for each container: its programs' memories with their page tables, its threads' stacks, and what its pipes
/// hold. **One walk over all memories finds that for all containers.**
///
/// A page counts in each memory whose [lists name it](crate::Space::holds). So one that a fork has left with two programs counts twice until one of
/// them lets go of it, and shared memory counts for each that has touched it, but not at all once nobody has it mapped. That's enough to
/// tell which container uses the most, because it never says less than would come back if all its programs ended. It isn't a size to
/// charge anybody for. The small records in the kernel's heap don't count.
///
/// **Each memory is met exactly once, whoever has it.** It counts for the container that it was [made for](crate::Space::new_for), and all programs
/// that ever share it are in that one: a fork hands that on, and an `execve` makes a new memory for the same container. The walk goes from
/// the newest one to the oldest, so it meets none that was made after it began, and comes to an end. Nobody stands still meanwhile: each
/// memory says what it held as it was asked.
///
/// There is one walk at a time, because each container has one place for its sum.
pub struct Walk<S: Sys> {
    nr: Nr,
    sys: PhantomData<S>,
}
impl<S: Sys> Walk<S> {
    /// The walk has a count on one memory at a time. If that has ended by then, its frames are on this CPU's list. So whoever has asked
    /// gives them back before it waits for anybody.
    ///
    /// It takes no lock for long. For each memory it has the list of all memories once, for a step to the next one and one more for each on
    /// the way whose last count has gone just now. What a memory holds is one number, read without a lock.
    pub fn over_all(at: &mut At<'_, Drain>) -> Walk<S> {
        let memory = S::memory();
        let others = memory.walks.fetch_add(1, Relaxed);
        check(others == 0, "two walks add up what the containers use");
        let walk = Walk {
            nr: Nr::new::<S>(),
            sys: PhantomData,
        };
        let mut last = None;
        while let Some(space) = memory.spaces.before(at, last.as_ref()) {
            if let Some(tally) = space.is_for() {
                walk.meets(tally, space.holds())
            }
            last = Some(space);
            if wrong!(OnlyTheNewestIsAsked) {
                break;
            }
        }
        walk
    }
    fn meets(&self, tally: &Tally<S>, Pages(holds): Pages) {
        let Pages(before) = self.found(tally);
        #[cfg(carrick_planted)]
        let before = if wrong!(AWalkGoesOnWithAnOldSum) && !self.has_met(tally) {
            before + index(tally.sum.load(Relaxed))
        } else {
            before
        };
        let now = before.saturating_add(holds);
        tally.sum.store(now as u64, Relaxed);
        tally.walk.store(self.nr.0, Relaxed)
    }
    fn has_met(&self, tally: &Tally<S>) -> bool {
        tally.walk.load(Relaxed) == self.nr.0
    }
    /// What this container uses. That's the same number each time, whatever its programs do meanwhile. Only one that has no memory any more
    /// may have another one each time: it still holds something beside that, and says how much.
    pub fn found(&self, tally: &Tally<S>) -> Pages {
        if self.has_met(tally) {
            Pages(index(tally.sum.load(Relaxed)))
        } else {
            tally.held()
        }
    }
}
impl<S: Sys> Drop for Walk<S> {
    fn drop(&mut self) {
        S::memory().walks.fetch_sub(1, Relaxed);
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
    /// So many are here.
    pub fn here(&self) -> Pages {
        self.here
    }
    pub fn more(&mut self, Pages(n): Pages) {
        self.here.0 = self.here.0.saturating_add(n);
        self.by.held.add(n as u64, Relaxed);
    }
    pub fn fewer(&mut self, Pages(n): Pages) {
        let left = self.here.0.checked_sub(n);
        self.here.0 = must(left, "a frame goes that nobody has counted");
        self.by.held.sub(n as u64, Relaxed);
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
