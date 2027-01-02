//! How much memory a container uses: its programs' memories, and what it holds beside them. Those are frames that no program has mapped, such
//! as a pipe's pages and its threads' stacks in the kernel.
use crate::{Nr, Pooled, Ref, Space, Sys, TakeError, TreeRoom};
use carrick_arch::{PAGE, Pages};
use carrick_sync::{At, AtomU64, Drain, MayAllocate};
pub use carrick_wire::MostThreads;
use carrick_wire::{check, index, must, wrong};
use core::sync::atomic::Ordering::Relaxed;

/// One for each container. Whoever holds frames for it has a [`Held`], and that alone changes how many are held beside the memories.
/// Nothing else is found by a number here, so nobody needs a lock or an order.
pub struct Tally<S: Sys> {
    /// So many frames are held beside the memories.
    held: S::U64,
    /// The [`Walk`] that `sum` belongs to.
    walk: S::U64,
    /// What that walk has found of this container so far. Only the walk itself writes to these two.
    sum: S::U64,
    /// So many small things it has of which a container may have only so many.
    ones: S::U64,
    /// So many threads and processes have a place ([`OneThread`]).
    threads: S::U64,
}
/// The place of one thread or process in its container. It counts until it goes, and may do so under any lock.
#[must_use = "a place counts only for as long as somebody has it"]
pub struct OneThread<S: Sys>(Ref<Tally<S>>);
impl<S: Sys> Drop for OneThread<S> {
    fn drop(&mut self) {
        self.0.threads.sub(1, Relaxed);
        #[cfg(carrick_planted)]
        if wrong!(AllContainersCountAsOne) {
            S::memory().threads.sub(1, Relaxed);
        }
    }
}
/// One of them. It counts until it goes.
pub struct OneOf<S: Sys>(Ref<Tally<S>>);
impl<S: Sys> Drop for OneOf<S> {
    fn drop(&mut self) {
        if !wrong!(OneOfThemStaysCounted) {
            self.0.ones.sub(1, Relaxed);
        }
    }
}
/// So many more, all at once, or `false` if that would be more than `most`. Two CPUs never get the last one both.
///
/// Bare: counts of whatever they are.
pub(crate) fn takes<S: Sys>(ones: &S::U64, some: usize, most: usize) -> bool {
    let (mut now, some) = (ones.load(Relaxed), some as u64);
    while now.saturating_add(some) <= most as u64 {
        if wrong!(TwoGetTheLastOne) {
            ones.add(some, Relaxed);
            return true;
        }
        match ones.cas(now, now.wrapping_add(some), Relaxed, Relaxed) {
            Ok(_) => return true,
            Err(newer) => now = newer,
        }
    }
    false
}
impl<S: Sys> Tally<S> {
    /// `None` if the container has `most` of them already. Two CPUs never get the last one both.
    ///
    /// Bare: a count of whatever they are.
    pub fn one_more(this: &Ref<Self>, most: usize) -> Option<OneOf<S>> {
        takes::<S>(&this.ones, 1, most).then(|| OneOf(this.clone()))
    }
    /// A place for one more thread or process. `None` if the container has `most` of them already. Without a limit they count all the same.
    pub fn one_more_thread(this: &Ref<Self>, most: Option<MostThreads>) -> Option<OneThread<S>> {
        let most = most.map_or(usize::MAX, |most| index(most.count().into()));
        #[cfg(carrick_planted)]
        if wrong!(AllContainersCountAsOne) {
            return takes::<S>(&S::memory().threads, 1, most).then(|| {
                this.threads.add(1, Relaxed);
                OneThread(this.clone())
            });
        }
        takes::<S>(&this.threads, 1, most).then(|| OneThread(this.clone()))
    }
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>) -> Result<Ref<Tally<S>>, TakeError> {
        let none_yet = Nr::new::<S>();
        let [held, walk, sum, ones, threads] = [0, none_yet.0, 0, 0, 0].map(S::U64::new);
        let tally = Tally {
            held,
            walk,
            sum,
            ones,
            threads,
        };
        Ref::new(at, &S::memory().tallies, tally)
    }
    /// How many frames are held beside the memories. It may be old as soon as this has answered.
    pub fn held(&self) -> Pages {
        Pages(index(self.held.load(Relaxed)))
    }
}

/// How many frames are held for each container: its programs' memories with their page tables, its shared memory, its threads' stacks, and
/// what its pipes hold. **One walk over all memories finds that for all containers.**
///
/// A page counts in each memory whose lists name it. So one that a fork has left with two programs counts twice until one of them lets go of
/// it. Shared memory [counts once](crate::MemObject::zeros), as long as it's there, whoever has touched it. So the sum may be larger than what
/// would come back if all of a container's programs ended, and it isn't a size to charge anybody for.
///
/// **This tells which container uses the most.** How large one memory is beside the others of its container is
/// [another number](crate::Space::holds), which has shared memory in it. Those of all its memories aren't this sum.
///
/// It may also be smaller, because the walk isn't one moment, as below. The small records in the kernel's heap don't count.
///
/// **Each memory is met at most once, whoever has it.** It counts for the container that it was [made for](crate::Space::new_for), and all programs
/// that ever share it are in that one: a fork hands that on, and an `execve` makes a new memory for the same container. The walk goes from
/// the newest one to the oldest, so it meets none that was made after it began, and comes to an end.
///
/// **Nobody stands still meanwhile.** Each memory says what it held as it was asked. What a program touches after that isn't in the sum, and
/// neither is a memory that was made after the walk began. Whoever chooses by the sums walks again if a memory has lost its last program
/// meanwhile ([`who_ends`](crate::Memory::who_ends)).
///
/// There is one walk at a time, because each container has one place for its sum.
pub struct Walk<S: Sys> {
    nr: Nr,
    next: Next<S>,
}
/// Whom a walk asks next.
enum Next<S: Sys> {
    /// It hasn't begun.
    Newest,
    Before(Ref<Space<S>>),
    Nobody,
}
impl<S: Sys> Walk<S> {
    /// The walk has a count on one memory at a time. If that has ended by then, its frames are on this CPU's list. So whoever has asked
    /// gives them back before it waits for anybody.
    ///
    /// It takes no lock for long. For each memory it has the list of all memories once, for a step to the next one and one more for each on
    /// the way whose last count has gone just now. What a memory holds is one number, read without a lock.
    pub fn over_all(at: &mut At<'_, Drain>) -> Walk<S> {
        let mut walk = Walk::begins();
        while walk.goes_on(at) {}
        walk
    }
    /// It has met no memory yet.
    pub fn begins() -> Walk<S> {
        let others = S::memory().walks.fetch_add(1, Relaxed);
        check(others == 0, "two walks add up what the containers use");
        Walk {
            nr: Nr::new::<S>(),
            next: Next::Newest,
        }
    }
    /// Asks one more memory. False if there is none, and then the walk is over.
    ///
    /// The one that it asked before may have ended, and then this let go of it last. So its frames may be on this CPU's list, and whoever
    /// walks gives them back before it waits for anybody.
    pub fn goes_on(&mut self, at: &mut At<'_, Drain>) -> bool {
        let spaces = &S::memory().spaces;
        let last = match &self.next {
            Next::Newest => None,
            Next::Before(space) => Some(space),
            Next::Nobody => return false,
        };
        let space = if wrong!(AWalkGoesToTheNewest) {
            spaces.after(at, last)
        } else {
            spaces.before(at, last)
        };
        let Some(space) = space else {
            self.next = Next::Nobody;
            return false;
        };
        if let Some(tally) = space.is_for() {
            self.meets(tally, space.holds_unshared())
        }
        self.next = if wrong!(OnlyTheNewestIsAsked) {
            Next::Nobody
        } else {
            Next::Before(space)
        };
        true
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
        );
        check(
            self.ones.load(Relaxed) == 0,
            "a container has gone, and something still counts for it",
        );
        check(
            self.threads.load(Relaxed) == 0,
            "a container has gone, and a thread still has a place there",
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
    /// Whom they count for.
    pub fn by(&self) -> &Ref<Tally<S>> {
        &self.by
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

/// Small things that one owner has many of, such as a program's operations. Each is less than a frame, so together they count as the frames that
/// they would fill. A [`Held`] for each would count a whole one every time.
pub struct Purse<S: Sys> {
    by: Ref<Tally<S>>,
    /// So many of those that have a limit.
    many: S::U64,
    /// So many parts have all of those together.
    parts: S::U64,
    /// So many bytes have all together.
    bytes: S::U64,
    of: Of,
}
/// Whose things are in a purse.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Of {
    /// A program's, say. Only their container counts them.
    Anybody,
    /// The names and records of a tree in memory. They take room among [all files in memory](TreeRoom), as its pages do.
    Files,
}
/// One of them. It counts until it goes.
pub struct Share<S: Sys> {
    of: Ref<Purse<S>>,
    /// Bare: a count of bytes.
    bytes: usize,
    /// Bare: so much of what has a limit. 32 bits, as for the parts: so many objects have a share in hand, also on the stack.
    many: u32,
    parts: Parts,
}
/// Of so many parts is one thing that has a limit, such as an operation with its pieces. All of an owner's together have a limit of their own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Parts(pub u32);
/// How many an owner may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Most {
    /// Bare: a count of things.
    pub things: usize,
    /// In all of them together.
    pub parts: Parts,
}
/// Why there is no more of something that has a limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoMore {
    Things,
    Parts,
}
impl<S: Sys> Pooled for Purse<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        check(
            self.bytes.load(Relaxed) == 0,
            "a purse has gone, and something still counts there",
        );
        check(
            self.parts.load(Relaxed) == 0,
            "a purse has gone, and some parts still count there",
        )
    }
}
impl<S: Sys> Purse<S> {
    /// It counts for `by`.
    pub fn new(by: Ref<Tally<S>>) -> Purse<S> {
        Purse::with(by, Of::Anybody)
    }
    /// The same for what a tree in memory keeps beside its pages.
    pub fn of_files(by: Ref<Tally<S>>) -> Purse<S> {
        let of = if wrong!(NamesTakeNoRoom) {
            Of::Anybody
        } else {
            Of::Files
        };
        Purse::with(by, of)
    }
    fn with(by: Ref<Tally<S>>, of: Of) -> Purse<S> {
        let [many, parts, bytes] = [0, 0, 0].map(S::U64::new);
        Purse {
            by,
            many,
            parts,
            bytes,
            of,
        }
    }
    /// Whether all files in memory have more than they may. Something has come into this purse then, and it had no room.
    ///
    /// Each thing counts first, and only then does somebody ask. So two at the last place may both hear it, but together they never get more than there is.
    pub fn is_over(&self) -> bool {
        match self.of {
            Of::Anybody => false,
            Of::Files => TreeRoom::<S>::taken_of_all() > TreeRoom::<S>::of_all(),
        }
    }
    /// One more of those that have a limit, without parts. `None` if there are `most` already. Two CPUs never get the last one both.
    ///
    /// Bare: a count of bytes, and one of things.
    pub fn one_more(this: &Ref<Self>, bytes: usize, most: usize) -> Option<Share<S>> {
        Self::some_more(this, bytes, 1, most)
    }
    /// The same for something that takes `many` of the limit at once.
    ///
    /// Bare: a count of bytes, and two of things.
    pub fn some_more(this: &Ref<Self>, bytes: usize, many: usize, most: usize) -> Option<Share<S>> {
        let (none, things) = (Parts(0), most);
        let most = Most {
            things,
            parts: none,
        };
        Self::takes_all(this, bytes, (many, none), most).ok()
    }
    /// The same for one that has so many parts. It gets all that it needs, or nothing stays counted. For a moment it may count as one thing that is
    /// then refused for its parts, so another CPU may hear of a full purse a little early, and never late. Whoever brings no parts is never refused for
    /// them, whatever the others have.
    ///
    /// Bare: a count of bytes.
    pub fn one_more_of(
        this: &Ref<Self>,
        bytes: usize,
        parts: Parts,
        most: Most,
    ) -> Result<Share<S>, NoMore> {
        Self::takes_all(this, bytes, (1, parts), most)
    }
    /// Both limits are asked here, and nowhere else.
    ///
    /// Bare: a count of bytes, and one of whatever the first limit counts.
    fn takes_all(
        this: &Ref<Self>,
        bytes: usize,
        (many, parts): (usize, Parts),
        most: Most,
    ) -> Result<Share<S>, NoMore> {
        let things = if wrong!(APurseHasNoLimit) {
            usize::MAX
        } else {
            most.things
        };
        let all_parts = if wrong!(PartsHaveNoLimit) {
            usize::MAX
        } else {
            index(most.parts.0.into())
        };
        let counted = u32::try_from(many).map_err(|_| NoMore::Things)?;
        if !takes::<S>(&this.many, many, things) {
            return Err(NoMore::Things);
        }
        let brings_some = parts != Parts(0) || wrong!(WhoBringsNoPartsAsksForThem);
        if brings_some && !takes::<S>(&this.parts, index(parts.0.into()), all_parts) {
            if !wrong!(WhoIsRefusedForItsPartsCounts) {
                this.many.sub(many as u64, Relaxed);
            }
            return Err(NoMore::Parts);
        }
        this.more(bytes);
        Ok(Share {
            of: this.clone(),
            bytes,
            many: counted,
            parts,
        })
    }
    /// So many of those that have a limit.
    ///
    /// Bare: a count of whatever they are.
    pub fn many(&self) -> u64 {
        self.many.load(Relaxed)
    }
    /// The same for something that something else limits.
    ///
    /// Bare: a count of bytes.
    pub fn also(this: &Ref<Self>, bytes: usize) -> Share<S> {
        this.more(bytes);
        Share {
            of: this.clone(),
            bytes,
            many: 0,
            parts: Parts(0),
        }
    }
    /// Each change counts just the frames that begin between the sum before it and the one after. So whatever CPUs do at once, all of them
    /// together count what is there. In between the container's sum may be a frame off for each CPU that is just here.
    ///
    /// Bare: a count of bytes.
    fn more(&self, bytes: usize) {
        let before = self.bytes.add(bytes as u64, Relaxed);
        let after = before.wrapping_add(bytes as u64);
        let new = frames(after).wrapping_sub(frames(before));
        self.by.held.add(new, Relaxed);
        match self.of {
            Of::Anybody => {}
            Of::Files => {
                S::memory().in_files.add(new, Relaxed);
            }
        }
    }
    /// Bare: a count of bytes.
    fn fewer(&self, bytes: usize) {
        let before = self.bytes.sub(bytes as u64, Relaxed);
        let after = before.wrapping_sub(bytes as u64);
        let gone = frames(before).wrapping_sub(frames(after));
        self.by.held.sub(gone, Relaxed);
        match self.of {
            Of::Anybody => {}
            Of::Files => {
                S::memory().in_files.sub(gone, Relaxed);
            }
        }
    }
}
/// Bare: a count of bytes, and one of frames as a [`Tally`] keeps it.
fn frames(bytes: u64) -> u64 {
    bytes.div_ceil(PAGE as u64)
}
impl<S: Sys> Share<S> {
    /// It takes so many of the limit from now on. `false` if there are too many others, and then it's as before. Its memory counts as it did.
    ///
    /// Bare: two counts of things.
    pub fn becomes(&mut self, many: usize, most: usize) -> bool {
        let Ok(many) = u32::try_from(many) else {
            return false;
        };
        match many.checked_sub(self.many) {
            Some(0) => {}
            Some(more) if !takes::<S>(&self.of.many, index(more.into()), most) => return false,
            Some(_) => {}
            None => {
                let fewer = self.many.saturating_sub(many);
                self.of.many.sub(fewer.into(), Relaxed);
            }
        }
        self.many = many;
        true
    }
}
impl<S: Sys> Drop for Share<S> {
    fn drop(&mut self) {
        if wrong!(AShareStaysCounted) {
            return;
        }
        if self.many != 0 {
            self.of.many.sub(self.many.into(), Relaxed);
        }
        if self.parts != Parts(0) && !wrong!(PartsStayCounted) {
            self.of.parts.sub(self.parts.0.into(), Relaxed);
        }
        self.of.fewer(self.bytes)
    }
}
