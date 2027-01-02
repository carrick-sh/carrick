//! Collections that can run out of memory without stopping the kernel (ALLOC).
//!
//! Only what allocates takes a token. So make room at a level that may sleep, then use it under a
//! lock. The memory comes from [`Sys::memory`], and goes back there at the next drain point.
#![expect(
    clippy::disallowed_methods,
    reason = "values are moved into raw memory and out of it, and never made of bytes"
)]
use crate::{
    AccessError, Held, NoMemory, Pooled, Ref, Space, Sys, TakeError, Transfer, UserRange,
    frames::{LONGEST_RUN, Need, NotAtOnce},
    heap::{Piece, Room, Size},
};
use carrick_arch::{PAGE, Pages};
use carrick_sync::{
    At, Current, Drain, Hears, Killed, MayAllocate, MaySleep, MayWaitForever, Top, WatchSet,
    Watched,
};
use carrick_wire::{Count, InARow, Racy, check, must, stop, wrong};
use core::{
    alloc::Layout,
    cmp::Ordering,
    marker::PhantomData,
    mem,
    num::NonZeroUsize,
    ops::{Deref, DerefMut},
    pin::Pin,
    ptr::NonNull,
    slice,
};
pub use rows::{Lone, Loose, Rows};

mod rows;

/// A growable array, up to 2 MiB. Past a page it needs frames that lie side by side.
pub struct Array<T, S: Sys> {
    /// The first `len` are values, and there is room for `room`.
    first: NonNull<T>,
    /// Bare: a count of values.
    len: usize,
    /// Bare: a count of values.
    room: usize,
    memory: Option<Room<S>>,
    from: PhantomData<T>,
}
// SAFETY: it owns its values, as a plain array would.
unsafe impl<T: Send, S: Sys> Send for Array<T, S> {}
// SAFETY: as above.
unsafe impl<T: Sync, S: Sys> Sync for Array<T, S> {}
impl<T, S: Sys> Array<T, S> {
    pub const fn new() -> Array<T, S> {
        Array {
            first: NonNull::dangling(),
            len: 0,
            room: 0,
            memory: None,
            from: PhantomData,
        }
    }
    /// Room for `n` more, so that the next `n` calls of `push` can't fail.
    ///
    /// Bare: a count of values.
    pub fn reserve<H: MayAllocate>(
        &mut self,
        at: &mut At<'_, H>,
        n: usize,
    ) -> Result<(), TakeError> {
        self.reserve_as(at, n, Need::CanDoWithout)
    }
    /// The same for what a program can't go on without, as with a page that it touches. So it waits until there is memory, and another program
    /// may end for that. No more than a page.
    ///
    /// Bare: a count of values.
    pub fn reserve_needed<H: MayAllocate>(
        &mut self,
        at: &mut At<'_, H>,
        n: usize,
    ) -> Result<(), TakeError> {
        self.reserve_as(at, n, Need::CantDoWithout(Hears::EachKill))
    }
    /// The same for somebody who may be killed already, and stays for this.
    ///
    /// Bare: a count of values.
    pub(crate) fn reserve_as<H: MayAllocate>(
        &mut self,
        at: &mut At<'_, H>,
        n: usize,
        need: Need,
    ) -> Result<(), TakeError> {
        let all = self.len.checked_add(n).ok_or(NoMemory)?;
        if all <= self.room {
            return Ok(());
        }
        let what = Layout::array::<T>(all).map_err(|_| NoMemory)?;
        let memory = Room::new_as(at, what, need)?;
        let first = memory.at().cast::<T>();
        // SAFETY: the new memory has room for them, and is nobody else's. The old is only given back.
        unsafe { first.copy_from_nonoverlapping(self.first, self.len) };
        count::<S>(&memory, Count::FrameOut);
        self.first = first;
        // Any number of values that have no size.
        self.room = memory
            .bytes()
            .checked_div(size_of::<T>())
            .unwrap_or(usize::MAX);
        self.give_back();
        self.memory = Some(memory);
        Ok(())
    }
    /// Gives the value back if there is no room.
    pub fn push(&mut self, v: T) -> Result<(), T> {
        if self.len == self.room {
            return Err(v);
        }
        // SAFETY: there is room, and no value there yet.
        unsafe { self.first.add(self.len).write(v) };
        self.len += 1;
        Ok(())
    }
    pub fn pop(&mut self) -> Option<T> {
        self.len = self.len.checked_sub(1)?;
        // SAFETY: it was the last value, and isn't one any more.
        Some(unsafe { self.first.add(self.len).read() })
    }
    fn give_back(&mut self) {
        if let Some(memory) = self.memory.take() {
            count::<S>(&memory, Count::FrameBack);
        }
    }
}
/// A piece of the heap isn't a frame that is out: its page stays with the heap.
fn count<S: Sys>(memory: &Room<S>, what: Count) {
    if let Room::Run(run) = memory {
        run.count(what)
    }
}
impl<T, S: Sys> Drop for Array<T, S> {
    fn drop(&mut self) {
        while wrong!(WhatGoesMovesFirst)
            && let Some(v) = self.pop()
        {
            drop(v)
        }
        while let Some(len) = self.len.checked_sub(1) {
            self.len = len;
            // SAFETY: it was the last value, and isn't one any more. It goes where it is, because it may be [`Pinned`].
            unsafe { self.first.add(len).drop_in_place() }
        }
        self.give_back()
    }
}
impl<T, S: Sys> Default for Array<T, S> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T, S: Sys> Deref for Array<T, S> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        // SAFETY: so many are values.
        unsafe { slice::from_raw_parts(self.first.as_ptr(), self.len) }
    }
}
impl<T, S: Sys> DerefMut for Array<T, S> {
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: as above, and nobody else has them.
        unsafe { slice::from_raw_parts_mut(self.first.as_ptr(), self.len) }
    }
}

/// A list of any length whose values never move, from [`push`](Pinned::push) until all of them go. Each page of it lies anywhere, because so
/// many frames side by side are often not there.
///
/// Nobody gets a `&mut` to a value, so nobody can move one out.
///
/// It counts each page for a container, from when it has it until the page goes: how long such a list is, is up to a program.
pub struct Pinned<T, S: Sys> {
    held: Held<S>,
    pages: Map<NthPage, Array<T, S>, S>,
    /// Bare: a count of values.
    len: usize,
    /// So many will come at most.
    ///
    /// Bare: a count of values.
    most: usize,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct NthPage(usize);
impl<T, S: Sys> Pinned<T, S> {
    /// So many are in a page.
    const IN_A_PAGE: NonZeroUsize = {
        check(size_of::<T>() > 0, "a list of values without a size");
        match NonZeroUsize::new(PAGE / size_of::<T>()) {
            Some(n) => n,
            None => stop(TOO_BIG),
        }
    };
    /// Bare: a count of values. Memory comes with the first one, and only for as many.
    pub fn with_room_for(most: usize, held: Held<S>) -> Self {
        Pinned {
            held,
            pages: Map::new(),
            len: 0,
            most,
        }
    }
    /// It stays there. More than there is room for stop the kernel.
    pub fn push<H: MayAllocate>(&mut self, at: &mut At<'_, H>, v: T) -> Result<(), TakeError> {
        let left = self.most.checked_sub(self.len).filter(|left| *left > 0);
        let left = must(left, "more values came than somebody has said");
        let nth = NthPage(self.len / Self::IN_A_PAGE);
        if self.len.is_multiple_of(Self::IN_A_PAGE.get()) {
            let mut page = Array::new();
            page.reserve(at, left.min(Self::IN_A_PAGE.get()))?;
            if !wrong!(WhatIsPinnedIsFree) {
                self.held.more(Pages(1))
            }
            let before = self.pages.insert(Vacant::new(at)?, nth, page);
            check(before.is_none(), "each page is there once");
        }
        let page = must(self.pages.get_mut(&nth), "it's there, or has just come");
        check(page.push(v).is_ok(), "there is room for all of a page");
        self.len = self.len.saturating_add(1);
        Ok(())
    }
    /// Bare: a count of values.
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// All of them go, a page of them after the other. In between others may have the CPU: a program can make such a list very long. Whoever
    /// drops it instead keeps the CPU until the last one has gone.
    pub fn goes(mut self, at: &mut At<'_, Top>) {
        for nth in (0..self.len.div_ceil(Self::IN_A_PAGE.get())).rev() {
            drop(self.pages.remove(&NthPage(nth)));
            if !wrong!(WhatIsPinnedIsFree) {
                self.held.fewer(Pages(1))
            }
            if nth > 0 && !wrong!(ALongListGoesAtOnce) {
                S::pauses_in_a_wait(&mut at.lend())
            }
        }
    }
    /// Bare: a place in the list.
    pub fn get(&self, n: usize) -> Option<Pin<&T>> {
        let page = self.pages.get(&NthPage(n / Self::IN_A_PAGE))?;
        let v = page.get(n % Self::IN_A_PAGE)?;
        // SAFETY: an array moves its values only for more room, and a page has had all of its room from the start. It drops them where they
        // are.
        Some(unsafe { Pin::new_unchecked(v) })
    }
}
/// Several things that a thread waits for: `poll` has such a list.
impl<W: Watched<S>, S: Sys> WatchSet<S> for Pinned<W, S> {
    fn nth(&self, n: usize) -> Option<Pin<&dyn Watched<S>>> {
        self.get(n).map(|watch| watch as Pin<&dyn Watched<S>>)
    }
}

const TOO_BIG: &str = "an entry is at most a page";

/// One value in a piece of the heap.
pub(crate) struct Own<T, S: Sys> {
    memory: Piece<S>,
    from: PhantomData<T>,
}
// SAFETY: it owns its value, as the value alone would.
unsafe impl<T: Send, S: Sys> Send for Own<T, S> {}
// SAFETY: as above.
unsafe impl<T: Sync, S: Sys> Sync for Own<T, S> {}
impl<T, S: Sys> Own<T, S> {
    const SIZE: Size = match Size::of(Layout::new::<T>()) {
        Some(size) => size,
        None => stop(TOO_BIG),
    };
    fn room<H: MayAllocate>(at: &mut At<'_, H>, need: Need) -> Result<Piece<S>, TakeError> {
        const { check(Self::SIZE.bytes() <= PAGE, TOO_BIG) };
        let memory = S::memory();
        memory.heap.take(at, &memory.frames, Self::SIZE, need)
    }
    fn room_at_once<H: MaySleep>(at: &mut At<'_, H>) -> Result<Piece<S>, NotAtOnce> {
        let memory = S::memory();
        memory.heap.take_at_once(at, &memory.frames, Self::SIZE)
    }
    fn room_after<H: MayAllocate>(
        at: &mut At<'_, H>,
        why: NotAtOnce,
    ) -> Result<Piece<S>, TakeError> {
        let memory = S::memory();
        memory.heap.take_after(at, &memory.frames, Self::SIZE, why)
    }
    /// `memory` came from `room`.
    fn new(memory: Piece<S>, v: T) -> Own<T, S> {
        // SAFETY: it has the right size, and is ours alone.
        unsafe { memory.at().cast().write(v) };
        Own {
            memory,
            from: PhantomData,
        }
    }
    fn at(&self) -> NonNull<T> {
        self.memory.at().cast()
    }
    /// The value, and the memory that it was in.
    fn apart(self) -> (T, Piece<S>) {
        let this = mem::ManuallyDrop::new(self);
        // SAFETY: each is moved out once, and `this` isn't dropped.
        unsafe { (this.at().read(), NonNull::from(&this.memory).read()) }
    }
}
impl<T, S: Sys> Drop for Own<T, S> {
    fn drop(&mut self) {
        // SAFETY: it is a value, and nobody uses it after this. Then its memory goes.
        unsafe { self.at().drop_in_place() }
    }
}
impl<T, S: Sys> Deref for Own<T, S> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: it is a value, and ours.
        unsafe { self.at().as_ref() }
    }
}
impl<T, S: Sys> DerefMut for Own<T, S> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above.
        unsafe { self.at().as_mut() }
    }
}

/// An ordered map. Each entry knows an `A` about its part of the map, for who has to find something there
/// other than a key.
pub struct Map<K: Ord, V, S: Sys, A: About<K, V> = ()> {
    top: Tree<K, V, S, A>,
}
/// What an entry of a [`Map`] knows about itself and all that is below it.
pub trait About<K, V>: Copy + PartialEq {
    /// `left` is about everything below it that is lower, and `right` about what is higher.
    fn new(key: &K, value: &V, left: Option<&Self>, right: Option<&Self>) -> Self;
}
impl<K, V> About<K, V> for () {
    fn new(_: &K, _: &V, _: Option<&()>, _: Option<&()>) {}
}
/// For a [`Map`] whose keys are numbers that are given out: the highest ones of a part that have no gap between them. With that
/// [`lowest_free`](Map::lowest_free) needs only one way down, however many are taken.
#[derive(Clone, Copy, PartialEq)]
pub struct Row<K> {
    first: K,
    last: K,
}
impl<K: InARow, V> About<K, V> for Row<K> {
    fn new(key: &K, _: &V, left: Option<&Self>, right: Option<&Self>) -> Self {
        let below = left.filter(|left| left.last.after() == Some(*key) || wrong!(ARowHidesAGap));
        let first = below.map_or(*key, |below| below.first);
        match right {
            None => Row { first, last: *key },
            Some(right) if key.after() == Some(right.first) || wrong!(TwoRowsHideAGap) => {
                Row { first, ..*right }
            }
            Some(right) => *right,
        }
    }
}
/// Lower keys are on the left. The two sides differ in height by at most one.
pub(crate) struct Entry<K, V, S: Sys, A> {
    pub(crate) key: K,
    pub(crate) value: V,
    /// Bare: a count of levels.
    height: u32,
    pub(crate) about: A,
    pub(crate) left: Tree<K, V, S, A>,
    pub(crate) right: Tree<K, V, S, A>,
}
type Owned<K, V, S, A> = Own<Entry<K, V, S, A>, S>;
pub(crate) type Tree<K, V, S, A> = Option<Owned<K, V, S, A>>;
#[derive(Clone, Copy)]
enum Side {
    Left,
    Right,
}
impl<K, V, S: Sys, A: About<K, V>> Entry<K, V, S, A> {
    fn side(&mut self, side: Side) -> &mut Tree<K, V, S, A> {
        match side {
            Side::Left => &mut self.left,
            Side::Right => &mut self.right,
        }
    }
    /// After something in it or below it has changed.
    fn look_below(&mut self) {
        self.height = height(&self.left).max(height(&self.right)) + 1;
        if !wrong!(AnEntryForgetsWhatIsBelow) {
            self.about = self.about_now()
        }
    }
    /// In a test, whether all is as it should be here.
    fn check(&self) {
        if cfg!(debug_assertions) {
            let (left, right) = (height(&self.left), height(&self.right));
            let level = left.abs_diff(right) <= 1 && self.height == left.max(right) + 1;
            check(level, "a map isn't level");
            let knows = self.about == self.about_now();
            check(knows, "a map's entry is wrong about what is below it");
        }
    }
    fn about_now(&self) -> A {
        let about = |tree: &Tree<K, V, S, A>| tree.as_ref().map(|entry| entry.about);
        let (left, right) = (about(&self.left), about(&self.right));
        A::new(&self.key, &self.value, left.as_ref(), right.as_ref())
    }
}

/// The turns on a way down from the top of a map, a bit for each. No map is 64 high, because it would have
/// more entries than there are bytes of RAM.
struct Way {
    /// Bare: a count of turns.
    turns: u32,
    /// Bit `n` is set if turn `n` goes to the right.
    ///
    /// Bare: a bit for each turn.
    right: u64,
}
impl Way {
    fn turn(&mut self, side: Side) {
        self.right |= (side as u64) << self.turns;
        self.turns += 1
    }
    /// The last turn isn't one any more.
    fn back(&mut self) -> Side {
        self.turns -= 1;
        let last = 1 << self.turns;
        let side = if self.right & last == 0 {
            Side::Left
        } else {
            Side::Right
        };
        self.right &= !last;
        side
    }
}
/// Somebody is on the way down into a map, to change something there, and has the entries that they went past. Each of
/// these has the one before it, in the place of the one that came next. So the way back up needs no memory, and nobody
/// begins at the top again for each level.
struct Down<K, V, S: Sys, A> {
    last: Tree<K, V, S, A>,
    way: Way,
}
impl<K, V, S: Sys, A: About<K, V>> Down<K, V, S, A> {
    const fn new() -> Self {
        let (turns, right) = (0, 0);
        Down {
            last: None,
            way: Way { turns, right },
        }
    }
    /// Goes past this one, and answers what is on that side of it.
    fn past(&mut self, mut entry: Owned<K, V, S, A>, side: Side) -> Tree<K, V, S, A> {
        S::step();
        let next = mem::replace(entry.side(side), self.last.take());
        self.last = Some(entry);
        self.way.turn(side);
        next
    }
    /// Puts all of them together again, with what is there now at the end of the way. It's level itself, and those above
    /// it are looked at until one is as it was.
    fn up(mut self, end: Tree<K, V, S, A>) -> Tree<K, V, S, A> {
        let (mut below, mut changes) = (end, true);
        while let Some(mut entry) = self.last.take() {
            S::step();
            self.last = mem::replace(entry.side(self.way.back()), below);
            if changes {
                let before = (entry.height, entry.about);
                entry = level(entry);
                changes = (entry.height, entry.about) != before && !wrong!(TheWayUpEndsEarly)
            }
            below = Some(entry)
        }
        below
    }
}

/// It has none of them yet, so it goes to another thread even if they can't.
type Later<K, V, A> = fn() -> (K, V, A);
/// An entry with its memory, but not yet in a map.
pub struct Vacant<K: Ord, V, S: Sys, A: About<K, V> = ()> {
    memory: Piece<S>,
    entry: PhantomData<Later<K, V, A>>,
}
impl<K: Ord, V, S: Sys, A: About<K, V>> Vacant<K, V, S, A> {
    /// So many bytes does it take, with the links of its tree.
    pub const LEN: usize = size_of::<Entry<K, V, S, A>>();
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>) -> Result<Self, TakeError> {
        Self::new_as(at, Need::CanDoWithout)
    }
    /// The same for somebody who may be killed already, and stays for this.
    pub(crate) fn new_as<H: MayAllocate>(
        at: &mut At<'_, H>,
        need: Need,
    ) -> Result<Self, TakeError> {
        Owned::<K, V, S, A>::room(at, need).map(Vacant::of)
    }
    /// If there is memory for it right now. For whoever has a space's list.
    pub(crate) fn at_once<H: MaySleep>(at: &mut At<'_, H>) -> Result<Self, NotAtOnce> {
        Owned::<K, V, S, A>::room_at_once(at).map(Vacant::of)
    }
    /// There was none at once, and now its taker has let go of the list.
    pub(crate) fn after<H: MayAllocate>(
        at: &mut At<'_, H>,
        why: NotAtOnce,
    ) -> Result<Self, TakeError> {
        Owned::<K, V, S, A>::room_after(at, why).map(Vacant::of)
    }
    fn of(memory: Piece<S>) -> Self {
        Vacant {
            memory,
            entry: PhantomData,
        }
    }
}
impl<K: Ord, V, S: Sys, A: About<K, V>> Map<K, V, S, A> {
    pub const fn new() -> Map<K, V, S, A> {
        Map { top: None }
    }
    pub(crate) fn top(&self) -> &Tree<K, V, S, A> {
        &self.top
    }
    /// Takes it apart, from its highest key down.
    pub fn apart(mut self) -> Apart<K, V, S, A> {
        Apart(self.top.take())
    }
    /// Can't fail. Returns what was there.
    pub fn insert(&mut self, room: Vacant<K, V, S, A>, key: K, v: V) -> Option<V> {
        let (mut below, mut down) = (self.top.take(), Down::new());
        let (end, old) = loop {
            let Some(mut entry) = below else {
                let new = Entry {
                    about: A::new(&key, &v, None, None),
                    key,
                    value: v,
                    height: 1,
                    left: None,
                    right: None,
                };
                break (Own::new(room.memory, new), None);
            };
            entry.check();
            let side = match key.cmp(&entry.key) {
                Ordering::Less => Side::Left,
                Ordering::Greater => Side::Right,
                Ordering::Equal => {
                    let old = mem::replace(&mut entry.value, v);
                    entry.look_below();
                    break (entry, Some(old));
                }
            };
            below = down.past(entry, side)
        };
        self.top = down.up(Some(end));
        old
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        let mut place = &self.top;
        while let Some(entry) = place {
            S::step();
            place = match key.cmp(&entry.key) {
                Ordering::Less => &entry.left,
                Ordering::Greater => &entry.right,
                Ordering::Equal => return Some(&entry.value),
            }
        }
        None
    }
    /// As [`get`](Self::get), for who has no key in its own form. `is` says how what they look for stands to a key, in the map's own order.
    pub fn find(&self, mut is: impl FnMut(&K) -> Ordering) -> Option<(&K, &V)> {
        let mut place = &self.top;
        while let Some(entry) = place {
            S::step();
            place = match is(&entry.key) {
                Ordering::Less => &entry.left,
                Ordering::Greater => &entry.right,
                Ordering::Equal => return Some((&entry.key, &entry.value)),
            }
        }
        None
    }
    /// Whoever changes it leaves alone what an `A` is made of. A checked build looks at that on the next way
    /// down.
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let mut place = &mut self.top;
        while let Some(entry) = place {
            S::step();
            entry.check();
            place = match key.cmp(&entry.key) {
                Ordering::Less => &mut entry.left,
                Ordering::Greater => &mut entry.right,
                Ordering::Equal => return Some(&mut entry.value),
            }
        }
        None
    }
    /// The entry with the lowest key of all.
    pub fn first(&self) -> Option<(&K, &V)> {
        let (mut place, mut best) = (&self.top, None);
        while let Some(entry) = place {
            S::step();
            best = Some((&entry.key, &entry.value));
            place = &entry.left
        }
        best
    }
    /// The entry with the highest key that is `key` or lower.
    pub fn up_to(&self, key: &K) -> Option<(&K, &V)> {
        let (mut place, mut best) = (&self.top, None);
        while let Some(entry) = place {
            S::step();
            place = if entry.key <= *key {
                best = Some((&entry.key, &entry.value));
                &entry.right
            } else {
                &entry.left
            }
        }
        best
    }
    /// The entry with the lowest key that is `key` or higher.
    pub fn starting_at(&self, key: &K) -> Option<(&K, &V)> {
        let (mut place, mut best) = (&self.top, None);
        while let Some(entry) = place {
            S::step();
            place = if entry.key >= *key {
                best = Some((&entry.key, &entry.value));
                &entry.left
            } else {
                &entry.right
            }
        }
        best
    }
    /// The entry with the lowest key that is higher.
    pub fn behind(&self, key: &K) -> Option<(&K, &V)> {
        let (mut place, mut best) = (&self.top, None);
        while let Some(entry) = place {
            S::step();
            place = if entry.key > *key {
                best = Some((&entry.key, &entry.value));
                &entry.left
            } else {
                &entry.right
            }
        }
        best
    }
    /// The same as [`starting_at`](Self::starting_at), to change its value. As for [`get_mut`](Self::get_mut), an `A` isn't made of what changes.
    pub fn starting_at_mut(&mut self, key: &K) -> Option<(&K, &mut V)> {
        let (mut place, mut best) = (self.top.as_deref_mut(), None);
        while let Some(entry) = place {
            S::step();
            entry.check();
            place = if entry.key >= *key {
                best = Some((&entry.key, &mut entry.value));
                entry.left.as_deref_mut()
            } else {
                entry.right.as_deref_mut()
            }
        }
        best
    }
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.take(key).map(|(_, v)| v)
    }
    /// As [`remove`](Map::remove). The entry's memory can go to another one, so that needs none.
    pub fn take(&mut self, key: &K) -> Option<(Vacant<K, V, S, A>, V)> {
        let (mut below, mut down) = (self.top.take(), Down::new());
        let mut found = loop {
            let Some(entry) = below else {
                self.top = down.up(None);
                return None;
            };
            entry.check();
            let side = match key.cmp(&entry.key) {
                Ordering::Less => Side::Left,
                Ordering::Greater => Side::Right,
                Ordering::Equal => break entry,
            };
            below = down.past(entry, side)
        };
        let end = match (found.left.take(), found.right.take()) {
            (left, None) => left,
            (left, Some(right)) => {
                // The next higher one takes its place. That's the lowest on its right.
                let (mut next, mut down) = (right, Down::new());
                while let Some(lower) = next.left.take() {
                    down.past(next, Side::Left);
                    next = lower
                }
                next.right = down.up(next.right.take());
                next.left = left;
                Some(level(next))
            }
        };
        self.top = down.up(end);
        let (entry, memory) = found.apart();
        let room = Vacant {
            memory,
            entry: PhantomData,
        };
        Some((room, entry.value))
    }
}
impl<K: InARow, V, S: Sys> Map<K, V, S, Row<K>> {
    /// The lowest number from this one on that has no entry. `None` if all have one, up to the last that there can be.
    pub fn lowest_free(&self, from: K) -> Option<K> {
        let mut free = Some(from);
        if wrong!(EachNumberIsLookedAt) {
            while free.is_some_and(|key| self.get(&key).is_some()) {
                free = free.and_then(InARow::after)
            }
        }
        // From `from` to `free` all are taken, but `free` itself may be too. Then its entry is still ahead.
        let mut place = &self.top;
        while let Some(entry) = place {
            S::step();
            let now = free?;
            let full = |row: &Row<K>| row.first <= now && row.last.after() == Some(entry.key);
            let left = entry.left.as_ref().map(|left| left.about);
            place = if entry.key < now {
                &entry.right
            } else if entry.key == now || left.is_some_and(|row| full(&row)) {
                free = entry.key.after();
                &entry.right
            } else {
                &entry.left
            }
        }
        free
    }
}
/// Bare: a count of levels.
fn height<K, V, S: Sys, A>(tree: &Tree<K, V, S, A>) -> u32 {
    tree.as_ref().map_or(0, |entry| entry.height)
}
/// One side may have become two higher than the other. Turns them until it isn't, and notes what is
/// below now.
fn level<K, V, S: Sys, A: About<K, V>>(mut entry: Owned<K, V, S, A>) -> Owned<K, V, S, A> {
    const HIGH: &str = "the higher side has an entry";
    let (left, right) = (height(&entry.left), height(&entry.right));
    entry.look_below();
    let most = if wrong!(MapNotLevel) { 2 } else { 1 };
    if left > right + most {
        let mut up = must(entry.left.take(), HIGH);
        if height(&up.right) > height(&up.left) {
            up = turn_left(up);
        }
        entry.left = Some(up);
        turn_right(entry)
    } else if right > left + most {
        let mut up = must(entry.right.take(), HIGH);
        if height(&up.left) > height(&up.right) {
            up = turn_right(up);
        }
        entry.right = Some(up);
        turn_left(entry)
    } else {
        entry
    }
}
/// Its left side goes on top.
fn turn_right<K, V, S: Sys, A: About<K, V>>(mut entry: Owned<K, V, S, A>) -> Owned<K, V, S, A> {
    let Some(mut top) = entry.left.take() else {
        return entry;
    };
    let between = top.right.take();
    if !wrong!(ATurnLosesASide) {
        entry.left = between
    }
    entry.look_below();
    top.right = Some(entry);
    top.look_below();
    top
}
/// Its right side goes on top.
fn turn_left<K, V, S: Sys, A: About<K, V>>(mut entry: Owned<K, V, S, A>) -> Owned<K, V, S, A> {
    let Some(mut top) = entry.right.take() else {
        return entry;
    };
    entry.right = top.left.take();
    entry.look_below();
    top.left = Some(entry);
    top.look_below();
    top
}
impl<K: Ord, V, S: Sys, A: About<K, V>> Drop for Map<K, V, S, A> {
    fn drop(&mut self) {
        drop(Apart(self.top.take()))
    }
}
/// See [`Map::apart`]. It needs no search, and only a few steps for each. So whoever has very many to drop can do something else in
/// between. What is left goes with this.
pub struct Apart<K: Ord, V, S: Sys, A: About<K, V> = ()>(Tree<K, V, S, A>);
impl<K: Ord, V, S: Sys, A: About<K, V>> Apart<K, V, S, A> {
    /// While the top has a right side, that goes on top of it.
    fn highest(&mut self) -> Tree<K, V, S, A> {
        let [left, right] = if wrong!(ApartFromTheLowest) {
            [Side::Right, Side::Left]
        } else {
            [Side::Left, Side::Right]
        };
        let mut top = self.0.take()?;
        S::step();
        while let Some(mut higher) = top.side(right).take() {
            S::step();
            let between = higher.side(left).take();
            if !wrong!(ComingApartLosesASide) {
                *top.side(right) = between
            }
            *higher.side(left) = Some(top);
            top = higher
        }
        self.0 = top.side(left).take();
        Some(top)
    }
}
impl<K: Ord, V, S: Sys, A: About<K, V>> Iterator for Apart<K, V, S, A> {
    type Item = V;
    fn next(&mut self) -> Option<V> {
        let (entry, _memory) = self.highest()?.apart();
        Some(entry.value)
    }
}
impl<K: Ord, V, S: Sys, A: About<K, V>> Drop for Apart<K, V, S, A> {
    fn drop(&mut self) {
        while let Some(entry) = self.highest() {
            drop(entry)
        }
    }
}
impl<K: Ord, V, S: Sys, A: About<K, V>> Default for Map<K, V, S, A> {
    fn default() -> Self {
        Self::new()
    }
}

/// Bytes that never change, up to 2 MiB.
pub struct Bytes<S: Sys> {
    bytes: Array<u8, S>,
}
impl<S: Sys> Pooled for Bytes<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Bytes<S> {
    /// The longest there can be: they lie in one run of frames.
    pub const MOST: usize = LONGEST_RUN.0 * PAGE;
    /// So many frames hold that many bytes: a power of two past a page. Whoever has less shares its frame with others, and counts one.
    ///
    /// Bare: a count of bytes, at most [`MOST`](Self::MOST).
    pub const fn pages_of(len: usize) -> Pages {
        Pages(len.div_ceil(PAGE).next_power_of_two())
    }
    /// Bare: bytes that mean something only to whoever wants them kept.
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>, from: &[u8]) -> Result<Bytes<S>, TakeError> {
        let mut bytes = Array::new();
        bytes.reserve(at, from.len())?;
        // SAFETY: there is room for them, and it's new.
        unsafe {
            bytes
                .first
                .copy_from_nonoverlapping(NonNull::from(from).cast(), from.len())
        };
        bytes.len = from.len();
        Ok(Bytes { bytes })
    }
    /// A copy of what somebody else may be changing.
    pub fn copy<H: MayAllocate>(
        at: &mut At<'_, H>,
        from: &Racy<'_>,
    ) -> Result<Bytes<S>, TakeError> {
        let mut bytes = Array::new();
        bytes.reserve(at, from.len())?;
        // SAFETY: there is room for them, and nobody has a reference to it.
        from.move_to(&unsafe { Racy::new(bytes.first, from.len()) });
        bytes.len = from.len();
        Ok(Bytes { bytes })
    }
    /// For more than one owner. They never change, so nobody needs a copy.
    pub fn share<H: MayWaitForever>(self, at: &mut At<'_, H>) -> Result<Ref<Bytes<S>>, TakeError> {
        Ref::new(at, &S::memory().bytes, self)
    }
    /// Adopts an existing byte array without copying.
    ///
    /// Bare: bytes that mean something only to whoever wants them kept.
    pub fn from_array(bytes: Array<u8, S>) -> Bytes<S> {
        Bytes { bytes }
    }
}
impl<S: Sys> Deref for Bytes<S> {
    /// Bare: bytes that mean something only to whoever wanted them kept.
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
/// Why there is no long copy of a program's memory. Whoever wants one says what happens in each case: the first two are about the copy
/// alone, and the program can go on. What [`AccessError::NoMemory`] says is about the program's own page, and mostly ends it.
#[derive(Debug)]
pub enum NotTaken {
    /// [`Bytes`] never hold so many. Nobody has taken any memory for it, or looked at the program's.
    TooLong,
    /// There is no memory for the copy just now, or none in one piece. Nobody has looked at the program's. Whoever is killed as it waits for
    /// some hears that instead, in [`Access`](NotTaken::Access).
    NoRoom,
    Access(AccessError),
}
impl From<AccessError> for NotTaken {
    fn from(why: AccessError) -> Self {
        NotTaken::Access(why)
    }
}
impl From<Killed> for NotTaken {
    fn from(why: Killed) -> Self {
        NotTaken::Access(AccessError::Killed(why))
    }
}
/// Room for [`Bytes`] that come from a program in portions. It is there before the first of them, and goes back if they don't all
/// come. Nobody can read any of them before they are all there: this has no way to, and only [`filled`](Unfilled::filled) gives the
/// `Bytes`.
///
/// Past a page the room is one run of neighbouring frames, as many as the next power of two: 256 for 1 MiB. So a long copy may be
/// refused although as much memory is free in smaller pieces. That is accepted as long as what programs send is far below 1 MiB.
/// Whoever needs more has to keep it in pages that lie anywhere, and that is another type than `Bytes`.
pub struct Unfilled<S: Sys> {
    /// Bare: what has come so far. It means something only to whoever wants it.
    bytes: Array<u8, S>,
    /// Bare: a count of bytes, all that there will be.
    want: usize,
}
impl<S: Sys> Unfilled<S> {
    /// Refuses more than [`Bytes`] can hold before it takes anything.
    ///
    /// Bare: a count of bytes.
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>, want: usize) -> Result<Self, NotTaken> {
        if want > Bytes::<S>::MOST {
            return Err(NotTaken::TooLong);
        }
        let mut bytes = Array::new();
        let room = bytes.reserve(at, want);
        room.map_err(|why| match why {
            TakeError::NoMemory if wrong!(NoRoomIsNoPage) => {
                NotTaken::Access(AccessError::NoMemory)
            }
            TakeError::NoMemory => NotTaken::NoRoom,
            TakeError::Killed(_) if wrong!(AKillIsNoRoom) => NotTaken::NoRoom,
            TakeError::Killed(why) => why.into(),
        })?;
        Ok(Unfilled { bytes, want })
    }
    /// The next bytes, copied once. [`AccessError::Fault`] counts all that came before the page too, also in earlier portions.
    pub fn take<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: &Space<S>,
        portion: UserRange,
    ) -> Result<(), AccessError> {
        let before = self.bytes.len;
        let all = before.checked_add(portion.len());
        let all = must(
            all.filter(|all| *all <= self.want),
            "more bytes than there is room for",
        );
        // SAFETY: there is room for so many behind the others, and nobody has a reference to it.
        let to = unsafe { Racy::new(self.bytes.first.add(before), portion.len()) };
        if wrong!(APortionCountsTooEarly) {
            self.bytes.len = all
        }
        let done = Transfer::new(from, portion).get(at, me, &to);
        done.map_err(|why| {
            if let AccessError::Fault { done } = why
                && !wrong!(OnlyTheLastPortionCounts)
            {
                let done = before.saturating_add(done);
                return AccessError::Fault { done };
            }
            why
        })?;
        self.bytes.len = all;
        Ok(())
    }
    /// `None` if they aren't all there yet.
    pub fn filled(self) -> Option<Bytes<S>> {
        let filled = self.bytes.len == self.want || wrong!(AnUnfilledOneIsGivenOut);
        filled.then_some(Bytes { bytes: self.bytes })
    }
}
