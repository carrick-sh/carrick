//! Collections that can run out of memory without stopping the kernel (ALLOC).
//!
//! Only what allocates takes a token. So make room at a level that may sleep, then use it under a
//! lock. The memory comes from [`Sys::memory`], and goes back there at the next drain point.
use crate::{
    NoMemory, Sys,
    heap::{Piece, Room, Size},
};
use carrick_arch::PAGE;
use carrick_sync::{At, MaySleep};
use carrick_wire::{Count, check, must};
use core::{
    alloc::Layout,
    cmp::Ordering,
    marker::PhantomData,
    mem,
    ops::{Deref, DerefMut},
    ptr::NonNull,
    slice,
};

/// A growable array, up to 2 MiB. Past a page it needs frames that lie side by side.
pub struct Array<T, S: Sys> {
    /// The first `len` are values, and there is room for `room`.
    first: NonNull<T>,
    len: usize,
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
    pub fn reserve<H: MaySleep>(&mut self, at: &mut At<'_, H>, n: usize) -> Result<(), NoMemory> {
        let all = self.len.checked_add(n).ok_or(NoMemory)?;
        if all <= self.room {
            return Ok(());
        }
        let what = Layout::array::<T>(all).map_err(|_| NoMemory)?;
        let memory = Room::new(at, what)?;
        let first = memory.at().cast::<T>();
        // SAFETY: the new memory has room for them, and is nobody else's. The old is only given back.
        unsafe { first.copy_from_nonoverlapping(self.first, self.len) };
        count::<S>(&memory, Count::FrameOut);
        self.first = first;
        self.room = memory.bytes() / size_of::<T>().max(1);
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
        for _ in 0..run.frames() {
            S::count(what)
        }
    }
}
impl<T, S: Sys> Drop for Array<T, S> {
    fn drop(&mut self) {
        while let Some(v) = self.pop() {
            drop(v)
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
    #[expect(
        clippy::disallowed_methods,
        reason = "an array of values, not bytes that mean something"
    )]
    fn deref(&self) -> &[T] {
        // SAFETY: so many are values.
        unsafe { slice::from_raw_parts(self.first.as_ptr(), self.len) }
    }
}

/// One value in a piece of the heap.
struct Own<T, S: Sys> {
    at: NonNull<T>,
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
        None => panic!("an entry is at most a page"),
    };
    fn room<H: MaySleep>(at: &mut At<'_, H>) -> Result<Piece<S>, NoMemory> {
        const { assert!(Self::SIZE.bytes() <= PAGE) };
        let memory = S::memory();
        memory.heap.take(at, &memory.frames, Self::SIZE)
    }
    /// `memory` came from `room`.
    fn new(memory: Piece<S>, v: T) -> Own<T, S> {
        let at = memory.at().cast::<T>();
        // SAFETY: it has the right size, and is ours alone.
        unsafe { at.write(v) };
        Own {
            at,
            memory,
            from: PhantomData,
        }
    }
    fn into_inner(self) -> T {
        let this = mem::ManuallyDrop::new(self);
        // SAFETY: each is moved out once, and `this` isn't dropped. The value goes first, because its
        // memory is written to as soon as it's given back.
        unsafe {
            let v = this.at.read();
            drop(NonNull::from(&this.memory).read());
            v
        }
    }
}
impl<T, S: Sys> Drop for Own<T, S> {
    fn drop(&mut self) {
        // SAFETY: it is a value, and nobody uses it after this. Then its memory goes.
        unsafe { self.at.drop_in_place() }
    }
}
impl<T, S: Sys> Deref for Own<T, S> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: it is a value, and ours.
        unsafe { self.at.as_ref() }
    }
}
impl<T, S: Sys> DerefMut for Own<T, S> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above.
        unsafe { self.at.as_mut() }
    }
}

/// An ordered map.
pub struct Map<K: Ord, V, S: Sys> {
    top: Tree<K, V, S>,
}
/// Lower keys are on the left. The two sides differ in height by at most one, so nothing here is
/// deeper than one and a half times the logarithm of how many there are.
struct Entry<K, V, S: Sys> {
    key: K,
    value: V,
    height: u32,
    left: Tree<K, V, S>,
    right: Tree<K, V, S>,
}
type Owned<K, V, S> = Own<Entry<K, V, S>, S>;
type Tree<K, V, S> = Option<Owned<K, V, S>>;
/// An entry with its memory, but not yet in a map.
pub struct Vacant<K: Ord, V, S: Sys> {
    memory: Piece<S>,
    entry: PhantomData<fn() -> (K, V)>,
}
impl<K: Ord, V, S: Sys> Vacant<K, V, S> {
    pub fn new<H: MaySleep>(at: &mut At<'_, H>) -> Result<Self, NoMemory> {
        Ok(Vacant {
            memory: Owned::<K, V, S>::room(at)?,
            entry: PhantomData,
        })
    }
}
impl<K: Ord, V, S: Sys> Map<K, V, S> {
    pub const fn new() -> Map<K, V, S> {
        Map { top: None }
    }
    /// Can't fail. Returns what was there.
    pub fn insert(&mut self, room: Vacant<K, V, S>, key: K, v: V) -> Option<V> {
        let mut place = &mut self.top;
        while let Some(entry) = place {
            place = match key.cmp(&entry.key) {
                Ordering::Less => &mut entry.left,
                Ordering::Greater => &mut entry.right,
                Ordering::Equal => return Some(mem::replace(&mut entry.value, v)),
            }
        }
        let new = Entry {
            key,
            value: v,
            height: 1,
            left: None,
            right: None,
        };
        let new = Own::new(room.memory, new);
        self.top = Some(add(self.top.take(), new));
        None
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        let mut place = &self.top;
        while let Some(entry) = place {
            place = match key.cmp(&entry.key) {
                Ordering::Less => &entry.left,
                Ordering::Greater => &entry.right,
                Ordering::Equal => return Some(&entry.value),
            }
        }
        None
    }
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let (rest, found) = take_out(self.top.take(), key);
        self.top = rest;
        Some(found?.into_inner().value)
    }
}
fn height<K, V, S: Sys>(tree: &Tree<K, V, S>) -> u32 {
    tree.as_ref().map_or(0, |entry| entry.height)
}
/// `new`'s key isn't in the tree.
fn add<K: Ord, V, S: Sys>(tree: Tree<K, V, S>, new: Owned<K, V, S>) -> Owned<K, V, S> {
    let Some(mut entry) = tree else { return new };
    let side = if new.key < entry.key {
        &mut entry.left
    } else {
        &mut entry.right
    };
    *side = Some(add(side.take(), new));
    level(entry)
}
/// The tree without that entry, and the entry.
fn take_out<K: Ord, V, S: Sys>(tree: Tree<K, V, S>, key: &K) -> (Tree<K, V, S>, Tree<K, V, S>) {
    let Some(mut entry) = tree else {
        return (None, None);
    };
    let side = match key.cmp(&entry.key) {
        Ordering::Less => &mut entry.left,
        Ordering::Greater => &mut entry.right,
        Ordering::Equal => {
            let (left, right) = (entry.left.take(), entry.right.take());
            let Some(right) = right else {
                return (left, Some(entry));
            };
            let (rest, mut next) = first_of(right);
            next.left = left;
            next.right = rest;
            return (Some(level(next)), Some(entry));
        }
    };
    let (rest, found) = take_out(side.take(), key);
    *side = rest;
    (Some(level(entry)), found)
}
/// The tree without its lowest entry, and that one.
fn first_of<K: Ord, V, S: Sys>(mut entry: Owned<K, V, S>) -> (Tree<K, V, S>, Owned<K, V, S>) {
    let Some(left) = entry.left.take() else {
        return (entry.right.take(), entry);
    };
    let (rest, first) = first_of(left);
    entry.left = rest;
    (Some(level(entry)), first)
}
/// One side may have become two higher than the other. Turns them until it isn't, and notes the
/// height.
fn level<K, V, S: Sys>(entry: Owned<K, V, S>) -> Owned<K, V, S> {
    let top = turn(entry);
    if cfg!(debug_assertions) {
        let (left, right) = (height(&top.left), height(&top.right));
        let known = top.height == left.max(right) + 1;
        check(known && left.abs_diff(right) <= 1, "a map isn't level");
    }
    top
}
fn turn<K, V, S: Sys>(mut entry: Owned<K, V, S>) -> Owned<K, V, S> {
    const HIGH: &str = "the higher side has an entry";
    let (left, right) = (height(&entry.left), height(&entry.right));
    entry.height = left.max(right) + 1;
    if left > right + 1 {
        let mut up = must(entry.left.take(), HIGH);
        if height(&up.right) > height(&up.left) {
            up = turn_left(up);
        }
        entry.left = Some(up);
        turn_right(entry)
    } else if right > left + 1 {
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
fn turn_right<K, V, S: Sys>(mut entry: Owned<K, V, S>) -> Owned<K, V, S> {
    let Some(mut top) = entry.left.take() else {
        return entry;
    };
    entry.left = top.right.take();
    entry.height = height(&entry.left).max(height(&entry.right)) + 1;
    top.height = height(&top.left).max(entry.height) + 1;
    top.right = Some(entry);
    top
}
/// Its right side goes on top.
fn turn_left<K, V, S: Sys>(mut entry: Owned<K, V, S>) -> Owned<K, V, S> {
    let Some(mut top) = entry.right.take() else {
        return entry;
    };
    entry.right = top.left.take();
    entry.height = height(&entry.left).max(height(&entry.right)) + 1;
    top.height = height(&top.right).max(entry.height) + 1;
    top.left = Some(entry);
    top
}
impl<K: Ord, V, S: Sys> Default for Map<K, V, S> {
    fn default() -> Self {
        Self::new()
    }
}

/// Bytes that never change, up to 2 MiB.
pub struct Bytes<S: Sys> {
    bytes: Array<u8, S>,
}
impl<S: Sys> Bytes<S> {
    pub fn new<H: MaySleep>(at: &mut At<'_, H>, from: &[u8]) -> Result<Bytes<S>, NoMemory> {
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
}
impl<S: Sys> Deref for Bytes<S> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
