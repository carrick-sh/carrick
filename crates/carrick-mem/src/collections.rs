//! Collections that can run out of memory without stopping the kernel (ALLOC).
//!
//! Only what allocates takes a token. So make room at a level that may sleep, then use it under a
//! lock.
use crate::NoMemory;
use carrick_sync::{At, MaySleep};
use core::{marker::PhantomData, ops::Deref};

/// A growable array.
pub struct Array<T> {
    items: PhantomData<T>,
}
impl<T> Array<T> {
    pub const fn new() -> Array<T> {
        Array { items: PhantomData }
    }
    /// Room for `n` more, so that the next `n` calls of `push` can't fail.
    pub fn reserve<H: MaySleep>(&mut self, at: &mut At<'_, H>, n: usize) -> Result<(), NoMemory> {
        todo!()
    }
    /// Gives the value back if there is no room.
    pub fn push(&mut self, v: T) -> Result<(), T> {
        todo!()
    }
    pub fn pop(&mut self) -> Option<T> {
        todo!()
    }
}
impl<T> Default for Array<T> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T> Deref for Array<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        todo!()
    }
}

/// An ordered map.
pub struct Map<K: Ord, V> {
    entries: PhantomData<(K, V)>,
}
/// An entry with its memory, but not yet in a map.
pub struct Vacant<K: Ord, V> {
    entry: PhantomData<(K, V)>,
}
impl<K: Ord, V> Vacant<K, V> {
    pub fn new<H: MaySleep>(at: &mut At<'_, H>) -> Result<Self, NoMemory> {
        todo!()
    }
}
impl<K: Ord, V> Map<K, V> {
    pub const fn new() -> Map<K, V> {
        Map {
            entries: PhantomData,
        }
    }
    /// Can't fail. Returns what was there.
    pub fn insert(&mut self, room: Vacant<K, V>, key: K, v: V) -> Option<V> {
        todo!()
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        todo!()
    }
    pub fn remove(&mut self, key: &K) -> Option<V> {
        todo!()
    }
}
impl<K: Ord, V> Default for Map<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

/// Bytes that never change.
pub struct Bytes {
    bytes: PhantomData<[u8]>,
}
impl Bytes {
    pub fn new<H: MaySleep>(at: &mut At<'_, H>, from: &[u8]) -> Result<Bytes, NoMemory> {
        todo!()
    }
}
impl Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        todo!()
    }
}
