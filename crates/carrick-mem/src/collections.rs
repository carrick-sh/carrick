//! Collections that can run out of memory without stopping the kernel (ALLOC).
//!
//! Only what allocates takes a token. So make room at a level that may sleep, then use it under a
//! lock. The memory comes from [`Sys::memory`], and goes back there at the next drain point.
use crate::{NoMemory, Sys};
use carrick_sync::{At, MaySleep};
use core::{marker::PhantomData, ops::Deref};

/// A growable array.
pub struct Array<T, S: Sys> {
    items: PhantomData<T>,
    from: PhantomData<fn() -> S>,
}
impl<T, S: Sys> Array<T, S> {
    pub const fn new() -> Array<T, S> {
        Array {
            items: PhantomData,
            from: PhantomData,
        }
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
impl<T, S: Sys> Default for Array<T, S> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T, S: Sys> Deref for Array<T, S> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        todo!()
    }
}

/// An ordered map.
pub struct Map<K: Ord, V, S: Sys> {
    entries: PhantomData<(K, V)>,
    from: PhantomData<fn() -> S>,
}
/// An entry with its memory, but not yet in a map.
pub struct Vacant<K: Ord, V, S: Sys> {
    entry: PhantomData<(K, V)>,
    from: PhantomData<fn() -> S>,
}
impl<K: Ord, V, S: Sys> Vacant<K, V, S> {
    pub fn new<H: MaySleep>(at: &mut At<'_, H>) -> Result<Self, NoMemory> {
        todo!()
    }
}
impl<K: Ord, V, S: Sys> Map<K, V, S> {
    pub const fn new() -> Map<K, V, S> {
        Map {
            entries: PhantomData,
            from: PhantomData,
        }
    }
    /// Can't fail. Returns what was there.
    pub fn insert(&mut self, room: Vacant<K, V, S>, key: K, v: V) -> Option<V> {
        todo!()
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        todo!()
    }
    pub fn remove(&mut self, key: &K) -> Option<V> {
        todo!()
    }
}
impl<K: Ord, V, S: Sys> Default for Map<K, V, S> {
    fn default() -> Self {
        Self::new()
    }
}

/// Bytes that never change.
pub struct Bytes<S: Sys> {
    bytes: PhantomData<[u8; 0]>,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> Bytes<S> {
    pub fn new<H: MaySleep>(at: &mut At<'_, H>, from: &[u8]) -> Result<Bytes<S>, NoMemory> {
        todo!()
    }
}
impl<S: Sys> Deref for Bytes<S> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        todo!()
    }
}
