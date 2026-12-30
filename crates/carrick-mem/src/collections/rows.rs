//! Values that wait in rows, one row for each key. They are for whoever has only a few keys, and may have very many values of one of them.
//! Linux's real-time signals are 33, and 65,536 of one may wait.
//!
//! Each value has a piece of the heap of its own, which somebody takes before any lock ([`Lone::new`]). Nothing else here wants memory.
//! What goes is put on a [`Loose`], and whoever has that can pause between two of them. Each of those is a step, so a check notices whoever
//! drops many of them while a lock is held.
//!
//! This isn't many of a [`Row`](super::Row), which numbers things without a gap for a [`Map`](super::Map).
use super::Own;
use crate::{Sys, TakeError, frames::Need};
use carrick_sync::{At, MayAllocate};
use carrick_wire::{must, wrong};
use core::{
    mem,
    ops::{Deref, DerefMut},
    ptr::NonNull,
};

/// Rows of values, in the order of their keys. Without a value it has no memory.
///
/// Whoever wants a key goes along the lower ones that there are. After that each call is a few steps, however long the row is.
pub struct Rows<K: Ord, T, S: Sys> {
    top: Link<K, T, S>,
}
/// One value in memory of its own, which is in no row.
pub struct Lone<K: Ord, T, S: Sys>(Own<Place<K, T, S>, S>);
/// Values that nobody wants any more, in no order. They are only there to be dropped, one after the other.
pub struct Loose<K: Ord, T, S: Sys> {
    top: Link<K, T, S>,
    /// Bare: a count of values.
    many: u64,
}

type Link<K, T, S> = Option<Own<Place<K, T, S>, S>>;
struct Place<K: Ord, T, S: Sys> {
    value: T,
    /// The next one of the same row.
    next: Link<K, T, S>,
    /// Only the first one of a row has this.
    head: Option<Head<K, T, S>>,
}
struct Head<K: Ord, T, S: Sys> {
    key: K,
    /// The last one of this row, which may be the first. The row owns it.
    last: NonNull<Place<K, T, S>>,
    /// How many this row has.
    ///
    /// Bare: a count of values.
    many: u64,
    /// The first one of the next row, which has a higher key.
    below: Link<K, T, S>,
}
// SAFETY: its pointer leads only to what the same row owns.
unsafe impl<K: Ord + Send, T: Send, S: Sys> Send for Head<K, T, S> {}
// SAFETY: as above, and nobody follows the pointer who hasn't got the row alone.
unsafe impl<K: Ord + Sync, T: Sync, S: Sys> Sync for Head<K, T, S> {}

const FIRST: &str = "the first one of a row knows its key";
impl<K: Ord, T, S: Sys> Place<K, T, S> {
    fn head(&self) -> &Head<K, T, S> {
        must(self.head.as_ref(), FIRST)
    }
    fn head_mut(&mut self) -> &mut Head<K, T, S> {
        must(self.head.as_mut(), FIRST)
    }
}

impl<K: Ord, T, S: Sys> Lone<K, T, S> {
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>, value: T) -> Result<Self, TakeError> {
        let memory = Own::<Place<K, T, S>, S>::room(at, Need::CanDoWithout)?;
        let place = Place {
            value,
            next: None,
            head: None,
        };
        Ok(Lone(Own::new(memory, place)))
    }
}
impl<K: Ord, T, S: Sys> Deref for Lone<K, T, S> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0.value
    }
}
impl<K: Ord, T, S: Sys> DerefMut for Lone<K, T, S> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0.value
    }
}

impl<K: Ord, T, S: Sys> Rows<K, T, S> {
    pub const fn new() -> Self {
        Rows { top: None }
    }
    /// Where the row of this key is, or would be, and whether it's there.
    fn place_of(&mut self, key: &K) -> (&mut Link<K, T, S>, bool) {
        let mut place = &mut self.top;
        while place.as_ref().is_some_and(|row| row.head().key < *key) {
            if !wrong!(TheWayToARowIsntCounted) {
                S::step()
            }
            place = &mut must(place.as_mut(), "it was just there").head_mut().below
        }
        let is_there = place.as_ref().is_some_and(|row| row.head().key == *key);
        (place, is_there)
    }
    /// At the end of the row.
    pub fn adds(&mut self, key: K, mut new: Lone<K, T, S>) {
        let last = new.0.at();
        let (place, is_there) = self.place_of(&key);
        let row = place.as_mut().filter(|_| is_there);
        if let Some(row) = row {
            let head = row.head_mut();
            let before = head.last;
            if !wrong!(ARowForgetsItsLast) {
                head.last = last
            }
            head.many = head.many.saturating_add(1);
            // SAFETY: this row owns it, and we have the row alone. It may be the first one, and that isn't borrowed any more.
            unsafe { (*before.as_ptr()).next = Some(new.0) };
            return;
        }
        let below = place.take();
        let below = below.filter(|_| !wrong!(ANewRowHasNoneBelow));
        new.0.head = Some(Head {
            key,
            last,
            many: 1,
            below,
        });
        *place = Some(new.0)
    }
    /// Whether anything has this key.
    pub fn has(&self, key: &K) -> bool {
        let mut place = &self.top;
        while let Some(row) = place {
            let head = row.head();
            if head.key >= *key {
                return head.key == *key;
            }
            S::step();
            place = &head.below
        }
        false
    }
    /// The first one of the row.
    pub fn takes(&mut self, key: &K) -> Option<Lone<K, T, S>> {
        let (place, is_there) = self.place_of(key);
        let mut first = place.take_if(|_| is_there)?;
        let mut head = must(first.head.take(), FIRST);
        head.many = head.many.saturating_sub(1);
        *place = match first.next.take() {
            Some(mut next) => {
                next.head = Some(head);
                Some(next)
            }
            None => head.below,
        };
        Some(Lone(first))
    }
    /// The whole row goes.
    pub fn loses(&mut self, key: &K, gone: &mut Loose<K, T, S>) {
        let (place, is_there) = self.place_of(key);
        if is_there {
            Self::first_row_goes(place, gone)
        }
    }
    /// The rows of all these keys go. That is a step for each key that there is, however long the rows are.
    pub fn loses_all_of(&mut self, these: impl Fn(&K) -> bool, gone: &mut Loose<K, T, S>) {
        let mut place = &mut self.top;
        while let Some(row) = place.as_ref() {
            S::step();
            if these(&row.head().key) {
                Self::first_row_goes(place, gone)
            } else {
                place = &mut must(place.as_mut(), "it was just there").head_mut().below
            }
        }
    }
    /// Everything goes. That is a step for each key.
    pub fn loses_all(&mut self, gone: &mut Loose<K, T, S>) {
        while self.top.is_some() {
            S::step();
            Self::first_row_goes(&mut self.top, gone)
        }
    }
    fn first_row_goes(place: &mut Link<K, T, S>, gone: &mut Loose<K, T, S>) {
        let Some(mut first) = place.take() else {
            return;
        };
        let head = must(first.head.take(), FIRST);
        let Head {
            last, below, many, ..
        } = head;
        gone.many = gone
            .many
            .saturating_add(if wrong!(ALongRowCountsAsOne) { 1 } else { many });
        *place = below.filter(|_| !wrong!(ARowTakesThoseBelow));
        let others = gone.top.take().filter(|_| !wrong!(ALooseRowHidesOthers));
        // SAFETY: the row owns it, and we have the row alone. Nothing is borrowed from it.
        unsafe { (*last.as_ptr()).next = others };
        gone.top = Some(first)
    }
}
impl<K: Ord, T, S: Sys> Default for Rows<K, T, S> {
    fn default() -> Self {
        Self::new()
    }
}
impl<K: Ord, T, S: Sys> Drop for Rows<K, T, S> {
    /// One after the other, and not each inside the one before it. That would go through the stack.
    fn drop(&mut self) {
        self.loses_all(&mut Loose::new())
    }
}

impl<K: Ord, T, S: Sys> Loose<K, T, S> {
    pub const fn new() -> Self {
        Loose { top: None, many: 0 }
    }
    pub fn is_empty(&self) -> bool {
        self.top.is_none()
    }
    /// How many they are. That is one look, however many.
    ///
    /// Bare: a count of values.
    pub fn how_many(&self) -> u64 {
        self.many
    }
    pub fn adds(&mut self, mut one: Lone<K, T, S>) {
        self.many = self.many.saturating_add(1);
        one.0.next = mem::take(&mut self.top).filter(|_| !wrong!(OneMoreHidesTheOthers));
        self.top = Some(one.0)
    }
    /// Any one of them.
    pub fn takes(&mut self) -> Option<Lone<K, T, S>> {
        let mut one = self.top.take()?;
        if !wrong!(WhatGoesIsntCounted) {
            S::step()
        }
        self.top = one.next.take();
        self.many = self.many.saturating_sub(1);
        Some(Lone(one))
    }
}
impl<K: Ord, T, S: Sys> Default for Loose<K, T, S> {
    fn default() -> Self {
        Self::new()
    }
}
impl<K: Ord, T, S: Sys> Drop for Loose<K, T, S> {
    /// As for [`Rows`].
    fn drop(&mut self) {
        if wrong!(EachGoesInsideTheOneBefore) {
            return;
        }
        while let Some(one) = self.takes() {
            drop(one)
        }
    }
}
