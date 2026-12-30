//! Where a new one stands in a queue that has an order. The queue's row stays what it is, and this is an index through the same places, linked
//! through themselves. So it needs no memory.
//!
//! The two sides of each place are nearly as high as each other (an AVL tree). With 7,000 places no way down is longer than 18 looks, whatever
//! their wants are and in whatever order they came. A tree that goes by chance would be shorter to write, and its limit would depend on luck.
//!
//! Only the [`Clock`](crate::Clock)s have one: [`InOrder`](crate::InOrder). Only whoever has the gate's lock gets here. So there is no order of steps that could go wrong, and no model of it.
use crate::{must, wrong};
use core::ptr;

/// A place that can stand in a tree.
pub trait HasBranches: Sized {
    /// # Safety
    /// The caller has the lock that guards the tree, and `f` asks for no other place.
    unsafe fn branches<R>(&self, f: impl FnOnce(&mut Branches<Self>) -> R) -> R;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Left,
    Right,
}
impl Side {
    fn other(self) -> Side {
        match self {
            Side::Left => Side::Right,
            Side::Right => Side::Left,
        }
    }
}
/// What a queue and its places have for a tree.
pub trait Order {
    /// Then a look at the first who may not go is enough: nobody behind it may.
    const IS_SORTED: bool;
    /// `()` in a queue without a tree. So nobody pays for one there.
    type InAPlace<N>: Default;
    /// The same, beside the queue's two ends.
    type Top<N>: Default;
    /// `None` without a tree, and so are the two below.
    fn branches<N>(its: &mut Self::InAPlace<N>) -> Option<&mut Branches<N>>;
    fn tree<N>(its: &Self::Top<N>) -> Option<&Tree<N>>;
    fn tree_mut<N>(its: &mut Self::Top<N>) -> Option<&mut Tree<N>>;
}
/// They stand as they came, or as the state's own rule has it.
#[derive(Debug)]
pub struct Unsorted;
impl Order for Unsorted {
    const IS_SORTED: bool = false;
    type InAPlace<N> = ();
    type Top<N> = ();
    fn branches<N>((): &mut ()) -> Option<&mut Branches<N>> {
        None
    }
    fn tree<N>((): &()) -> Option<&Tree<N>> {
        None
    }
    fn tree_mut<N>((): &mut ()) -> Option<&mut Tree<N>> {
        None
    }
}
/// However many wait, whoever comes looks at few to find its place.
#[derive(Debug)]
pub struct Sorted;
impl Order for Sorted {
    const IS_SORTED: bool = true;
    type InAPlace<N> = Branches<N>;
    type Top<N> = Tree<N>;
    fn branches<N>(its: &mut Branches<N>) -> Option<&mut Branches<N>> {
        Some(its)
    }
    fn tree<N>(its: &Tree<N>) -> Option<&Tree<N>> {
        Some(its)
    }
    fn tree_mut<N>(its: &mut Tree<N>) -> Option<&mut Tree<N>> {
        Some(its)
    }
}
/// Which side is higher, by one. No side is ever higher by two, but for a moment in [`Tree::turns`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leans {
    Not,
    To(Side),
}
/// What a place has for the tree. In no tree it's empty.
#[derive(Debug)]
pub struct Branches<N> {
    up: *const N,
    left: *const N,
    right: *const N,
    leans: Leans,
}
impl<N> Default for Branches<N> {
    fn default() -> Self {
        Self::NONE
    }
}
impl<N> Default for Tree<N> {
    fn default() -> Self {
        Tree { top: ptr::null() }
    }
}
impl<N> Branches<N> {
    pub(crate) const NONE: Self = Branches {
        up: ptr::null(),
        left: ptr::null(),
        right: ptr::null(),
        leans: Leans::Not,
    };
    fn down(&mut self, side: Side) -> &mut *const N {
        match side {
            Side::Left => &mut self.left,
            Side::Right => &mut self.right,
        }
    }
}
/// Whoever is in it is valid: whoever put it there promised so.
#[derive(Debug)]
pub struct Tree<N> {
    top: *const N,
}
/// All of these need the lock that guards the tree. A pointer in it that isn't null leads to a place in it.
impl<N: HasBranches> Tree<N> {
    /// It stands behind the last one of those that aren't `behind` it, and that one comes back. `None` if it's the first.
    ///
    /// # Safety
    /// `new` is in no tree, and neither moves nor goes away until [`leaves`](Self::leaves). Those that aren't `behind` it all stand in front of
    /// those that are.
    pub(crate) unsafe fn comes<'a>(
        &mut self,
        new: &N,
        mut is_behind: impl FnMut(&N) -> bool,
    ) -> Option<&'a N> {
        let (mut up, mut side) = (ptr::null(), Side::Left);
        let mut before = ptr::null();
        let mut next = self.top;
        // SAFETY: it's in the tree.
        while let Some(it) = unsafe { next.as_ref() } {
            up = next;
            side = if is_behind(it) {
                Side::Left
            } else {
                before = next;
                Side::Right
            };
            // SAFETY: as above.
            next = unsafe { it.branches(|b| *b.down(side)) }
        }
        // SAFETY: the caller's, and `up` is in the tree.
        unsafe {
            new.branches(|b| {
                *b = Branches {
                    up,
                    ..Branches::NONE
                }
            });
            self.hangs(up, side, new);
            self.is_higher(up, side);
            before.as_ref()
        }
    }
    /// # Safety
    /// It's in this tree.
    pub(crate) unsafe fn leaves(&mut self, it: &N) {
        // SAFETY: the caller's, and whatever its branches lead to is in this tree too.
        unsafe {
            let its = it.branches(|b| core::mem::replace(b, Branches::NONE));
            let (Some(left), Some(right)) = (its.left.as_ref(), its.right.as_ref()) else {
                // One of the two, or neither.
                let below = if its.left.is_null() {
                    its.right
                } else {
                    its.left
                };
                let side = self.takes_the_place_of(it, its.up, below);
                return self.is_lower(its.up, side);
            };
            // The next one takes its place. It has nobody on its left.
            let mut next = right;
            while let Some(earlier) = next.branches(|b| b.left).as_ref() {
                next = earlier
            }
            let below = next.branches(|b| b.right);
            let (from, side) = if ptr::eq(next, right) {
                (ptr::from_ref(next), Side::Right)
            } else {
                let up = next.branches(|b| b.up);
                self.hangs(up, Side::Left, below);
                next.branches(|b| b.right = right);
                right.branches(|b| b.up = next);
                (up, Side::Left)
            };
            next.branches(|b| (b.left, b.leans) = (left, its.leans));
            left.branches(|b| b.up = next);
            self.takes_the_place_of(it, its.up, next);
            self.is_lower(from, side)
        }
    }
    /// The first one, or the one behind `it`. For the check of the queue's order.
    ///
    /// # Safety
    /// `it` is in this tree.
    pub(crate) unsafe fn after<'a>(&self, it: Option<&N>) -> Option<&'a N> {
        let (mut found, mut next) = (ptr::null(), self.top);
        // SAFETY: the caller's, and whatever its branches lead to is in this tree too.
        unsafe {
            if let Some(it) = it {
                next = it.branches(|b| b.right);
                let (mut above, mut side) = Self::above(it);
                while next.is_null() && side == Side::Right && !above.is_null() {
                    (above, side) = above
                        .as_ref()
                        .map_or((ptr::null(), side), |up| Self::above(up))
                }
                found = above
            }
            while let Some(it) = next.as_ref() {
                found = next;
                next = it.branches(|b| b.left)
            }
            found.as_ref()
        }
    }
    /// `it` was below `up`, and `new` is there from now on. On which side?
    ///
    /// # Safety
    /// Both are in the tree if they aren't null.
    unsafe fn takes_the_place_of(&mut self, it: &N, up: *const N, new: *const N) -> Side {
        // SAFETY: the caller's.
        let was_left = unsafe {
            up.as_ref()
                .is_some_and(|up| ptr::eq(up.branches(|b| b.left), it))
        };
        let side = if was_left { Side::Left } else { Side::Right };
        // SAFETY: the caller's.
        unsafe { self.hangs(up, side, new) };
        side
    }
    /// `new` is on this side of `up` from now on, or on top if there is no `up`.
    ///
    /// # Safety
    /// Both are in the tree if they aren't null.
    unsafe fn hangs(&mut self, up: *const N, side: Side, new: *const N) {
        // SAFETY: the caller's.
        unsafe {
            match up.as_ref() {
                Some(up) => up.branches(|b| *b.down(side) = new),
                None => self.top = new,
            }
            if let Some(new) = new.as_ref() {
                new.branches(|b| b.up = up)
            }
        }
    }
    /// This side of `at` is higher by one. That goes up until a place is no higher than before.
    ///
    /// # Safety
    /// `at` is in the tree if it isn't null.
    unsafe fn is_higher(&mut self, mut at: *const N, mut side: Side) {
        // SAFETY: the caller's, and so is whatever is above it.
        while let Some(it) = unsafe { at.as_ref() } {
            // SAFETY: as above.
            let leans = unsafe { it.branches(|b| b.leans) };
            let now = match leans {
                Leans::Not => Leans::To(side),
                Leans::To(higher) if higher == side => {
                    if !wrong!(ATreeNeverTurns) {
                        // SAFETY: as above.
                        unsafe { self.turns(it, side) };
                    }
                    return;
                }
                Leans::To(_) => Leans::Not,
            };
            // SAFETY: as above.
            unsafe { it.branches(|b| b.leans = now) };
            if now == Leans::Not {
                return;
            }
            // SAFETY: as above.
            (at, side) = unsafe { Self::above(it) }
        }
    }
    /// This side of `at` is lower by one. That goes up until a place is as high as before.
    ///
    /// # Safety
    /// `at` is in the tree if it isn't null.
    unsafe fn is_lower(&mut self, mut at: *const N, mut side: Side) {
        // SAFETY: the caller's, and so is whatever is above it.
        while let Some(it) = unsafe { at.as_ref() } {
            // SAFETY: as above.
            let leans = unsafe { it.branches(|b| b.leans) };
            // SAFETY: as above. A turn changes what is above `it`.
            let above = unsafe { Self::above(it) };
            match leans {
                Leans::Not => {
                    // SAFETY: as above.
                    unsafe { it.branches(|b| b.leans = Leans::To(side.other())) };
                    return;
                }
                // SAFETY: as above.
                Leans::To(higher) if higher == side => unsafe {
                    it.branches(|b| b.leans = Leans::Not)
                },
                Leans::To(higher) => {
                    // SAFETY: as above.
                    if unsafe { self.turns(it, higher) } == Height::IsAsBefore {
                        return;
                    }
                }
            }
            (at, side) = above
        }
    }
    /// Who is above it, and on which side it is there.
    ///
    /// # Safety
    /// It's in the tree.
    unsafe fn above(it: &N) -> (*const N, Side) {
        // SAFETY: the caller's.
        unsafe {
            let up = it.branches(|b| b.up);
            let is_left = up
                .as_ref()
                .is_some_and(|up| ptr::eq(up.branches(|b| b.left), it));
            (up, if is_left { Side::Left } else { Side::Right })
        }
    }
    /// `it` is higher by two on this side. Whoever is below it there comes up in its place, and the order stays. It says whether all of that is as
    /// high as `it` was before one side has changed.
    ///
    /// # Safety
    /// It's in the tree.
    unsafe fn turns(&mut self, it: &N, side: Side) -> Height {
        const HIGHER: &str = "the higher side of a place is empty";
        let other = side.other();
        // SAFETY: the caller's, and whatever its branches lead to is in this tree too.
        unsafe {
            let up = it.branches(|b| b.up);
            let below = must(it.branches(|b| *b.down(side)).as_ref(), HIGHER);
            let leans = below.branches(|b| b.leans);
            if leans == Leans::To(other) {
                // The one between the two comes up, and gives each of them one of its sides.
                let middle = must(below.branches(|b| *b.down(other)).as_ref(), HIGHER);
                let (to_it, to_below, leaned) =
                    middle.branches(|b| (*b.down(other), *b.down(side), b.leans));
                self.takes_the_place_of(it, up, middle);
                self.hangs(it, side, to_it);
                self.hangs(below, other, to_below);
                self.hangs(middle, other, it);
                self.hangs(middle, side, below);
                let [its, belows] = if leaned == Leans::To(side) {
                    [Leans::To(other), Leans::Not]
                } else if leaned == Leans::To(other) {
                    [Leans::Not, Leans::To(side)]
                } else {
                    [Leans::Not, Leans::Not]
                };
                it.branches(|b| b.leans = its);
                below.branches(|b| b.leans = belows);
                middle.branches(|b| b.leans = Leans::Not);
                return Height::IsLess;
            }
            let between = below.branches(|b| *b.down(other));
            self.takes_the_place_of(it, up, below);
            if !wrong!(ATurnLosesASide) {
                self.hangs(it, side, between);
            } else {
                self.hangs(it, side, ptr::null());
            }
            self.hangs(below, other, it);
            let (its, belows, height) = if leans == Leans::Not {
                (Leans::To(side), Leans::To(other), Height::IsAsBefore)
            } else {
                (Leans::Not, Leans::Not, Height::IsLess)
            };
            it.branches(|b| b.leans = its);
            below.branches(|b| b.leans = belows);
            height
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Height {
    IsAsBefore,
    IsLess,
}

#[cfg(test)]
mod tests;
