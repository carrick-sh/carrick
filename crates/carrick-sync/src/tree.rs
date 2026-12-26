//! Behind whom does somebody new belong, in a queue that is in order? The queue's list says who comes after whom, and nothing else
//! decides that. This only finds the place in it without a walk: it's a balanced tree (AVL) of the same places, and its links lie in
//! the places too. So it needs no memory, and whoever comes or goes takes about as many looks as the tree is high.
//!
//! Only the clocks' queues have one. In all others it's empty.
use crate::{Platform, Spin, State, list::Place, must, wrong};
use core::{cmp::Ordering, mem, ptr};

type Link<T, L, P> = *const Place<T, L, P>;

/// How many places there are from one down to the lowest below it, both included. No memory has room for a tree of 255.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Height(u8);
impl Height {
    const NONE: Height = Height(0);
    /// Of one that has these two on its sides.
    fn over(self, other: Height) -> Height {
        Height(self.max(other).0 + 1)
    }
}
#[derive(Clone, Copy)]
enum Side {
    /// Whoever comes before a place, in the queue's order.
    Before,
    After,
}
impl Side {
    fn other(self) -> Side {
        match self {
            Side::Before => Side::After,
            Side::After => Side::Before,
        }
    }
}

/// Where a place is in its queue's tree.
pub(crate) struct Branch<T: State, L: Spin, P: Platform> {
    above: Link<T, L, P>,
    before: Link<T, L, P>,
    after: Link<T, L, P>,
    /// `NONE` if it's in no tree.
    height: Height,
}
impl<T: State, L: Spin, P: Platform> Branch<T, L, P> {
    pub fn none() -> Self {
        Branch {
            above: ptr::null(),
            before: ptr::null(),
            after: ptr::null(),
            height: Height::NONE,
        }
    }
    fn on(&self, side: Side) -> Link<T, L, P> {
        match side {
            Side::Before => self.before,
            Side::After => self.after,
        }
    }
    fn put(&mut self, side: Side, it: Link<T, L, P>) {
        match side {
            Side::Before => self.before = it,
            Side::After => self.after = it,
        }
    }
}

/// All that is true of a queue's places is true of these: they are valid, and the gate's lock guards their links.
pub(crate) struct Tree<T: State, L: Spin, P: Platform> {
    top: Link<T, L, P>,
}
/// Reads or changes the links of a place in the tree.
fn branch<T: State, L: Spin, P: Platform, R>(
    of: &Place<T, L, P>,
    f: impl FnOnce(&mut Branch<T, L, P>) -> R,
) -> R {
    // SAFETY: it's in this queue, or about to be, and whoever has the tree holds the lock.
    unsafe { of.inner(|i| f(&mut i.branch)) }
}
/// Nobody is no height at all.
fn height<T: State, L: Spin, P: Platform>(of: Link<T, L, P>) -> Height {
    // SAFETY: the links of a place in the tree lead to others in it.
    unsafe { of.as_ref() }.map_or(Height::NONE, |it| branch(it, |b| b.height))
}
impl<T: State, L: Spin, P: Platform> Tree<T, L, P> {
    pub fn new() -> Self {
        Tree { top: ptr::null() }
    }
    /// The last place, in the queue's order, that stays ahead of somebody new. If one stays, so do all before it.
    pub fn last_that<'a>(&self, stays: impl Fn(&T::Want) -> bool) -> Option<&'a Place<T, L, P>> {
        let (mut next, mut found) = (self.top, None);
        // SAFETY: as in `height`.
        while let Some(place) = unsafe { next.as_ref() } {
            look!();
            // SAFETY: it is in our queue.
            let (_, want) = unsafe { place.waiter() };
            let mut side = Side::Before;
            if stays(&want) {
                (side, found) = (Side::After, Some(place))
            }
            if wrong!(ATimeTakesTheWrongSide) {
                side = side.other()
            }
            next = branch(place, |b| b.on(side));
        }
        found
    }
    /// It has just come between these two in the queue. One of them has nobody on the side where it is, because nobody else is
    /// between them.
    pub fn add(
        &mut self,
        place: &Place<T, L, P>,
        prev: Option<&Place<T, L, P>>,
        next: Option<&Place<T, L, P>>,
    ) {
        let behind = prev.filter(|prev| branch(prev, |b| b.after.is_null()));
        let (above, side) = match behind {
            Some(prev) => (Some(prev), Side::After),
            None => (next, Side::Before),
        };
        let link = above.map_or(ptr::null(), ptr::from_ref);
        branch(place, |b| {
            (b.above, b.height) = (link, Height::NONE.over(Height::NONE))
        });
        match above {
            Some(above) => branch(above, |b| b.put(side, place)),
            None => self.top = place,
        }
        self.balance(link)
    }
    /// It leaves, and `next` was behind it in the queue. Does nothing if it's in no tree.
    pub fn remove(&mut self, place: &Place<T, L, P>, next: Link<T, L, P>) {
        if wrong!(WhoeverLeavesStaysInTheTree) {
            return;
        }
        let gone = branch(place, |b| mem::replace(b, Branch::none()));
        if gone.height == Height::NONE {
            return;
        }
        // Who takes its spot, and where the tree has become lower.
        let (heir, from) = if gone.before.is_null() {
            (gone.after, gone.above)
        } else if gone.after.is_null() {
            (gone.before, gone.above)
        } else {
            // The next one in the queue is the first of those after it. So nobody is on its `Before` side.
            // SAFETY: it's in the queue.
            let heir = must(
                unsafe { next.as_ref() },
                "nobody is behind it, and somebody is after it",
            );
            let (above, its) = branch(heir, |b| (b.above, b.after));
            let from = if ptr::eq(above, place) {
                next
            } else {
                self.takes_the_spot(next, its, above);
                self.hangs(gone.after, Side::After, heir);
                above
            };
            self.hangs(gone.before, Side::Before, heir);
            (next, from)
        };
        self.takes_the_spot(place, heir, gone.above);
        self.balance(from)
    }
    /// `it` is on this side of `above` from now on. It may be nobody.
    fn hangs(&mut self, it: Link<T, L, P>, side: Side, above: &Place<T, L, P>) {
        branch(above, |b| b.put(side, it));
        // SAFETY: as in `height`.
        if let Some(it) = unsafe { it.as_ref() } {
            branch(it, |b| b.above = above)
        }
    }
    /// `heir`, who may be nobody, comes to where `old` is: below `above`, or at the top.
    fn takes_the_spot(&mut self, old: Link<T, L, P>, heir: Link<T, L, P>, above: Link<T, L, P>) {
        // SAFETY: as in `height`.
        let (it, above) = unsafe { (heir.as_ref(), above.as_ref()) };
        match above {
            Some(above) => {
                let was_before = branch(above, |b| ptr::eq(b.before, old));
                let side = if was_before {
                    Side::Before
                } else {
                    Side::After
                };
                self.hangs(heir, side, above)
            }
            None => {
                self.top = heir;
                if let Some(it) = it {
                    branch(it, |b| b.above = ptr::null())
                }
            }
        }
    }
    /// Something has come or gone below this one. From here up to the top, no side stays more than one higher than the other.
    fn balance(&mut self, from: Link<T, L, P>) {
        let mut next = from;
        // SAFETY: as in `height`.
        while let Some(place) = unsafe { next.as_ref() } {
            look!();
            let top = match self.leans(place) {
                Some(side) if !wrong!(NobodyTurnsTheTree) => self.lift(place, side),
                _ => place,
            };
            next = branch(top, |b| b.above)
        }
    }
    /// The side of `place` that is more than one higher than the other. Says how high `place` is now.
    fn leans(&self, place: &Place<T, L, P>) -> Option<Side> {
        let (before, after) = branch(place, |b| (b.before, b.after));
        let (before, after) = (height(before), height(after));
        branch(place, |b| b.height = before.over(after));
        match before.cmp(&after) {
            Ordering::Greater if before > after.over(Height::NONE) => Some(Side::Before),
            Ordering::Less if after > before.over(Height::NONE) => Some(Side::After),
            _ => None,
        }
    }
    /// That side of `place` is too high. Says who is in its spot afterwards.
    fn lift<'a>(&mut self, place: &'a Place<T, L, P>, side: Side) -> &'a Place<T, L, P> {
        // SAFETY: as in `height`.
        let higher = unsafe { branch(place, |b| b.on(side)).as_ref() };
        let higher = must(higher, "nobody is on the higher side");
        let (outer, inner) = branch(higher, |b| (b.on(side), b.on(side.other())));
        // If it's the inner one of its two that is so high, a turn would only put that on the other side.
        if height(inner) > height(outer) {
            self.turn(higher, side.other());
        }
        self.turn(place, side)
    }
    /// The one on this side of `place` comes up to its spot, and `place` goes down on the other side of that. Whoever was between
    /// the two stays between them, so nobody's order changes. Says who has come up.
    fn turn<'a>(&mut self, place: &'a Place<T, L, P>, side: Side) -> &'a Place<T, L, P> {
        let (up, above) = branch(place, |b| (b.on(side), b.above));
        // SAFETY: as in `height`.
        let up = must(unsafe { up.as_ref() }, "nobody is there to come up");
        let between = branch(up, |b| b.on(side.other()));
        let between = if wrong!(ATurnLosesWhoeverIsBetween) {
            ptr::null()
        } else {
            between
        };
        self.takes_the_spot(place, up, above);
        self.hangs(between, side, place);
        self.hangs(place, side.other(), up);
        self.leans(place);
        self.leans(up);
        up
    }

    /// Stops if this isn't a balanced tree of just these, in this order.
    #[cfg(test)]
    pub fn must_have(&self, all: &[Link<T, L, P>]) {
        let mut there = std::vec::Vec::new();
        self.goes_through(self.top, ptr::null(), &mut there);
        assert!(
            there == all,
            "the tree has others than the queue, or in another order"
        );
    }
    #[cfg(test)]
    fn goes_through(
        &self,
        at: Link<T, L, P>,
        from: Link<T, L, P>,
        there: &mut std::vec::Vec<Link<T, L, P>>,
    ) {
        // SAFETY: as in `height`.
        let Some(place) = (unsafe { at.as_ref() }) else {
            return;
        };
        let (above, before, after, its) = branch(place, |b| (b.above, b.before, b.after, b.height));
        assert!(
            ptr::eq(above, from),
            "it isn't below the one that leads to it"
        );
        self.goes_through(before, at, there);
        there.push(at);
        self.goes_through(after, at, there);
        let (before, after) = (height(before), height(after));
        assert!(its == before.over(after), "it doesn't know how high it is");
        // The test that counts looks has to notice that one by itself.
        let is_level = before.0.abs_diff(after.0) <= 1 || wrong!(NobodyTurnsTheTree);
        assert!(is_level, "the tree leans over");
    }
}
