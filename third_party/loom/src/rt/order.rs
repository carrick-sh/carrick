use crate::rt::MAX_ATOMIC_HISTORY;
use carrick_wire::wrong;

/// A set of stores: bit `i` is the one at `State::stores[i]`.
pub(super) type Stores = u32;

const _: () = assert!(MAX_ATOMIC_HISTORY <= Stores::BITS as usize);

/// What is known about one atomic's modification order: which of its stores comes before which.
/// Everything that follows from what is known is in it too.
#[derive(Debug, Clone, Default)]
pub(super) struct Order {
    /// How many stores there are. The rest of the tables is empty.
    len: usize,

    /// The stores that come later than this one.
    later: [Stores; MAX_ATOMIC_HISTORY],

    /// The read-modify-write that took its value from this store, and so follows it at once.
    next: [Option<u8>; MAX_ATOMIC_HISTORY],
}

impl Order {
    /// A new store takes the place of an old one, of which nothing is known any more.
    pub(super) fn replace(&mut self, store: usize) {
        self.len = self.len.max(store + 1);
        self.later[store] = 0;
        self.next[store] = None;

        for a in 0..self.len {
            self.later[a] &= !(1 << store);
            self.next[a] = self.next[a].filter(|next| *next as usize != store);
        }
    }

    /// Is any store known to come later than this one?
    pub(super) fn is_newest(&self, store: usize) -> bool {
        self.later[store] == 0
    }

    /// Has a read-modify-write taken its value from this store? Then no other can.
    pub(super) fn is_taken(&self, store: usize) -> bool {
        self.next[store].is_some()
    }

    /// Is one of these known to come later than `store`?
    pub(super) fn is_before_any(&self, store: usize, of: Stores) -> bool {
        self.later[store] & of != 0
    }

    /// `rmw` took its value from `store`.
    pub(super) fn follows_at_once(&mut self, store: usize, rmw: usize) {
        if !wrong!(StoreGetsLost) {
            self.next[store] = Some(rmw as u8);
        }
        self.later[store] |= 1 << rmw;
        self.complete();
    }

    /// Each of `earlier` comes before `store`, or is `store`.
    pub(super) fn add(&mut self, earlier: Stores, store: usize) {
        for a in bits(earlier & !(1 << store)) {
            self.later[a] |= 1 << store;
        }

        self.complete();
    }

    /// Adds everything that follows from what is known.
    fn complete(&mut self) {
        loop {
            let old = self.later;

            for b in 0..self.len {
                if self.later[b] == 0 {
                    continue;
                }
                for a in 0..self.len {
                    if self.later[a] & 1 << b != 0 {
                        self.later[a] |= self.later[b];
                    }
                }
            }

            // Nothing comes between a store and the read-modify-write that follows it at once.
            for store in 0..self.len {
                let Some(next) = self.next[store] else {
                    continue;
                };
                self.later[next as usize] |= self.later[store] & !(1 << next);
                for a in (0..self.len).filter(|a| *a != store) {
                    if self.later[a] & 1 << next != 0 {
                        self.later[a] |= 1 << store;
                    }
                }
            }

            if self.later == old {
                break;
            }
        }

        assert!(
            (0..self.len).all(|a| self.later[a] & 1 << a == 0),
            "[loom internal bug] a store comes before itself"
        );
    }
}

fn bits(set: Stores) -> impl Iterator<Item = usize> {
    (0..MAX_ATOMIC_HISTORY).filter(move |bit| set & 1 << bit != 0)
}
