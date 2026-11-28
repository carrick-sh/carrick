//! The one read of a terminal leaf for code outside the exact-MM editor
//! (#3232).
//!
//! A relink (#2611) holds its destination leaves *staged* (non-present,
//! tagged) between the move and its custody commit. To every reader outside
//! the editor, a staged leaf is a move in flight, not a fourth kind of leaf
//! to decode. Each ISA's `StableLeaf::read` turns a raw terminal word into
//! a [`LeafRead`]: the settled word, typed as that ISA's `LeafWord`, or
//! [`LeafRead::InFlight`]. The reader predicates take a `LeafWord`, so a
//! staged word can't reach them.

/// A terminal leaf as a reader outside the exact-MM editor may see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum LeafRead<W> {
    /// No move holds this leaf: `W` is its settled word.
    Settled(W),
    /// A move holds this leaf staged under the exact-MM editor. This is
    /// contention ("not now"), never an errno, an EFAULT or a COW
    /// decision: keep the operation, enrol on the editor's release, probe
    /// once, and rerun.
    InFlight,
}

impl<W> LeafRead<W> {
    /// The settled word, or `None` while a move holds the leaf.
    pub fn settled(self) -> Option<W> {
        match self {
            LeafRead::Settled(word) => Some(word),
            LeafRead::InFlight => None,
        }
    }
}
