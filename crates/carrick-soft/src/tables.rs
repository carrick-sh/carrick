//! What a walk through the guest's page tables is, whatever the CPU.
//!
//! A [`Stage1Walker`] is one CPU's own walk over [`LiveDescriptorWords`]. It returns a leaf that nobody has
//! authenticated: whoever owns the memory checks its [`LeafSpan`]. Each walker has its own faults, contexts
//! and leaves.

use crate::domains::{FrameGpa, GuestVa};

/// Bytes in one 4 KiB translation granule page.
const PAGE: u64 = 4096;

/// The page tables' memory didn't give a word. That is never the guest's fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorRefusal {
    /// The address isn't one of a table entry.
    BadRange,
    /// Nobody has registered a table there.
    MissingTable,
}

/// The entries of the guest's live page tables, by physical address.
pub trait LiveDescriptorWords {
    /// Load one descriptor; reject addresses outside the admitted table arena.
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal>;
    /// Replace exactly `current` by `new`; false means that somebody else was faster.
    fn compare_exchange(&self, pa: u64, current: u64, new: u64) -> Result<bool, DescriptorRefusal>;
}

/// The direction of one stage-1 access: a load, a store or an instruction fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafAccess {
    Read,
    Write,
    Execute,
}

/// The output span one stage-1 leaf maps: a size-aligned base and a
/// power-of-two size of at least one 4 KiB page. It carries no host geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafSpan {
    base: FrameGpa,
    bytes: u64,
}

impl LeafSpan {
    /// `None` unless `bytes` is a power of two of at least 4 KiB and `base`
    /// is aligned to it.
    pub const fn new(base: FrameGpa, bytes: u64) -> Option<Self> {
        if bytes < PAGE || !bytes.is_power_of_two() || base.raw() & bytes.strict_sub(1) != 0 {
            return None;
        }
        Some(Self { base, bytes })
    }

    /// The span of a leaf of `bytes` that translates to `output`. A size
    /// that is not a power of two of at least 4 KiB is taken as one 4 KiB
    /// page: a span is never wider than the leaf proves.
    pub const fn containing(output: FrameGpa, bytes: u64) -> Self {
        let bytes = if bytes >= PAGE && bytes.is_power_of_two() {
            bytes
        } else {
            PAGE
        };
        Self {
            base: FrameGpa::new(output.raw() & !bytes.strict_sub(1)),
            bytes,
        }
    }

    pub const fn base(self) -> FrameGpa {
        self.base
    }

    pub const fn bytes(self) -> u64 {
        self.bytes
    }
}

/// Why a [`Stage1Walker`] produced no leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkError<F> {
    /// The architectural walk faulted; `F` is the ISA's own fault record.
    Fault(F),
    /// Descriptor memory refused a load or update. This is a host authority
    /// failure, not a guest translation fault.
    Refusal(DescriptorRefusal),
}

/// A translated stage-1 leaf, before any inventory authenticated it.
pub trait Stage1Leaf: Copy {
    /// Output address of the translated byte.
    fn output(&self) -> FrameGpa;
    /// The whole leaf's output span, for authentication and invalidation.
    fn span(&self) -> LeafSpan;
}

/// One ISA's architectural stage-1 walk. Callers dispatch statically, so a
/// generic caller monomorphizes to the ISA's own walk.
pub trait Stage1Walker {
    /// Translation regime and permission inputs (root, privilege, controls).
    type Context;
    /// The ISA's guest fault record.
    type Fault;
    /// The leaf record a successful walk returns.
    type Leaf: Stage1Leaf;

    /// Walk `va` for `access` through `words` under `context`.
    fn walk<D: LiveDescriptorWords + ?Sized>(
        &self,
        words: &D,
        context: &Self::Context,
        va: GuestVa,
        access: LeafAccess,
    ) -> Result<Self::Leaf, WalkError<Self::Fault>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_span_requires_an_aligned_power_of_two_of_at_least_a_page() {
        let span = |base, bytes| LeafSpan::new(FrameGpa::new(base), bytes);
        assert_eq!(span(0x20_0000, 1 << 21).map(LeafSpan::bytes), Some(1 << 21));
        assert_eq!(span(0x20_1000, 1 << 21), None);
        assert_eq!(span(0x1000, 0x800), None);
        assert_eq!(span(0x3000, 0x3000), None);
        let contained = LeafSpan::containing(FrameGpa::new(0x4567_8abc), 1 << 21);
        assert_eq!(
            (contained.base().raw(), contained.bytes()),
            (0x4560_0000, 1 << 21)
        );
        for odd in [0, 0x800, 0x3000] {
            let page = LeafSpan::containing(FrameGpa::new(0x4567_8abc), odd);
            assert_eq!((page.base().raw(), page.bytes()), (0x4567_8000, PAGE));
        }
    }
}
