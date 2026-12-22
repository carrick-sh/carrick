//! A point on the machine's counter, which every CPU and the host share.

/// A point on the machine's counter, which every CPU and the host share.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticks(pub u64);
