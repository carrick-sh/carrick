//! Points in time: on the machine's counter, and on the wall clock.
use crate::record;

/// A point on the machine's counter, which every CPU and the host share.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticks(pub u64);

record! {
    /// What a clock on the wall says: nanoseconds since 1970. Before that, it's negative.
    pub struct WallTime(pub i64);
}
