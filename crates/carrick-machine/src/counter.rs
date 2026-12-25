//! A machine's counter. It begins at 0 when the machine does, and every clock in there runs on it.
use crate::{WallTime, wall_at_zero};
use carrick_wire::{Ticks, wrong};
use std::{num::NonZeroU64, time::SystemTime};

/// What this host's own counter says. A guest reads [`Ticks`], which begin with its machine, and only [`Counter`] makes one of the
/// other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostTicks(pub u64);

/// The one counter of a machine. Its backend begins it once, and tells each CPU the same beginning before any of them runs. So they all
/// agree, and so does whoever asks here.
#[derive(Clone, Copy, Debug)]
pub struct Counter {
    read: fn() -> HostTicks,
    began: HostTicks,
}
impl Counter {
    /// It's 0 now. `read` looks at the host's, which every CPU of the host shares.
    pub fn begin(read: fn() -> HostTicks) -> Counter {
        let began = if wrong!(ItBeganWithTheHost) {
            HostTicks(0)
        } else {
            read()
        };
        Counter { read, began }
    }
    /// What the host's counter said when this one was 0. The host's is always as far ahead.
    pub fn began(&self) -> HostTicks {
        self.began
    }
    /// What a CPU of the machine would read now.
    pub fn now(&self) -> Ticks {
        self.at((self.read)())
    }
    /// What the host's wall clock said when this one was 0.
    ///
    /// Bare: how often it counts in a second, and never 0.
    pub fn wall_at_zero(&self, hz: NonZeroU64) -> WallTime {
        let look = || {
            if wrong!(TheWallGoesByTheHosts) {
                Ticks((self.read)().0)
            } else {
                self.now()
            }
        };
        wall_at_zero(hz, look, SystemTime::now)
    }
    /// Nothing is before the beginning, however little one of the host's CPUs may be behind another.
    fn at(&self, now: HostTicks) -> Ticks {
        Ticks(now.0.saturating_sub(self.began.0))
    }
}
