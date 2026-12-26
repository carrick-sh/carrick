//! A machine's counter. It begins at 0 when the machine does, and every clock in there runs on it.
use carrick_wire::{Ticks, wrong};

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
    /// Nothing is before the beginning, however little one of the host's CPUs may be behind another.
    fn at(&self, now: HostTicks) -> Ticks {
        Ticks(now.0.saturating_sub(self.began.0))
    }
}
