//! How much of the host's memory translated code may take, with all that is kept about it.
//!
//! The guest decides how much code there is, and of what kind. So the host needs a bound that no guest can move. It holds for
//! everything that would grow with the guest's code. Whoever builds the machine may set it.
//!
//! It isn't enough to count well. An allocator keeps what it has got from the host, and gives it to the next one who asks. So a
//! guest that comes with many small blocks and then with long code would have both. Therefore nothing here is a piece of the
//! heap that comes and goes. What belongs to a block lies in the regions of the [arena](crate::arena), which go back to the
//! host as a whole. And the tables, one for the blocks and one for the links between them, are as large from the start as they
//! may ever be.

use crate::block_cache::{ExecPageTracker, ResidencyBudget, ResidentBlocks};
use core::num::NonZeroUsize;

/// So many bytes of the host's memory.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct HostBytes(usize);

impl HostBytes {
    /// As if there were no bound.
    pub const UNBOUNDED: HostBytes = HostBytes(usize::MAX);

    pub const fn new(bytes: usize) -> HostBytes {
        HostBytes(bytes)
    }
    pub const fn mib(n: usize) -> HostBytes {
        HostBytes(1 << 20).times(n)
    }
    pub const fn get(self) -> usize {
        self.0
    }
    pub const fn plus(self, more: HostBytes) -> HostBytes {
        HostBytes(self.0.saturating_add(more.0))
    }
    pub const fn times(self, n: usize) -> HostBytes {
        HostBytes(self.0.saturating_mul(n))
    }
    /// What the allocator takes for a piece of `bytes`: a word more, in steps of 16, and at least 32. Large pieces are pages of
    /// their own.
    pub const fn piece(bytes: usize) -> HostBytes {
        HostBytes(match bytes {
            0 => 0,
            1..0x2_0000 => {
                let all = bytes.strict_add(8).next_multiple_of(16);
                if all < 32 { 32 } else { all }
            }
            _ => match bytes.saturating_add(16).checked_next_multiple_of(4096) {
                Some(all) => all,
                None => usize::MAX,
            },
        })
    }
    /// What a map of the standard library takes at most for each entry of `bytes`. A node has 11 places. But for the first one,
    /// at least 5 of them are taken, and at most one node in six has the addresses of 12 others besides.
    pub const fn in_a_map(bytes: usize) -> HostBytes {
        let node = HostBytes::piece(bytes.strict_mul(11).strict_add(16));
        HostBytes(node.0.strict_add(12 * 8 / 6).div_ceil(5))
    }
    /// What is left of it. Nothing, if `used` is more.
    pub const fn less(self, used: HostBytes) -> HostBytes {
        HostBytes(self.0.saturating_sub(used.0))
    }
}

/// What a machine may take for translated code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TranslationBudget {
    /// No CPU takes more than this,
    pub cpu: HostBytes,
    /// and all of them together no more than this. They share it evenly.
    pub machine: HostBytes,
}

impl TranslationBudget {
    /// Up to four CPUs have all that one can use, and 64 have 16 MiB each.
    pub const DEFAULT: TranslationBudget = TranslationBudget {
        cpu: HostBytes::mib(256),
        machine: HostBytes::mib(1024),
    };

    /// The share of each of `cpus`. `None` if a CPU can't run with so little.
    pub const fn share(self, cpus: NonZeroUsize) -> Option<CpuBudget> {
        let even = self.machine.0.strict_div(cpus.get());
        CpuBudget::new(HostBytes(if even < self.cpu.0 { even } else { self.cpu.0 }))
    }
}

impl Default for TranslationBudget {
    fn default() -> TranslationBudget {
        TranslationBudget::DEFAULT
    }
}

/// What one CPU may take for translated code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuBudget(HostBytes);

impl CpuBudget {
    /// With less, there might be no room for a block beside the tables.
    pub const LEAST: HostBytes = HostBytes::mib(8);
    /// If the CPU is alone in its machine, and nobody has said anything else.
    pub const DEFAULT: CpuBudget = CpuBudget(TranslationBudget::DEFAULT.cpu);

    pub const fn new(bytes: HostBytes) -> Option<CpuBudget> {
        if bytes.0 < CpuBudget::LEAST.0 {
            None
        } else {
            Some(CpuBudget(bytes))
        }
    }
    pub const fn bytes(self) -> HostBytes {
        self.0
    }
    /// At most how many blocks there are. The tables have room for so many, so they must be small beside the rest: there is one
    /// for each 2 KiB. And there are never more than 64 Ki, which is enough for a large test of Python (#3863).
    pub const fn residency(self) -> ResidencyBudget {
        let blocks = self.0.0 >> 11;
        let most = 64 << 10;
        let Some(blocks) = NonZeroUsize::new(if blocks < most { blocks } else { most }) else {
            unreachable!()
        };
        ResidencyBudget::use_aware(ResidentBlocks::new(blocks))
    }
    /// How many pages with code each of the `regimes` remembers, so that it need not forget all its links when any page goes.
    /// There is one for each block that there may be, if all regimes are in use.
    pub const fn pages(self, regimes: usize) -> usize {
        self.residency().blocks.get().strict_div(regimes)
    }
    /// What the regimes take of the host's memory for that.
    pub const fn for_pages(self, regimes: usize) -> HostBytes {
        ExecPageTracker::most(self.pages(regimes)).times(regimes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_shares_what_it_may_take() {
        let cpus = |n| NonZeroUsize::new(n).unwrap();
        let share = |n| TranslationBudget::DEFAULT.share(cpus(n)).unwrap().bytes();
        assert_eq!([1, 2, 4].map(share), [HostBytes::mib(256); 3]);
        assert_eq!(
            [5, 64].map(share),
            [HostBytes((1 << 30) / 5), HostBytes::mib(16)]
        );
        let small = TranslationBudget {
            machine: HostBytes::mib(64),
            ..TranslationBudget::DEFAULT
        };
        assert_eq!(small.share(cpus(8)).unwrap().bytes(), CpuBudget::LEAST);
        assert_eq!(small.share(cpus(9)), None);
    }
}
