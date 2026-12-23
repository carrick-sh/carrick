//! What the engines count about links between blocks, and why links are dropped.

/// Why every in-JIT link was dropped on one transition (#3863, seam C2).
///
/// A drop is attributed to a cause only when that component is the sole reason
/// that moved; a drop with zero or multiple moved components is counted in
/// `link_drops` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinkDropCause {
    /// Context identity changed (replaced, swapped, or migrated context).
    Identity,
    /// Domain code epoch moved (guest code write or clear).
    Code,
    /// TLB flush generation moved (CR3, INVLPG, unmap, mprotect, shootdown, TLBI).
    Tlb,
    /// Block translation limits changed.
    Limits,
    /// Chaining turned off (opt-out or saturated code epoch).
    Off,
    /// Execution mode or regime changed (TLB tag bits on x86, regime on A64).
    Mode,
    /// Stepping launch (`limits.2` on x86).
    Step,
}

impl LinkDropCause {
    /// Every drop cause, in [`Self::index`] order.
    pub const ALL: &'static [Self] = &[
        Self::Identity,
        Self::Code,
        Self::Tlb,
        Self::Limits,
        Self::Off,
        Self::Mode,
        Self::Step,
    ];

    /// Number of distinct [`LinkDropCause`] variants.
    pub const COUNT: usize = Self::ALL.len();

    /// Position of this cause in [`Self::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Attribute a drop when **exactly one** candidate cause triggered.
    ///
    /// Zero or two-or-more triggered causes return `None`, so the drop is
    /// counted in `link_drops` alone and never misattributed to a single cause.
    #[must_use]
    pub fn single(candidates: &[(Self, bool)]) -> Option<Self> {
        let mut found = None;
        for &(cause, moved) in candidates {
            if moved {
                if found.is_some() {
                    return None;
                }
                found = Some(cause);
            }
        }
        found
    }
}

/// Shared chaining and target-table work counters for both soft CPUs (#3863).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ChainWorkCounters {
    table_hits: u64,
    table_misses: u64,
    links_written: u64,
    link_drops: u64,
    link_drops_by_cause: [u64; LinkDropCause::COUNT],
}

impl ChainWorkCounters {
    /// Target-table hits taken inside translated code.
    #[must_use]
    pub const fn table_hits(&self) -> u64 {
        self.table_hits
    }

    /// Target-table misses leaving translated code.
    #[must_use]
    pub const fn table_misses(&self) -> u64 {
        self.table_misses
    }

    /// Links newly written into translated code's reach.
    #[must_use]
    pub const fn links_written(&self) -> u64 {
        self.links_written
    }

    /// Drops that removed at least one link.
    #[must_use]
    pub const fn link_drops(&self) -> u64 {
        self.link_drops
    }

    /// Drops attributed exclusively to `cause`.
    #[must_use]
    pub const fn link_drops_for(&self, cause: LinkDropCause) -> u64 {
        self.link_drops_by_cause[cause.index()]
    }

    /// Record `count` target-table hits taken inside translated code.
    pub fn record_table_hits(&mut self, count: u64) {
        self.table_hits = self.table_hits.saturating_add(count);
    }

    /// Record `count` target-table misses leaving translated code.
    pub fn record_table_misses(&mut self, count: u64) {
        self.table_misses = self.table_misses.saturating_add(count);
    }

    /// Record one newly written link (word or target-table record).
    pub fn record_link_written(&mut self) {
        self.links_written = self.links_written.saturating_add(1);
    }

    /// Record one drop that removed at least one link, attributed to `cause`
    /// when a single cause applies.
    pub fn record_link_drop(&mut self, cause: Option<LinkDropCause>) {
        self.link_drops = self.link_drops.saturating_add(1);
        if let Some(cause) = cause {
            let slot = &mut self.link_drops_by_cause[cause.index()];
            *slot = slot.saturating_add(1);
        }
    }

    /// Add another run's or vCPU's counters into this total.
    pub fn accumulate(&mut self, other: Self) {
        self.table_hits = self.table_hits.saturating_add(other.table_hits);
        self.table_misses = self.table_misses.saturating_add(other.table_misses);
        self.links_written = self.links_written.saturating_add(other.links_written);
        self.link_drops = self.link_drops.saturating_add(other.link_drops);
        for (mine, theirs) in self
            .link_drops_by_cause
            .iter_mut()
            .zip(other.link_drops_by_cause)
        {
            *mine = mine.saturating_add(theirs);
        }
    }
}
