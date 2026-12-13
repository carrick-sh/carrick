//! The slow-path census both soft CPUs share (#3935).
//!
//! A soft CPU runs most guest instructions inside translated code. A small set
//! of instruction classes leaves it for a Rust helper instead: the soft
//! AArch64 memory handler (`carrick_softcpu_aarch64::dispatch::MemoryExitCause`)
//! and the soft x86 complex step (`carrick_softcpu_x86::ComplexStepClass`).
//! Each ISA names its classes; this module counts them once, by privilege and
//! class, and optionally by guest site, so `carrick debug` can rank the hot
//! slow-path classes of either ISA with one report shape.
//!
//! Class counts live in a dense table indexed by [`SlowPathClass::index`], so
//! a record costs one add. Site counts (a bounded map) are kept only when the
//! census was built with [`SlowPathCensus::with_sites`].

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

/// One ISA's closed set of slow-path classes.
pub trait SlowPathClass: Copy + Ord + 'static {
    /// Every class, in [`Self::index`] order.
    const ALL: &'static [Self];
    /// This class's position in [`Self::ALL`].
    fn index(self) -> usize;
    /// A stable `snake_case` name for reports.
    fn name(self) -> &'static str;
}

/// The privilege a slow-path instruction ran at: EL1/CPL0 is
/// [`Privilege::Kernel`], EL0/CPL3 is [`Privilege::User`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Privilege {
    User,
    Kernel,
}

impl Privilege {
    const COUNT: usize = 2;

    const fn index(self) -> usize {
        match self {
            Self::User => 0,
            Self::Kernel => 1,
        }
    }

    /// The ARM exception level (0 or 1) or x86 ring class (0 = user) as a
    /// report label.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Kernel => "kernel",
        }
    }
}

/// One hot guest site that took a slow path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlowPathSite<C> {
    pub privilege: Privilege,
    pub pc: u64,
    /// The ISA's encoding key: the A64 word, or the x86 mnemonic code.
    pub encoding: u64,
    pub class: C,
    pub count: u64,
}

/// Per-class and (optionally) per-site slow-path counts.
#[derive(Debug, Clone)]
pub struct SlowPathCensus<C: SlowPathClass> {
    by_class: Vec<u64>,
    sites: Option<BTreeMap<(Privilege, u64, u64, C), u64>>,
}

impl<C: SlowPathClass> Default for SlowPathCensus<C> {
    fn default() -> Self {
        Self::classes_only()
    }
}

impl<C: SlowPathClass> SlowPathCensus<C> {
    /// Distinct sites a census keeps; later new sites count only by class.
    pub const MAX_SITES: usize = 4096;

    /// A census that counts classes only.
    #[must_use]
    pub fn classes_only() -> Self {
        Self {
            by_class: vec![0; C::ALL.len() * Privilege::COUNT],
            sites: None,
        }
    }

    /// A census that also keeps up to [`Self::MAX_SITES`] guest sites.
    #[must_use]
    pub fn with_sites() -> Self {
        Self {
            sites: Some(BTreeMap::new()),
            ..Self::classes_only()
        }
    }

    /// Whether this census keeps sites.
    #[must_use]
    pub fn keeps_sites(&self) -> bool {
        self.sites.is_some()
    }

    fn slot(privilege: Privilege, class: C) -> usize {
        class.index() * Privilege::COUNT + privilege.index()
    }

    /// Count one slow-path instruction.
    pub fn record(&mut self, privilege: Privilege, pc: u64, encoding: u64, class: C) {
        let slot = Self::slot(privilege, class);
        self.by_class[slot] = self.by_class[slot].saturating_add(1);
        if let Some(sites) = self.sites.as_mut() {
            let key = (privilege, pc, encoding, class);
            if let Some(count) = sites.get_mut(&key) {
                *count = count.saturating_add(1);
            } else if sites.len() < Self::MAX_SITES {
                sites.insert(key, 1);
            }
        }
    }

    /// The count for one `(privilege, class)`.
    #[must_use]
    pub fn count(&self, privilege: Privilege, class: C) -> u64 {
        self.by_class[Self::slot(privilege, class)]
    }

    /// Every recorded instruction, all classes and privileges.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.by_class.iter().fold(0, |a, &b| a.saturating_add(b))
    }

    /// Non-zero counts by `(privilege, class)`, largest first.
    #[must_use]
    pub fn by_class(&self) -> Vec<(Privilege, C, u64)> {
        let mut out: Vec<_> = C::ALL
            .iter()
            .flat_map(|&class| {
                [Privilege::User, Privilege::Kernel]
                    .into_iter()
                    .map(move |privilege| (privilege, class))
            })
            .map(|(privilege, class)| (privilege, class, self.count(privilege, class)))
            .filter(|&(_, _, count)| count != 0)
            .collect();
        out.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        out
    }

    /// The `limit` hottest sites; empty when sites are not kept.
    #[must_use]
    pub fn top_sites(&self, limit: usize) -> Vec<SlowPathSite<C>> {
        let Some(sites) = self.sites.as_ref() else {
            return Vec::new();
        };
        let mut out: Vec<_> = sites
            .iter()
            .map(|(&(privilege, pc, encoding, class), &count)| SlowPathSite {
                privilege,
                pc,
                encoding,
                class,
                count,
            })
            .collect();
        out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.pc.cmp(&b.pc)));
        out.truncate(limit);
        out
    }

    /// Fold another census (another vCPU, another run) into this one.
    pub fn accumulate(&mut self, other: &Self) {
        for (mine, theirs) in self.by_class.iter_mut().zip(&other.by_class) {
            *mine = mine.saturating_add(*theirs);
        }
        if let (Some(mine), Some(theirs)) = (self.sites.as_mut(), other.sites.as_ref()) {
            for (&key, &count) in theirs {
                if let Some(slot) = mine.get_mut(&key) {
                    *slot = slot.saturating_add(count);
                } else if mine.len() < Self::MAX_SITES {
                    mine.insert(key, count);
                }
            }
        }
    }

    /// The counts recorded since `earlier`, a snapshot of this census: the
    /// steady-state part of a run whose start-up ended at `earlier`.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Self {
        let by_class = self
            .by_class
            .iter()
            .zip(&earlier.by_class)
            .map(|(now, then)| now.saturating_sub(*then))
            .collect();
        let sites = self.sites.as_ref().map(|now| {
            now.iter()
                .filter_map(|(key, &count)| {
                    let then = earlier
                        .sites
                        .as_ref()
                        .and_then(|s| s.get(key).copied())
                        .unwrap_or(0);
                    let delta = count.saturating_sub(then);
                    (delta != 0).then_some((*key, delta))
                })
                .collect()
        });
        Self { by_class, sites }
    }
}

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

    /// The census work-counter name for this drop cause.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Identity => "link_drops{identity}",
            Self::Code => "link_drops{code}",
            Self::Tlb => "link_drops{tlb}",
            Self::Limits => "link_drops{limits}",
            Self::Off => "link_drops{off}",
            Self::Mode => "link_drops{mode}",
            Self::Step => "link_drops{step}",
        }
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
///
/// Both soft x86 and soft AArch64 report these work counters through
/// [`CensusRecords`] under the exact same names via [`Self::work_entries`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ChainWorkCounters {
    table_hits: u64,
    table_misses: u64,
    links_written: u64,
    link_drops: u64,
    link_drops_by_cause: [u64; LinkDropCause::COUNT],
}

impl ChainWorkCounters {
    /// Number of work-counter entries returned by [`Self::work_entries`].
    pub const WORK_COUNT: usize = 4 + LinkDropCause::COUNT;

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

    /// All shared chaining counters formatted for [`CensusRecords::work`].
    #[must_use]
    pub const fn work_entries(&self) -> [(&'static str, u64); Self::WORK_COUNT] {
        [
            ("table_hits", self.table_hits),
            ("table_misses", self.table_misses),
            ("links_written", self.links_written),
            ("link_drops", self.link_drops),
            (
                LinkDropCause::Identity.name(),
                self.link_drops_by_cause[LinkDropCause::Identity.index()],
            ),
            (
                LinkDropCause::Code.name(),
                self.link_drops_by_cause[LinkDropCause::Code.index()],
            ),
            (
                LinkDropCause::Tlb.name(),
                self.link_drops_by_cause[LinkDropCause::Tlb.index()],
            ),
            (
                LinkDropCause::Limits.name(),
                self.link_drops_by_cause[LinkDropCause::Limits.index()],
            ),
            (
                LinkDropCause::Off.name(),
                self.link_drops_by_cause[LinkDropCause::Off.index()],
            ),
            (
                LinkDropCause::Mode.name(),
                self.link_drops_by_cause[LinkDropCause::Mode.index()],
            ),
            (
                LinkDropCause::Step.name(),
                self.link_drops_by_cause[LinkDropCause::Step.index()],
            ),
        ]
    }
}

/// The environment variable naming the file a soft vCPU appends its census
/// records to when it is dropped. `carrick debug soft-census` ranks them.
pub const SOFT_CENSUS_ENV: &str = "CARRICK_SOFT_CENSUS";

/// The leading tag of every census record line.
pub const RECORD_TAG: &str = "SOFTCENSUS1";

/// Sites a vCPU writes into its records, hottest first.
pub const RECORD_SITES: usize = 64;

/// The census records of one vCPU: plain `|`-separated lines, one per
/// non-zero class, per kept site (the [`RECORD_SITES`] hottest) and per
/// `work` counter, each led by [`RECORD_TAG`], the ISA and the vCPU.
///
/// ```text
/// SOFTCENSUS1|isa=x86|vcpu=0|work|blocks|1200
/// SOFTCENSUS1|isa=x86|vcpu=0|class|user|divide|12
/// SOFTCENSUS1|isa=x86|vcpu=0|site|user|divide|0x401000|0x5b|12
/// ```
pub struct CensusRecords<'a, C: SlowPathClass> {
    pub isa: &'a str,
    pub vcpu: u64,
    pub census: &'a SlowPathCensus<C>,
    /// ISA-specific work counters (`retired_instructions`, `blocks`, ...).
    pub work: &'a [(&'a str, u64)],
    /// Names a site's encoding (the x86 mnemonic) as a trailing field; it
    /// must not contain `|` or a newline.
    pub describe: Option<&'a dyn Fn(u64) -> alloc::string::String>,
}

impl<C: SlowPathClass> core::fmt::Display for CensusRecords<'_, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let head = |f: &mut core::fmt::Formatter<'_>| {
            write!(f, "{RECORD_TAG}|isa={}|vcpu={}|", self.isa, self.vcpu)
        };
        for &(name, count) in self.work {
            head(f)?;
            writeln!(f, "work|{name}|{count}")?;
        }
        for (privilege, class, count) in self.census.by_class() {
            head(f)?;
            writeln!(f, "class|{}|{}|{count}", privilege.name(), class.name())?;
        }
        for site in self.census.top_sites(RECORD_SITES) {
            head(f)?;
            write!(
                f,
                "site|{}|{}|{:#x}|{:#x}|{}",
                site.privilege.name(),
                site.class.name(),
                site.pc,
                site.encoding,
                site.count
            )?;
            if let Some(describe) = self.describe {
                let name = describe(site.encoding);
                write!(f, "|{}", name.replace(['|', '\n', '\r'], "_"))?;
            }
            writeln!(f)?;
        }
        Ok(())
    }
}

/// One parsed census record line (see [`CensusRecords`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    pub isa: &'a str,
    pub vcpu: u64,
    pub entry: RecordEntry<'a>,
}

/// What a census record line counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordEntry<'a> {
    Work {
        name: &'a str,
        count: u64,
    },
    Class {
        privilege: Privilege,
        class: &'a str,
        count: u64,
    },
    Site {
        privilege: Privilege,
        class: &'a str,
        pc: u64,
        encoding: u64,
        count: u64,
        /// The encoding's name, when the writer gave one.
        name: Option<&'a str>,
    },
}

/// Why a census record line did not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// The line does not start with [`RECORD_TAG`].
    NotARecord,
    /// The line starts with the tag but a field is missing or malformed.
    Malformed,
}

impl<'a> Record<'a> {
    /// Parse one line written by [`CensusRecords`].
    pub fn parse(line: &'a str) -> Result<Self, RecordError> {
        let mut fields = line.trim_end().split('|');
        if fields.next() != Some(RECORD_TAG) {
            return Err(RecordError::NotARecord);
        }
        let bad = RecordError::Malformed;
        let isa = fields
            .next()
            .and_then(|f| f.strip_prefix("isa="))
            .ok_or(bad)?;
        let vcpu = fields
            .next()
            .and_then(|f| f.strip_prefix("vcpu="))
            .and_then(|v| v.parse().ok())
            .ok_or(bad)?;
        let number = |f: Option<&str>| f.and_then(|v| v.parse::<u64>().ok()).ok_or(bad);
        let hex = |f: Option<&str>| {
            f.and_then(|v| v.strip_prefix("0x"))
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                .ok_or(bad)
        };
        let privilege = |f: Option<&str>| match f {
            Some("user") => Ok(Privilege::User),
            Some("kernel") => Ok(Privilege::Kernel),
            _ => Err(bad),
        };
        let entry = match fields.next() {
            Some("work") => RecordEntry::Work {
                name: fields.next().ok_or(bad)?,
                count: number(fields.next())?,
            },
            Some("class") => RecordEntry::Class {
                privilege: privilege(fields.next())?,
                class: fields.next().ok_or(bad)?,
                count: number(fields.next())?,
            },
            Some("site") => RecordEntry::Site {
                privilege: privilege(fields.next())?,
                class: fields.next().ok_or(bad)?,
                pc: hex(fields.next())?,
                encoding: hex(fields.next())?,
                count: number(fields.next())?,
                name: fields.next(),
            },
            _ => return Err(bad),
        };
        if fields.next().is_some() {
            return Err(bad);
        }
        Ok(Self { isa, vcpu, entry })
    }
}

/// The census file [`SOFT_CENSUS_ENV`] names, when the variable is set to
/// a non-empty value other than `0` (as `CARRICK_EL1_CENSUS` reads).
#[cfg(feature = "std")]
#[must_use]
pub fn census_destination() -> Option<std::ffi::OsString> {
    census_destination_from(std::env::var_os(SOFT_CENSUS_ENV))
}

#[cfg(feature = "std")]
fn census_destination_from(setting: Option<std::ffi::OsString>) -> Option<std::ffi::OsString> {
    setting.filter(|value| !value.is_empty() && value != "0")
}

/// Append `records` to the file [`SOFT_CENSUS_ENV`] names, in one write so
/// vCPUs dropped together do not interleave lines. Without a destination
/// this does nothing; a failed append is reported to the caller, never the
/// guest.
#[cfg(feature = "std")]
pub fn append_census_records(records: &dyn core::fmt::Display) -> std::io::Result<()> {
    use std::io::Write;
    let Some(path) = census_destination() else {
        return Ok(());
    };
    let text = alloc::format!("{records}");
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(text.as_bytes())
}

/// Whether a census destination is set: a vCPU then also keeps sites.
#[cfg(feature = "std")]
#[must_use]
pub fn census_requested() -> bool {
    census_destination().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Probe {
        A,
        B,
        C,
    }

    impl SlowPathClass for Probe {
        const ALL: &'static [Self] = &[Self::A, Self::B, Self::C];
        fn index(self) -> usize {
            self as usize
        }
        fn name(self) -> &'static str {
            match self {
                Self::A => "a",
                Self::B => "b",
                Self::C => "c",
            }
        }
    }

    #[test]
    fn classes_rank_by_count_and_keep_privilege_apart() {
        let mut census = SlowPathCensus::<Probe>::with_sites();
        for _ in 0..3 {
            census.record(Privilege::User, 0x4000_1000, 0xd503_201f, Probe::B);
        }
        census.record(Privilege::Kernel, 0xffff_0000_0000_1000, 7, Probe::B);
        census.record(Privilege::User, 0x4000_2000, 9, Probe::C);
        assert_eq!(
            census.by_class(),
            [
                (Privilege::User, Probe::B, 3),
                (Privilege::User, Probe::C, 1),
                (Privilege::Kernel, Probe::B, 1),
            ]
        );
        assert_eq!(census.total(), 5);
        let top = census.top_sites(1);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].pc, 0x4000_1000);
        assert_eq!(top[0].encoding, 0xd503_201f);
        assert_eq!(top[0].count, 3);
    }

    #[test]
    fn classes_only_census_keeps_no_sites() {
        let mut census = SlowPathCensus::<Probe>::classes_only();
        census.record(Privilege::User, 1, 2, Probe::A);
        assert!(!census.keeps_sites());
        assert!(census.top_sites(8).is_empty());
        assert_eq!(census.count(Privilege::User, Probe::A), 1);
        assert_eq!(census.count(Privilege::Kernel, Probe::A), 0);
    }

    #[test]
    fn site_table_is_bounded_but_class_counts_are_not() {
        let mut census = SlowPathCensus::<Probe>::with_sites();
        let n = SlowPathCensus::<Probe>::MAX_SITES as u64 + 10;
        for pc in 0..n {
            census.record(Privilege::User, pc, 0, Probe::A);
        }
        assert_eq!(census.count(Privilege::User, Probe::A), n);
        assert_eq!(
            census.top_sites(usize::MAX).len(),
            SlowPathCensus::<Probe>::MAX_SITES
        );
    }

    #[test]
    fn since_splits_startup_from_steady_state() {
        let mut census = SlowPathCensus::<Probe>::with_sites();
        census.record(Privilege::User, 0x10, 1, Probe::A);
        census.record(Privilege::User, 0x20, 1, Probe::B);
        let startup = census.clone();
        census.record(Privilege::User, 0x20, 1, Probe::B);
        census.record(Privilege::User, 0x20, 1, Probe::B);
        let steady = census.since(&startup);
        assert_eq!(steady.by_class(), [(Privilege::User, Probe::B, 2)]);
        let sites = steady.top_sites(8);
        assert_eq!(sites.len(), 1);
        assert_eq!((sites[0].pc, sites[0].count), (0x20, 2));
    }

    #[test]
    fn records_name_isa_vcpu_work_classes_and_sites() {
        let mut census = SlowPathCensus::<Probe>::with_sites();
        census.record(Privilege::User, 0x40_1000, 0x5b, Probe::B);
        census.record(Privilege::User, 0x40_1000, 0x5b, Probe::B);
        census.record(Privilege::Kernel, 0x10, 1, Probe::C);
        let text = alloc::format!(
            "{}",
            CensusRecords {
                isa: "x86",
                vcpu: 3,
                census: &census,
                work: &[("blocks", 77)],
                describe: Some(&|e| alloc::format!("op{e}|x")),
            }
        );
        assert_eq!(
            text,
            "SOFTCENSUS1|isa=x86|vcpu=3|work|blocks|77\n\
             SOFTCENSUS1|isa=x86|vcpu=3|class|user|b|2\n\
             SOFTCENSUS1|isa=x86|vcpu=3|class|kernel|c|1\n\
             SOFTCENSUS1|isa=x86|vcpu=3|site|user|b|0x401000|0x5b|2|op91_x\n\
             SOFTCENSUS1|isa=x86|vcpu=3|site|kernel|c|0x10|0x1|1|op1_x\n"
        );
    }

    #[test]
    fn records_parse_back_and_refuse_malformed_lines() {
        let mut census = SlowPathCensus::<Probe>::with_sites();
        census.record(
            Privilege::Kernel,
            0xffff_8000_0000_1234,
            0xd503_201f,
            Probe::A,
        );
        let text = alloc::format!(
            "{}",
            CensusRecords {
                isa: "a64",
                vcpu: 1,
                census: &census,
                work: &[("retired_instructions", 9)],
                describe: None,
            }
        );
        let parsed: Vec<_> = text.lines().map(|l| Record::parse(l).unwrap()).collect();
        assert_eq!(
            parsed.iter().map(|r| r.entry).collect::<Vec<_>>(),
            [
                RecordEntry::Work {
                    name: "retired_instructions",
                    count: 9
                },
                RecordEntry::Class {
                    privilege: Privilege::Kernel,
                    class: "a",
                    count: 1
                },
                RecordEntry::Site {
                    privilege: Privilege::Kernel,
                    class: "a",
                    pc: 0xffff_8000_0000_1234,
                    encoding: 0xd503_201f,
                    count: 1,
                    name: None,
                },
            ]
        );
        assert!(parsed.iter().all(|r| r.isa == "a64" && r.vcpu == 1));
        assert_eq!(Record::parse("hello"), Err(RecordError::NotARecord));
        for bad in [
            "SOFTCENSUS1|isa=x86",
            "SOFTCENSUS1|isa=x86|vcpu=z|work|blocks|1",
            "SOFTCENSUS1|isa=x86|vcpu=0|class|ring2|divide|1",
            "SOFTCENSUS1|isa=x86|vcpu=0|site|user|divide|401000|0x1|1",
            "SOFTCENSUS1|isa=x86|vcpu=0|work|blocks|1|extra",
            "SOFTCENSUS1|isa=x86|vcpu=0|site|user|divide|0x1|0x1|1|div|extra",
            "SOFTCENSUS1|isa=x86|vcpu=0|other|1",
        ] {
            assert_eq!(Record::parse(bad), Err(RecordError::Malformed), "{bad}");
        }
    }

    #[test]
    fn accumulate_adds_vcpus() {
        let mut a = SlowPathCensus::<Probe>::with_sites();
        let mut b = SlowPathCensus::<Probe>::with_sites();
        a.record(Privilege::Kernel, 0x30, 0, Probe::C);
        b.record(Privilege::Kernel, 0x30, 0, Probe::C);
        b.record(Privilege::User, 0x40, 0, Probe::A);
        a.accumulate(&b);
        assert_eq!(a.count(Privilege::Kernel, Probe::C), 2);
        assert_eq!(a.count(Privilege::User, Probe::A), 1);
        assert_eq!(a.top_sites(1)[0].count, 2);
    }

    #[cfg(feature = "std")]
    #[test]
    fn census_destination_requires_a_non_empty_non_zero_setting() {
        use std::ffi::OsString;
        assert_eq!(census_destination_from(None), None);
        assert_eq!(census_destination_from(Some(OsString::from(""))), None);
        assert_eq!(census_destination_from(Some(OsString::from("0"))), None);
        assert_eq!(
            census_destination_from(Some(OsString::from("00"))),
            Some(OsString::from("00"))
        );
        assert_eq!(
            census_destination_from(Some(OsString::from("/tmp/census"))),
            Some(OsString::from("/tmp/census"))
        );
    }

    #[test]
    fn a_site_name_cannot_split_its_record_line() {
        let mut census = SlowPathCensus::<Probe>::with_sites();
        census.record(Privilege::User, 0x10, 0x5b, Probe::A);
        let describe = |_: u64| alloc::string::String::from("a|b\r\nc");
        let text = alloc::format!(
            "{}",
            CensusRecords {
                isa: "x86",
                vcpu: 0,
                census: &census,
                work: &[],
                describe: Some(&describe),
            }
        );
        let lines: alloc::vec::Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text:?}");
        assert!(lines[1].ends_with("|a_b__c"), "{text:?}");
        assert!(
            lines.iter().all(|line| Record::parse(line).is_ok()),
            "{text:?}"
        );
    }

    #[test]
    fn link_drop_cause_single_requires_exactly_one_trigger() {
        for (i, cause) in LinkDropCause::ALL.iter().enumerate() {
            assert_eq!(cause.index(), i, "{}", cause.name());
        }
        assert_eq!(
            LinkDropCause::single(&[(LinkDropCause::Code, false), (LinkDropCause::Tlb, false)]),
            None
        );
        assert_eq!(
            LinkDropCause::single(&[(LinkDropCause::Code, false), (LinkDropCause::Tlb, true)]),
            Some(LinkDropCause::Tlb)
        );
        assert_eq!(
            LinkDropCause::single(&[(LinkDropCause::Mode, true), (LinkDropCause::Step, true)]),
            None
        );
    }

    #[test]
    fn chain_work_counters_accumulate_and_round_trip_census_records() {
        let mut a = ChainWorkCounters::default();
        a.record_table_hits(17);
        a.record_table_misses(3);
        a.record_link_written();
        a.record_link_drop(Some(LinkDropCause::Tlb));
        a.record_link_drop(None);

        let mut b = ChainWorkCounters::default();
        b.record_table_hits(5);
        b.record_table_misses(2);
        b.record_link_written();
        b.record_link_written();
        b.record_link_drop(Some(LinkDropCause::Mode));
        b.record_link_drop(Some(LinkDropCause::Tlb));

        a.accumulate(b);
        assert_eq!(a.table_hits(), 22);
        assert_eq!(a.table_misses(), 5);
        assert_eq!(a.links_written(), 3);
        assert_eq!(a.link_drops(), 4);
        assert_eq!(a.link_drops_for(LinkDropCause::Tlb), 2);
        assert_eq!(a.link_drops_for(LinkDropCause::Mode), 1);
        assert_eq!(a.link_drops_for(LinkDropCause::Step), 0);

        let census = SlowPathCensus::<Probe>::classes_only();
        let work = a.work_entries();
        let text = alloc::format!(
            "{}",
            CensusRecords {
                isa: "x86",
                vcpu: 0,
                census: &census,
                work: &work,
                describe: None,
            }
        );
        let parsed: Vec<_> = text
            .lines()
            .map(|line| Record::parse(line).unwrap())
            .collect();
        assert_eq!(parsed.len(), ChainWorkCounters::WORK_COUNT);
        assert!(parsed.iter().any(|r| {
            r.entry
                == RecordEntry::Work {
                    name: "link_drops{tlb}",
                    count: 2,
                }
        }));
        assert!(parsed.iter().any(|r| {
            r.entry
                == RecordEntry::Work {
                    name: "table_hits",
                    count: 22,
                }
        }));
    }
}
