//! Before-against-after comparison of two [`carrick_look::Looks`] runs using one D script.
//!
//! Each run resolves addresses through its own [`carrick_inspect::Names`] table so two different
//! kernel builds are compared by function name, never by raw address.
//!
//! Shares are computed against **all samples of that probe kind** (not the table sum alone), so
//! filtered scripts like `lock-waiters.d` compare true share of CPU/thread time across runs of
//! different lengths. Significance uses a two-proportion z-test at 95% confidence (`|z| >= 1.96`,
//! i.e. `z^2 >= 3.8416`); changes smaller than that are marked [`Direction::Noise`] ("smaller than
//! the noise").
use crate::ast::{AggName, DurationNs, ParseError, RateHz, Script};
use crate::check::uses_raw_address_key;
use crate::engine::{
    AggKey, AggTable, LostSummary, RunConfig, RunOutput, RuntimeError, SampleCounts, TableKind, run,
};
use carrick_inspect::{KernelId, Names};
use carrick_look::Looks;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Share of all samples of a table's kind in basis points (`0..=10_000`, where `10_000` is `100.00%`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BasisPoints(pub u32);

impl fmt::Display for BasisPoints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0.checked_div(100).unwrap_or(0);
        let frac = self.0.checked_rem(100).unwrap_or(0);
        write!(f, "{whole}.{frac:02}%")
    }
}

/// Signed change in share, in basis points (`-10_000..=10_000`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeltaBasisPoints(pub i32);

impl fmt::Display for DeltaBasisPoints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { '-' } else { '+' };
        let mag = self.0.unsigned_abs();
        let whole = mag.checked_div(100).unwrap_or(0);
        let frac = mag.checked_rem(100).unwrap_or(0);
        write!(f, "{sign}{whole}.{frac:02}pp")
    }
}

/// Classification of the share change from `before` to `after`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Share grew significantly (`|z| >= 1.96` at 95% confidence).
    Grew,
    /// Share shrank significantly (`|z| >= 1.96` at 95% confidence).
    Shrank,
    /// Share change is smaller than sampling noise (`|z| < 1.96`).
    Noise,
    /// Identical share in both runs.
    Same,
}

/// Provenance summary of one side (`before` or `after`) of a comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    /// Kernel image identity.
    pub kernel: KernelId,
    /// Samples processed, by kind.
    pub samples: SampleCounts,
    /// Trace duration from first to last sample.
    pub duration: DurationNs,
    /// Configured sampling rate.
    pub sampled_rate: Option<RateHz>,
    /// Lost samples summary.
    pub lost: LostSummary,
    /// Number of cut stacks.
    pub cut_stacks: usize,
    /// Clause runtime errors encountered.
    pub errors: Vec<String>,
    /// `printf()` output emitted during the run.
    pub prints: Vec<String>,
    /// Whether `printf()` output was truncated at `max_output_bytes`.
    pub output_truncated: bool,
    /// Whether the run ended at the timeout without `exit()`.
    pub timed_out: bool,
}

impl From<&RunOutput> for RunSummary {
    fn from(out: &RunOutput) -> Self {
        Self {
            kernel: out.kernel,
            samples: out.samples,
            duration: out.duration,
            sampled_rate: out.sampled_rate,
            lost: out.lost,
            cut_stacks: out.cut_stacks,
            errors: out.errors.clone(),
            prints: out.prints.clone(),
            output_truncated: out.output_truncated,
            timed_out: out.timed_out,
        }
    }
}

/// Comparison of one aggregation key between `before` and `after`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffRow {
    /// Symbolic aggregation key.
    pub key: AggKey,
    /// Count in the `before` run.
    pub before_count: u64,
    /// Count in the `after` run.
    pub after_count: u64,
    /// `after_count - before_count` (clamped to `i64` range).
    pub delta_count: i64,
    /// Share of `before_denominator` in basis points.
    pub before_share: BasisPoints,
    /// Share of `after_denominator` in basis points.
    pub after_share: BasisPoints,
    /// `after_share - before_share` in basis points.
    pub delta_share: DeltaBasisPoints,
    /// Significance and direction of the share change.
    pub direction: Direction,
}

/// Comparison of one aggregation table between `before` and `after`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffTable {
    /// Aggregation name.
    pub name: AggName,
    /// Total samples of this table's kind in `before` (the denominator for `before_share`).
    pub before_denominator: u64,
    /// Total samples of this table's kind in `after` (the denominator for `after_share`).
    pub after_denominator: u64,
    /// Sum of counts in `before`.
    pub before_total: u64,
    /// Sum of counts in `after`.
    pub after_total: u64,
    /// Updates dropped at the table limit in `before`.
    pub before_dropped: u64,
    /// Updates dropped at the table limit in `after`.
    pub after_dropped: u64,
    /// Rows sorted by significance first, then largest absolute share delta, then key.
    pub rows: Vec<DiffRow>,
}

/// Full comparison result of running one script on `before` and `after`, with complete provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffOutput {
    /// Name of the statistical noise rule used (two-proportion z-test at 95% confidence).
    pub noise_rule: &'static str,
    /// Provenance of the `before` run.
    pub before: RunSummary,
    /// Provenance of the `after` run.
    pub after: RunSummary,
    /// Compared aggregation tables.
    pub tables: Vec<DiffTable>,
}

/// Runs `script` on `before` and `after` (each with its own [`carrick_inspect::Names`]) and
/// computes per-key count and share deltas against all samples of each table's kind.
///
/// Refuses to compare raw addresses (`arg0`, `caller`) when `before.kernel != after.kernel`.
pub fn diff(
    script: &Script,
    before: (&Looks, Option<&Names>),
    after: (&Looks, Option<&Names>),
    config: &RunConfig,
) -> Result<DiffOutput, RuntimeError> {
    if before.0.kernel != after.0.kernel
        && let Some((line, var_name)) = uses_raw_address_key(script)
    {
        return Err(RuntimeError::Refused(ParseError::unavailable(
            line,
            var_name,
            "two different kernels cannot be compared by raw address; use func() or stack()",
        )));
    }

    let before_out = run(script, before.0, before.1, config)?;
    let after_out = run(script, after.0, after.1, config)?;

    let before_map: BTreeMap<&AggName, &AggTable> =
        before_out.tables.iter().map(|t| (&t.name, t)).collect();
    let after_map: BTreeMap<&AggName, &AggTable> =
        after_out.tables.iter().map(|t| (&t.name, t)).collect();

    let mut all_names: Vec<AggName> = Vec::new();
    let mut seen_names: BTreeSet<&AggName> = BTreeSet::new();
    for t in &before_out.tables {
        if seen_names.insert(&t.name) {
            all_names.push(t.name.clone());
        }
    }
    for t in &after_out.tables {
        if seen_names.insert(&t.name) {
            all_names.push(t.name.clone());
        }
    }

    let mut tables = Vec::with_capacity(all_names.len());
    for name in all_names {
        let bt = before_map.get(&name).copied();
        let at = after_map.get(&name).copied();
        let kind = bt
            .map(|t| t.kind)
            .or_else(|| at.map(|t| t.kind))
            .unwrap_or(TableKind::Other);
        let before_denom = denominator_for(kind, before_out.samples, bt);
        let after_denom = denominator_for(kind, after_out.samples, at);
        tables.push(diff_table(name, bt, at, before_denom, after_denom));
    }

    let mut before_summary = RunSummary::from(&before_out);
    let mut after_summary = RunSummary::from(&after_out);
    if carrick_wire::wrong!(ComparisonHidesLostSamples) {
        before_summary.lost = LostSummary::default();
        after_summary.lost = LostSummary::default();
    }

    Ok(DiffOutput {
        noise_rule: "two-proportion z-test (95% confidence, |z| < 1.96)",
        before: before_summary,
        after: after_summary,
        tables,
    })
}

fn denominator_for(kind: TableKind, samples: SampleCounts, table: Option<&AggTable>) -> u64 {
    let from_kind = match kind {
        TableKind::Profile => u64::try_from(samples.profile).unwrap_or(u64::MAX),
        TableKind::Waits => u64::try_from(samples.waits).unwrap_or(u64::MAX),
        TableKind::Ready => u64::try_from(samples.ready).unwrap_or(u64::MAX),
        TableKind::Custom => u64::try_from(samples.custom).unwrap_or(u64::MAX),
        TableKind::Other => 0,
    };
    if from_kind > 0 {
        from_kind
    } else {
        table.map_or(0, table_total)
    }
}

fn diff_table(
    name: AggName,
    before: Option<&AggTable>,
    after: Option<&AggTable>,
    before_denominator: u64,
    after_denominator: u64,
) -> DiffTable {
    let before_total = before.map_or(0, table_total);
    let after_total = after.map_or(0, table_total);
    let before_dropped = before.map_or(0, |t| t.dropped);
    let after_dropped = after.map_or(0, |t| t.dropped);

    let mut keys: BTreeSet<&AggKey> = BTreeSet::new();
    if let Some(t) = before {
        for k in t.rows.keys() {
            keys.insert(k);
        }
    }
    if let Some(t) = after {
        for k in t.rows.keys() {
            keys.insert(k);
        }
    }

    let eff_after_denom = if carrick_wire::wrong!(ShareAfterUsesBeforeTotal) {
        before_denominator
    } else {
        after_denominator
    };

    let mut rows = Vec::with_capacity(keys.len());
    for key in keys {
        let bc = before.and_then(|t| t.rows.get(key).copied()).unwrap_or(0);
        let ac = after.and_then(|t| t.rows.get(key).copied()).unwrap_or(0);
        let delta_count = match ac.cmp(&bc) {
            std::cmp::Ordering::Greater => i64::try_from(ac.saturating_sub(bc)).unwrap_or(i64::MAX),
            std::cmp::Ordering::Less => i64::try_from(bc.saturating_sub(ac))
                .unwrap_or(i64::MAX)
                .saturating_neg(),
            std::cmp::Ordering::Equal => 0,
        };
        let before_share = share_bps(bc, before_denominator);
        let after_share = share_bps(ac, eff_after_denom);
        let delta_share = DeltaBasisPoints(
            i32::try_from(after_share.0)
                .unwrap_or(10_000)
                .saturating_sub(i32::try_from(before_share.0).unwrap_or(10_000)),
        );
        let direction = classify_change(bc, before_denominator, ac, eff_after_denom);
        rows.push(DiffRow {
            key: key.clone(),
            before_count: bc,
            after_count: ac,
            delta_count,
            before_share,
            after_share,
            delta_share,
            direction,
        });
    }

    // Order significant changes first, then by largest absolute share delta, then by key.
    rows.sort_by(|a, b| {
        let rank = |d: Direction| match d {
            Direction::Grew | Direction::Shrank => 0u8,
            Direction::Noise => 1u8,
            Direction::Same => 2u8,
        };
        rank(a.direction)
            .cmp(&rank(b.direction))
            .then_with(|| {
                b.delta_share
                    .0
                    .unsigned_abs()
                    .cmp(&a.delta_share.0.unsigned_abs())
            })
            .then_with(|| a.key.cmp(&b.key))
    });

    DiffTable {
        name,
        before_denominator,
        after_denominator,
        before_total,
        after_total,
        before_dropped,
        after_dropped,
        rows,
    }
}

/// Two-proportion z-test at 95% confidence (`z^2 >= 3.8416`, i.e. `|z| >= 1.96`) using exact
/// `u128` arithmetic (no floating-point precision loss or panics).
fn classify_change(c1: u64, n1: u64, c2: u64, n2: u64) -> Direction {
    if n1 == 0 || n2 == 0 {
        return Direction::Noise;
    }
    let c1 = u128::from(c1.min(n1));
    let n1 = u128::from(n1);
    let c2 = u128::from(c2.min(n2));
    let n2 = u128::from(n2);

    let lhs = c2.saturating_mul(n1);
    let rhs = c1.saturating_mul(n2);
    if lhs == rhs {
        return Direction::Same;
    }

    let diff_num = lhs.abs_diff(rhs);
    let n_sum = n1.saturating_add(n2);
    let c_sum = c1.saturating_add(c2);
    let non_c_sum = n_sum.saturating_sub(c_sum);
    if c_sum == 0 || non_c_sum == 0 {
        return Direction::Same;
    }

    // z^2 >= 38416 / 10000  <=>  10000 * diff_num^2 * n_sum >= 38416 * n1 * n2 * c_sum * non_c_sum
    let num = diff_num
        .saturating_mul(diff_num)
        .saturating_mul(n_sum)
        .saturating_mul(10_000);
    let den = n1
        .saturating_mul(n2)
        .saturating_mul(c_sum)
        .saturating_mul(non_c_sum)
        .saturating_mul(38_416);

    if num < den {
        return Direction::Noise;
    }
    if lhs > rhs {
        Direction::Grew
    } else {
        Direction::Shrank
    }
}

fn table_total(table: &AggTable) -> u64 {
    table
        .rows
        .values()
        .fold(0u64, |acc, &v| acc.saturating_add(v))
}

fn share_bps(count: u64, total: u64) -> BasisPoints {
    if total == 0 {
        return BasisPoints(0);
    }
    let scaled = u128::from(count).saturating_mul(10_000);
    let half = u128::from(total).checked_div(2).unwrap_or(0);
    let bps = scaled
        .saturating_add(half)
        .checked_div(u128::from(total))
        .unwrap_or(0);
    BasisPoints(u32::try_from(bps).unwrap_or(10_000))
}
