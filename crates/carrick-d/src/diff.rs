//! Before-against-after comparison of two [`carrick_look::Looks`] runs using one D script.
//!
//! Each run resolves addresses through its own [`Names`] table so two different kernel builds
//! are compared by function name, never by raw address.
use crate::ast::{AggName, Script};
use crate::engine::{AggKey, AggTable, LostSummary, RunConfig, RuntimeError, run};
use crate::names::Names;
use carrick_look::Looks;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Share of a table's total count in basis points (`0..=10_000`, where `10_000` is `100.00%`).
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

/// Whether a row grew, shrank, or stayed the same from `before` to `after`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// `after_count > before_count`
    Grew,
    /// `after_count < before_count`
    Shrank,
    /// `after_count == before_count`
    Same,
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
    /// Share of `before_total` in basis points.
    pub before_share: BasisPoints,
    /// Share of `after_total` in basis points.
    pub after_share: BasisPoints,
    /// `after_share - before_share` in basis points.
    pub delta_share: DeltaBasisPoints,
    /// Direction of count change.
    pub direction: Direction,
}

/// Comparison of one aggregation table between `before` and `after`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffTable {
    /// Aggregation name.
    pub name: AggName,
    /// Sum of counts in `before`.
    pub before_total: u64,
    /// Sum of counts in `after`.
    pub after_total: u64,
    /// Rows dropped at the table limit in `before`.
    pub before_dropped: u64,
    /// Rows dropped at the table limit in `after`.
    pub after_dropped: u64,
    /// Rows sorted by largest absolute count change first, then by key.
    pub rows: Vec<DiffRow>,
}

/// Full comparison result of running one script on `before` and `after`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffOutput {
    /// Compared aggregation tables.
    pub tables: Vec<DiffTable>,
    /// Lost samples in `before`.
    pub before_lost: LostSummary,
    /// Lost samples in `after`.
    pub after_lost: LostSummary,
}

/// Runs `script` on `before` and `after` (each with its own [`Names`]) and computes per-key count
/// and share deltas.
pub fn diff(
    script: &Script,
    before: (&Looks, &dyn Names),
    after: (&Looks, &dyn Names),
    config: &RunConfig,
) -> Result<DiffOutput, RuntimeError> {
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
        tables.push(diff_table(name, bt, at));
    }

    Ok(DiffOutput {
        tables,
        before_lost: before_out.lost,
        after_lost: after_out.lost,
    })
}

fn diff_table(name: AggName, before: Option<&AggTable>, after: Option<&AggTable>) -> DiffTable {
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

    let mut rows = Vec::with_capacity(keys.len());
    for key in keys {
        let bc = before.and_then(|t| t.rows.get(key).copied()).unwrap_or(0);
        let ac = after.and_then(|t| t.rows.get(key).copied()).unwrap_or(0);
        let (delta_count, direction) = match ac.cmp(&bc) {
            std::cmp::Ordering::Greater => (
                i64::try_from(ac.saturating_sub(bc)).unwrap_or(i64::MAX),
                Direction::Grew,
            ),
            std::cmp::Ordering::Less => (
                i64::try_from(bc.saturating_sub(ac))
                    .unwrap_or(i64::MAX)
                    .saturating_neg(),
                Direction::Shrank,
            ),
            std::cmp::Ordering::Equal => (0, Direction::Same),
        };
        let before_share = share_bps(bc, before_total);
        let after_share = share_bps(ac, after_total);
        let delta_share = DeltaBasisPoints(
            i32::try_from(after_share.0)
                .unwrap_or(10_000)
                .saturating_sub(i32::try_from(before_share.0).unwrap_or(10_000)),
        );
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

    // Largest absolute change first, tie-break by key.
    rows.sort_by(|a, b| {
        b.delta_count
            .unsigned_abs()
            .cmp(&a.delta_count.unsigned_abs())
            .then_with(|| a.key.cmp(&b.key))
    });

    DiffTable {
        name,
        before_total,
        after_total,
        before_dropped,
        after_dropped,
        rows,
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
