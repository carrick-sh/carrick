//! `carrick debug soft-census`: rank the soft CPUs' slow-path classes (#3935).
//!
//! A soft vCPU run with `CARRICK_SOFT_CENSUS=<file>` appends its census to
//! that file when it is dropped: soft x86 counts the instructions its
//! complex-step helper ran, soft AArch64 the instructions that left a block
//! for its memory handler, each by class, privilege and hot guest site, in the
//! one record format of `carrick_softmmu::slow_path` (shared by both ISAs).
//! This command sums the records of every input by ISA, ranks the classes by
//! count and by share of the ISA's work counter (retired instructions on soft
//! AArch64, retired blocks on soft x86, which does not count instructions),
//! and prints JSON.
//!
//! **Start-up versus steady state.** `--baseline <file>` subtracts a census
//! taken from a start-up-only run of the same program (`python3 -c pass`, an
//! empty Go `main`): what remains is the row's steady state.
//!
//! **Gate.** `--max-class-share <percent>` exits non-zero when any class
//! passes that share of the work counter, `--max-work-share <counter>=<pct>`
//! checks a work counter (or `<a-b>` difference) as a share of `blocks`, and
//! `--max-work-count <counter>=<n>` checks an absolute work-counter bound
//! (#3863). `--report-only` prints the gate verdict and per-check results in
//! the JSON output without failing the command.

use anyhow::{Context, Result, bail, ensure};
use carrick_softcpu_aarch64::slow_path::{Privilege, Record, RecordEntry, RecordError};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// Sites printed per ISA.
const TOP_SITES: usize = 24;

#[derive(Debug, Default, Clone)]
struct IsaCensus {
    vcpus: std::collections::BTreeSet<u64>,
    records: u64,
    work: BTreeMap<String, u64>,
    classes: BTreeMap<(Privilege, String), u64>,
    sites: BTreeMap<(Privilege, String, u64, u64), u64>,
    /// Encoding names the writers gave, by ISA encoding.
    names: BTreeMap<u64, String>,
}

impl IsaCensus {
    fn add(&mut self, vcpu: u64, entry: RecordEntry<'_>) {
        self.vcpus.insert(vcpu);
        self.records += 1;
        match entry {
            RecordEntry::Work { name, count } => {
                *self.work.entry(name.to_owned()).or_default() += count;
            }
            RecordEntry::Class {
                privilege,
                class,
                count,
            } => {
                *self
                    .classes
                    .entry((privilege, class.to_owned()))
                    .or_default() += count
            }
            RecordEntry::Site {
                privilege,
                class,
                pc,
                encoding,
                count,
                name,
            } => {
                if let Some(name) = name {
                    self.names.insert(encoding, name.to_owned());
                }
                *self
                    .sites
                    .entry((privilege, class.to_owned(), pc, encoding))
                    .or_default() += count;
            }
        }
    }

    /// This census less `baseline`, saturating: the steady state of a row
    /// whose start-up `baseline` measured.
    fn less(&self, baseline: &Self) -> Self {
        fn sub<K: Ord + Clone>(a: &BTreeMap<K, u64>, b: &BTreeMap<K, u64>) -> BTreeMap<K, u64> {
            a.iter()
                .map(|(k, v)| (k.clone(), v.saturating_sub(b.get(k).copied().unwrap_or(0))))
                .filter(|&(_, v)| v != 0)
                .collect()
        }
        Self {
            vcpus: self.vcpus.clone(),
            records: self.records,
            work: sub(&self.work, &baseline.work),
            classes: sub(&self.classes, &baseline.classes),
            sites: sub(&self.sites, &baseline.sites),
            names: self.names.clone(),
        }
    }

    /// The work counter shares are taken against, and its value.
    fn denominator(&self) -> Option<(&str, u64)> {
        ["retired_instructions", "blocks"]
            .into_iter()
            .find_map(|name| {
                self.work
                    .get(name)
                    .copied()
                    .filter(|&v| v != 0)
                    .map(|v| (name, v))
            })
    }

    fn slow_path_total(&self) -> u64 {
        self.classes.values().sum()
    }
}

/// Every record in `text`, by ISA. Lines that are not census records (other
/// output sharing the file) are skipped; a malformed record is an error.
fn parse(text: &str, source: &Path, into: &mut BTreeMap<String, IsaCensus>) -> Result<()> {
    for (number, line) in text.lines().enumerate() {
        match Record::parse(line) {
            Ok(record) => into
                .entry(record.isa.to_owned())
                .or_default()
                .add(record.vcpu, record.entry),
            Err(RecordError::NotARecord) => {}
            Err(RecordError::Malformed) => {
                bail!(
                    "{}:{}: malformed census record",
                    source.display(),
                    number + 1
                )
            }
        }
    }
    Ok(())
}

fn read_census_files(paths: &[PathBuf]) -> Result<BTreeMap<String, IsaCensus>> {
    let mut out = BTreeMap::new();
    for path in paths {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read census {}", path.display()))?;
        parse(&text, path, &mut out)?;
    }
    Ok(out)
}

fn share(count: u64, of: Option<(&str, u64)>) -> Option<f64> {
    of.map(|(_, d)| count as f64 * 100.0 / d as f64)
}

/// A site's encoding as the ISA names it: the name its writer recorded (the
/// x86 mnemonic), else the A64 word's class from the static A64 census's
/// classifier.
fn encoding_label(isa: &str, census: &IsaCensus, encoding: u64) -> String {
    if let Some(name) = census.names.get(&encoding) {
        return name.clone();
    }
    match (isa, u32::try_from(encoding)) {
        ("a64", Ok(word)) => format!("{word:#010x} {:?}", carrick_softcpu_aarch64::classify(word)),
        _ => format!("{encoding:#x}"),
    }
}

/// The class rows of one ISA, largest first, with their shares.
fn class_rows(census: &IsaCensus) -> Vec<Value> {
    let of = census.denominator();
    let mut rows: Vec<_> = census.classes.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    rows.into_iter()
        .map(|((privilege, class), &count)| {
            json!({
                "privilege": privilege.name(),
                "class": class,
                "count": count,
                "share_pct": share(count, of),
            })
        })
        .collect()
}

fn report(isa: &str, census: &IsaCensus) -> Value {
    let of = census.denominator();
    let total = census.slow_path_total();
    let mut sites: Vec<_> = census.sites.iter().collect();
    sites.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    sites.truncate(TOP_SITES);
    json!({
        "isa": isa,
        "vcpus": census.vcpus.len(),
        "work": census.work,
        "denominator": of.map(|(name, _)| name),
        "slow_path_total": total,
        "slow_path_share_pct": share(total, of),
        "classes": class_rows(census),
        "top_sites": sites
            .into_iter()
            .map(|((privilege, class, pc, encoding), &count)| json!({
                "privilege": privilege.name(),
                "class": class,
                "pc": format!("{pc:#x}"),
                "encoding": encoding_label(isa, census, *encoding),
                "count": count,
            }))
            .collect::<Vec<_>>(),
    })
}

/// A work counter or counter difference (`<a-b>`) evaluated by a census gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorkMetric {
    Counter(String),
    Diff { minuend: String, subtrahend: String },
}

impl fmt::Display for WorkMetric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Counter(name) => f.write_str(name),
            Self::Diff {
                minuend,
                subtrahend,
            } => write!(f, "{minuend}-{subtrahend}"),
        }
    }
}

impl WorkMetric {
    fn parse(text: &str) -> std::result::Result<Self, String> {
        if text.is_empty() || text.chars().any(char::is_whitespace) {
            return Err(format!("invalid work counter '{text}'"));
        }
        let mut parts = text.split('-');
        let first = parts.next().unwrap_or("");
        match (parts.next(), parts.next()) {
            (None, _) => Ok(Self::Counter(first.to_owned())),
            (Some(second), None) if !first.is_empty() && !second.is_empty() => Ok(Self::Diff {
                minuend: first.to_owned(),
                subtrahend: second.to_owned(),
            }),
            _ => Err(format!(
                "invalid work metric '{text}': expected <counter> or <counter>-<counter>"
            )),
        }
    }

    fn evaluate(&self, work: &BTreeMap<String, u64>) -> std::result::Result<u64, String> {
        match self {
            Self::Counter(name) => work
                .get(name)
                .copied()
                .ok_or_else(|| format!("{name} missing")),
            Self::Diff {
                minuend,
                subtrahend,
            } => {
                let a = work
                    .get(minuend)
                    .copied()
                    .ok_or_else(|| format!("{minuend} missing"))?;
                let b = work
                    .get(subtrahend)
                    .copied()
                    .ok_or_else(|| format!("{subtrahend} missing"))?;
                a.checked_sub(b)
                    .ok_or_else(|| format!("{minuend}-{subtrahend} underflow ({a} < {b})"))
            }
        }
    }
}

/// A `--max-work-share <counter>=<pct>` bound against `blocks`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct WorkShareBound {
    pub(crate) metric: WorkMetric,
    pub(crate) max_pct: f64,
}

/// A `--max-work-count <counter>=<n>` absolute count bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkCountBound {
    pub(crate) metric: WorkMetric,
    pub(crate) max_count: u64,
}

/// Gate options for `carrick debug soft-census`.
#[derive(Debug, Default, Clone)]
pub(crate) struct SoftCensusGate {
    pub(crate) max_class_share: Option<f64>,
    pub(crate) max_work_share: Vec<WorkShareBound>,
    pub(crate) max_work_count: Vec<WorkCountBound>,
    pub(crate) report_only: bool,
}

impl SoftCensusGate {
    fn is_active(&self) -> bool {
        self.max_class_share.is_some()
            || !self.max_work_share.is_empty()
            || !self.max_work_count.is_empty()
            || self.report_only
    }
}

struct GateEvaluation {
    checks: Vec<Value>,
    failures: Vec<String>,
}

/// Classes whose share passes `max_pct`, as `isa/privilege/class=share%`.
fn over_budget(by_isa: &BTreeMap<String, IsaCensus>, max_pct: f64) -> Vec<String> {
    let mut out = Vec::new();
    for (isa, census) in by_isa {
        let of = census.denominator();
        for ((privilege, class), &count) in &census.classes {
            match share(count, of) {
                Some(pct) if pct > max_pct => {
                    out.push(format!("{isa}/{}/{class}={pct:.3}%", privilege.name()));
                }
                Some(_) => {}
                // Slow paths with no work left to share them against (a
                // baseline that outran the run) cannot be shown in budget.
                None if count != 0 => {
                    out.push(format!(
                        "{isa}/{}/{class}={count} without work",
                        privilege.name()
                    ));
                }
                None => {}
            }
        }
    }
    out
}

fn evaluate_gate(by_isa: &BTreeMap<String, IsaCensus>, gate: &SoftCensusGate) -> GateEvaluation {
    let mut checks = Vec::new();
    let mut failures = Vec::new();

    if let Some(max_pct) = gate.max_class_share {
        for failure in over_budget(by_isa, max_pct) {
            checks.push(json!({
                "kind": "class_share",
                "bound_pct": max_pct,
                "verdict": "red",
                "detail": failure,
            }));
            failures.push(failure);
        }
    }

    for (isa, census) in by_isa {
        let blocks = census.work.get("blocks").copied().filter(|&v| v != 0);
        for bound in &gate.max_work_share {
            let metric = bound.metric.to_string();
            match bound.metric.evaluate(&census.work) {
                Err(reason) => {
                    let detail = format!("{isa}/{reason}");
                    checks.push(json!({
                        "isa": isa,
                        "kind": "work_share",
                        "metric": metric,
                        "denominator": "blocks",
                        "observed_pct": Value::Null,
                        "bound_pct": bound.max_pct,
                        "verdict": "red",
                        "detail": detail,
                    }));
                    failures.push(detail);
                }
                Ok(value) => match blocks {
                    None => {
                        let detail = format!("{isa}/{metric}={value} without blocks");
                        checks.push(json!({
                            "isa": isa,
                            "kind": "work_share",
                            "metric": metric,
                            "denominator": "blocks",
                            "count": value,
                            "observed_pct": Value::Null,
                            "bound_pct": bound.max_pct,
                            "verdict": "red",
                            "detail": detail,
                        }));
                        failures.push(detail);
                    }
                    Some(total) => {
                        let pct = value as f64 * 100.0 / total as f64;
                        let red = pct > bound.max_pct;
                        let detail = if red {
                            format!("{isa}/{metric}={pct:.3}% > {}%", bound.max_pct)
                        } else {
                            format!("{isa}/{metric}={pct:.3}% <= {}%", bound.max_pct)
                        };
                        checks.push(json!({
                            "isa": isa,
                            "kind": "work_share",
                            "metric": metric,
                            "denominator": "blocks",
                            "count": value,
                            "blocks": total,
                            "observed_pct": pct,
                            "bound_pct": bound.max_pct,
                            "verdict": if red { "red" } else { "green" },
                            "detail": detail,
                        }));
                        if red {
                            failures.push(detail);
                        }
                    }
                },
            }
        }

        for bound in &gate.max_work_count {
            let metric = bound.metric.to_string();
            match bound.metric.evaluate(&census.work) {
                Err(reason) => {
                    let detail = format!("{isa}/{reason}");
                    checks.push(json!({
                        "isa": isa,
                        "kind": "work_count",
                        "metric": metric,
                        "observed": Value::Null,
                        "bound": bound.max_count,
                        "verdict": "red",
                        "detail": detail,
                    }));
                    failures.push(detail);
                }
                Ok(value) => {
                    let red = value > bound.max_count;
                    let detail = if red {
                        format!("{isa}/{metric}={value} > {}", bound.max_count)
                    } else {
                        format!("{isa}/{metric}={value} <= {}", bound.max_count)
                    };
                    checks.push(json!({
                        "isa": isa,
                        "kind": "work_count",
                        "metric": metric,
                        "observed": value,
                        "bound": bound.max_count,
                        "verdict": if red { "red" } else { "green" },
                        "detail": detail,
                    }));
                    if red {
                        failures.push(detail);
                    }
                }
            }
        }
    }

    GateEvaluation { checks, failures }
}

/// Parse `--max-class-share`: a finite percent in `0..=100`. `NaN` would
/// compare below every share and pass any census.
pub(crate) fn parse_class_share(text: &str) -> std::result::Result<f64, String> {
    let pct: f64 = text.parse().map_err(|e| format!("not a number: {e}"))?;
    if pct.is_finite() && (0.0..=100.0).contains(&pct) {
        Ok(pct)
    } else {
        Err(format!("{text} is not a percent in 0..=100"))
    }
}

/// Parse `--max-work-share <counter>=<pct>` (or `<a-b>=<pct>`).
pub(crate) fn parse_work_share(text: &str) -> std::result::Result<WorkShareBound, String> {
    let Some((metric, pct)) = text.split_once('=') else {
        return Err(format!("expected <counter>=<pct>, got '{text}'"));
    };
    Ok(WorkShareBound {
        metric: WorkMetric::parse(metric)?,
        max_pct: parse_class_share(pct)?,
    })
}

/// Parse `--max-work-count <counter>=<n>` (or `<a-b>=<n>`).
pub(crate) fn parse_work_count(text: &str) -> std::result::Result<WorkCountBound, String> {
    let Some((metric, count)) = text.split_once('=') else {
        return Err(format!("expected <counter>=<n>, got '{text}'"));
    };
    let max_count = count
        .parse::<u64>()
        .map_err(|e| format!("not a non-negative integer: {e}"))?;
    Ok(WorkCountBound {
        metric: WorkMetric::parse(metric)?,
        max_count,
    })
}

/// Run `carrick debug soft-census`.
pub(crate) fn run(
    inputs: &[PathBuf],
    baseline: Option<&Path>,
    gate: &SoftCensusGate,
) -> Result<()> {
    ensure!(
        !inputs.is_empty(),
        "soft-census needs at least one census file"
    );
    let mut by_isa = read_census_files(inputs)?;
    ensure!(
        !by_isa.is_empty(),
        "no census records in {} (was CARRICK_SOFT_CENSUS set for the run?)",
        inputs
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    if let Some(path) = baseline {
        let base = read_census_files(&[path.to_owned()])?;
        for (isa, census) in &mut by_isa {
            if let Some(start) = base.get(isa) {
                *census = census.less(start);
            }
        }
    }
    let eval = gate.is_active().then(|| evaluate_gate(&by_isa, gate));
    let mut out = json!({
        "phase": if baseline.is_some() { "steady_state" } else { "whole_run" },
        "isas": by_isa
            .iter()
            .map(|(isa, census)| report(isa, census))
            .collect::<Vec<_>>(),
    });
    if let Some(eval) = &eval {
        out["gate"] = json!({
            "mode": if gate.report_only { "report_only" } else { "enforcing" },
            "verdict": if eval.failures.is_empty() { "green" } else { "red" },
            "checks": eval.checks,
            "failures": eval.failures,
        });
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    if !gate.report_only
        && let Some(eval) = eval
    {
        ensure!(
            eval.failures.is_empty(),
            "soft-census gate failed: {}",
            eval.failures.join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const X86: &str = "\
noise from another writer
SOFTCENSUS1|isa=x86|vcpu=0|work|blocks|1000
SOFTCENSUS1|isa=x86|vcpu=0|class|user|avx|300
SOFTCENSUS1|isa=x86|vcpu=0|class|kernel|stack|5
SOFTCENSUS1|isa=x86|vcpu=0|site|user|avx|0x401000|0x5b|300|vpcmpeqb
SOFTCENSUS1|isa=x86|vcpu=1|work|blocks|1000
SOFTCENSUS1|isa=x86|vcpu=1|class|user|avx|100
SOFTCENSUS1|isa=a64|vcpu=0|work|retired_instructions|10000
SOFTCENSUS1|isa=a64|vcpu=0|work|blocks|900
SOFTCENSUS1|isa=a64|vcpu=0|class|user|inline_read_miss|50
SOFTCENSUS1|isa=a64|vcpu=0|site|user|inline_read_miss|0x4000|0xf9400022|50
";

    fn parsed(text: &str) -> BTreeMap<String, IsaCensus> {
        let mut out = BTreeMap::new();
        parse(text, Path::new("census"), &mut out).unwrap();
        out
    }

    #[test]
    fn sums_vcpus_by_isa_and_ranks_against_the_isa_work_counter() {
        let by_isa = parsed(X86);
        let x86 = report("x86", &by_isa["x86"]);
        assert_eq!(x86["vcpus"], 2);
        assert_eq!(x86["denominator"], "blocks");
        assert_eq!(x86["slow_path_total"], 405);
        assert_eq!(x86["classes"][0]["class"], "avx");
        assert_eq!(x86["classes"][0]["count"], 400);
        assert_eq!(x86["classes"][0]["share_pct"], 20.0);
        assert_eq!(x86["top_sites"][0]["encoding"], "vpcmpeqb");
        let a64 = report("a64", &by_isa["a64"]);
        assert_eq!(a64["denominator"], "retired_instructions");
        assert_eq!(a64["classes"][0]["share_pct"], 0.5);
        let site = a64["top_sites"][0]["encoding"].as_str().unwrap();
        assert!(site.starts_with("0xf9400022 "), "{site}");
    }

    #[test]
    fn baseline_leaves_the_steady_state() {
        let row = parsed(X86);
        let start = parsed(
            "SOFTCENSUS1|isa=x86|vcpu=0|work|blocks|500\n\
             SOFTCENSUS1|isa=x86|vcpu=0|class|user|avx|100\n\
             SOFTCENSUS1|isa=x86|vcpu=0|class|kernel|stack|5\n",
        );
        let steady = row["x86"].less(&start["x86"]);
        assert_eq!(steady.work["blocks"], 1500);
        assert_eq!(steady.slow_path_total(), 300);
        assert!(
            !steady
                .classes
                .contains_key(&(Privilege::Kernel, "stack".into()))
        );
    }

    #[test]
    fn gate_names_each_class_over_its_share_and_only_those() {
        let by_isa = parsed(X86);
        assert_eq!(over_budget(&by_isa, 10.0), ["x86/user/avx=20.000%"]);
        assert!(over_budget(&by_isa, 20.0).is_empty());
        // 5 of 2000 blocks is exactly 0.25%: at the budget, not over it.
        assert_eq!(
            over_budget(&by_isa, 0.25),
            ["a64/user/inline_read_miss=0.500%", "x86/user/avx=20.000%"]
        );
    }

    #[test]
    fn a_malformed_record_is_an_error_not_a_skip() {
        let mut out = BTreeMap::new();
        let err = parse(
            "SOFTCENSUS1|isa=x86|vcpu=0|class|user|avx|lots\n",
            Path::new("f"),
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("f:1: malformed"), "{err}");
    }

    #[test]
    fn slow_paths_without_work_fail_the_gate() {
        let by_isa = parsed(
            "SOFTCENSUS1|isa=x86|vcpu=0|work|blocks|0\n\
             SOFTCENSUS1|isa=x86|vcpu=0|class|user|divide|4\n",
        );
        assert_eq!(
            over_budget(&by_isa, 50.0),
            ["x86/user/divide=4 without work"]
        );
    }

    #[test]
    fn max_class_share_must_be_a_finite_percent() {
        assert_eq!(parse_class_share("2.5"), Ok(2.5));
        assert_eq!(parse_class_share("0"), Ok(0.0));
        for bad in ["NaN", "-1", "inf", "101", "x"] {
            assert!(parse_class_share(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn work_share_and_count_parsers_accept_counters_and_diffs_and_reject_malformed() {
        assert_eq!(
            parse_work_share("cflow_resolutions=1.5"),
            Ok(WorkShareBound {
                metric: WorkMetric::Counter("cflow_resolutions".into()),
                max_pct: 1.5,
            })
        );
        assert_eq!(
            parse_work_count("link_drops-link_drops{tlb}=100"),
            Ok(WorkCountBound {
                metric: WorkMetric::Diff {
                    minuend: "link_drops".into(),
                    subtrahend: "link_drops{tlb}".into(),
                },
                max_count: 100,
            })
        );
        for bad in [
            "cflow_resolutions",
            "=1",
            "cflow_resolutions=NaN",
            "cflow_resolutions=-1",
            "cflow_resolutions=101",
            "a-b-c=1",
            "a-=1",
            "-b=1",
            "a b=1",
        ] {
            assert!(parse_work_share(bad).is_err(), "{bad}");
        }
        for bad in ["link_drops", "link_drops=-1", "link_drops=1.5", "=10"] {
            assert!(parse_work_count(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn work_share_and_count_gates_enforce_bounds_diffs_and_missing_counters() {
        let by_isa = parsed(
            "SOFTCENSUS1|isa=x86|vcpu=0|work|blocks|1000\n\
             SOFTCENSUS1|isa=x86|vcpu=0|work|cflow_resolutions|50\n\
             SOFTCENSUS1|isa=x86|vcpu=0|work|dispatches|40\n\
             SOFTCENSUS1|isa=x86|vcpu=0|work|link_drops|300\n\
             SOFTCENSUS1|isa=x86|vcpu=0|work|link_drops{tlb}|250\n",
        );
        let pass_gate = SoftCensusGate {
            max_work_share: vec![
                parse_work_share("cflow_resolutions=5").unwrap(),
                parse_work_share("dispatches=5").unwrap(),
            ],
            max_work_count: vec![
                parse_work_count("link_drops=300").unwrap(),
                parse_work_count("link_drops-link_drops{tlb}=50").unwrap(),
            ],
            ..SoftCensusGate::default()
        };
        let eval = evaluate_gate(&by_isa, &pass_gate);
        assert!(eval.failures.is_empty(), "{:?}", eval.failures);
        assert_eq!(eval.checks.len(), 4);
        assert!(eval.checks.iter().all(|c| c["verdict"] == "green"));

        let fail_gate = SoftCensusGate {
            max_work_share: vec![
                parse_work_share("cflow_resolutions=1").unwrap(),
                parse_work_share("missing_counter=10").unwrap(),
            ],
            max_work_count: vec![
                parse_work_count("link_drops-link_drops{tlb}=49").unwrap(),
                parse_work_count("link_drops{tlb}-link_drops=0").unwrap(),
            ],
            ..SoftCensusGate::default()
        };
        let eval = evaluate_gate(&by_isa, &fail_gate);
        assert_eq!(
            eval.failures,
            [
                "x86/cflow_resolutions=5.000% > 1%",
                "x86/missing_counter missing",
                "x86/link_drops-link_drops{tlb}=50 > 49",
                "x86/link_drops{tlb}-link_drops underflow (250 < 300)",
            ]
        );
    }

    #[test]
    fn work_share_without_blocks_fails_closed() {
        let by_isa = parsed(
            "SOFTCENSUS1|isa=x86|vcpu=0|work|blocks|0\n\
             SOFTCENSUS1|isa=x86|vcpu=0|work|cflow_resolutions|0\n",
        );
        let gate = SoftCensusGate {
            max_work_share: vec![parse_work_share("cflow_resolutions=100").unwrap()],
            ..SoftCensusGate::default()
        };
        let eval = evaluate_gate(&by_isa, &gate);
        assert_eq!(eval.failures, ["x86/cflow_resolutions=0 without blocks"]);
    }

    #[test]
    fn report_only_exits_ok_even_when_verdict_is_red() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("census.records");
        std::fs::write(
            &file,
            "SOFTCENSUS1|isa=x86|vcpu=0|work|blocks|1000\n\
             SOFTCENSUS1|isa=x86|vcpu=0|work|cflow_resolutions|500\n",
        )
        .unwrap();
        let mut gate = SoftCensusGate {
            max_work_share: vec![parse_work_share("cflow_resolutions=1").unwrap()],
            report_only: true,
            ..SoftCensusGate::default()
        };
        assert!(run(std::slice::from_ref(&file), None, &gate).is_ok());
        gate.report_only = false;
        assert!(run(&[file], None, &gate).is_err());
    }
}
