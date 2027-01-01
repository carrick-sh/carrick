//! Reads real job timings from a finished GitHub Actions run, prints each job's share of its
//! `timeout-minutes` limit, reports any missing times without guessing, and recommends where to
//! move or split work for jobs over the threshold (default 60%).

use serde::Deserialize;
use std::{cmp::Ordering, collections::BTreeMap, fmt::Write as _, time::Duration};

/// A single job parsed from GitHub Actions `runs/<id>/jobs` JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobTiming {
    pub name: String,
    pub base_job: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub conclusion: Option<String>,
    pub start_epoch: Option<i64>,
    pub end_epoch: Option<i64>,
    pub duration: Option<Duration>,
    pub missing_reason: Option<String>,
}

/// A job whose duration could not be determined from the real data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingTime {
    pub job: String,
    pub reason: String,
}

/// A completed job with both a real duration and a workflow `timeout-minutes` limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobShare {
    pub name: String,
    pub base_job: String,
    pub duration: Duration,
    pub limit: Duration,
}

impl JobShare {
    /// Percentage of `limit` used by `duration` (`0.0..`).
    pub fn share_percent(&self) -> f64 {
        let limit = self.limit.as_secs_f64();
        if limit == 0.0 {
            return 0.0;
        }
        (self.duration.as_secs_f64() / limit) * 100.0
    }
}

/// Recommendation for a job whose share exceeds the threshold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Suggestion {
    /// Move work from an overloaded matrix job to the shortest sibling in the same family.
    MoveToSibling {
        from: String,
        from_secs: u64,
        to: String,
        to_secs: u64,
        move_secs: u64,
        resulting_secs: u64,
        limit_secs: u64,
    },
    /// Increase the shard count of an `N`-shard job such as `mistakes (2/10)`.
    IncreaseShards {
        family: String,
        worst: String,
        worst_secs: u64,
        from_shards: u32,
        to_shards: u32,
        est_secs: u64,
        limit_secs: u64,
    },
    /// Split the job into two parts when no sibling has enough headroom (or it is not a matrix).
    SplitInTwo {
        job: String,
        secs: u64,
        half_secs: u64,
        limit_secs: u64,
    },
}

/// Complete analysis of a finished run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub source: String,
    pub workflow: String,
    pub completed_jobs: usize,
    pub skipped_jobs: usize,
    pub longest: Option<JobShare>,
    pub total_machine_time: Duration,
    pub wall_clock: Option<(Duration, String, String)>,
    pub shares: Vec<JobShare>,
    pub missing_times: Vec<MissingTime>,
    pub missing_limits: Vec<String>,
    pub suggestions: Vec<Suggestion>,
}

/// Extracts the workflow job key before any matrix suffix ` (...)`.
pub fn base_job_name(job_name: &str) -> &str {
    match job_name.split_once(" (") {
        Some((base, _)) => base,
        None => job_name,
    }
}

/// Parses `timeout-minutes` for each job under `jobs:` in a GitHub Actions workflow file.
pub fn parse_workflow_limits(workflow_yaml: &str) -> BTreeMap<String, Duration> {
    let mut limits = BTreeMap::new();
    let mut in_jobs = false;
    let mut current_job: Option<String> = None;
    for line in workflow_yaml.lines() {
        if line == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if let Some(rest) = line.strip_prefix("  ")
            && !rest.starts_with([' ', '#'])
            && let Some(name) = rest.strip_suffix(':')
            && !name.is_empty()
        {
            current_job = Some(name.to_owned());
            continue;
        }
        if let Some(job) = &current_job
            && let Some(val) = line.strip_prefix("    timeout-minutes:")
            && let Ok(mins) = val.split('#').next().unwrap_or("").trim().parse::<u64>()
        {
            limits.insert(job.clone(), Duration::from_secs(mins * 60));
        }
    }
    limits
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with fractional seconds) into
/// seconds since the Unix epoch. Returns `None` on any invalid syntax or out-of-range field.
pub fn parse_rfc3339_utc(ts: &str) -> Option<i64> {
    let core = ts.strip_suffix('Z')?;
    let (date, time) = core.split_once('T')?;
    let time = time.split_once('.').map_or(time, |(hms, _)| hms);
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut t = time.split(':');
    let hour: u32 = t.next()?.parse().ok()?;
    let min: u32 = t.next()?.parse().ok()?;
    let sec: u32 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Deserialize)]
struct JobsPage {
    jobs: Vec<RawJob>,
}

#[derive(Deserialize)]
struct RawJob {
    name: String,
    started_at: Option<String>,
    completed_at: Option<String>,
    conclusion: Option<String>,
}

/// Parses one or more concatenated GitHub Actions `runs/<id>/jobs` JSON pages (as produced by
/// `gh api --paginate`).
pub fn parse_github_jobs_json(json_pages: &str) -> Result<Vec<JobTiming>, String> {
    let stream = serde_json::Deserializer::from_str(json_pages).into_iter::<JobsPage>();
    let mut out = Vec::new();
    let mut saw_page = false;
    for page in stream {
        let page = page.map_err(|why| format!("parse GitHub jobs JSON: {why}"))?;
        saw_page = true;
        for raw in page.jobs {
            let base_job = base_job_name(&raw.name).to_owned();
            let (start_epoch, end_epoch, duration, missing_reason) =
                match (&raw.started_at, &raw.completed_at) {
                    (None, None) => (
                        None,
                        None,
                        None,
                        Some("missing started_at and completed_at".to_owned()),
                    ),
                    (None, Some(_)) => (None, None, None, Some("missing started_at".to_owned())),
                    (Some(_), None) => (None, None, None, Some("missing completed_at".to_owned())),
                    (Some(s), Some(e)) => match (parse_rfc3339_utc(s), parse_rfc3339_utc(e)) {
                        (Some(se), Some(ee)) if ee >= se => (
                            Some(se),
                            Some(ee),
                            Some(Duration::from_secs((ee - se) as u64)),
                            None,
                        ),
                        (Some(_), Some(_)) => (
                            None,
                            None,
                            None,
                            Some(format!("completed_at ({e}) precedes started_at ({s})")),
                        ),
                        _ => (
                            None,
                            None,
                            None,
                            Some(format!(
                                "unparseable timestamp (started_at={s:?}, completed_at={e:?})"
                            )),
                        ),
                    },
                };
            out.push(JobTiming {
                name: raw.name,
                base_job,
                started_at: raw.started_at,
                completed_at: raw.completed_at,
                conclusion: raw.conclusion,
                start_epoch,
                end_epoch,
                duration,
                missing_reason,
            });
        }
    }
    if !saw_page {
        return Err("no GitHub jobs JSON objects found in input".to_owned());
    }
    Ok(out)
}

/// Parses a shard spec like `mistakes (2/10)` -> `("mistakes", 2, 10)`.
fn parse_shard(job_name: &str) -> Option<(&str, u32, u32)> {
    let (family, rest) = job_name.split_once(" (")?;
    let inner = rest.strip_suffix(')')?;
    let (this, of) = inner.split_once('/')?;
    let this: u32 = this.parse().ok()?;
    let of: u32 = of.parse().ok()?;
    (this >= 1 && of >= 2 && this <= of).then_some((family, this, of))
}

/// Computes shares, totals, missing times, and rebalance suggestions from real job timings.
pub fn analyze(
    source: &str,
    workflow: &str,
    jobs: &[JobTiming],
    limits: &BTreeMap<String, Duration>,
    threshold_pct: u32,
) -> RunSummary {
    let mut skipped_jobs = 0usize;
    let mut completed_jobs = 0usize;
    let mut total_machine_time = Duration::ZERO;
    let mut earliest: Option<(i64, String)> = None;
    let mut latest: Option<(i64, String)> = None;
    let mut shares = Vec::new();
    let mut missing_times = Vec::new();
    let mut missing_limits = Vec::new();

    for job in jobs {
        if job.conclusion.as_deref() == Some("skipped") {
            skipped_jobs += 1;
            continue;
        }
        let Some(duration) = job.duration else {
            missing_times.push(MissingTime {
                job: job.name.clone(),
                reason: job
                    .missing_reason
                    .clone()
                    .unwrap_or_else(|| "missing duration".to_owned()),
            });
            continue;
        };
        completed_jobs += 1;
        total_machine_time += duration;
        if let (Some(se), Some(s)) = (job.start_epoch, &job.started_at)
            && earliest.as_ref().is_none_or(|(best, _)| se < *best)
        {
            earliest = Some((se, s.clone()));
        }
        if let (Some(ee), Some(e)) = (job.end_epoch, &job.completed_at)
            && latest.as_ref().is_none_or(|(best, _)| ee > *best)
        {
            latest = Some((ee, e.clone()));
        }
        match limits.get(&job.base_job) {
            Some(&limit) => shares.push(JobShare {
                name: job.name.clone(),
                base_job: job.base_job.clone(),
                duration,
                limit,
            }),
            None => missing_limits.push(job.name.clone()),
        }
    }

    shares.sort_by(|a, b| {
        b.share_percent()
            .partial_cmp(&a.share_percent())
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.name.cmp(&b.name))
    });

    let longest = shares
        .iter()
        .max_by(|a, b| {
            a.duration
                .cmp(&b.duration)
                .then_with(|| b.name.cmp(&a.name))
        })
        .cloned();

    let wall_clock = match (earliest, latest) {
        (Some((s_ep, s_str)), Some((e_ep, e_str))) if e_ep >= s_ep => {
            Some((Duration::from_secs((e_ep - s_ep) as u64), s_str, e_str))
        }
        _ => None,
    };

    let suggestions = recommend(&shares, threshold_pct);

    RunSummary {
        source: source.to_owned(),
        workflow: workflow.to_owned(),
        completed_jobs,
        skipped_jobs,
        longest,
        total_machine_time,
        wall_clock,
        shares,
        missing_times,
        missing_limits,
        suggestions,
    }
}

fn recommend(shares: &[JobShare], threshold_pct: u32) -> Vec<Suggestion> {
    let mut by_family: BTreeMap<&str, Vec<&JobShare>> = BTreeMap::new();
    let mut projected: BTreeMap<&str, u64> = BTreeMap::new();
    for s in shares {
        by_family.entry(s.base_job.as_str()).or_default().push(s);
        projected.insert(s.name.as_str(), s.duration.as_secs());
    }

    let mut suggestions = Vec::new();
    let mut shard_families_done = std::collections::BTreeSet::new();

    for job in shares {
        if job.share_percent() < f64::from(threshold_pct) {
            continue;
        }
        let limit_secs = job.limit.as_secs();
        let dur_secs = projected
            .get(job.name.as_str())
            .copied()
            .unwrap_or(job.duration.as_secs());
        if (dur_secs as f64 / limit_secs.max(1) as f64) * 100.0 < f64::from(threshold_pct) {
            continue;
        }
        // Target 55% of limit so the rebalanced jobs stay safely below the 60% warning line.
        let target_secs = (limit_secs * 55) / 100;

        if let Some((family, _, of)) = parse_shard(&job.name) {
            if !shard_families_done.insert(family.to_owned()) {
                continue;
            }
            let needed = ((u64::from(of) * dur_secs).div_ceil(target_secs.max(1))) as u32;
            let to_shards = needed.max(of + 1);
            let est_secs = (dur_secs * u64::from(of)).div_ceil(u64::from(to_shards));
            suggestions.push(Suggestion::IncreaseShards {
                family: family.to_owned(),
                worst: job.name.clone(),
                worst_secs: dur_secs,
                from_shards: of,
                to_shards,
                est_secs,
                limit_secs,
            });
            continue;
        }

        let siblings = by_family.get(job.base_job.as_str());
        let shortest_other = siblings.and_then(|list| {
            list.iter()
                .filter(|other| other.name != job.name)
                .min_by_key(|other| {
                    (
                        projected
                            .get(other.name.as_str())
                            .copied()
                            .unwrap_or(other.duration.as_secs()),
                        other.name.as_str(),
                    )
                })
                .copied()
        });

        if let Some(short) = shortest_other {
            let short_secs = projected
                .get(short.name.as_str())
                .copied()
                .unwrap_or(short.duration.as_secs());
            let avg_secs = dur_secs.midpoint(short_secs);
            if avg_secs < (limit_secs * u64::from(threshold_pct)) / 100 {
                let move_secs = dur_secs.saturating_sub(avg_secs);
                projected.insert(short.name.as_str(), short_secs + move_secs);
                projected.insert(job.name.as_str(), dur_secs - move_secs);
                suggestions.push(Suggestion::MoveToSibling {
                    from: job.name.clone(),
                    from_secs: dur_secs,
                    to: short.name.clone(),
                    to_secs: short_secs,
                    move_secs,
                    resulting_secs: avg_secs,
                    limit_secs,
                });
                continue;
            }
        }

        suggestions.push(Suggestion::SplitInTwo {
            job: job.name.clone(),
            secs: dur_secs,
            half_secs: dur_secs.div_ceil(2),
            limit_secs,
        });
    }
    suggestions
}

/// Formats a human-readable report with source, summary metrics, missing times, shares, and
/// rebalance recommendations.
pub fn format_report(summary: &RunSummary, threshold_pct: u32) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Source: {}", summary.source);
    let _ = writeln!(out, "Limits: {}", summary.workflow);

    match &summary.longest {
        Some(job) => {
            let secs = job.duration.as_secs();
            let _ = writeln!(
                out,
                "Longest job: {} ({secs}s = {:.1}m, {:.1}% of {}m limit)",
                job.name,
                secs as f64 / 60.0,
                job.share_percent(),
                job.limit.as_secs() / 60
            );
        }
        None => {
            let _ = writeln!(
                out,
                "Longest job: none (no completed jobs with known limits)"
            );
        }
    }

    let total_secs = summary.total_machine_time.as_secs();
    let missing_note = if summary.missing_times.is_empty() {
        String::new()
    } else {
        format!(
            " (excluding {} job(s) with missing times)",
            summary.missing_times.len()
        )
    };
    let _ = writeln!(
        out,
        "All machine minutes: {:.1} min ({total_secs}s across {} completed jobs, {} skipped){missing_note}",
        total_secs as f64 / 60.0,
        summary.completed_jobs,
        summary.skipped_jobs
    );

    match &summary.wall_clock {
        Some((dur, start, end)) => {
            let secs = dur.as_secs();
            let _ = writeln!(
                out,
                "Wall clock (start to end): {secs}s ({:.1}m, {start} -> {end})",
                secs as f64 / 60.0
            );
        }
        None => {
            let _ = writeln!(
                out,
                "Wall clock (start to end): unknown (missing job timestamps)"
            );
        }
    }

    if !summary.missing_times.is_empty() {
        let _ = writeln!(out, "\nMissing times (not guessed):");
        for m in &summary.missing_times {
            let _ = writeln!(out, "  - {}: {}", m.job, m.reason);
        }
    }
    if !summary.missing_limits.is_empty() {
        let _ = writeln!(out, "\nMissing workflow limits (not guessed):");
        for name in &summary.missing_limits {
            let _ = writeln!(out, "  - {name}");
        }
    }

    let _ = writeln!(out, "\nJob shares of timeout-minutes (sorted descending):");
    for job in &summary.shares {
        let flag = if job.share_percent() >= f64::from(threshold_pct) {
            " !"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  {:5.1}%  {:4}s / {:4}s  {}{flag}",
            job.share_percent(),
            job.duration.as_secs(),
            job.limit.as_secs(),
            job.name
        );
    }

    if summary.suggestions.is_empty() {
        let _ = writeln!(
            out,
            "\nRebalance suggestions (threshold >= {threshold_pct}%): none"
        );
    } else {
        let _ = writeln!(
            out,
            "\nRebalance suggestions (threshold >= {threshold_pct}%):"
        );
        for s in &summary.suggestions {
            match s {
                Suggestion::MoveToSibling {
                    from,
                    from_secs,
                    to,
                    to_secs,
                    move_secs,
                    resulting_secs,
                    limit_secs,
                } => {
                    let pct = (*resulting_secs as f64 / *limit_secs as f64) * 100.0;
                    let _ = writeln!(
                        out,
                        "  - {from} ({from_secs}s): move ~{move_secs}s of work to {to} ({to_secs}s) -> both ~{resulting_secs}s ({pct:.1}%)"
                    );
                }
                Suggestion::IncreaseShards {
                    family,
                    worst,
                    worst_secs,
                    from_shards,
                    to_shards,
                    est_secs,
                    limit_secs,
                } => {
                    let pct = (*est_secs as f64 / *limit_secs as f64) * 100.0;
                    let _ = writeln!(
                        out,
                        "  - {family} (worst {worst} = {worst_secs}s): increase shards {from_shards} -> {to_shards} (worst ~{est_secs}s, {pct:.1}%)"
                    );
                }
                Suggestion::SplitInTwo {
                    job,
                    secs,
                    half_secs,
                    limit_secs,
                } => {
                    let pct = (*half_secs as f64 / *limit_secs as f64) * 100.0;
                    let _ = writeln!(
                        out,
                        "  - {job} ({secs}s): split in two (each ~{half_secs}s work + build overhead, ~{pct:.1}% of {limit_secs}s)"
                    );
                }
            }
        }
    }
    out
}
