//! Deterministic longest-first placement and complete, identity-bound merging.
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const UNKNOWN_TIMING_MS: u64 = 1_000;

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct Shard {
    /// User-facing indices are 1-based.
    pub index: usize,
    pub count: usize,
}

impl Shard {
    pub fn parse(value: &str) -> anyhow::Result<Self> {
        let (index, count) = value
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("--shard expects i/N (1-based)"))?;
        let shard = Self {
            index: index.parse()?,
            count: count.parse()?,
        };
        anyhow::ensure!(
            shard.count > 0 && shard.index > 0 && shard.index <= shard.count,
            "invalid shard {value:?}"
        );
        Ok(shard)
    }
}

pub fn partition(
    names: &[String],
    timings: &BTreeMap<String, u64>,
    count: usize,
) -> anyhow::Result<Vec<Vec<String>>> {
    anyhow::ensure!(count > 0, "shard count must be positive");
    anyhow::ensure!(
        names.iter().collect::<BTreeSet<_>>().len() == names.len(),
        "duplicate selection names"
    );
    let cost = |name: &String| {
        timings
            .get(name)
            .copied()
            .unwrap_or(UNKNOWN_TIMING_MS)
            .max(1)
    };
    let mut order = names.to_vec();
    order.sort_by(|a, b| cost(b).cmp(&cost(a)).then_with(|| a.cmp(b)));
    let mut shards = vec![Vec::new(); count];
    let mut loads = vec![0_u128; count];
    for name in order {
        let index = loads
            .iter()
            .enumerate()
            .min_by_key(|(index, load)| (**load, *index))
            .map(|(index, _)| index)
            .ok_or_else(|| anyhow::anyhow!("no shards"))?;
        loads[index] += u128::from(cost(&name));
        shards[index].push(name);
    }
    Ok(shards)
}

/// Committed timing records, max observed duration per name. No live timing
/// influences placement; unknown suites use the fixed one-second default.
pub fn timings(path: &Path) -> anyhow::Result<BTreeMap<String, u64>> {
    let mut timings: BTreeMap<String, u64> = BTreeMap::new();
    let text = std::fs::read_to_string(path)?;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line)?;
        let name = row["name"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("timing missing name"))?;
        let elapsed = row["elapsed_ms"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("timing missing elapsed_ms"))?;
        timings
            .entry(name.into())
            .and_modify(|v| *v = (*v).max(elapsed))
            .or_insert(elapsed);
    }
    Ok(timings)
}

pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(
    ::core::clone::Clone,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::serde::Serialize,
    ::serde::Deserialize,
)]
pub struct RunIdentity {
    pub head: String,
    pub carrick_sha256: String,
    pub kernel: String,
    pub manifest_hash: String,
    pub selection_hash: String,
    pub oracle_backend: String,
    pub lane: String,
    pub timings_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_images_hash: Option<String>,
}

impl RunIdentity {
    fn merge_key(&self) -> (&str, &str, &str, &str, &str, &str, &str, Option<&str>) {
        let Self {
            head,
            carrick_sha256,
            kernel: _,
            manifest_hash,
            selection_hash,
            oracle_backend,
            lane,
            timings_hash,
            native_images_hash,
        } = self;
        (
            head,
            carrick_sha256,
            manifest_hash,
            selection_hash,
            oracle_backend,
            lane,
            timings_hash,
            native_images_hash.as_deref(),
        )
    }

    /// Compare two shard run identities for merge compatibility.
    ///
    /// Covers every field that defines verdicts and shard placement (`head`,
    /// `carrick_sha256`, `manifest_hash`, `selection_hash`, `oracle_backend`,
    /// `lane`, `timings_hash`, `native_images_hash`). The runner's host
    /// `kernel` stays in each shard's `.header.json` receipt for provenance
    /// but is not compared, because hosted CI runners in one matrix can run
    /// different kernel builds.
    pub fn matches_for_merge(&self, other: &Self) -> bool {
        self.merge_key() == other.merge_key()
    }
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::serde::Serialize, ::serde::Deserialize)]
pub struct ShardHeader {
    pub identity: RunIdentity,
    pub shard_index: usize,
    pub assignments: Vec<Vec<String>>,
}

pub fn header_path(results: &Path) -> PathBuf {
    results.with_extension("header.json")
}

/// Terminal completion record written by a shard after its final `write_reports`
/// succeeds. Its absence distinguishes an abnormal stop (job-limit kill or
/// crash/panic) from a clean completion.
#[derive(
    ::core::clone::Clone,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::serde::Serialize,
    ::serde::Deserialize,
)]
pub struct ShardSentinel {
    pub shard_index: usize,
    pub rows_assigned: usize,
    pub rows_completed: usize,
    pub rows_complete: bool,
    pub exit_status: i32,
}

pub fn sentinel_path(results: &Path) -> PathBuf {
    results.with_extension("sentinel.json")
}

/// Atomically write `bytes` to `path` via a sibling temporary file + `rename`
/// so a kill mid-write never truncates or corrupts an existing file.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        std::fs::create_dir_all(dir)?; // nosemgrep
    }
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?; // nosemgrep
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp); // nosemgrep
        return Err(err.into());
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp); // nosemgrep
        return Err(err.into());
    }
    Ok(())
}

pub fn write_header(results: &Path, header: &ShardHeader) -> anyhow::Result<()> {
    write_bytes_atomic(&header_path(results), &serde_json::to_vec_pretty(header)?)
}

pub fn write_sentinel(results: &Path, sentinel: &ShardSentinel) -> anyhow::Result<()> {
    write_bytes_atomic(
        &sentinel_path(results),
        &serde_json::to_vec_pretty(sentinel)?,
    )
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::PartialEq, ::core::cmp::Eq)]
pub struct MissingShardRow {
    pub name: String,
    pub shard_index: usize,
    pub shard_count: usize,
}

#[derive(Debug)]
pub struct PartialMerge {
    pub rows: Vec<serde_json::Value>,
    /// Assigned cases from a shard whose terminal sentinel is absent AND which
    /// GitHub reported as `cancelled` (job limit), sorted by case name.
    pub not_run: Vec<String>,
    /// Assigned cases missing for any other reason (crashed/panicked shard,
    /// uncancelled missing shard, incomplete sentinel, or corrupt sentinel),
    /// sorted by case name.
    pub shard_crashes: Vec<MissingShardRow>,
}

pub fn merge(paths: &[PathBuf]) -> anyhow::Result<Vec<serde_json::Value>> {
    let empty = BTreeSet::new();
    let merged = merge_impl(paths, false, &empty)?;
    Ok(merged.rows)
}

/// Merge shard files while tolerating partial or missing shards (opt-in via
/// `--allow-partial-shards`). Still enforces full run-identity compatibility,
/// unique shard indices, valid per-shard assignments, and no duplicate cases.
///
/// Missing assigned rows are classified as:
/// - `not_run` ("not run (job limit)") **only** when the shard has NO terminal
///   sentinel AND its 1-based shard index is in `cancelled_shards`;
/// - `shard_crashes` ("shard crash", naming the shard) for every other missing
///   row (harness panic, OOM, runner loss, uncancelled missing shard, or a
///   shard whose sentinel recorded `rows_complete: false` or was still missing
///   rows).
pub fn merge_partial(
    paths: &[PathBuf],
    cancelled_shards: &BTreeSet<usize>,
) -> anyhow::Result<PartialMerge> {
    merge_impl(paths, true, cancelled_shards)
}

fn merge_impl(
    paths: &[PathBuf],
    allow_partial: bool,
    cancelled_shards: &BTreeSet<usize>,
) -> anyhow::Result<PartialMerge> {
    anyhow::ensure!(!paths.is_empty(), "--merge-shards requires input files");
    let mut common: Option<ShardHeader> = None;
    let mut seen_indices = BTreeSet::new();
    let mut shards_with_sentinel = BTreeSet::new();
    let mut rows = BTreeMap::new();
    for path in paths {
        let header: ShardHeader = serde_json::from_slice(&std::fs::read(header_path(path))?)?;
        anyhow::ensure!(
            header.shard_index > 0 && header.shard_index <= header.assignments.len(),
            "invalid shard header"
        );
        if let Some(first) = &common {
            anyhow::ensure!(
                first.identity.matches_for_merge(&header.identity)
                    && first.assignments == header.assignments,
                "mismatched shard headers: {}",
                path.display()
            );
        } else {
            let names: Vec<_> = header.assignments.iter().flatten().collect();
            anyhow::ensure!(
                names.len() == names.iter().collect::<BTreeSet<_>>().len(),
                "duplicate cases in shard assignment"
            );
            common = Some(header.clone());
        }
        anyhow::ensure!(
            seen_indices.insert(header.shard_index),
            "duplicate shard index"
        );
        let spath = sentinel_path(path);
        if spath.exists() {
            // Any present sentinel file (even with rows_complete == false or
            // corrupt contents) means the shard did NOT die silently at the job
            // limit without a sentinel, so missing rows are shard_crash.
            if let Ok(bytes) = std::fs::read(&spath)
                && let Ok(sentinel) = serde_json::from_slice::<ShardSentinel>(&bytes)
            {
                anyhow::ensure!(
                    sentinel.shard_index == header.shard_index,
                    "mismatched shard sentinel index in {}",
                    spath.display()
                );
            }
            shards_with_sentinel.insert(header.shard_index);
        }
        let expected: BTreeSet<_> = header.assignments[header.shard_index - 1]
            .iter()
            .cloned()
            .collect();
        let mut have = BTreeSet::new();
        let text = std::fs::read_to_string(path)?;
        let ends_with_newline = text.ends_with('\n');
        let raw_lines: Vec<&str> = text.lines().collect();
        let last_idx = raw_lines.len().saturating_sub(1);
        for (idx, line) in raw_lines.into_iter().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let row: serde_json::Value = match serde_json::from_str(line) {
                Ok(v) => v,
                Err(_) if allow_partial && !ends_with_newline && idx == last_idx => {
                    // Process was killed mid-write on the final unterminated
                    // line; drop only that truncated fragment so the missing
                    // row is accounted for below.
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let name = row["name"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("report missing name"))?
                .to_string();
            anyhow::ensure!(
                expected.contains(&name),
                "unexpected case {name} in {}",
                path.display()
            );
            anyhow::ensure!(
                have.insert(name.clone()) && rows.insert(name.clone(), row).is_none(),
                "duplicate case {name}"
            );
        }
        if !allow_partial {
            anyhow::ensure!(have == expected, "missing cases in {}", path.display());
        }
    }
    let first = common.ok_or_else(|| anyhow::anyhow!("missing header"))?;
    if !allow_partial {
        anyhow::ensure!(
            seen_indices.len() == first.assignments.len(),
            "missing shard files"
        );
    }
    let shard_count = first.assignments.len();
    let mut not_run = Vec::new();
    let mut shard_crashes = Vec::new();
    for (idx0, assigned) in first.assignments.iter().enumerate() {
        let shard_index = idx0 + 1;
        let sentinel_absent = !shards_with_sentinel.contains(&shard_index);
        let is_cancelled_job_limit = sentinel_absent && cancelled_shards.contains(&shard_index);
        for name in assigned {
            if !rows.contains_key(name.as_str()) {
                if is_cancelled_job_limit {
                    not_run.push(name.clone());
                } else {
                    shard_crashes.push(MissingShardRow {
                        name: name.clone(),
                        shard_index,
                        shard_count,
                    });
                }
            }
        }
    }
    not_run.sort();
    shard_crashes.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(PartialMerge {
        rows: rows.into_values().collect(),
        not_run,
        shard_crashes,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn merge_rejects_mismatch_duplicates_and_missing_cases() {
        let dir = tempfile::tempdir().unwrap();
        let paths: Vec<_> = (0..2)
            .map(|i| dir.path().join(format!("shard-{i}.jsonl")))
            .collect();
        let identity = RunIdentity {
            head: "head".into(),
            carrick_sha256: "binary".into(),
            kernel: "kernel".into(),
            manifest_hash: "manifest".into(),
            selection_hash: "selection".into(),
            oracle_backend: "native".into(),
            lane: "kvm-local".into(),
            timings_hash: "timings".into(),
            native_images_hash: Some("images".into()),
        };
        let headers: Vec<_> = (0..2)
            .map(|i| ShardHeader {
                identity: identity.clone(),
                shard_index: i + 1,
                assignments: vec![vec!["a".into()], vec!["b".into()]],
            })
            .collect();
        for i in 0..2 {
            write_header(&paths[i], &headers[i]).unwrap();
            std::fs::write(
                &paths[i],
                format!("{{\"name\":\"{}\"}}\n", if i == 0 { "a" } else { "b" }),
            )
            .unwrap();
        }
        assert_eq!(merge(&paths).unwrap().len(), 2);
        for field in [
            "head",
            "carrick_sha256",
            "manifest_hash",
            "selection_hash",
            "oracle_backend",
            "lane",
            "timings_hash",
            "native_images_hash",
        ] {
            let mut changed = serde_json::to_value(&headers[1]).unwrap();
            changed["identity"][field] = "different".into();
            std::fs::write(
                header_path(&paths[1]),
                serde_json::to_vec(&changed).unwrap(),
            )
            .unwrap();
            assert!(merge(&paths).is_err(), "must reject {field}");
        }
        let mut missing_images = headers[1].clone();
        missing_images.identity.native_images_hash = None;
        write_header(&paths[1], &missing_images).unwrap();
        assert!(
            merge(&paths).is_err(),
            "must reject missing native_images_hash"
        );
        write_header(&paths[1], &headers[1]).unwrap();
        assert!(merge(&paths[..1]).is_err());
        std::fs::write(&paths[1], "").unwrap();
        assert!(merge(&paths).is_err());
        std::fs::write(&paths[1], "{\"name\":\"b\"}\n{\"name\":\"b\"}\n").unwrap();
        assert!(merge(&paths).is_err());
        assert!(merge(&[paths[0].clone(), paths[0].clone()]).is_err());
    }

    #[test]
    fn merge_allows_differing_runner_kernels_and_preserves_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let paths: Vec<_> = (0..2)
            .map(|i| dir.path().join(format!("shard-{i}.jsonl")))
            .collect();
        let base_identity = RunIdentity {
            head: "0123456789abcdef0123456789abcdef01234567".into(),
            carrick_sha256: "deadbeef".into(),
            kernel: "6.8.0-1021-azure".into(),
            manifest_hash: "manifest-hash".into(),
            selection_hash: "selection-hash".into(),
            oracle_backend: "Native".into(),
            lane: "soft-a64".into(),
            timings_hash: "timings-hash".into(),
            native_images_hash: Some("images-hash".into()),
        };
        let mut second_identity = base_identity.clone();
        second_identity.kernel = "6.11.0-1015-azure".into();

        let assignments = vec![vec!["a".into()], vec!["b".into()]];
        let headers = [
            ShardHeader {
                identity: base_identity,
                shard_index: 1,
                assignments: assignments.clone(),
            },
            ShardHeader {
                identity: second_identity,
                shard_index: 2,
                assignments,
            },
        ];
        for (i, case_name) in ["a", "b"].iter().enumerate() {
            write_header(&paths[i], &headers[i]).unwrap();
            std::fs::write(&paths[i], format!("{{\"name\":\"{case_name}\"}}\n")).unwrap();
        }

        let merged = merge(&paths).unwrap();
        assert_eq!(merged.len(), 2);
        let names: Vec<_> = merged
            .iter()
            .map(|row| row["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["a", "b"]);

        let receipt_0: ShardHeader =
            serde_json::from_slice(&std::fs::read(header_path(&paths[0])).unwrap()).unwrap();
        let receipt_1: ShardHeader =
            serde_json::from_slice(&std::fs::read(header_path(&paths[1])).unwrap()).unwrap();
        assert_eq!(receipt_0.identity.kernel, "6.8.0-1021-azure");
        assert_eq!(receipt_1.identity.kernel, "6.11.0-1015-azure");
    }

    #[test]
    fn merge_partial_keeps_completed_rows_and_lists_unreached_rows() {
        let dir = tempfile::tempdir().unwrap();
        let shard1 = dir.path().join("shard-1.jsonl");
        let shard2 = dir.path().join("shard-2.jsonl");
        let identity = RunIdentity {
            head: "head".into(),
            carrick_sha256: "binary".into(),
            kernel: "kernel".into(),
            manifest_hash: "manifest".into(),
            selection_hash: "selection".into(),
            oracle_backend: "Docker".into(),
            lane: "soft-a64".into(),
            timings_hash: "timings".into(),
            native_images_hash: None,
        };
        let assignments = vec![vec!["a".into(), "b".into()], vec!["c".into(), "d".into()]];
        write_header(
            &shard1,
            &ShardHeader {
                identity: identity.clone(),
                shard_index: 1,
                assignments: assignments.clone(),
            },
        )
        .unwrap();
        write_header(
            &shard2,
            &ShardHeader {
                identity: identity.clone(),
                shard_index: 2,
                assignments: assignments.clone(),
            },
        )
        .unwrap();

        // Shard 1 completed "a" and was killed mid-write on "b" (no trailing newline),
        // with NO sentinel.
        std::fs::write(&shard1, "{\"name\":\"a\"}\n{\"name\":\"b").unwrap();
        // Shard 2 was killed before writing any row (empty file), with NO sentinel.
        std::fs::write(&shard2, "").unwrap();

        // When BOTH shards are reported cancelled and neither has a sentinel,
        // every missing row is `not_run` ("not run (job limit)"), zero shard_crashes.
        let both_cancelled = BTreeSet::from([1usize, 2usize]);
        let partial = merge_partial(&[shard1.clone(), shard2.clone()], &both_cancelled).unwrap();
        let got_names: Vec<_> = partial
            .rows
            .iter()
            .map(|row| row["name"].as_str().unwrap())
            .collect();
        assert_eq!(got_names, vec!["a"]);
        assert_eq!(partial.not_run, vec!["b", "c", "d"]);
        assert!(partial.shard_crashes.is_empty());

        // When ONLY shard 1 was cancelled and shard 2 crashed (not in cancelled_shards),
        // shard 1's missing row ("b") is `not_run` and shard 2's missing rows ("c", "d")
        // are `shard_crashes` naming shard 2/2.
        let only_shard1_cancelled = BTreeSet::from([1usize]);
        let mixed =
            merge_partial(&[shard1.clone(), shard2.clone()], &only_shard1_cancelled).unwrap();
        assert_eq!(mixed.not_run, vec!["b"]);
        assert_eq!(
            mixed.shard_crashes,
            vec![
                MissingShardRow {
                    name: "c".into(),
                    shard_index: 2,
                    shard_count: 2,
                },
                MissingShardRow {
                    name: "d".into(),
                    shard_index: 2,
                    shard_count: 2,
                },
            ]
        );

        // When NO shard was cancelled, EVERY missing row (even from a missing shard file)
        // is a `shard_crash` naming its shard — never `not_run`.
        let none_cancelled = BTreeSet::new();
        let crashed = merge_partial(std::slice::from_ref(&shard1), &none_cancelled).unwrap();
        assert_eq!(crashed.rows.len(), 1);
        assert!(crashed.not_run.is_empty());
        assert_eq!(
            crashed.shard_crashes,
            vec![
                MissingShardRow {
                    name: "b".into(),
                    shard_index: 1,
                    shard_count: 2,
                },
                MissingShardRow {
                    name: "c".into(),
                    shard_index: 2,
                    shard_count: 2,
                },
                MissingShardRow {
                    name: "d".into(),
                    shard_index: 2,
                    shard_count: 2,
                },
            ]
        );

        // Missing shard-2 file altogether when shard 2 WAS cancelled still accounts
        // for its rows as `not_run`.
        let missing_cancelled =
            merge_partial(std::slice::from_ref(&shard1), &both_cancelled).unwrap();
        assert_eq!(missing_cancelled.rows.len(), 1);
        assert_eq!(missing_cancelled.not_run, vec!["b", "c", "d"]);
        assert!(missing_cancelled.shard_crashes.is_empty());

        // If a shard wrote a sentinel (even with rows_complete == false) AND is missing
        // rows, it is `shard_crash` even if `cancelled_shards` lists it — `not_run`
        // requires the sentinel to be ABSENT.
        write_sentinel(
            &shard1,
            &ShardSentinel {
                shard_index: 1,
                rows_assigned: 2,
                rows_completed: 1,
                rows_complete: false,
                exit_status: 1,
            },
        )
        .unwrap();
        let with_sentinel =
            merge_partial(&[shard1.clone(), shard2.clone()], &both_cancelled).unwrap();
        assert_eq!(with_sentinel.not_run, vec!["c", "d"]);
        assert_eq!(
            with_sentinel.shard_crashes,
            vec![MissingShardRow {
                name: "b".into(),
                shard_index: 1,
                shard_count: 2,
            }]
        );

        // Strict merge still rejects partial shards.
        assert!(merge(&[shard1.clone(), shard2.clone()]).is_err());

        // A corrupt newline-terminated line is still rejected even in partial mode.
        std::fs::write(&shard1, "{\"name\":\"a\"}\n{\"name\":\"b\n").unwrap();
        assert!(merge_partial(&[shard1, shard2], &both_cancelled).is_err());
    }
}
