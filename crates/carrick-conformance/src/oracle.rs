//! Oracle cache: the docker side of a *deterministic* suite only needs to run
//! once — ever. Its parsed result (totals + per-id outcomes) is cached, keyed by
//! everything that determines docker's behavior (image ref, cmd, docker-side
//! flags/env/mounts/workdir/entrypoint, and the verdict parser). On later gates
//! we skip docker for any suite whose key is already cached and diff carrick
//! against the cached oracle — so a routine run executes ONLY carrick.
//!
//! Re-running docker happens only when (a) a suite is new or its declared docker
//! inputs changed (key miss), or (b) the operator passes `--refresh-oracle`
//! (e.g. after rebuilding an image whose *contents* changed without the suite
//! declaration changing — the key intentionally tracks the suite *declaration*,
//! not the live image digest, so the committed cache stays valid across machines
//! that may not have the images at all).
//!
//! The key is a deterministic `serde_json` serialization of the determinant
//! fields — NOT a `DefaultHasher` digest, which is unstable across Rust versions
//! and so unfit for a committed artifact.

use crate::manifest::{Suite, VerdictKind};
use crate::parsers::{Outcome, SuiteOutcome, SuiteResult};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The canonical, stable description of everything that determines docker's
/// output for a suite. Field order is fixed (struct order), so its JSON form is
/// reproducible and usable verbatim as the cache key.
#[derive(::serde::Serialize)]
struct OracleKey<'a> {
    docker_platform: &'a str,
    image: &'a str,
    cmd: &'a [String],
    docker_flags: &'a [String],
    entrypoint: Option<String>,
    bind_mounts: &'a [String],
    /// docker-side env as `k=v`, in declared order (`env` then `env_docker`).
    env: Vec<String>,
    workdir: Option<&'a str>,
    /// which parser turns docker's raw output into the cached `SuiteResult`.
    verdict: VerdictKind,
    /// The parser's own fingerprint, for verdict kinds whose parser has one
    /// (`regrtest`). The cache holds parsed ids, so a parser that recognises a
    /// different id set must miss every row it did not produce. Omitted for
    /// the other kinds so their committed determinant bytes stay stable.
    #[serde(skip_serializing_if = "Option::is_none")]
    parser: Option<&'static str>,
    /// Omitted for regression so its committed determinant bytes remain stable.
    #[serde(skip_serializing_if = "Option::is_none")]
    parser_profile: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oracle_backend: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kernel: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    image_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rootfs_extractor: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rootfs_flags: Option<&'static [&'static str]>,
}

/// Docker execution identity used for duration evidence. Parsing policy is
/// intentionally absent: it can change whether output is an admissible oracle,
/// but cannot change how long this declared container execution takes.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, ::serde::Serialize, ::serde::Deserialize,
)]
struct OracleExecutionKey {
    docker_platform: String,
    image: String,
    cmd: Vec<String>,
    docker_flags: Vec<String>,
    entrypoint: Option<String>,
    bind_mounts: Vec<String>,
    env: Vec<String>,
    workdir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oracle_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kernel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rootfs_extractor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rootfs_flags: Option<Vec<String>>,
}

fn oracle_execution_key(
    suite: &Suite,
    platform: crate::lane::DockerPlatform,
) -> OracleExecutionKey {
    OracleExecutionKey {
        docker_platform: platform.as_str().to_string(),
        image: suite.image.clone(),
        cmd: suite.cmd.clone(),
        docker_flags: suite.docker_flags.clone(),
        entrypoint: suite.entrypoint.as_ref().and_then(|e| e.for_docker()),
        bind_mounts: suite.bind_mounts.clone(),
        env: suite
            .env
            .iter()
            .chain(suite.env_docker.iter())
            .map(|kv| format!("{}={}", kv.key, kv.val))
            .collect(),
        workdir: suite.workdir.clone(),
        oracle_backend: None,
        kernel: None,
        image_digest: None,
        rootfs_extractor: None,
        rootfs_flags: None,
    }
}

fn execution_key_from_verdict_key(key: &str) -> Option<OracleExecutionKey> {
    serde_json::from_str(key).ok()
}

fn parser_fingerprint(verdict: VerdictKind) -> Option<&'static str> {
    match verdict {
        VerdictKind::Regrtest => Some(crate::parsers::regrtest::PARSER_FINGERPRINT),
        VerdictKind::Gotest | VerdictKind::Tap | VerdictKind::Ltp | VerdictKind::Shell => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParserProfile {
    Regression,
    ClosureV3,
    SuiteboardV1,
}

impl ParserProfile {
    fn determinant(self) -> Option<&'static str> {
        match self {
            Self::Regression => None,
            Self::ClosureV3 => Some("closure-v3"),
            Self::SuiteboardV1 => Some("suiteboard-v1"),
        }
    }
}

/// Canonical determinant key for a suite's docker oracle. Carrick-only fields
/// (`carrick_flags`, `env_carrick`, `entrypoint.carrick`) and the per-run
/// `--name`/run-id are deliberately excluded — they cannot change docker output.
pub fn oracle_key(suite: &Suite, platform: crate::lane::DockerPlatform) -> String {
    oracle_key_for_profile(suite, platform, ParserProfile::Regression)
}

pub fn oracle_key_for_profile(
    suite: &Suite,
    platform: crate::lane::DockerPlatform,
    profile: ParserProfile,
) -> String {
    oracle_key_with_identity(suite, platform, profile, None)
}

pub fn oracle_key_with_identity(
    suite: &Suite,
    platform: crate::lane::DockerPlatform,
    profile: ParserProfile,
    native: Option<(&str, &str)>,
) -> String {
    let mut env: Vec<String> = Vec::new();
    for kv in suite.env.iter().chain(suite.env_docker.iter()) {
        env.push(format!("{}={}", kv.key, kv.val));
    }
    let key = OracleKey {
        docker_platform: platform.as_str(),
        image: &suite.image,
        cmd: &suite.cmd,
        docker_flags: &suite.docker_flags,
        entrypoint: suite.entrypoint.as_ref().and_then(|e| e.for_docker()),
        bind_mounts: &suite.bind_mounts,
        env,
        workdir: suite.workdir.as_deref(),
        verdict: suite.verdict,
        parser: parser_fingerprint(suite.verdict),
        parser_profile: profile.determinant(),
        timeout_s: (profile == ParserProfile::SuiteboardV1).then_some(suite.timeout_s),
        oracle_backend: native.map(|_| crate::native::BACKEND_ID),
        kernel: native.map(|(kernel, _)| kernel),
        image_digest: native.map(|(_, digest)| digest),
        rootfs_extractor: native.map(|_| carrick_spec::OCI_NATIVE_EXTRACTOR_ID),
        rootfs_flags: native.map(|_| carrick_spec::OCI_NATIVE_EXTRACTOR_FLAGS),
    };
    // These are plain owned/borrowed scalars and Vecs — serialization cannot
    // fail; the fallback only exists so a key is always produced.
    serde_json::to_string(&key).unwrap_or_else(|_| format!("name:{}", suite.name))
}

/// One cached docker oracle, one JSONL line.
#[derive(Debug, Clone, ::serde::Serialize, ::serde::Deserialize)]
pub struct OracleRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served_ordinals: Option<Vec<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape_source: Option<String>,
    /// The suite name at cache time — purely for `git diff` legibility; matching
    /// is by `key`, never by name.
    pub name: String,
    /// The canonical determinant key (see [`oracle_key`]).
    pub key: String,
    /// The cached, parsed docker oracle result (totals + per-id outcomes).
    pub result: SuiteResult,
    /// Observed docker wall time from the cache-fill run. This is telemetry, not a
    /// determinant of oracle correctness, so it deliberately stays out of the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

#[derive(Debug, Clone, ::serde::Serialize, ::serde::Deserialize)]
struct OracleTimingRecord {
    name: String,
    execution_key: OracleExecutionKey,
    elapsed_ms: u64,
}

/// A committed JSONL cache of docker oracle results, keyed by determinant.
pub struct OracleCache {
    path: PathBuf,
    by_key: BTreeMap<String, OracleRecord>,
    verdict_dirty: bool,
    timing_path: PathBuf,
    timing_by_key: BTreeMap<OracleExecutionKey, OracleTimingRecord>,
    timing_dirty: bool,
    native: Option<(String, BTreeMap<String, String>)>,
}

impl OracleCache {
    /// Load the cache, tolerating a missing file (first run -> empty) and
    /// COUNTING (not silently dropping) any unparseable line. A bulk parse
    /// failure is the loud symptom of a determinant-field schema change that
    /// invalidated the committed cache (see [`oracle_key`]): instead of quietly
    /// reading `0 cached oracle(s)` and triggering a full fresh Docker pass, warn
    /// so the operator knows to re-bless (`--refresh-oracle`).
    pub fn load(path: &Path) -> Self {
        let (by_key, skipped) = match std::fs::read_to_string(path) {
            Ok(text) => parse_cache_records(&text),
            Err(_) => (BTreeMap::new(), 0),
        };
        if skipped > 0 {
            eprintln!(
                "oracle cache: skipped {skipped} unparseable record(s) in {} — a \
                 determinant-field (OracleKey) change invalidates committed records; \
                 re-bless with --refresh-oracle to rewrite the cache.",
                path.display()
            );
        }
        let mut timing_by_key = BTreeMap::new();
        // Historical verdict records were admitted only after a completed
        // Docker run, so their elapsed values are valid migration evidence.
        for record in by_key.values() {
            if let (Some(key), Some(elapsed_ms)) = (
                execution_key_from_verdict_key(&record.key),
                record.elapsed_ms,
            ) {
                upsert_timing(&mut timing_by_key, &record.name, key, elapsed_ms);
            }
        }
        let mut timing_path = path.to_path_buf();
        timing_path.set_extension("timings.jsonl");
        let (sidecar, timing_skipped) = match std::fs::read_to_string(&timing_path) {
            Ok(text) => parse_timing_records(&text),
            Err(_) => (BTreeMap::new(), 0),
        };
        for record in sidecar.into_values() {
            upsert_timing(
                &mut timing_by_key,
                &record.name,
                record.execution_key,
                record.elapsed_ms,
            );
        }
        if timing_skipped > 0 {
            eprintln!(
                "oracle timing cache: skipped {timing_skipped} unparseable record(s) in {}",
                timing_path.display()
            );
        }
        OracleCache {
            path: path.to_path_buf(),
            by_key,
            verdict_dirty: false,
            timing_path,
            timing_by_key,
            timing_dirty: false,
            native: None,
        }
    }

    /// Native identity is mandatory for every selected image. This file can
    /// never alias the committed Docker cache or its duration sidecar.
    pub fn load_native(
        path: &Path,
        kernel: String,
        images: BTreeMap<String, String>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            path.file_name()
                .is_some_and(|name| name == "oracle-cache.native-amd64.jsonl"),
            "native oracle rows require oracle-cache.native-amd64.jsonl"
        );
        anyhow::ensure!(
            !images.is_empty() && images.values().all(|digest| digest.starts_with("sha256:")),
            "native oracle requires image digests"
        );
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            anyhow::ensure!(metadata.is_file(), "native cache must be a regular file");
        }
        let mut cache = Self::load(path);
        cache.native = Some((kernel, images));
        anyhow::ensure!(
            cache
                .by_key
                .keys()
                .all(|key| serde_json::from_str::<serde_json::Value>(key)
                    .ok()
                    .is_some_and(|value| value["oracle_backend"] == crate::native::BACKEND_ID)),
            "non-native record in native cache"
        );
        Ok(cache)
    }

    fn determinant(
        &self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        profile: ParserProfile,
    ) -> String {
        let native = self.native.as_ref().map(|(kernel, images)| {
            (
                kernel.as_str(),
                images
                    .get(&suite.image)
                    .map(String::as_str)
                    .unwrap_or("missing-image-identity"),
            )
        });
        match native {
            Some(identity) => oracle_key_with_identity(suite, platform, profile, Some(identity)),
            None => match profile {
                ParserProfile::Regression => oracle_key(suite, platform),
                _ => oracle_key_for_profile(suite, platform, profile),
            },
        }
    }

    fn execution_key(
        &self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
    ) -> OracleExecutionKey {
        let mut key = oracle_execution_key(suite, platform);
        if let Some((kernel, images)) = &self.native {
            key.oracle_backend = Some(crate::native::BACKEND_ID.into());
            key.rootfs_extractor = Some(carrick_spec::OCI_NATIVE_EXTRACTOR_ID.into());
            key.rootfs_flags = Some(
                carrick_spec::OCI_NATIVE_EXTRACTOR_FLAGS
                    .iter()
                    .map(|flag| (*flag).into())
                    .collect(),
            );
            key.kernel = Some(kernel.clone());
            key.image_digest = images.get(&suite.image).cloned();
        }
        key
    }

    /// The cached docker result for this suite, if its determinant key is present.
    ///
    /// Gotest ids are RE-NORMALIZED on the way out: entries cached before the
    /// pointer-address normalization (`parsers::gotest::normalize_id`) carry
    /// raw `0x<hex>` ids that can never match a freshly-parsed carrick side —
    /// every all-pass suite with pointer-bearing subtest names would read as a
    /// phantom REGRESSION. Normalizing at load keeps every old cache
    /// comparable without a re-bless. Fail dominates on a collision, matching
    /// the parser's own merge rule.
    pub fn get(&self, suite: &Suite, platform: crate::lane::DockerPlatform) -> Option<SuiteResult> {
        self.get_for_profile(suite, platform, ParserProfile::Regression)
    }

    pub fn get_for_profile(
        &self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        profile: ParserProfile,
    ) -> Option<SuiteResult> {
        let key = self.determinant(suite, platform, profile);
        let mut result = self.by_key.get(&key)?.result.clone();
        if suite.verdict == VerdictKind::Gotest {
            let mut ids: BTreeMap<String, Outcome> = BTreeMap::new();
            for (id, o) in std::mem::take(&mut result.ids) {
                let id = crate::parsers::gotest::normalize_id(&id);
                match ids.entry(id) {
                    std::collections::btree_map::Entry::Vacant(v) => {
                        v.insert(o);
                    }
                    std::collections::btree_map::Entry::Occupied(mut e) => {
                        if o == Outcome::Fail {
                            *e.get_mut() = o;
                        }
                    }
                }
            }
            result.ids = ids;
        }
        if profile != ParserProfile::Regression && !is_cacheable_for_profile(profile, &result) {
            return None;
        }
        Some(result)
    }

    pub fn get_elapsed_ms(
        &self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
    ) -> Option<u64> {
        self.get_elapsed_ms_for_profile(suite, platform, ParserProfile::Regression)
    }

    pub fn get_elapsed_ms_for_profile(
        &self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        profile: ParserProfile,
    ) -> Option<u64> {
        let record = self
            .by_key
            .get(&self.determinant(suite, platform, profile))?;
        if profile == ParserProfile::ClosureV3 && !record.result.is_strict_closure_success() {
            return None;
        }
        record.elapsed_ms
    }

    /// Elapsed Docker evidence used only to derive the Carrick deadline.
    pub fn get_timeout_elapsed_ms(
        &self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
    ) -> Option<u64> {
        self.timing_by_key
            .get(&self.execution_key(suite, platform))
            .map(|record| record.elapsed_ms)
    }

    fn record_completed_timing(
        &mut self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        elapsed_ms: Option<u64>,
    ) {
        if !self.has_image_identity(suite) {
            return;
        }
        let Some(elapsed_ms) = elapsed_ms else {
            return;
        };
        let key = self.execution_key(suite, platform);
        let prior = self.timing_by_key.get(&key).map(|r| r.elapsed_ms);
        upsert_timing(&mut self.timing_by_key, &suite.name, key, elapsed_ms);
        if prior.is_none_or(|prior| elapsed_ms > prior) {
            self.timing_dirty = true;
        }
    }

    /// Cache a freshly-run docker result. Refuses a non-comparable (crashed /
    /// empty) oracle so a broken run is retried next time, never frozen. Returns
    /// whether it was stored.
    pub fn insert(
        &mut self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        result: SuiteResult,
        elapsed_ms: Option<u64>,
    ) -> bool {
        self.insert_for_profile(
            suite,
            platform,
            ParserProfile::Regression,
            result,
            elapsed_ms,
        )
    }

    pub fn insert_for_profile(
        &mut self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        profile: ParserProfile,
        result: SuiteResult,
        elapsed_ms: Option<u64>,
    ) -> bool {
        if !self.has_image_identity(suite) || !is_cacheable_for_profile(profile, &result) {
            return false;
        }
        let key = self.determinant(suite, platform, profile);
        self.by_key.insert(
            key.clone(),
            OracleRecord {
                served_ordinals: None,
                shape_source: None,
                name: suite.name.clone(),
                key,
                result,
                elapsed_ms,
            },
        );
        self.verdict_dirty = true;
        true
    }

    pub fn served_ordinals(
        &self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        profile: ParserProfile,
    ) -> Option<Vec<u64>> {
        self.by_key
            .get(&self.determinant(suite, platform, profile))
            .filter(|record| {
                record.shape_source.as_deref()
                    == Some(crate::oracle_shape::source_fingerprint().as_str())
            })
            .and_then(|record| record.served_ordinals.clone())
    }

    pub fn set_served_ordinals(
        &mut self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        served: Vec<u64>,
    ) {
        for profile in [ParserProfile::Regression, ParserProfile::ClosureV3] {
            let key = self.determinant(suite, platform, profile);
            if let Some(record) = self.by_key.get_mut(&key) {
                record.served_ordinals = Some(served.clone());
                record.shape_source = Some(crate::oracle_shape::source_fingerprint());
                self.verdict_dirty = true;
            }
        }
    }

    fn has_image_identity(&self, suite: &Suite) -> bool {
        self.native
            .as_ref()
            .is_none_or(|(_, images)| images.contains_key(&suite.image))
    }

    /// Cache a fresh Docker result only when the process completed before its
    /// deadline. Buffered all-pass output from a timed-out process is not an
    /// oracle result and must never survive into a later cache-only checkpoint.
    pub fn insert_fresh_for_profile(
        &mut self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        profile: ParserProfile,
        result: SuiteResult,
        elapsed_ms: Option<u64>,
        timed_out: bool,
    ) -> bool {
        if timed_out {
            return false;
        }
        self.record_completed_timing(suite, platform, elapsed_ms);
        self.insert_for_profile(suite, platform, profile, result, elapsed_ms)
    }

    /// Insert BOTH parser-profile rows from ONE completed Docker run.
    ///
    /// The oracle is the container's bytes; the profile only says which parser
    /// read them. Parsing the same captured transcript under both `ParseMode`s
    /// and storing both rows means a `--closure` gate no longer leaves a later
    /// regression run with an uncached surface (and vice versa). Each row is
    /// admitted only by its OWN cacheability rule, so a suite that fails strict
    /// closure still yields a valid regression row. A timed-out Docker run
    /// inserts neither. Returns `(regression stored, closure stored)`.
    pub fn insert_fresh_both_profiles(
        &mut self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        regression: SuiteResult,
        closure: SuiteResult,
        elapsed_ms: Option<u64>,
        timed_out: bool,
    ) -> (bool, bool) {
        // Both rows go through the single freshness primitive, so the
        // timed-out and cacheability rules have exactly one implementation.
        // The timing sidecar's key deliberately excludes parsing policy and its
        // upsert keeps the maximum, so recording it from both calls is
        // idempotent.
        let stored_regression = self.insert_fresh_for_profile(
            suite,
            platform,
            ParserProfile::Regression,
            regression,
            elapsed_ms,
            timed_out,
        );
        let stored_closure = self.insert_fresh_for_profile(
            suite,
            platform,
            ParserProfile::ClosureV3,
            closure,
            elapsed_ms,
            timed_out,
        );
        (stored_regression, stored_closure)
    }

    /// Remove the current determinant record before a forced fresh oracle run.
    /// A failed refresh must leave a miss, never permit a later run to fall
    /// back to the superseded oracle record.
    pub fn invalidate(&mut self, suite: &Suite, platform: crate::lane::DockerPlatform) -> bool {
        self.invalidate_for_profile(suite, platform, ParserProfile::Regression)
    }

    pub fn invalidate_for_profile(
        &mut self,
        suite: &Suite,
        platform: crate::lane::DockerPlatform,
        profile: ParserProfile,
    ) -> bool {
        let removed = self
            .by_key
            .remove(&self.determinant(suite, platform, profile));
        let Some(record) = removed else {
            return false;
        };
        self.verdict_dirty = true;
        // If this verdict row supplied migrated timing evidence, materialize
        // the timing index before save removes that historical source.
        if record.elapsed_ms.is_some()
            && execution_key_from_verdict_key(&record.key)
                .is_some_and(|key| self.timing_by_key.contains_key(&key))
        {
            self.timing_dirty = true;
        }
        true
    }

    /// Whether any insert or invalidation mutated the cache since load.
    pub fn dirty(&self) -> bool {
        self.verdict_dirty || self.timing_dirty
    }

    /// Persist, sorted by (name, key), for stable reviewable diffs.
    pub fn save(&self) -> anyhow::Result<()> {
        if self.verdict_dirty {
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut recs: Vec<&OracleRecord> = self.by_key.values().collect();
            recs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.key.cmp(&b.key)));
            let mut s = String::new();
            for r in recs {
                s.push_str(&serde_json::to_string(r)?);
                s.push('\n');
            }
            std::fs::write(&self.path, s)?;
        }
        if self.timing_dirty {
            if let Some(parent) = self.timing_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut recs: Vec<&OracleTimingRecord> = self.timing_by_key.values().collect();
            recs.sort_by(|a, b| {
                a.name
                    .cmp(&b.name)
                    .then_with(|| a.execution_key.cmp(&b.execution_key))
            });
            let mut s = String::new();
            for r in recs {
                s.push_str(&serde_json::to_string(r)?);
                s.push('\n');
            }
            std::fs::write(&self.timing_path, s)?;
        }
        Ok(())
    }
}

fn upsert_timing(
    timings: &mut BTreeMap<OracleExecutionKey, OracleTimingRecord>,
    name: &str,
    key: OracleExecutionKey,
    elapsed_ms: u64,
) {
    match timings.entry(key.clone()) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(OracleTimingRecord {
                name: name.to_string(),
                execution_key: key,
                elapsed_ms,
            });
        }
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            if elapsed_ms > entry.get().elapsed_ms {
                entry.get_mut().elapsed_ms = elapsed_ms;
                entry.get_mut().name = name.to_string();
            }
        }
    }
}

fn parse_timing_records(text: &str) -> (BTreeMap<OracleExecutionKey, OracleTimingRecord>, usize) {
    let mut records = BTreeMap::new();
    let mut skipped = 0;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match serde_json::from_str::<OracleTimingRecord>(line) {
            Ok(record) => {
                upsert_timing(
                    &mut records,
                    &record.name,
                    record.execution_key,
                    record.elapsed_ms,
                );
            }
            Err(_) => skipped += 1,
        }
    }
    (records, skipped)
}

/// Only a comparable oracle (the docker side actually produced a verdict) may be
/// cached; a crash/hang/empty must be retried. Fresh Docker deadlines are
/// rejected separately by [`OracleCache::insert_fresh_for_profile`].
fn is_cacheable(result: &SuiteResult) -> bool {
    matches!(result.result, SuiteOutcome::Success | SuiteOutcome::Failure)
}

/// Closure evidence must show that every applicable native assertion actually
/// ran and passed. Equal failures/skips belong to regression comparison, not to
/// the fail-closed closure oracle.
fn is_closure_cacheable(result: &SuiteResult) -> bool {
    result.is_strict_closure_success()
}

fn is_cacheable_for_profile(profile: ParserProfile, result: &SuiteResult) -> bool {
    match profile {
        ParserProfile::Regression | ParserProfile::SuiteboardV1 => is_cacheable(result),
        ParserProfile::ClosureV3 => is_closure_cacheable(result),
    }
}

/// Parse the committed JSONL cache body into records keyed by determinant,
/// returning `(records, skipped)` where `skipped` counts non-empty lines that
/// failed to deserialize (the schema-mismatch signal surfaced by [`OracleCache::load`]).
/// Pure (no IO) so the skip-count behavior is unit-testable.
fn parse_cache_records(text: &str) -> (BTreeMap<String, OracleRecord>, usize) {
    let mut by_key = BTreeMap::new();
    let mut skipped = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<OracleRecord>(line) {
            Ok(rec) => {
                by_key.insert(rec.key.clone(), rec);
            }
            Err(_) => skipped += 1,
        }
    }
    (by_key, skipped)
}

/// Reconstruct the docker oracle [`SuiteResult`] from a completed gate's
/// [`crate::verdict::SuiteReport`], so a finished run's (expensive) docker work
/// can seed the cache without re-running docker. The report's `pairs` carry the
/// `[carrick, docker]` outcome of every compared id; the docker element rebuilds
/// the oracle's id map exactly (Absent docker entries — carrick-only ids — are
/// dropped, matching what a fresh docker run would record). An empty id map is
/// legitimate (a suite that ran as a single unit with no per-id breakdown).
///
/// The gate is the *verdict*, not whether `pairs` is empty: only Match/Diff/New/
/// Regression mean the per-id comparison actually ran, so `pairs` faithfully
/// reflects docker (even when empty). Crash/timeout SUPPRESS `pairs` before that
/// comparison, and oracle-fail means docker produced nothing comparable — those
/// must be re-run against docker, never frozen, so they return `None`.
pub fn docker_result_from_report(r: &crate::verdict::SuiteReport) -> Option<SuiteResult> {
    use crate::verdict::Verdict;
    let comparison_ran = matches!(
        r.verdict,
        Verdict::Match | Verdict::Diff | Verdict::New | Verdict::Regression
    );
    if !comparison_ran || !is_cacheable_outcome(r.docker.result) {
        return None;
    }
    let mut ids = BTreeMap::new();
    for (id, pair) in &r.pairs {
        let docker_outcome = pair[1];
        if docker_outcome != crate::parsers::Outcome::Absent {
            ids.insert(id.clone(), docker_outcome);
        }
    }
    Some(SuiteResult {
        totals: r.docker.totals.clone(),
        result: r.docker.result,
        ids,
    })
}

fn is_cacheable_outcome(o: SuiteOutcome) -> bool {
    matches!(o, SuiteOutcome::Success | SuiteOutcome::Failure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Ecosystem, EnvKv, Suite, Tier, Weight};
    use crate::parsers::{Outcome, Totals};

    fn base_suite() -> Suite {
        Suite {
            name: "s".into(),
            ecosystem: Ecosystem::Cpython,
            image: "localhost:5050/cpython-test:3.12".into(),
            cmd: vec![
                "/usr/local/bin/python3".into(),
                "-m".into(),
                "test".into(),
                "test_x".into(),
            ],
            verdict: VerdictKind::Regrtest,
            tier: Tier::Full,
            weight: Weight::Heavy,
            timeout_s: 60,
            known_gaps: vec![],
            carrick_flags: vec!["--fs".into(), "host".into()],
            docker_flags: vec![],
            bind_mounts: vec![],
            env: vec![],
            env_carrick: vec![],
            env_docker: vec![],
            workdir: None,
            entrypoint: None,
        }
    }

    fn result(ids: &[(&str, Outcome)], outcome: SuiteOutcome) -> SuiteResult {
        let mut m = BTreeMap::new();
        for (k, v) in ids {
            m.insert(k.to_string(), *v);
        }
        SuiteResult {
            totals: Totals {
                n: ids.len(),
                passed: ids.iter().filter(|(_, o)| *o == Outcome::Ok).count(),
                ..Default::default()
            },
            result: outcome,
            ids: m,
        }
    }

    #[test]
    fn key_is_stable_and_ignores_carrick_only_fields() {
        let a = base_suite();
        let mut b = base_suite();
        // Differ only in carrick-only / run-irrelevant fields.
        b.name = "different-name".into();
        b.carrick_flags = vec!["--fs".into(), "host".into()];
        b.env_carrick = vec![EnvKv {
            key: "X".into(),
            val: "1".into(),
        }];
        b.tier = Tier::Smoke;
        b.weight = Weight::Light;
        b.timeout_s = 999;
        b.known_gaps = vec!["g".into()];
        assert_eq!(
            oracle_key(&a, crate::lane::DockerPlatform::LinuxArm64),
            oracle_key(&b, crate::lane::DockerPlatform::LinuxArm64),
            "carrick-only deltas must not change the key"
        );
    }

    #[test]
    fn key_differs_when_docker_inputs_differ() {
        let a = base_suite();
        for mutate in [
            |s: &mut Suite| s.cmd.push("--extra".into()),
            |s: &mut Suite| s.image = "localhost:5050/cpython-test:3.13".into(),
            |s: &mut Suite| s.docker_flags = vec!["--user".into(), "65534".into()],
            |s: &mut Suite| s.workdir = Some("/elsewhere".into()),
            |s: &mut Suite| {
                s.env_docker = vec![EnvKv {
                    key: "TZ".into(),
                    val: "UTC".into(),
                }]
            },
            |s: &mut Suite| s.verdict = VerdictKind::Tap,
        ] {
            let mut b = base_suite();
            mutate(&mut b);
            assert_ne!(
                oracle_key(&a, crate::lane::DockerPlatform::LinuxArm64),
                oracle_key(&b, crate::lane::DockerPlatform::LinuxArm64),
                "a docker-affecting field must change the key"
            );
        }
    }

    #[test]
    fn key_differs_when_docker_platform_differs() {
        let s = base_suite();
        assert_ne!(
            oracle_key(&s, crate::lane::DockerPlatform::LinuxArm64),
            oracle_key(&s, crate::lane::DockerPlatform::LinuxAmd64),
            "linux/arm64 and linux/amd64 oracles must not share cache keys"
        );
    }

    #[test]
    fn golden_oracle_key_pins_the_determinant_schema() {
        // A FIXED OracleKey input -> a FIXED serialized string. Adding, removing,
        // renaming, or reordering a determinant field changes this string and
        // fails the test LOUDLY — forcing a conscious re-bless, because the same
        // change silently invalidates EVERY committed oracle-cache.jsonl key at
        // once (the gate then logs `0 cached oracle(s)` and runs a full fresh
        // Docker pass). When you intend the schema change: re-bless the cache
        // (`--refresh-oracle`) and update this golden string in the same commit.
        let mut s = base_suite();
        s.name = "golden".into();
        s.image = "localhost:5005/golden:1".into();
        s.cmd = vec!["/bin/echo".into(), "hi".into()];
        s.docker_flags = vec![];
        s.entrypoint = None;
        s.bind_mounts = vec![];
        s.env = vec![];
        s.env_docker = vec![];
        s.workdir = None;
        s.verdict = VerdictKind::Shell;

        let key = oracle_key(&s, crate::lane::DockerPlatform::LinuxArm64);
        assert_eq!(
            key,
            r#"{"docker_platform":"linux/arm64","image":"localhost:5005/golden:1","cmd":["/bin/echo","hi"],"docker_flags":[],"entrypoint":null,"bind_mounts":[],"env":[],"workdir":null,"verdict":"shell"}"#,
            "OracleKey determinant schema changed — if intentional, re-bless the \
             committed oracle cache (--refresh-oracle) and update this golden string"
        );
    }

    #[test]
    fn regrtest_key_carries_the_parser_fingerprint() {
        let mut s = base_suite();
        s.verdict = VerdictKind::Regrtest;
        let key = oracle_key(&s, crate::lane::DockerPlatform::LinuxArm64);
        assert!(
            key.contains(r#""verdict":"regrtest","parser":"regrtest-v4-deferred-status""#),
            "a regrtest oracle row is only valid for the parser that produced it: {key}"
        );
        let mut shell = base_suite();
        shell.verdict = VerdictKind::Shell;
        assert!(
            !oracle_key(&shell, crate::lane::DockerPlatform::LinuxArm64).contains("\"parser\""),
            "non-regrtest keys keep their committed bytes"
        );
    }

    /// The cache is keyed by the suite declaration PLUS the parser that read it,
    /// so a `--closure` run's rows do not satisfy a later regression run: the
    /// Sep 14 full closure run left a filtered `--ecosystem cpython
    /// --require-cached-oracle` run refusing up front with 438 uncached rows,
    /// and commit `0745386ef` paid for that with a full fresh Docker pass.
    ///
    /// One container's bytes can answer BOTH parsers, so one Docker run fills
    /// both rows. Each row is still admitted only by its own cacheability rule,
    /// and no existing key's bytes change (regression omits the determinant).
    #[test]
    fn one_docker_run_populates_both_profile_rows() {
        let path = std::env::temp_dir().join(format!(
            "carrick-oracle-dual-profile-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let mut cache = OracleCache::load(&path);
        let suite = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;

        // A strict all-pass transcript is cacheable under both parsers.
        let all_pass = result(&[("py:m.C.test_a#1", Outcome::Ok)], SuiteOutcome::Success);
        assert_eq!(
            cache.insert_fresh_both_profiles(
                &suite,
                platform,
                all_pass.clone(),
                all_pass.clone(),
                Some(1_234),
                false,
            ),
            (true, true)
        );
        assert!(cache.get(&suite, platform).is_some());
        assert!(
            cache
                .get_for_profile(&suite, platform, ParserProfile::ClosureV3)
                .is_some()
        );
        // The regression row keeps the committed key bytes exactly.
        assert_eq!(
            oracle_key_for_profile(&suite, platform, ParserProfile::Regression),
            oracle_key(&suite, platform)
        );

        // A result that fails `is_strict_closure_success` yields the regression
        // row only: each profile's own cacheability rule is honoured
        // independently.
        let mut failing = base_suite();
        failing.name = "failing".into();
        failing.image = "localhost:5005/failing:1".into();
        let mixed = result(
            &[
                ("py:m.C.test_a#1", Outcome::Ok),
                ("py:m.C.test_b#1", Outcome::Fail),
            ],
            SuiteOutcome::Failure,
        );
        assert_eq!(
            cache.insert_fresh_both_profiles(
                &failing,
                platform,
                mixed.clone(),
                mixed.clone(),
                Some(2_345),
                false,
            ),
            (true, false)
        );
        assert!(cache.get(&failing, platform).is_some());
        assert!(
            cache
                .get_for_profile(&failing, platform, ParserProfile::ClosureV3)
                .is_none()
        );

        // A timed-out Docker run inserts NEITHER row.
        let mut timed = base_suite();
        timed.name = "timed".into();
        timed.image = "localhost:5005/timed:1".into();
        assert_eq!(
            cache.insert_fresh_both_profiles(
                &timed,
                platform,
                all_pass.clone(),
                all_pass,
                Some(9_999),
                true,
            ),
            (false, false)
        );
        assert!(cache.get(&timed, platform).is_none());
        assert!(
            cache
                .get_for_profile(&timed, platform, ParserProfile::ClosureV3)
                .is_none()
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn regression_profile_keeps_golden_key_bytes_and_closure_is_distinct() {
        let s = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        let legacy = oracle_key(&s, platform);
        let regression = oracle_key_for_profile(&s, platform, ParserProfile::Regression);
        let closure = oracle_key_for_profile(&s, platform, ParserProfile::ClosureV3);

        assert_eq!(regression, legacy);
        assert_ne!(closure, regression);
        assert!(closure.contains(r#""parser_profile":"closure-v3""#));
    }

    #[test]
    fn exact_closure_oracle_round_trip_is_profile_isolated() {
        let path = std::env::temp_dir().join(format!(
            "carrick-oracle-closure-profile-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let s = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        let exact = result(
            &[
                ("py:m.C.test_a[1]#1", Outcome::Ok),
                ("py:m.C.test_a[2]#1", Outcome::Ok),
            ],
            SuiteOutcome::Success,
        );

        let mut cache = OracleCache::load(&path);
        assert!(cache.insert_for_profile(
            &s,
            platform,
            ParserProfile::ClosureV3,
            exact.clone(),
            Some(7),
        ));
        cache.save().expect("save closure profile");

        let reloaded = OracleCache::load(&path);
        assert!(
            reloaded.get(&s, platform).is_none(),
            "regression lookup must not consume closure assertions"
        );
        let got = reloaded
            .get_for_profile(&s, platform, ParserProfile::ClosureV3)
            .expect("closure profile hit");
        assert_eq!(got.ids, exact.ids);
        assert_eq!(
            reloaded.get_elapsed_ms_for_profile(&s, platform, ParserProfile::ClosureV3),
            Some(7)
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn closure_profile_refuses_failure_skip_and_broken_oracles() {
        let path = std::env::temp_dir().join(format!(
            "carrick-oracle-closure-refusal-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let suite = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        let mut cache = OracleCache::load(&path);

        let failed = result(&[("t", Outcome::Fail)], SuiteOutcome::Failure);
        assert!(!cache.insert_for_profile(
            &suite,
            platform,
            ParserProfile::ClosureV3,
            failed.clone(),
            Some(1),
        ));

        let skipped = result(&[("t", Outcome::Conf)], SuiteOutcome::Success);
        assert!(!cache.insert_for_profile(
            &suite,
            platform,
            ParserProfile::ClosureV3,
            skipped,
            Some(1),
        ));

        let mut broken = result(&[("t", Outcome::Ok)], SuiteOutcome::Success);
        broken.totals.broken = 1;
        assert!(!cache.insert_for_profile(
            &suite,
            platform,
            ParserProfile::ClosureV3,
            broken,
            Some(1),
        ));
        assert!(!cache.dirty());

        assert!(cache.insert_for_profile(
            &suite,
            platform,
            ParserProfile::Regression,
            failed,
            Some(1),
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn closure_profile_refuses_preexisting_nonpassing_record_on_read() {
        let path = std::env::temp_dir().join(format!(
            "carrick-oracle-closure-read-refusal-{}.jsonl",
            std::process::id()
        ));
        let suite = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        let key = oracle_key_for_profile(&suite, platform, ParserProfile::ClosureV3);
        let record = OracleRecord {
            served_ordinals: None,
            shape_source: None,
            name: suite.name.clone(),
            key: key.clone(),
            result: result(&[("t", Outcome::Conf)], SuiteOutcome::Success),
            elapsed_ms: Some(1),
        };
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&record).unwrap()),
        )
        .expect("seed historical closure record");

        let cache = OracleCache::load(&path);
        assert!(
            cache
                .get_for_profile(&suite, platform, ParserProfile::ClosureV3)
                .is_none(),
            "historical closure rows with skips must become cache misses"
        );
        assert!(
            cache
                .get_elapsed_ms_for_profile(&suite, platform, ParserProfile::ClosureV3)
                .is_none(),
            "invalid historical closure rows must not retain usable timing evidence"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn timeout_timing_reuses_compatible_historical_profile_only() {
        let path = std::env::temp_dir().join(format!(
            "carrick-oracle-timeout-history-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let suite = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        let record = OracleRecord {
            served_ordinals: None,
            shape_source: None,
            name: suite.name.clone(),
            key: oracle_key(&suite, platform),
            result: result(&[("t", Outcome::Ok)], SuiteOutcome::Success),
            elapsed_ms: Some(20_759),
        };
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&record).unwrap()),
        )
        .expect("seed historical regression timing");

        let cache = OracleCache::load(&path);
        assert_eq!(cache.get_timeout_elapsed_ms(&suite, platform), Some(20_759));
        for mutate in [
            |s: &mut Suite| s.cmd.push("--different".into()),
            |s: &mut Suite| s.image.push_str("-different"),
            |s: &mut Suite| s.docker_flags.push("--privileged".into()),
            |s: &mut Suite| {
                s.env_docker.push(EnvKv {
                    key: "DIFFERENT".into(),
                    val: "1".into(),
                })
            },
        ] {
            let mut different = suite.clone();
            mutate(&mut different);
            assert_eq!(cache.get_timeout_elapsed_ms(&different, platform), None);
        }
        assert_eq!(
            cache.get_timeout_elapsed_ms(&suite, crate::lane::DockerPlatform::LinuxAmd64),
            None
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn completed_non_strict_refresh_persists_timing_without_verdict() {
        let path = std::env::temp_dir().join(format!(
            "carrick-oracle-timing-only-{}.jsonl",
            std::process::id()
        ));
        let mut timing_path = path.clone();
        timing_path.set_extension("timings.jsonl");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&timing_path);
        let suite = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        let non_strict = result(&[("t", Outcome::Fail)], SuiteOutcome::Failure);

        let mut cache = OracleCache::load(&path);
        assert!(!cache.insert_fresh_for_profile(
            &suite,
            platform,
            ParserProfile::ClosureV3,
            non_strict,
            Some(21_142),
            false,
        ));
        assert!(
            cache
                .get_for_profile(&suite, platform, ParserProfile::ClosureV3)
                .is_none(),
            "timing evidence must never become a strict verdict"
        );
        assert_eq!(cache.get_timeout_elapsed_ms(&suite, platform), Some(21_142));
        assert!(cache.dirty(), "timing-only evidence must be persisted");
        cache.save().expect("save timing sidecar");
        assert!(
            !path.exists(),
            "timing-only evidence must not rewrite or synthesize verdict JSONL"
        );

        let reloaded = OracleCache::load(&path);
        assert!(
            reloaded
                .get_for_profile(&suite, platform, ParserProfile::ClosureV3)
                .is_none()
        );
        assert_eq!(
            reloaded.get_timeout_elapsed_ms(&suite, platform),
            Some(21_142)
        );
        assert!(timing_path.exists());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&timing_path);
    }

    #[test]
    fn timed_out_refresh_never_seeds_deadline_timing() {
        let path = std::env::temp_dir().join(format!(
            "carrick-oracle-timed-out-timing-{}.jsonl",
            std::process::id()
        ));
        let suite = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        let mut cache = OracleCache::load(&path);
        assert!(!cache.insert_fresh_for_profile(
            &suite,
            platform,
            ParserProfile::ClosureV3,
            result(&[("t", Outcome::Ok)], SuiteOutcome::Success),
            Some(60_000),
            true,
        ));
        assert_eq!(cache.get_timeout_elapsed_ms(&suite, platform), None);
        assert!(!cache.dirty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn invalidated_historical_timing_survives_shorter_non_strict_refresh() {
        let path = std::env::temp_dir().join(format!(
            "carrick-oracle-timing-migration-{}.jsonl",
            std::process::id()
        ));
        let mut timing_path = path.clone();
        timing_path.set_extension("timings.jsonl");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&timing_path);
        let suite = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        let profile = ParserProfile::ClosureV3;
        let record = OracleRecord {
            served_ordinals: None,
            shape_source: None,
            name: suite.name.clone(),
            key: oracle_key_for_profile(&suite, platform, profile),
            result: result(&[("t", Outcome::Ok)], SuiteOutcome::Success),
            elapsed_ms: Some(20_759),
        };
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&record).unwrap()),
        )
        .expect("seed historical closure timing");

        let mut cache = OracleCache::load(&path);
        assert!(cache.invalidate_for_profile(&suite, platform, profile));
        assert!(!cache.insert_fresh_for_profile(
            &suite,
            platform,
            profile,
            result(&[("t", Outcome::Fail)], SuiteOutcome::Failure),
            Some(13_500),
            false,
        ));
        cache.save().expect("persist migrated timing");

        let reloaded = OracleCache::load(&path);
        assert!(
            reloaded
                .get_for_profile(&suite, platform, profile)
                .is_none()
        );
        assert_eq!(
            reloaded.get_timeout_elapsed_ms(&suite, platform),
            Some(20_759)
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&timing_path);
    }

    #[test]
    fn parse_cache_records_counts_schema_mismatches() {
        // One valid record + blank/whitespace lines (ignored) + two non-empty
        // lines that fail to deserialize (a renamed/added determinant field, or
        // outright junk) -> kept=1, skipped=2. The skip count is what load()
        // turns into the operator-facing re-bless warning.
        let valid = serde_json::to_string(&OracleRecord {
            served_ordinals: None,
            shape_source: None,
            name: "s".into(),
            key: "k1".into(),
            result: result(&[("t", Outcome::Ok)], SuiteOutcome::Success),
            elapsed_ms: None,
        })
        .unwrap();
        let text = format!("{valid}\n\n   \n{{\"not\":\"an-oracle-record\"}}\ntotally not json\n");
        let (recs, skipped) = parse_cache_records(&text);
        assert_eq!(recs.len(), 1, "the one valid record is kept");
        assert!(recs.contains_key("k1"));
        assert_eq!(
            skipped, 2,
            "two non-empty unparseable lines counted (blank lines ignored)"
        );
    }

    #[test]
    fn shape_cache_requires_current_source_and_exact_workload_key() {
        let path = tempfile::tempdir().unwrap();
        let mut cache = OracleCache::load(&path.path().join("oracle.jsonl"));
        let suite = base_suite();
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        let profile = ParserProfile::Regression;
        assert!(cache.insert(
            &suite,
            platform,
            result(&[("t1", Outcome::Ok)], SuiteOutcome::Success),
            None
        ));
        assert!(cache.served_ordinals(&suite, platform, profile).is_none());
        cache.set_served_ordinals(&suite, platform, vec![34, 56]);
        assert_eq!(
            cache.served_ordinals(&suite, platform, profile),
            Some(vec![34, 56])
        );
        let mut changed = suite.clone();
        changed.cmd.push("other".into());
        assert!(cache.served_ordinals(&changed, platform, profile).is_none());
        let key = cache.determinant(&suite, platform, profile);
        cache.by_key.get_mut(&key).unwrap().shape_source = Some("stale".into());
        assert!(cache.served_ordinals(&suite, platform, profile).is_none());
    }

    #[test]
    fn round_trips_through_jsonl() {
        let path = std::env::temp_dir().join("carrick-oracle-roundtrip.jsonl");
        let _ = std::fs::remove_file(&path);
        let s = base_suite();
        let r = result(
            &[("t1", Outcome::Ok), ("t2", Outcome::Fail)],
            SuiteOutcome::Failure,
        );

        let mut cache = OracleCache::load(&path);
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        assert!(cache.get(&s, platform).is_none(), "empty cache must miss");
        assert!(
            cache.insert(&s, platform, r.clone(), Some(1234)),
            "comparable result must store"
        );
        assert!(cache.dirty());
        cache.save().expect("save");

        let reloaded = OracleCache::load(&path);
        let got = reloaded.get(&s, platform).expect("hit after reload");
        assert_eq!(got.result, SuiteOutcome::Failure);
        assert_eq!(got.totals.n, 2);
        assert_eq!(got.ids.get("t1").copied(), Some(Outcome::Ok));
        assert_eq!(got.ids.get("t2").copied(), Some(Outcome::Fail));
        assert_eq!(reloaded.get_elapsed_ms(&s, platform), Some(1234));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn miss_when_docker_inputs_change() {
        let path = std::env::temp_dir().join("carrick-oracle-miss.jsonl");
        let _ = std::fs::remove_file(&path);
        let s = base_suite();
        let mut cache = OracleCache::load(&path);
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        cache.insert(
            &s,
            platform,
            result(&[("t", Outcome::Ok)], SuiteOutcome::Success),
            None,
        );
        cache.save().unwrap();

        let reloaded = OracleCache::load(&path);
        let mut changed = base_suite();
        changed.cmd.push("--new-arg".into());
        assert!(
            reloaded.get(&changed, platform).is_none(),
            "changed cmd must miss"
        );
        assert!(
            reloaded.get(&s, platform).is_some(),
            "unchanged suite still hits"
        );
        let _ = std::fs::remove_file(&path);
    }

    fn report(
        name: &str,
        verdict: crate::verdict::Verdict,
        docker: SuiteOutcome,
        pairs: &[(&str, [Outcome; 2])],
    ) -> crate::verdict::SuiteReport {
        let mut p = BTreeMap::new();
        for (id, pr) in pairs {
            p.insert(id.to_string(), *pr);
        }
        crate::verdict::SuiteReport {
            name: name.into(),
            ecosystem: "cpython".into(),
            tier: "full".into(),
            verdict,
            gating: false,
            carrick: crate::verdict::SideSummary {
                result: SuiteOutcome::Success,
                totals: Totals::default(),
            },
            docker: crate::verdict::SideSummary {
                result: docker,
                totals: Totals {
                    n: pairs.len(),
                    ..Default::default()
                },
            },
            perf: None,
            timeout_kind: None,
            deadline: None,
            confirmation: None,
            new_diffs: vec![],
            known_diffs: vec![],
            carrick_run_id: String::new(),
            docker_run_id: String::new(),
            carrick_argv: vec![],
            docker_argv: vec![],
            pairs: p,
            refusals: vec![],
            diagnostics: None,
        }
    }

    #[test]
    fn reconstructs_docker_oracle_from_report() {
        use crate::verdict::Verdict;
        // docker side reported t1=Ok, t2=Fail; t3 is carrick-only (docker Absent).
        let r = report(
            "s",
            Verdict::Match,
            SuiteOutcome::Failure,
            &[
                ("t1", [Outcome::Ok, Outcome::Ok]),
                ("t2", [Outcome::Ok, Outcome::Fail]),
                ("t3", [Outcome::Ok, Outcome::Absent]),
            ],
        );
        let res = docker_result_from_report(&r).expect("comparable -> Some");
        assert_eq!(res.result, SuiteOutcome::Failure);
        assert_eq!(res.ids.get("t1").copied(), Some(Outcome::Ok));
        assert_eq!(res.ids.get("t2").copied(), Some(Outcome::Fail));
        assert!(
            !res.ids.contains_key("t3"),
            "docker-Absent ids are dropped (carrick-only)"
        );
    }

    #[test]
    fn caches_success_with_no_per_id_breakdown() {
        use crate::verdict::Verdict;
        // A MATCH/SUCCESS suite that ran as a single unit (no per-id ids, so the
        // per-id comparison genuinely produced an empty `pairs`) is a perfectly
        // cacheable oracle: result Success with an empty id map. The full 1228
        // run surfaced 44 such suites being wrongly skipped.
        let r = report("m", Verdict::Match, SuiteOutcome::Success, &[]);
        let res = docker_result_from_report(&r).expect("empty-ids success is cacheable");
        assert_eq!(res.result, SuiteOutcome::Success);
        assert!(res.ids.is_empty());
    }

    #[test]
    fn refuses_to_reconstruct_suppressed_or_broken_report() {
        use crate::verdict::Verdict;
        // Crash/timeout verdicts SUPPRESS pairs (the per-id diff never ran), so the
        // empty id map is not the real docker oracle — must re-run, never seed,
        // even though docker itself succeeded.
        assert!(
            docker_result_from_report(&report(
                "crash",
                Verdict::CarrickCrash,
                SuiteOutcome::Success,
                &[]
            ))
            .is_none()
        );
        assert!(
            docker_result_from_report(&report(
                "timeout",
                Verdict::Timeout,
                SuiteOutcome::Success,
                &[]
            ))
            .is_none()
        );
        // Oracle itself broke (docker None) -> None regardless of verdict.
        assert!(
            docker_result_from_report(&report(
                "oraclefail",
                Verdict::OracleFail,
                SuiteOutcome::None,
                &[]
            ))
            .is_none()
        );
    }

    #[test]
    fn refuses_to_cache_broken_oracle() {
        let path = std::env::temp_dir().join("carrick-oracle-broken.jsonl");
        let _ = std::fs::remove_file(&path);
        let s = base_suite();
        let mut cache = OracleCache::load(&path);
        // docker hung / crashed -> result None, must NOT be cached.
        let platform = crate::lane::DockerPlatform::LinuxArm64;
        assert!(!cache.insert(&s, platform, result(&[], SuiteOutcome::None), Some(1)));
        assert!(!cache.insert(&s, platform, result(&[], SuiteOutcome::Empty), Some(1)));
        assert!(!cache.dirty(), "nothing stored");
        assert!(cache.get(&s, platform).is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn timed_out_refresh_invalidates_stale_oracle_and_persists_miss() {
        for (index, profile) in [ParserProfile::Regression, ParserProfile::ClosureV3]
            .into_iter()
            .enumerate()
        {
            let path = std::env::temp_dir().join(format!(
                "carrick-oracle-timeout-refresh-{}-{index}.jsonl",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&path);
            let suite = base_suite();
            let platform = crate::lane::DockerPlatform::LinuxArm64;
            let all_pass = result(&[("t", Outcome::Ok)], SuiteOutcome::Success);

            let mut cache = OracleCache::load(&path);
            assert!(cache.insert_for_profile(&suite, platform, profile, all_pass.clone(), Some(1)));
            cache
                .save()
                .unwrap_or_else(|error| panic!("save stale oracle: {error}"));

            let mut refresh = OracleCache::load(&path);
            assert!(refresh.invalidate_for_profile(&suite, platform, profile));
            assert!(
                !refresh.insert_fresh_for_profile(
                    &suite,
                    platform,
                    profile,
                    all_pass,
                    Some(2),
                    true
                ),
                "a timed-out fresh Docker run is never cacheable"
            );
            assert!(refresh.dirty(), "invalidation alone must dirty the cache");
            assert!(refresh.get_for_profile(&suite, platform, profile).is_none());
            refresh
                .save()
                .unwrap_or_else(|error| panic!("save invalidated cache: {error}"));

            let checkpoint = OracleCache::load(&path);
            assert!(
                checkpoint
                    .get_for_profile(&suite, platform, profile)
                    .is_none(),
                "later cache-only checkpoint must not reuse stale oracle evidence"
            );
            let _ = std::fs::remove_file(&path);
        }
    }
}

// Monotone coverage debt: lower this ceiling when committed Docker shapes
// remove missing observations. Unshaped non-allowlisted refusals are not yet
// verdicts; allowlisted refusals and observed Docker-served calls always are.
#[cfg(test)]
mod syscall_shape_debt_tests {
    const MISSING_SHAPE_CEILING: usize = 11_484;

    #[test]
    fn committed_missing_syscall_shapes_do_not_increase() {
        let missing = include_str!("../../../scripts/conformance/oracle-cache.jsonl")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|row| {
                row.get("served_ordinals")
                    .is_none_or(serde_json::Value::is_null)
            })
            .count();
        assert!(
            missing <= MISSING_SHAPE_CEILING,
            "missing Docker syscall shapes: {missing} > {MISSING_SHAPE_CEILING}"
        );
    }
}
