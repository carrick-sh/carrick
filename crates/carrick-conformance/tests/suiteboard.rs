use std::fs;
use std::process::Command;

use serde_json::Value;

/// Needs the CLI's live KVM preflight (`/dev/kvm`): run with
/// `cargo test -p carrick-conformance --test suiteboard -- --ignored` on a KVM
/// host. It is `#[ignore]`d, and it FAILS (never silently passes) without the device.
#[test]
#[ignore = "requires /dev/kvm: run with --ignored on a KVM host"]
fn suiteboard_known_answer() {
    let directory = tempfile::tempdir().unwrap();
    let fixture = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/suiteboard-carrick"
    ));
    let state = directory.path().join("sampled");
    let manifest = directory.path().join("suites.toml");
    let cache = directory.path().join("oracle.jsonl");
    let results = directory.path().join("observations.jsonl");
    let mut specs = String::new();
    let mut rows = String::new();
    for name in ["fixture-verdicts", "fixture-hang"] {
        specs.push_str(&format!(
            r#"
[[suite]]
name = "{name}"
ecosystem = "node"
image = "localhost:5005/fixture@sha256:0000000000000000000000000000000000000000000000000000000000000000"
cmd = ["{name}"]
verdict = "tap"
tier = "smoke"
weight = "light"
timeout_s = 1
carrick_flags = ["--fs", "host"]
"#
        ));
        let key = format!(
            r#"{{"docker_platform":"linux/amd64","image":"localhost:5005/fixture@sha256:0000000000000000000000000000000000000000000000000000000000000000","cmd":["{name}"],"docker_flags":[],"entrypoint":null,"bind_mounts":[],"env":[],"workdir":null,"verdict":"tap","parser_profile":"suiteboard-v1","timeout_s":1}}"#
        );
        rows.push_str(
            &serde_json::json!({
                "name": name, "key": key, "served_ordinals": [],
                "result": {
                    "result": "success",
                    "totals": {"n": 2, "passed": 2, "failed": 0, "broken": 0, "skipped": 1},
                    "ids": {
                        "tap:1:planted failure#1": "ok",
                        "tap:2:planted skip#1": "skipped",
                        "tap:3:planted flake#1": "ok"
                    }
                }
            })
            .to_string(),
        );
        rows.push('\n');
    }
    fs::write(&manifest, specs).unwrap();

    let run = || {
        Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
            .args([
                "--lane",
                "kvm-local",
                "--slice",
                "smoke",
                "--runs",
                "2",
                "--require-cached-oracle",
            ])
            .args(["--no-image-refresh", "--workers", "2"])
            .arg("--carrick-bin")
            .arg(fixture)
            .env("CARRICK_SUITEBOARD_FIXTURE_STATE", &state)
            .arg("--manifest")
            .arg(&manifest)
            .arg("--oracle-cache")
            .arg(&cache)
            .arg("--jsonl")
            .arg(&results)
            .output()
            .unwrap()
    };

    let missing = run();
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert_eq!(missing.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("uncached: fixture-hang"), "{stderr}");
    assert!(!results.exists());
    assert!(!state.exists());

    // The CLI's live KVM preflight requires the device even though this
    // fixture exercises only the host command runner and never opens it.
    assert!(
        std::path::Path::new("/dev/kvm").exists(),
        "suiteboard live fixture requires /dev/kvm: run it on a KVM host, never skip silently"
    );

    fs::write(&cache, rows).unwrap();
    let measured = run();
    let stderr = String::from_utf8_lossy(&measured.stderr);
    assert_eq!(measured.status.code(), Some(1), "{stderr}");
    let observations: Vec<Value> = fs::read_to_string(&results)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(observations.len(), 4);
    let verdicts: Vec<_> = observations
        .iter()
        .filter(|row| row["name"] == "fixture-verdicts")
        .collect();
    assert_eq!(verdicts[0]["pairs"]["tap:1:planted failure#1"][0], "fail");
    assert_eq!(verdicts[0]["pairs"]["tap:2:planted skip#1"][0], "skipped");
    assert_eq!(verdicts[0]["pairs"]["tap:3:planted flake#1"][0], "ok");
    assert_eq!(verdicts[1]["pairs"]["tap:3:planted flake#1"][0], "fail");
    for row in observations
        .iter()
        .filter(|row| row["name"] == "fixture-hang")
    {
        assert_eq!(row["verdict"], "hung", "{row}");
    }
    let receipt: Value =
        serde_json::from_slice(&fs::read(results.with_extension("suiteboard.json")).unwrap())
            .unwrap();
    assert_eq!(receipt["schema"], "carrick.suiteboard.v1");
    assert_eq!(receipt["head"].as_str().unwrap().len(), 40);
    assert_eq!(receipt["artifact"]["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(receipt["carrick"]["suites_started"], 4);
    assert_eq!(receipt["carrick"]["suites_finished"], 2);
    assert_eq!(receipt["carrick"]["tests_observed"], 6);
    assert_eq!(receipt["oracle"]["tests_observed"], 6);
    let unstable = receipt["unstable"].as_array().unwrap();
    assert_eq!(unstable.len(), 1);
    assert_eq!(unstable[0]["test"], "tap:3:planted flake#1");
    for (sample, row) in unstable[0]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .zip(verdicts)
    {
        assert_eq!(sample["run_id"], row["carrick_run_id"]);
    }
}

#[test]
fn suiteboard_arm64_plan() {
    let directory = tempfile::tempdir().unwrap();
    let pins = directory.path().join("images.toml");
    let digest = "a".repeat(64);
    fs::write(
        &pins,
        format!(
            r#"
"localhost:5050/cpython-test:3.12.13" = "localhost:5050/cpython-test@sha256:{digest}"
"localhost:5005/carrick-nodejs-conformance:24.16.0-26.2.0" = "localhost:5005/carrick-nodejs-conformance@sha256:{digest}"
"#
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .args([
            "--lane",
            "hvf",
            "--slice",
            "py-fs",
            "--slice",
            "node-libuv",
            "--require-cached-oracle",
            "--dry-run",
            "--suiteboard-images",
        ])
        .arg(pins)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let plan = String::from_utf8(output.stdout).unwrap();
    assert!(plan.contains("--platform linux/arm64"));
    assert!(plan.contains("# cpython-posix "));
    assert!(plan.contains("# node-libuv "));
    assert!(plan.contains(&format!("carrick-nodejs-conformance@sha256:{digest}")));
    assert!(!plan.contains("# cpython-subprocess "));
    assert!(!plan.contains("# node-v8-smoke "));
}

/// The two planted behaviours of the review of #2601, through the real CLI:
/// a signal-killed run with complete output is a `carrick_crash`, and a suite
/// whose verdict flips between samples that all finished (same per-test
/// pairs) is listed as unstable with a suite-level (no test) series.
#[test]
#[ignore = "requires /dev/kvm: run with --ignored on a KVM host"]
fn suiteboard_plants_a_signal_crash_and_a_finished_verdict_flip() {
    assert!(
        std::path::Path::new("/dev/kvm").exists(),
        "suiteboard live fixture requires /dev/kvm: run it on a KVM host, never skip silently"
    );
    let directory = tempfile::tempdir().unwrap();
    let fixture = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/suiteboard-carrick"
    ));
    let state = directory.path().join("sampled");
    let manifest = directory.path().join("suites.toml");
    let cache = directory.path().join("oracle.jsonl");
    let results = directory.path().join("observations.jsonl");
    let image = "localhost:5005/fixture@sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let mut specs = String::new();
    let mut rows = String::new();
    for name in ["fixture-signal", "fixture-exitflip"] {
        specs.push_str(&format!(
            r#"
[[suite]]
name = "{name}"
ecosystem = "node"
image = "{image}"
cmd = ["{name}"]
verdict = "tap"
tier = "smoke"
weight = "light"
timeout_s = 5
carrick_flags = ["--fs", "host"]
"#
        ));
        let key = format!(
            r#"{{"docker_platform":"linux/amd64","image":"{image}","cmd":["{name}"],"docker_flags":[],"entrypoint":null,"bind_mounts":[],"env":[],"workdir":null,"verdict":"tap","parser_profile":"suiteboard-v1","timeout_s":5}}"#
        );
        rows.push_str(
            &serde_json::json!({
                "name": name, "key": key, "served_ordinals": [],
                "result": {
                    "result": "success",
                    "totals": {"n": 1, "passed": 1, "failed": 0, "broken": 0, "skipped": 0},
                    "ids": {"tap:1:same on every sample#1": "ok"}
                }
            })
            .to_string(),
        );
        rows.push('\n');
    }
    fs::write(&manifest, specs).unwrap();
    fs::write(&cache, rows).unwrap();
    let measured = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .args([
            "--lane",
            "kvm-local",
            "--slice",
            "smoke",
            "--runs",
            "2",
            "--require-cached-oracle",
        ])
        .args(["--no-image-refresh", "--workers", "2"])
        .arg("--carrick-bin")
        .arg(fixture)
        .env("CARRICK_SUITEBOARD_FIXTURE_STATE", &state)
        .arg("--manifest")
        .arg(&manifest)
        .arg("--oracle-cache")
        .arg(&cache)
        .arg("--jsonl")
        .arg(&results)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&measured.stderr);
    let observations: Vec<Value> = fs::read_to_string(&results)
        .unwrap_or_else(|error| panic!("no observations ({error}): {stderr}"))
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(observations.len(), 4, "{stderr}");
    for row in observations
        .iter()
        .filter(|row| row["name"] == "fixture-signal")
    {
        assert_eq!(row["verdict"], "carrick_crash", "{row}");
    }
    let receipt: Value =
        serde_json::from_slice(&fs::read(results.with_extension("suiteboard.json")).unwrap())
            .unwrap();
    let unstable = receipt["unstable"].as_array().unwrap();
    assert!(
        unstable
            .iter()
            .any(|entry| entry["suite"] == "fixture-exitflip" && entry["test"].is_null()),
        "a verdict flip between finished samples must be listed as unstable: {unstable:?}"
    );
}

#[test]
fn suiteboard_soft_a64_sharded_dry_run() {
    let dir = tempfile::tempdir().unwrap();
    let pins = dir.path().join("pins.toml");
    fs::write(
        &pins,
        "\"localhost:5005/carrick-go-conformance:1.24\" = \"localhost:5005/carrick-go-conformance@sha256:0000000000000000000000000000000000000000000000000000000000000000\"\n",
    )
    .unwrap();
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let run_shard = |shard: &str, runs: &str| {
        Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
            .current_dir(&repo_root)
            .args([
                "--lane",
                "soft-a64",
                "--tier",
                "full",
                "--ecosystem",
                "go",
                "--suite",
                "go-archive_tar",
                "--suite",
                "go-bufio",
                "--runs",
                runs,
                "--shard",
                shard,
                "--dry-run",
            ])
            .arg("--suiteboard-images")
            .arg(&pins)
            .output()
            .unwrap()
    };

    let s1 = run_shard("1/2", "1");
    let s2 = run_shard("2/2", "1");
    assert!(
        s1.status.success(),
        "shard 1/2 failed: {}",
        String::from_utf8_lossy(&s1.stderr)
    );
    assert!(
        s2.status.success(),
        "shard 2/2 failed: {}",
        String::from_utf8_lossy(&s2.stderr)
    );
    let out1 = String::from_utf8_lossy(&s1.stdout);
    let out2 = String::from_utf8_lossy(&s2.stdout);
    assert!(out1.contains("debug soft-run"), "{out1}");
    assert!(out2.contains("debug soft-run"), "{out2}");
    assert!(out1.contains("--platform linux/arm64"), "{out1}");
    assert!(out2.contains("--platform linux/arm64"), "{out2}");
    let has_tar_1 = out1.contains("go-archive_tar");
    let has_tar_2 = out2.contains("go-archive_tar");
    let has_bufio_1 = out1.contains("go-bufio");
    let has_bufio_2 = out2.contains("go-bufio");
    assert_ne!(
        has_tar_1, has_tar_2,
        "shards must be disjoint for go-archive_tar"
    );
    assert_ne!(
        has_bufio_1, has_bufio_2,
        "shards must be disjoint for go-bufio"
    );
    assert!(
        (has_tar_1 && has_bufio_2) || (has_tar_2 && has_bufio_1),
        "shards must partition both rows"
    );

    // Multi-sample sharded suiteboard runs must be rejected (shard::merge requires unique names).
    let multi = run_shard("1/2", "2");
    assert!(
        !multi.status.success(),
        "sharded suiteboard with --runs 2 must be rejected"
    );
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[allow(clippy::unwrap_used)]
fn write_soft_a64_fixture_env(
    dir: &std::path::Path,
    fake_script: &str,
    suites: &[(&str, u64)],
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    use std::os::unix::fs::PermissionsExt as _;

    let fake_bin = dir.join("fake-carrick");
    fs::write(&fake_bin, fake_script).unwrap();
    let mut perms = fs::metadata(&fake_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_bin, perms).unwrap();

    let fake_elf = dir.join("carrick-el1");
    fs::write(&fake_elf, b"\x7fELF\x02\x01\x01\x00").unwrap();

    let root_dir = dir.join("rootfs");
    fs::create_dir(&root_dir).unwrap();

    let digest = "0".repeat(64);
    let image = format!("localhost:5005/fixture@sha256:{digest}");
    let rootfs_map = dir.join("rootfs-map.json");
    fs::write(
        &rootfs_map,
        serde_json::to_vec(&serde_json::json!({
            &image: {
                "root": root_dir,
                "image_digest": format!("sha256:{digest}"),
                "env": [],
                "entrypoint": [],
                "cmd": [],
                "workdir": "/"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let manifest = dir.join("suites.toml");
    let cache = dir.join("oracle.jsonl");
    let mut specs = String::new();
    let mut rows = String::new();
    for &(name, timeout_s) in suites {
        specs.push_str(&format!(
            r#"
[[suite]]
name = "{name}"
ecosystem = "node"
image = "{image}"
cmd = ["{name}"]
verdict = "tap"
tier = "full"
weight = "light"
timeout_s = {timeout_s}
carrick_flags = ["--fs", "host"]
"#
        ));
        let key = format!(
            r#"{{"docker_platform":"linux/arm64","image":"{image}","cmd":["{name}"],"docker_flags":[],"entrypoint":null,"bind_mounts":[],"env":[],"workdir":null,"verdict":"tap","parser_profile":"suiteboard-v1","timeout_s":{timeout_s}}}"#
        );
        rows.push_str(
            &serde_json::json!({
                "name": name,
                "key": key,
                "elapsed_ms": 200,
                "served_ordinals": [],
                "result": {
                    "result": "success",
                    "totals": {"n": 1, "passed": 1, "failed": 0, "broken": 0, "skipped": 0},
                    "ids": {"tap:1:passes#1": "ok"}
                }
            })
            .to_string(),
        );
        rows.push('\n');
    }
    fs::write(&manifest, specs).unwrap();
    fs::write(&cache, rows).unwrap();

    (fake_bin, fake_elf, rootfs_map, manifest, cache)
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn soft_a64_shard_killed_mid_run_preserves_completed_rows_and_merge_reports_not_run() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("second-row-started");
    let script = format!(
        r#"#!/bin/sh
set -eu
case "$*" in
  *fixture-c*)
    : > "{marker}"
    exec sleep 30
    ;;
esac
printf 'TAP version 13\n1..1\nok 1 - passes\n'
printf '%s\n' 'CARRICK_SYSCALL_CENSUS {{"refusal_evidence":{{"schema":1,"isa":"aarch64","complete":true,"rows":[]}}}}' >&2
exit 0
"#,
        marker = marker.display()
    );
    // Partition of 4 equal-cost rows across 2 shards (sorted alphabetically):
    // shard 1 gets [fixture-a, fixture-c]; shard 2 gets [fixture-b, fixture-d].
    let (fake_bin, fake_elf, rootfs_map, manifest, cache) = write_soft_a64_fixture_env(
        dir.path(),
        &script,
        &[
            ("fixture-a", 300),
            ("fixture-b", 300),
            ("fixture-c", 300),
            ("fixture-d", 300),
        ],
    );
    let shard1 = dir.path().join("shard-1.jsonl");
    let merged = dir.path().join("merged.jsonl");
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    let mut child = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args([
            "--lane",
            "soft-a64",
            "--local-timeout-scale",
            "2.0",
            "--tier",
            "full",
            "--runs",
            "1",
            "--shard",
            "1/2",
            "--workers",
            "1",
            "--no-image-refresh",
            "--require-cached-oracle",
        ])
        .arg("--carrick-bin")
        .arg(&fake_bin)
        .arg("--el1-elf")
        .arg(&fake_elf)
        .arg("--soft-rootfs-map")
        .arg(&rootfs_map)
        .arg("--manifest")
        .arg(&manifest)
        .arg("--oracle-cache")
        .arg(&cache)
        .arg("--jsonl")
        .arg(&shard1)
        .spawn()
        .unwrap();

    // Wait until fixture-a has been flushed to shard-1.jsonl and fixture-c has
    // started, then kill the shard mid-run (simulating a 180-minute job limit).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let lines = fs::read_to_string(&shard1)
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0);
        if lines >= 1 && marker.exists() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for first row flush + second row start (lines={lines}, marker={})",
            marker.exists()
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    child.kill().unwrap();
    let _ = child.wait().unwrap();

    assert!(
        shard1.with_extension("header.json").exists(),
        "shard header must be written before Phase 1"
    );
    assert!(
        !shard1.with_extension("sentinel.json").exists(),
        "killed shard must not write a terminal sentinel"
    );

    // Strict `--merge-shards` (without `--allow-partial-shards`) must reject
    // partial soft-a64 shards (automatic soft-a64 partial merge is removed).
    let strict = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .arg("--merge-shards")
        .arg(&shard1)
        .arg("--jsonl")
        .arg(&merged)
        .output()
        .unwrap();
    assert!(
        !strict.status.success(),
        "strict --merge-shards must reject partial soft-a64 shards without --allow-partial-shards"
    );

    // Partial merge WITHOUT `--cancelled-shard` classifies unreached rows as
    // `shard_crash` naming the shard (never `not_run`).
    let crashed = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args(["--allow-partial-shards", "--merge-shards"])
        .arg(&shard1)
        .arg("--jsonl")
        .arg(&merged)
        .output()
        .unwrap();
    assert_eq!(crashed.status.code(), Some(1));
    let crashed_obs: Vec<Value> = fs::read_to_string(&merged)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let crashed_c = crashed_obs
        .iter()
        .find(|r| r["name"] == "fixture-c")
        .expect("fixture-c");
    assert_eq!(crashed_c["verdict"], "shard_crash", "{crashed_c}");
    assert_eq!(
        crashed_c["new_diffs"],
        serde_json::json!(["shard crash (shard 1/2)"]),
        "{crashed_c}"
    );

    // Partial merge WITH `--cancelled-shard 1,2` classifies unreached rows from
    // sentinel-less cancelled shards as `not_run` ("not run (job limit)").
    let partial = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args([
            "--allow-partial-shards",
            "--cancelled-shard",
            "1,2",
            "--merge-shards",
        ])
        .arg(&shard1)
        .arg("--jsonl")
        .arg(&merged)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&partial.stderr);
    assert_eq!(
        partial.status.code(),
        Some(1),
        "partial merge with not_run rows should exit 1 after writing merged.jsonl: {stderr}"
    );

    let observations: Vec<Value> = fs::read_to_string(&merged)
        .unwrap_or_else(|e| panic!("merged results missing ({e}): {stderr}"))
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(observations.len(), 4, "all 4 assigned rows must be present");

    let row_a = observations
        .iter()
        .find(|r| r["name"] == "fixture-a")
        .expect("fixture-a");
    assert_eq!(row_a["verdict"], "match", "{row_a}");
    assert_eq!(row_a["carrick"]["result"], "success", "{row_a}");

    for missing in ["fixture-b", "fixture-c", "fixture-d"] {
        let row = observations
            .iter()
            .find(|r| r["name"] == missing)
            .unwrap_or_else(|| panic!("missing row {missing} was silently dropped"));
        assert_eq!(row["verdict"], "not_run", "{row}");
        assert_eq!(
            row["new_diffs"],
            serde_json::json!(["not run (job limit)"]),
            "{row}"
        );
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn soft_a64_opt_in_cap_reports_capped_and_declared_timeout_reports_hung() {
    let script = r#"#!/bin/sh
set -eu
case "$*" in
  *fixture-hang*) exec sleep 5 ;;
esac
printf 'TAP version 13\n1..1\nok 1 - passes\n'
printf '%s\n' 'CARRICK_SYSCALL_CENSUS {"refusal_evidence":{"schema":1,"isa":"aarch64","complete":true,"rows":[]}}' >&2
exit 0
"#;
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    // Part A: opt-in `--carrick-timeout-cap-s 1` on a 300s declared row
    // produces `verdict = "capped"`, `gating = false` (never a hang or failure).
    {
        let dir = tempfile::tempdir().unwrap();
        let (fake_bin, fake_elf, rootfs_map, manifest, cache) = write_soft_a64_fixture_env(
            dir.path(),
            script,
            &[("fixture-hang", 300), ("fixture-pass", 300)],
        );
        let results = dir.path().join("shard-cap.jsonl");
        let started = std::time::Instant::now();
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
            .current_dir(&repo_root)
            .args([
                "--lane",
                "soft-a64",
                "--local-timeout-scale",
                "2.0",
                "--tier",
                "full",
                "--runs",
                "1",
                "--shard",
                "1/1",
                "--workers",
                "1",
                "--no-image-refresh",
                "--require-cached-oracle",
                "--carrick-timeout-cap-s",
                "1",
            ])
            .arg("--carrick-bin")
            .arg(&fake_bin)
            .arg("--el1-elf")
            .arg(&fake_elf)
            .arg("--soft-rootfs-map")
            .arg(&rootfs_map)
            .arg("--manifest")
            .arg(&manifest)
            .arg("--oracle-cache")
            .arg(&cache)
            .arg("--jsonl")
            .arg(&results)
            .output()
            .unwrap();
        let elapsed = started.elapsed();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(0),
            "capped row must not fail or gate the run: {stderr}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(4),
            "opt-in 1s cap must kill row promptly (elapsed {elapsed:?}): {stderr}"
        );

        let observations: Vec<Value> = fs::read_to_string(&results)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let capped = observations
            .iter()
            .find(|r| r["name"] == "fixture-hang")
            .expect("fixture-hang");
        assert_eq!(capped["verdict"], "capped", "{capped}");
        assert_eq!(capped["gating"], false, "{capped}");
        assert_eq!(capped["deadline"]["origin"], "cap", "{capped}");

        let pass = observations
            .iter()
            .find(|r| r["name"] == "fixture-pass")
            .expect("fixture-pass");
        assert_eq!(pass["verdict"], "match", "{pass}");
    }

    // Part B: without `--carrick-timeout-cap-s`, a row exceeding its own
    // declared timeout (scaled by timeout_scale) is reported as `hung`.
    {
        let dir = tempfile::tempdir().unwrap();
        let (fake_bin, fake_elf, rootfs_map, manifest, cache) = write_soft_a64_fixture_env(
            dir.path(),
            script,
            &[("fixture-hang", 1), ("fixture-pass", 300)],
        );
        let results = dir.path().join("shard-declared.jsonl");
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
            .current_dir(&repo_root)
            .args([
                "--lane",
                "soft-a64",
                "--allow-unscaled-soft-timeout",
                "--tier",
                "full",
                "--runs",
                "1",
                "--shard",
                "1/1",
                "--workers",
                "1",
                "--no-image-refresh",
                "--require-cached-oracle",
            ])
            .arg("--carrick-bin")
            .arg(&fake_bin)
            .arg("--el1-elf")
            .arg(&fake_elf)
            .arg("--soft-rootfs-map")
            .arg(&rootfs_map)
            .arg("--manifest")
            .arg(&manifest)
            .arg("--oracle-cache")
            .arg(&cache)
            .arg("--jsonl")
            .arg(&results)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(1),
            "declared timeout hang must be gating: {stderr}"
        );

        let observations: Vec<Value> = fs::read_to_string(&results)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let hung = observations
            .iter()
            .find(|r| r["name"] == "fixture-hang")
            .expect("fixture-hang");
        assert_eq!(hung["verdict"], "hung", "{hung}");
        assert_eq!(hung["gating"], true, "{hung}");
        assert_eq!(hung["deadline"]["origin"], "declared", "{hung}");

        // Clean completion must write the terminal sentinel with rows_complete = true.
        let sentinel_bytes = fs::read(results.with_extension("sentinel.json"))
            .expect("clean shard completion must write sentinel.json");
        let sentinel: Value = serde_json::from_slice(&sentinel_bytes).unwrap();
        assert_eq!(sentinel["shard_index"], 1);
        assert_eq!(sentinel["rows_assigned"], 2);
        assert_eq!(sentinel["rows_completed"], 2);
        assert_eq!(sentinel["rows_complete"], true);
        assert_eq!(sentinel["exit_status"], 1);
    }
}

#[allow(clippy::unwrap_used)]
fn write_kvm_fixture_env(
    dir: &std::path::Path,
    fake_script: &str,
    suites: &[(&str, u64)],
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;

    let fake_bin = dir.join("fake-carrick");
    fs::write(&fake_bin, fake_script).unwrap();
    let mut perms = fs::metadata(&fake_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_bin, perms).unwrap();

    let digest = "0".repeat(64);
    let image = format!("localhost:5005/fixture@sha256:{digest}");
    let manifest = dir.join("suites.toml");
    let cache = dir.join("oracle.jsonl");
    let mut specs = String::new();
    let mut rows = String::new();
    for &(name, timeout_s) in suites {
        specs.push_str(&format!(
            r#"
[[suite]]
name = "{name}"
ecosystem = "node"
image = "{image}"
cmd = ["{name}"]
verdict = "tap"
tier = "full"
weight = "light"
timeout_s = {timeout_s}
carrick_flags = ["--fs", "host"]
"#
        ));
        let key = format!(
            r#"{{"docker_platform":"linux/amd64","image":"{image}","cmd":["{name}"],"docker_flags":[],"entrypoint":null,"bind_mounts":[],"env":[],"workdir":null,"verdict":"tap","parser_profile":"suiteboard-v1","timeout_s":{timeout_s}}}"#
        );
        rows.push_str(
            &serde_json::json!({
                "name": name,
                "key": key,
                "elapsed_ms": 200,
                "served_ordinals": [],
                "result": {
                    "result": "success",
                    "totals": {"n": 1, "passed": 1, "failed": 0, "broken": 0, "skipped": 0},
                    "ids": {"tap:1:passes#1": "ok"}
                }
            })
            .to_string(),
        );
        rows.push('\n');
    }
    fs::write(&manifest, specs).unwrap();
    fs::write(&cache, rows).unwrap();

    (fake_bin, manifest, cache)
}

#[test]
#[ignore = "requires /dev/kvm: run with --ignored on a KVM host"]
fn suiteboard_shard_killed_mid_run_preserves_completed_rows_and_merge_reports_not_run() {
    assert!(
        std::path::Path::new("/dev/kvm").exists(),
        "suiteboard live fixture requires /dev/kvm: run it on a KVM host, never skip silently"
    );

    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("second-row-started");
    let script = format!(
        r#"#!/bin/sh
set -eu
case "$*" in
  *fixture-c*)
    : > "{marker}"
    exec sleep 30
    ;;
esac
printf 'TAP version 13\n1..1\nok 1 - passes\n'
printf '%s\n' 'CARRICK_SYSCALL_CENSUS {{"refusal_evidence":{{"schema":1,"isa":"x86_64","complete":true,"rows":[]}}}}' >&2
exit 0
"#,
        marker = marker.display()
    );
    let (fake_bin, manifest, cache) = write_kvm_fixture_env(
        dir.path(),
        &script,
        &[
            ("fixture-a", 300),
            ("fixture-b", 300),
            ("fixture-c", 300),
            ("fixture-d", 300),
        ],
    );
    let shard1 = dir.path().join("shard-1.jsonl");
    let merged = dir.path().join("merged.jsonl");
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    let mut child = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args([
            "--lane",
            "kvm-local",
            "--tier",
            "full",
            "--runs",
            "1",
            "--shard",
            "1/2",
            "--workers",
            "1",
            "--no-image-refresh",
            "--require-cached-oracle",
        ])
        .arg("--carrick-bin")
        .arg(&fake_bin)
        .arg("--manifest")
        .arg(&manifest)
        .arg("--oracle-cache")
        .arg(&cache)
        .arg("--jsonl")
        .arg(&shard1)
        .spawn()
        .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let lines = fs::read_to_string(&shard1)
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0);
        if lines >= 1 && marker.exists() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for first row flush + second row start (lines={lines}, marker={})",
            marker.exists()
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    child.kill().unwrap();
    let _ = child.wait().unwrap();

    assert!(
        shard1.with_extension("header.json").exists(),
        "shard header must be written before Phase 1"
    );
    assert!(
        !shard1.with_extension("sentinel.json").exists(),
        "killed shard must not write a terminal sentinel"
    );

    let strict = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .arg("--merge-shards")
        .arg(&shard1)
        .arg("--jsonl")
        .arg(&merged)
        .output()
        .unwrap();
    assert!(
        !strict.status.success(),
        "strict --merge-shards must reject partial shards"
    );

    // Partial merge WITHOUT `--cancelled-shard` classifies missing rows as
    // `shard_crash` naming the shard (never `not_run`).
    let crashed = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args(["--allow-partial-shards", "--merge-shards"])
        .arg(&shard1)
        .arg("--jsonl")
        .arg(&merged)
        .output()
        .unwrap();
    assert_eq!(crashed.status.code(), Some(1));
    let crashed_obs: Vec<Value> = fs::read_to_string(&merged)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let row_c = crashed_obs
        .iter()
        .find(|r| r["name"] == "fixture-c")
        .expect("fixture-c");
    assert_eq!(row_c["verdict"], "shard_crash", "{row_c}");
    assert_eq!(
        row_c["new_diffs"],
        serde_json::json!(["shard crash (shard 1/2)"]),
        "{row_c}"
    );
    let row_b = crashed_obs
        .iter()
        .find(|r| r["name"] == "fixture-b")
        .expect("fixture-b");
    assert_eq!(row_b["verdict"], "shard_crash", "{row_b}");
    assert_eq!(
        row_b["new_diffs"],
        serde_json::json!(["shard crash (shard 2/2)"]),
        "{row_b}"
    );

    // Partial merge WITH `--cancelled-shard 1,2` classifies missing rows from
    // sentinel-less cancelled shards as `not_run` ("not run (job limit)").
    let partial = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args([
            "--allow-partial-shards",
            "--cancelled-shard",
            "1,2",
            "--merge-shards",
        ])
        .arg(&shard1)
        .arg("--jsonl")
        .arg(&merged)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&partial.stderr);
    assert_eq!(partial.status.code(), Some(1), "stderr: {stderr}");

    let observations: Vec<Value> = fs::read_to_string(&merged)
        .unwrap_or_else(|e| panic!("merged results missing ({e}): {stderr}"))
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(observations.len(), 4, "all 4 assigned rows must be present");

    let row_a = observations
        .iter()
        .find(|r| r["name"] == "fixture-a")
        .expect("fixture-a");
    assert_eq!(row_a["verdict"], "match", "{row_a}");
    assert_eq!(row_a["carrick"]["result"], "success", "{row_a}");

    for missing in ["fixture-b", "fixture-c", "fixture-d"] {
        let row = observations
            .iter()
            .find(|r| r["name"] == missing)
            .unwrap_or_else(|| panic!("missing row {missing} was silently dropped"));
        assert_eq!(row["verdict"], "not_run", "{row}");
        assert_eq!(
            row["new_diffs"],
            serde_json::json!(["not run (job limit)"]),
            "{row}"
        );
    }
}

#[test]
#[ignore = "requires /dev/kvm: run with --ignored on a KVM host"]
fn suiteboard_opt_in_cap_reports_capped_and_declared_timeout_reports_hung() {
    assert!(
        std::path::Path::new("/dev/kvm").exists(),
        "suiteboard live fixture requires /dev/kvm: run it on a KVM host, never skip silently"
    );

    let script = r#"#!/bin/sh
set -eu
case "$*" in
  *fixture-hang*) exec sleep 5 ;;
esac
printf 'TAP version 13\n1..1\nok 1 - passes\n'
printf '%s\n' 'CARRICK_SYSCALL_CENSUS {"refusal_evidence":{"schema":1,"isa":"x86_64","complete":true,"rows":[]}}' >&2
exit 0
"#;
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    // Part A: opt-in `--carrick-timeout-cap-s 1` on a 300s declared row -> capped (non-gating).
    {
        let dir = tempfile::tempdir().unwrap();
        let (fake_bin, manifest, cache) = write_kvm_fixture_env(
            dir.path(),
            script,
            &[("fixture-hang", 300), ("fixture-pass", 300)],
        );
        let results = dir.path().join("shard-cap.jsonl");
        let started = std::time::Instant::now();
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
            .current_dir(&repo_root)
            .args([
                "--lane",
                "kvm-local",
                "--tier",
                "full",
                "--runs",
                "1",
                "--shard",
                "1/1",
                "--workers",
                "1",
                "--no-image-refresh",
                "--require-cached-oracle",
                "--carrick-timeout-cap-s",
                "1",
            ])
            .arg("--carrick-bin")
            .arg(&fake_bin)
            .arg("--manifest")
            .arg(&manifest)
            .arg("--oracle-cache")
            .arg(&cache)
            .arg("--jsonl")
            .arg(&results)
            .output()
            .unwrap();
        let elapsed = started.elapsed();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
        assert!(
            elapsed < std::time::Duration::from_secs(4),
            "elapsed {elapsed:?}"
        );

        let observations: Vec<Value> = fs::read_to_string(&results)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let capped = observations
            .iter()
            .find(|r| r["name"] == "fixture-hang")
            .expect("fixture-hang");
        assert_eq!(capped["verdict"], "capped", "{capped}");
        assert_eq!(capped["gating"], false, "{capped}");
        assert_eq!(capped["deadline"]["origin"], "cap", "{capped}");
    }

    // Part B: no cap, declared `timeout_s = 1` -> hung (gating).
    {
        let dir = tempfile::tempdir().unwrap();
        let (fake_bin, manifest, cache) = write_kvm_fixture_env(
            dir.path(),
            script,
            &[("fixture-hang", 1), ("fixture-pass", 300)],
        );
        let results = dir.path().join("shard-declared.jsonl");
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
            .current_dir(&repo_root)
            .args([
                "--lane",
                "kvm-local",
                "--tier",
                "full",
                "--runs",
                "1",
                "--shard",
                "1/1",
                "--workers",
                "1",
                "--no-image-refresh",
                "--require-cached-oracle",
            ])
            .arg("--carrick-bin")
            .arg(&fake_bin)
            .arg("--manifest")
            .arg(&manifest)
            .arg("--oracle-cache")
            .arg(&cache)
            .arg("--jsonl")
            .arg(&results)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");

        let observations: Vec<Value> = fs::read_to_string(&results)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let hung = observations
            .iter()
            .find(|r| r["name"] == "fixture-hang")
            .expect("fixture-hang");
        assert_eq!(hung["verdict"], "hung", "{hung}");
        assert_eq!(hung["gating"], true, "{hung}");
        assert_eq!(hung["deadline"]["origin"], "declared", "{hung}");

        // Clean completion must write the terminal sentinel with rows_complete = true.
        let sentinel_bytes = fs::read(results.with_extension("sentinel.json"))
            .expect("clean shard completion must write sentinel.json");
        let sentinel: Value = serde_json::from_slice(&sentinel_bytes).unwrap();
        assert_eq!(sentinel["shard_index"], 1);
        assert_eq!(sentinel["rows_assigned"], 2);
        assert_eq!(sentinel["rows_completed"], 2);
        assert_eq!(sentinel["rows_complete"], true);
        assert_eq!(sentinel["exit_status"], 1);
    }
}

#[test]
#[ignore = "requires /dev/kvm: run with --ignored on a KVM host"]
fn suiteboard_forced_panic_writes_no_sentinel_and_reports_shard_crash() {
    assert!(
        std::path::Path::new("/dev/kvm").exists(),
        "suiteboard live fixture requires /dev/kvm: run it on a KVM host, never skip silently"
    );

    let dir = tempfile::tempdir().unwrap();
    let script = r#"#!/bin/sh
set -eu
printf 'TAP version 13\n1..1\nok 1 - passes\n'
printf '%s\n' 'CARRICK_SYSCALL_CENSUS {"refusal_evidence":{"schema":1,"isa":"x86_64","complete":true,"rows":[]}}' >&2
exit 0
"#;
    let (fake_bin, manifest, cache) = write_kvm_fixture_env(
        dir.path(),
        script,
        &[("fixture-a", 300), ("fixture-b", 300)],
    );
    let shard1 = dir.path().join("shard-1.jsonl");
    let merged = dir.path().join("merged.jsonl");
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    let out = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .env("CARRICK_CONFORMANCE_DEBUG_PANIC_AFTER_ROWS", "1")
        .args([
            "--lane",
            "kvm-local",
            "--tier",
            "full",
            "--runs",
            "1",
            "--shard",
            "1/1",
            "--workers",
            "1",
            "--no-image-refresh",
            "--require-cached-oracle",
        ])
        .arg("--carrick-bin")
        .arg(&fake_bin)
        .arg("--manifest")
        .arg(&manifest)
        .arg("--oracle-cache")
        .arg(&cache)
        .arg("--jsonl")
        .arg(&shard1)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "forced panic must exit non-zero: {stderr}"
    );
    assert!(
        stderr.contains("CARRICK_CONFORMANCE_DEBUG_PANIC_AFTER_ROWS=1"),
        "expected forced panic message in stderr: {stderr}"
    );
    assert!(
        !shard1.with_extension("sentinel.json").exists(),
        "panicked shard must not write a terminal sentinel"
    );

    // Partial merge without `--cancelled-shard` reports row 1 as `match` and
    // unreached row 2 as `shard_crash` naming shard 1/1.
    let merged_out = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args(["--allow-partial-shards", "--merge-shards"])
        .arg(&shard1)
        .arg("--jsonl")
        .arg(&merged)
        .output()
        .unwrap();
    assert_eq!(merged_out.status.code(), Some(1));
    let observations: Vec<Value> = fs::read_to_string(&merged)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(observations.len(), 2);
    let a = observations
        .iter()
        .find(|r| r["name"] == "fixture-a")
        .expect("fixture-a");
    let b = observations
        .iter()
        .find(|r| r["name"] == "fixture-b")
        .expect("fixture-b");
    assert_eq!(a["verdict"], "match", "{a}");
    assert_eq!(b["verdict"], "shard_crash", "{b}");
    assert_eq!(b["gating"], true, "{b}");
    assert_eq!(
        b["new_diffs"],
        serde_json::json!(["shard crash (shard 1/1)"]),
        "{b}"
    );
}

#[test]
fn soft_a64_cli_refuses_timeout_scale_one_without_explicit_opt_in() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .env_remove("CARRICK_CONFORMANCE_LOCAL_TIMEOUT_SCALE")
        .args(["--lane", "soft-a64", "--tier", "full"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "soft-a64 without --local-timeout-scale must fail: {stderr}"
    );
    assert!(
        stderr.contains("refuses") && stderr.contains("soft-a64"),
        "expected soft-a64 timeout scale refusal in stderr: {stderr}"
    );
}

#[test]
fn soft_x86_cli_refuses_timeout_scale_one_without_explicit_opt_in() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .env_remove("CARRICK_CONFORMANCE_LOCAL_TIMEOUT_SCALE")
        .args(["--lane", "soft-x86", "--tier", "full"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "soft-x86 without --local-timeout-scale must fail: {stderr}"
    );
    assert!(
        stderr.contains("refuses") && stderr.contains("soft-x86"),
        "expected soft-x86 timeout scale refusal in stderr: {stderr}"
    );
}

#[test]
fn suiteboard_diagnostics_transcripts_refusals_and_failures_md() {
    use std::os::unix::fs::PermissionsExt as _;

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir().unwrap();
    let shard_dir = dir.path().join("shard-out");
    let transcripts_dir = shard_dir.join("transcripts");
    fs::create_dir_all(&shard_dir).unwrap();
    let shard1 = shard_dir.join("shard-1.jsonl");
    let merged = dir.path().join("merged.jsonl");
    let failures_md = dir.path().join("failures.md");

    let (lane, isa, platform, extra_flags): (&str, &str, &str, Vec<String>) =
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => ("soft-x86", "x86_64", "linux/amd64", Vec::new()),
            ("linux", "aarch64") => {
                let fake_elf = dir.path().join("carrick-el1");
                fs::write(&fake_elf, b"\x7fELF\x02\x01\x01\x00").unwrap();
                let root_dir = dir.path().join("rootfs");
                fs::create_dir(&root_dir).unwrap();
                let digest = "0".repeat(64);
                let image = format!("localhost:5005/fixture@sha256:{digest}");
                let rootfs_map = dir.path().join("rootfs-map.json");
                fs::write(
                    &rootfs_map,
                    serde_json::to_vec(&serde_json::json!({
                        &image: {
                            "root": root_dir,
                            "image_digest": format!("sha256:{digest}"),
                            "env": [],
                            "entrypoint": [],
                            "cmd": [],
                            "workdir": "/"
                        }
                    }))
                    .unwrap(),
                )
                .unwrap();
                (
                    "soft-a64",
                    "aarch64",
                    "linux/arm64",
                    vec![
                        "--el1-elf".to_string(),
                        fake_elf.to_string_lossy().into_owned(),
                        "--soft-rootfs-map".to_string(),
                        rootfs_map.to_string_lossy().into_owned(),
                    ],
                )
            }
            _ => return,
        };

    // Fake carrick fixture exercising all 4 diagnostic shapes through the real CLI:
    // - fixture-match: clean pass -> no transcript written, absent from failures.md
    // - fixture-fail: >64 KiB stdout, OSError on stderr, >70 KiB census blob with refusals, exit 1
    // - fixture-fatal: CARRICK_LAST_FATAL line without leading newline + SIGABRT
    // - fixture-hang: declared 1s timeout (2s at scale 2.0) -> hung + timed_out transcript
    let fake_bin = dir.path().join("fake-carrick");
    let script = format!(
        r#"#!/bin/sh
set -eu
case "$*" in
  *fixture-match*)
    printf 'TAP version 13\n1..1\nok 1 - passes\n'
    printf '%s\n' 'CARRICK_SYSCALL_CENSUS {{"refusal_evidence":{{"schema":1,"isa":"{isa}","complete":true,"rows":[]}}}}' >&2
    exit 0
    ;;
  *fixture-fail*)
    python3 -c 'import sys; sys.stdout.write("A" * 70000 + "\nTAIL-STDOUT-MARKER\n")'
    printf 'Traceback (most recent call last):\n  File "test_socket.py", line 1\nOSError: [Errno 38] Function not implemented\n' >&2
    python3 -c 'import json, sys; pad = "z" * 72000; doc = {{"refusal_evidence": {{"schema": 1, "isa": "{isa}", "complete": True, "rows": [{{"nr": 257, "caller": "native_child", "refused": 12, "venue_refused": 0, "allowlisted": True}}, {{"nr": 275, "caller": "root", "refused": 4, "venue_refused": 1, "allowlisted": False}}]}}, "pad": pad}}; sys.stderr.write("CARRICK_SYSCALL_CENSUS " + json.dumps(doc) + "\n")'
    exit 1
    ;;
  *fixture-fatal*)
    printf 'partial-guest-stderrcarrick fatal [hvpatch::mm]: bad slot 0xdead\n' >&2
    kill -ABRT $$
    ;;
  *fixture-hang*)
    printf 'still waiting on futex\n'
    exec sleep 10
    ;;
esac
exit 2
"#
    );
    fs::write(&fake_bin, script).unwrap();
    let mut perms = fs::metadata(&fake_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_bin, perms).unwrap();

    let digest = "0".repeat(64);
    let image = format!("localhost:5005/fixture@sha256:{digest}");
    let manifest = dir.path().join("suites.toml");
    let cache = dir.path().join("oracle.jsonl");
    let mut specs = String::new();
    let mut rows = String::new();
    for &(name, timeout_s) in &[
        ("fixture-match", 30u64),
        ("fixture-fail", 30u64),
        ("fixture-fatal", 30u64),
        ("fixture-hang", 1u64),
    ] {
        specs.push_str(&format!(
            r#"
[[suite]]
name = "{name}"
ecosystem = "node"
image = "{image}"
cmd = ["{name}"]
verdict = "tap"
tier = "full"
weight = "light"
timeout_s = {timeout_s}
carrick_flags = ["--fs", "host"]
"#
        ));
        let key = format!(
            r#"{{"docker_platform":"{platform}","image":"{image}","cmd":["{name}"],"docker_flags":[],"entrypoint":null,"bind_mounts":[],"env":[],"workdir":null,"verdict":"tap","parser_profile":"suiteboard-v1","timeout_s":{timeout_s}}}"#
        );
        rows.push_str(
            &serde_json::json!({
                "name": name,
                "key": key,
                "elapsed_ms": 200,
                "served_ordinals": [],
                "result": {
                    "result": "success",
                    "totals": {"n": 1, "passed": 1, "failed": 0, "broken": 0, "skipped": 0},
                    "ids": {"tap:1:passes#1": "ok"}
                }
            })
            .to_string(),
        );
        rows.push('\n');
    }
    fs::write(&manifest, specs).unwrap();
    fs::write(&cache, rows).unwrap();

    let shard_out = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args([
            "--lane",
            lane,
            "--local-timeout-scale",
            "2.0",
            "--tier",
            "full",
            "--runs",
            "1",
            "--shard",
            "1/1",
            "--workers",
            "1",
            "--no-image-refresh",
            "--require-cached-oracle",
        ])
        .args(&extra_flags)
        .arg("--carrick-bin")
        .arg(&fake_bin)
        .arg("--manifest")
        .arg(&manifest)
        .arg("--oracle-cache")
        .arg(&cache)
        .arg("--jsonl")
        .arg(&shard1)
        .arg("--transcript-dir")
        .arg(&transcripts_dir)
        .output()
        .unwrap();
    let shard_stderr = String::from_utf8_lossy(&shard_out.stderr);
    assert_eq!(shard_out.status.code(), Some(1), "stderr: {shard_stderr}");

    // Match row must NOT produce a transcript artifact.
    assert!(
        !transcripts_dir.join("fixture-match.json").exists(),
        "match row must not write a transcript artifact"
    );

    // Non-match rows must each produce a bounded transcript artifact.
    let fail_art: Value = serde_json::from_slice(
        &fs::read(transcripts_dir.join("fixture-fail.json")).expect("fixture-fail transcript"),
    )
    .unwrap();
    assert_eq!(fail_art["schema"], "carrick.transcript.v1");
    assert_eq!(fail_art["exit_code"], 1);
    assert!(fail_art["signal"].is_null());
    assert_eq!(fail_art["timed_out"], false);
    assert_eq!(fail_art["stdout"]["truncated"], true);
    let stdout_tail = fail_art["stdout"]["tail"].as_str().unwrap();
    assert_eq!(
        stdout_tail.len(),
        carrick_conformance::diagnostics::MAX_TRANSCRIPT_TAIL_BYTES
    );
    assert!(stdout_tail.ends_with("TAIL-STDOUT-MARKER\n"));
    // The 72 KiB CARRICK_SYSCALL_CENSUS line must have been stripped before
    // tail bounding, leaving guest stderr untruncated and readable.
    assert_eq!(fail_art["stderr"]["truncated"], false);
    let stderr_tail = fail_art["stderr"]["tail"].as_str().unwrap();
    assert!(stderr_tail.contains("OSError: [Errno 38] Function not implemented"));
    assert!(!stderr_tail.contains("CARRICK_SYSCALL_CENSUS"));
    let fail_refusals = fail_art["refusals"].as_array().unwrap();
    assert_eq!(fail_refusals.len(), 2);
    assert_eq!(fail_refusals[0]["nr"], 257);
    assert_eq!(fail_refusals[0]["total"], 12);
    assert_eq!(fail_refusals[1]["nr"], 275);
    assert_eq!(fail_refusals[1]["total"], 5);
    assert_eq!(fail_refusals[1]["venue_refused"], 1);

    let fatal_art: Value = serde_json::from_slice(
        &fs::read(transcripts_dir.join("fixture-fatal.json")).expect("fixture-fatal transcript"),
    )
    .unwrap();
    assert!(fatal_art["exit_code"].is_null());
    assert_eq!(fatal_art["signal"], libc::SIGABRT);
    assert_eq!(fatal_art["signal_name"], "SIGABRT");
    assert_eq!(fatal_art["fatal"]["domain"], "hvpatch::mm");
    assert_eq!(fatal_art["fatal"]["message"], "bad slot 0xdead");

    let hang_art: Value = serde_json::from_slice(
        &fs::read(transcripts_dir.join("fixture-hang.json")).expect("fixture-hang transcript"),
    )
    .unwrap();
    assert_eq!(hang_art["verdict"], "hung");
    assert_eq!(hang_art["timed_out"], true);
    assert!(
        hang_art["stdout"]["tail"]
            .as_str()
            .unwrap()
            .contains("still waiting on futex")
    );

    // Run `--merge-shards --failures-md` and verify both merged JSONL and failures.md.
    let merge_out = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args(["--allow-partial-shards", "--merge-shards"])
        .arg(&shard1)
        .arg("--jsonl")
        .arg(&merged)
        .arg("--failures-md")
        .arg(&failures_md)
        .output()
        .unwrap();
    let merge_stderr = String::from_utf8_lossy(&merge_out.stderr);
    assert_eq!(merge_out.status.code(), Some(1), "stderr: {merge_stderr}");

    let observations: Vec<Value> = fs::read_to_string(&merged)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(observations.len(), 4);
    let m_row = observations
        .iter()
        .find(|r| r["name"] == "fixture-match")
        .unwrap();
    assert_eq!(m_row["verdict"], "match");
    assert!(m_row.get("diagnostics").is_none());
    assert!(m_row.get("refusals").is_none());

    let f_row = observations
        .iter()
        .find(|r| r["name"] == "fixture-fail")
        .unwrap();
    assert_eq!(f_row["verdict"], "incomplete");
    assert_eq!(
        f_row["diagnostics"]["transcript_path"],
        "transcripts/fixture-fail.json"
    );
    assert_eq!(f_row["refusals"][0]["nr"], 257);

    let md = fs::read_to_string(&failures_md).expect("failures.md written");
    assert!(md.contains("Non-match rows: **3 / 4**"), "{md}");
    assert!(md.contains("Rows with `CARRICK_LAST_FATAL`: **1**"), "{md}");
    assert!(md.contains("Rows with syscall refusals: **1**"), "{md}");
    assert!(
        md.contains(&format!("| {isa} | 257 | native_child | 1 | 12 | yes |")),
        "{md}"
    );
    assert!(
        md.contains(&format!("| {isa} | 275 | root | 1 | 5 | no |")),
        "{md}"
    );
    assert!(
        md.contains(&format!(
            "| `fixture-fail` | `incomplete` (none, exit 1) | `OSError: [Errno 38] Function not implemented` | {isa}:257(child)x12, {isa}:275(root)x5(v=1) |"
        )),
        "{md}"
    );
    assert!(
        md.contains(
            "| `fixture-fatal` | `carrick_crash` (none, fatal, SIGABRT) | `carrick fatal [hvpatch::mm]: bad slot 0xdead` | — |"
        ),
        "{md}"
    );
    assert!(
        md.contains("| `fixture-hang` | `hung` (truncated, timeout) |"),
        "{md}"
    );
    assert!(
        !md.contains("fixture-match"),
        "Match row must not appear in failures.md: {md}"
    );

    // Verdict invariance witness: running the exact same 4-row suite WITHOUT
    // `--shard` / `--transcript-dir` / `--failures-md` must produce the same
    // CLI exit code and identical per-row verdicts, gating flags, totals,
    // pairs, and diffs — diagnostics never alter pass/fail verdicts.
    let plain_jsonl = dir.path().join("plain.jsonl");
    let plain_out = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args([
            "--lane",
            lane,
            "--local-timeout-scale",
            "2.0",
            "--tier",
            "full",
            "--runs",
            "1",
            "--workers",
            "1",
            "--no-image-refresh",
            "--require-cached-oracle",
        ])
        .args(&extra_flags)
        .arg("--carrick-bin")
        .arg(&fake_bin)
        .arg("--manifest")
        .arg(&manifest)
        .arg("--oracle-cache")
        .arg(&cache)
        .arg("--jsonl")
        .arg(&plain_jsonl)
        .output()
        .unwrap();
    let plain_stderr = String::from_utf8_lossy(&plain_out.stderr);
    assert_eq!(
        plain_out.status.code(),
        shard_out.status.code(),
        "CLI exit code must be identical with vs without transcripts/failures.md: plain={plain_stderr}"
    );
    assert!(
        !dir.path().join("transcripts").exists(),
        "non-sharded run without --transcript-dir must not write transcripts/"
    );
    let mut plain_rows: Vec<Value> = fs::read_to_string(&plain_jsonl)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    plain_rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let mut merged_rows = observations.clone();
    merged_rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    assert_eq!(plain_rows.len(), merged_rows.len());
    for (plain, with_diag) in plain_rows.iter().zip(merged_rows.iter()) {
        for field in [
            "name",
            "verdict",
            "gating",
            "carrick",
            "docker",
            "pairs",
            "new_diffs",
            "known_diffs",
        ] {
            assert_eq!(
                plain[field], with_diag[field],
                "field `{field}` changed for row {} when diagnostics were enabled",
                plain["name"]
            );
        }
    }
}
