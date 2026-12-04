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

#[test]
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn soft_a64_shard_bounds_hanging_row_and_writes_results() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let fake_bin = dir.path().join("fake-carrick");
    fs::write(
        &fake_bin,
        r#"#!/bin/sh
set -eu
case "$*" in
  *fixture-hang*) exec sleep 5 ;;
esac
printf 'TAP version 13\n1..1\nok 1 - passes after hang\n'
printf '%s\n' 'CARRICK_SYSCALL_CENSUS {"refusal_evidence":{"schema":1,"isa":"aarch64","complete":true,"rows":[]}}' >&2
exit 0
"#,
    )
    .unwrap();
    let mut perms = fs::metadata(&fake_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_bin, perms).unwrap();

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

    let manifest = dir.path().join("suites.toml");
    let cache = dir.path().join("oracle.jsonl");
    let results = dir.path().join("shard-1.jsonl");
    let mut specs = String::new();
    let mut rows = String::new();
    for name in ["fixture-hang", "fixture-pass"] {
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
timeout_s = 300
carrick_flags = ["--fs", "host"]
"#
        ));
        let key = format!(
            r#"{{"docker_platform":"linux/arm64","image":"{image}","cmd":["{name}"],"docker_flags":[],"entrypoint":null,"bind_mounts":[],"env":[],"workdir":null,"verdict":"tap","parser_profile":"suiteboard-v1","timeout_s":300}}"#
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
                    "ids": {"tap:1:passes after hang#1": "ok"}
                }
            })
            .to_string(),
        );
        rows.push('\n');
    }
    fs::write(&manifest, specs).unwrap();
    fs::write(&cache, rows).unwrap();

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let started = std::time::Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_carrick-conformance"))
        .current_dir(&repo_root)
        .args([
            "--lane",
            "soft-a64",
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

    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "hanging row was not killed at 1s cap (elapsed {elapsed:?}): {stderr}"
    );
    assert!(
        results.with_extension("header.json").exists(),
        "shard header must be written: {stderr}"
    );

    let observations: Vec<Value> = fs::read_to_string(&results)
        .unwrap_or_else(|e| panic!("shard results missing ({e}): {stderr}"))
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        observations.len(),
        2,
        "both rows must be recorded: {stderr}"
    );

    let hang = observations
        .iter()
        .find(|row| row["name"] == "fixture-hang")
        .expect("fixture-hang row");
    assert_eq!(hang["verdict"], "hung", "{hang}");
    assert_eq!(hang["carrick"]["result"], "truncated", "{hang}");
    assert!(
        hang["perf"]["carrick_ms"].as_u64().unwrap_or(u64::MAX) < 4_000,
        "hang row should be cut off near 1s cap: {hang}"
    );

    let pass = observations
        .iter()
        .find(|row| row["name"] == "fixture-pass")
        .expect("fixture-pass row");
    assert_eq!(pass["verdict"], "match", "{pass}");
    assert_eq!(pass["carrick"]["result"], "success", "{pass}");
}

#[test]
#[ignore = "requires /dev/kvm: run with --ignored on a KVM host"]
fn suiteboard_shard_bounds_hanging_row_and_writes_results() {
    use std::os::unix::fs::PermissionsExt as _;

    assert!(
        std::path::Path::new("/dev/kvm").exists(),
        "suiteboard live fixture requires /dev/kvm: run it on a KVM host, never skip silently"
    );

    let dir = tempfile::tempdir().unwrap();
    let fake_bin = dir.path().join("fake-carrick");
    fs::write(
        &fake_bin,
        r#"#!/bin/sh
set -eu
case "$*" in
  *fixture-hang*) exec sleep 5 ;;
esac
printf 'TAP version 13\n1..1\nok 1 - passes after hang\n'
printf '%s\n' 'CARRICK_SYSCALL_CENSUS {"refusal_evidence":{"schema":1,"isa":"x86_64","complete":true,"rows":[]}}' >&2
exit 0
"#,
    )
    .unwrap();
    let mut perms = fs::metadata(&fake_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_bin, perms).unwrap();

    let digest = "0".repeat(64);
    let image = format!("localhost:5005/fixture@sha256:{digest}");
    let manifest = dir.path().join("suites.toml");
    let cache = dir.path().join("oracle.jsonl");
    let results = dir.path().join("shard-1.jsonl");
    let mut specs = String::new();
    let mut rows = String::new();
    for name in ["fixture-hang", "fixture-pass"] {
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
timeout_s = 300
carrick_flags = ["--fs", "host"]
"#
        ));
        let key = format!(
            r#"{{"docker_platform":"linux/amd64","image":"{image}","cmd":["{name}"],"docker_flags":[],"entrypoint":null,"bind_mounts":[],"env":[],"workdir":null,"verdict":"tap","parser_profile":"suiteboard-v1","timeout_s":300}}"#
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
                    "ids": {"tap:1:passes after hang#1": "ok"}
                }
            })
            .to_string(),
        );
        rows.push('\n');
    }
    fs::write(&manifest, specs).unwrap();
    fs::write(&cache, rows).unwrap();

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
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

    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "hanging row was not killed at 1s cap (elapsed {elapsed:?}): {stderr}"
    );
    assert!(
        results.with_extension("header.json").exists(),
        "shard header must be written: {stderr}"
    );

    let observations: Vec<Value> = fs::read_to_string(&results)
        .unwrap_or_else(|e| panic!("shard results missing ({e}): {stderr}"))
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        observations.len(),
        2,
        "both rows must be recorded: {stderr}"
    );

    let hang = observations
        .iter()
        .find(|row| row["name"] == "fixture-hang")
        .expect("fixture-hang row");
    assert_eq!(hang["verdict"], "hung", "{hang}");
    assert_eq!(hang["carrick"]["result"], "truncated", "{hang}");
    assert!(
        hang["perf"]["carrick_ms"].as_u64().unwrap_or(u64::MAX) < 4_000,
        "hang row should be cut off near 1s cap: {hang}"
    );

    let pass = observations
        .iter()
        .find(|row| row["name"] == "fixture-pass")
        .expect("fixture-pass row");
    assert_eq!(pass["verdict"], "match", "{pass}");
    assert_eq!(pass["carrick"]["result"], "success", "{pass}");
}
