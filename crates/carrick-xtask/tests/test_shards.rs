#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/cargo_env.rs"]
mod cargo_env;

use std::ffi::OsStr;
use std::process::Command;

fn clean_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    cargo_env::clean_cargo_env(&mut command);
    command
}

fn check(shards: &str) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("justfile"),
        format!(
            "test:\n    cargo --locked --offline test -p one --lib -- --skip serial_host\n    env RUST_TEST_THREADS=1 cargo --locked --offline test -p one --lib serial_host\n{shards}"
        ),
    )
    .unwrap();
    clean_command(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["--root", dir.path().to_str().unwrap(), "check-test-shards"])
        .output()
        .unwrap()
}

#[test]
fn reordered_shards_preserve_exact_commands_and_serial_environment() {
    let result = check(
        "test-shard-a:\n    env RUST_TEST_THREADS=1 cargo --locked --offline test -p one --lib serial_host\ntest-shard-b:\n    cargo --locked --offline test -p one --lib -- --skip serial_host\n",
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn missing_duplicate_filtered_or_unserialized_tests_are_rejected() {
    let parallel = "    cargo --locked --offline test -p one --lib -- --skip serial_host\n";
    let serial =
        "    env RUST_TEST_THREADS=1 cargo --locked --offline test -p one --lib serial_host\n";
    for body in [
        parallel.to_string(),
        format!("{parallel}{serial}{serial}"),
        format!(
            "{parallel}    env RUST_TEST_THREADS=1 cargo --locked --offline test -p one --lib serial_host -- --skip lost_test\n"
        ),
        format!("{parallel}    cargo --locked --offline test -p one --lib serial_host\n"),
        format!(
            "{parallel}    env RUST_TEST_THREADS=2 cargo --locked --offline test -p one --lib serial_host\n"
        ),
    ] {
        let result = check(&format!("test-shard-a:\n{body}"));
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("shard coverage differs"),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn failed_recipe_is_not_treated_as_empty_coverage() {
    let result = check("test-shard-a:\n    false\n");
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("recipe test-shard-a failed"));
}

#[test]
fn every_shard_is_required_in_hosted_ci_and_union_check_runs_on_linux() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let documents = yaml_rust2::YamlLoader::load_from_str(&workflow).unwrap();
    let jobs = &documents[0]["jobs"];
    let needs = jobs["ci-ok"]["needs"].as_vec().unwrap();
    let shards = carrick_xtask::test_shards::shard_recipes(&root).unwrap();
    let mut macos_shards = Vec::new();
    let macos_jobs = ["macos-unit-a", "macos-unit-b"];
    assert_eq!(
        jobs.as_hash()
            .unwrap()
            .keys()
            .filter(|key| key
                .as_str()
                .is_some_and(|job| job.starts_with("macos-unit-")))
            .count(),
        macos_jobs.len()
    );
    for job in macos_jobs {
        assert!(
            needs.iter().any(|v| v.as_str() == Some(job)),
            "ci-ok must require {job}"
        );
        assert_eq!(
            jobs[job]["runs-on"].as_str(),
            Some("${{ fromJSON(needs.changes.outputs.macos_runner) }}")
        );
        let steps = jobs[job]["steps"].as_vec().unwrap();
        let job_shards: Vec<_> = steps
            .iter()
            .filter_map(|step| step["run"].as_str())
            .filter_map(|line| {
                line.trim()
                    .strip_prefix("just lease carrick just ci-macos-test ")
            })
            .flat_map(str::split_whitespace)
            .map(str::to_owned)
            .collect();
        assert!(!job_shards.is_empty(), "{job} must run unit shards");
        macos_shards.extend(job_shards);
        assert!(
            steps
                .iter()
                .any(|s| s["with"]["shared-key"].as_str() == Some("${{ github.job }}-debug-v2"))
        );
    }
    macos_shards.sort();
    assert_eq!(
        macos_shards, shards,
        "macOS must run every shard exactly once"
    );
    let arm_inventory = jobs["arm-test-list"]["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .filter_map(|step| step["run"].as_str())
        .find(|run| run.starts_with("just lease carrick just xtask test-list "))
        .expect("arm-test-list must produce the ARM inventory");
    let mut inventory_shards: Vec<_> = arm_inventory
        .split_whitespace()
        .zip(arm_inventory.split_whitespace().skip(1))
        .filter_map(|(flag, value)| (flag == "--recipe").then_some(value))
        .collect();
    inventory_shards.sort_unstable();
    assert_eq!(
        inventory_shards, shards,
        "ARM inventory must list every unit shard exactly once"
    );
    // The Linux unit lane (#2809) runs every shard on hosted arm64 and x86_64
    // runners. With the macOS jobs off it is the only job running the unit set.
    for (job, runner, next) in [
        ("linux-unit-arm", "ubuntu-24.04-arm", "linux-unit-x86"),
        ("linux-unit-x86", "ubuntu-latest", "el1-native-tests"),
    ] {
        assert!(
            needs.iter().any(|v| v.as_str() == Some(job)),
            "ci-ok must require {job}"
        );
        let body = &jobs[job];
        assert_eq!(
            body["strategy"]["matrix"]["shard"]
                .as_vec()
                .unwrap_or_else(|| panic!("{job} shard matrix"))
                .iter()
                .map(|v| format!("test-shard-{}", v.as_str().unwrap()))
                .collect::<Vec<_>>(),
            shards,
            "{job} must run every test-shard-* recipe"
        );
        assert_eq!(body["strategy"]["fail-fast"].as_bool(), Some(false));
        assert_eq!(body["runs-on"].as_str(), Some(runner), "{job}");
        assert!(
            body["steps"]
                .as_vec()
                .unwrap()
                .iter()
                .any(|s| s["run"].as_str() == Some("just test-shard-${{ matrix.shard }}")),
            "{job} must run the shard recipe itself"
        );
        // carrick-xtask's fixtures tests refuse an ambient CARGO_BUILD_JOBS.
        let text = workflow
            .split(&format!("\n  {job}:\n"))
            .nth(1)
            .and_then(|rest| rest.split(&format!("\n  {next}:\n")).next())
            .unwrap_or_else(|| panic!("{job} job text"));
        assert!(
            !text.lines().any(
                |line| !line.trim_start().starts_with('#') && line.contains("CARGO_BUILD_JOBS")
            ),
            "{job} must not set CARGO_BUILD_JOBS"
        );
    }
    // Only same-repo pull_request jobs and merge groups (whose code is
    // already same-repo) may reach a self-hosted macOS runner; forks and
    // cache-saving push/schedule stay hosted (#650; merge groups moved by the
    // owner on 2026-11-04, #231, while hosted macos-15 starved them, #1603).
    // Merge groups get their own label, carrick-macos-queue, which PR jobs
    // never request, so PR CI can't starve the queue (owner, 2026-11-09:
    // "the merge queue takes precedence", #231; #1975).
    let runner = jobs["changes"]["outputs"]["macos_runner"].as_str().unwrap();
    assert_eq!(
        runner,
        "${{ github.event_name == 'merge_group' && '[\"self-hosted\",\"macOS\",\"ARM64\",\"carrick-macos-queue\"]' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository) && '[\"self-hosted\",\"macOS\",\"ARM64\",\"carrick-macos-ci\"]' || '\"macos-15\"' }}",
        "changes.outputs.macos_runner: merge groups -> carrick-macos-queue only; same-repo PRs -> carrick-macos-ci; everything else hosted macos-15"
    );
    assert!(
        !runner
            .split("carrick-macos-queue")
            .nth(1)
            .is_some_and(|rest| rest.contains("merge_group")),
        "no other branch of macos_runner may send merge groups elsewhere: {runner}"
    );
    assert_eq!(
        jobs["macos-authority"]["runs-on"].as_str(),
        Some("${{ fromJSON(needs.changes.outputs.macos_runner) }}"),
        "macos-authority follows the same runner choice"
    );
    let job = "lint-gates";
    assert!(
        jobs[job]["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .any(|s| s["run"].as_str() == Some("just check-test-shards")),
        "{job} must check both hosts' shard unions"
    );
    assert!(
        !jobs["macos-clippy"]["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .any(|s| s["run"]
                .as_str()
                .is_some_and(|r| r.contains("check-test-shards")))
    );
    assert!(
        !jobs["lint-domains"]["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .any(|s| s["run"].as_str() == Some("just check-test-shards"))
    );
    assert!(
        needs.iter().any(|v| v.as_str() == Some("lint-gates")),
        "ci-ok must require lint-gates"
    );
    assert!(
        needs.iter().any(|v| v.as_str() == Some("lint-domains")),
        "ci-ok must require lint-domains"
    );
    for job in [
        "lint-clippy",
        "macos-authority",
        "loom",
        "xtask-tests-build",
    ] {
        assert!(
            needs.iter().any(|v| v.as_str() == Some(job)),
            "ci-ok must require {job}"
        );
    }
    assert_eq!(jobs["loom"]["strategy"]["fail-fast"].as_bool(), Some(false));
    assert_eq!(
        jobs["loom"]["strategy"]["matrix"]["shard"]
            .as_vec()
            .unwrap()
            .len(),
        2
    );
    let runs = |job: &str, command: &str| {
        jobs[job]["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .any(|s| s["run"].as_str() == Some(command))
    };
    assert!(runs("linux-doc", "just check-fuzz"));
    assert!(!runs("macos-build", "just check-fuzz"));
    assert!(!runs("macos-build", "just lease carrick just check-fuzz"));
    assert!(
        runs("macos-build", "just lease carrick just doc"),
        "macOS cfg documentation must retain native coverage"
    );
    assert!(
        runs(
            "macos-clippy",
            "just lease carrick just xtask authority-debt"
        ),
        "PR and nightly macOS census must remain in macos-clippy"
    );
    let census = jobs["macos-clippy"]["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .find(|s| s["run"].as_str() == Some("just lease carrick just xtask authority-debt"))
        .unwrap();
    assert_eq!(
        census["if"].as_str(),
        Some("${{ !cancelled() && github.event_name != 'merge_group' }}")
    );
    assert!(
        runs(
            "macos-authority",
            "just lease carrick just xtask authority-debt"
        ),
        "compiled macOS authority profiles cannot be replaced by Linux discovery"
    );
}

#[test]
fn linux_check_rejects_missing_macos_only_selection() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("justfile"),
        r#"
host := env("CARRICK_TEST_CAPTURE_HOST", os())
test:
    #!/usr/bin/env bash
    if [ "{{host}}" = "macos" ]; then
        cargo --locked --offline test -p macos-only --lib
    else
        cargo --locked --offline test -p linux-only --lib
    fi
test-shard-a:
    cargo --locked --offline test -p linux-only --lib
"#,
    )
    .unwrap();
    let output = clean_command(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["--root", dir.path().to_str().unwrap(), "check-test-shards"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "macOS selections were not checked on Linux"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("shard coverage differs"));
}

#[cfg(target_os = "linux")]
#[test]
fn capture_owns_its_helper_when_a_build_replaces_the_running_binary() {
    let binary = std::path::Path::new(env!("CARGO_BIN_EXE_carrick-xtask"));
    // A hardlink preserves this test's unlinked-running-inode scenario. Keep
    // it on the executable's filesystem so temp-directory mounts cannot EXDEV.
    let dir = tempfile::Builder::new()
        .prefix("xtask-replacement-")
        .tempdir_in(binary.parent().unwrap())
        .unwrap();
    let executable = dir.path().join("xtask");
    std::fs::hard_link(binary, &executable).unwrap();
    std::fs::write(dir.path().join("justfile"), "test:\n    rm -f \"$CARRICK_TEST_EXECUTABLE\"\n    cargo --locked --offline test -p one --lib\nlanes:\n    cargo --locked --offline test -p one --lib\ntest-shard-a:\n    cargo --locked --offline run -p carrick-xtask -- test-batch lanes\n").unwrap();
    let output = clean_command(&executable)
        .current_dir(dir.path())
        .args(["check-test-shards"])
        .env("CARRICK_TEST_EXECUTABLE", &executable)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn merging_shards_into_test_batch_with_differing_features_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("alpha/src")).unwrap();
    std::fs::create_dir_all(dir.path().join("beta/src")).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"alpha\", \"beta\"]\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\ndefault = []\nhost-test = []\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("alpha/src/lib.rs"), "").unwrap();
    std::fs::write(
        dir.path().join("beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dev-dependencies]\nalpha = { path = \"../alpha\", features = [\"host-test\"] }\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("beta/src/lib.rs"), "").unwrap();
    std::fs::write(
        dir.path().join("justfile"),
        r#"
test:
    cargo --locked --offline test -p alpha --lib
    cargo --locked --offline test -p beta --lib

batched:
    cargo --locked --offline test -p alpha --lib
    cargo --locked --offline test -p beta --lib

test-shard-a:
    cargo --locked --offline run -p carrick-xtask -- test-batch batched
"#,
    )
    .unwrap();

    let output = clean_command(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["--root", dir.path().to_str().unwrap(), "check-test-shards"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "batching alpha with beta must fail when beta dev-dependencies enable alpha/host-test"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("shard per-binary feature sets differ")
            && stderr.contains("alpha/host-test"),
        "expected per-binary feature diff naming alpha/host-test, got: {stderr}"
    );
}

#[test]
fn workspace_shard_capture_is_independent_of_hostile_cargo_settings() {
    cargo_env::assert_hostile_cargo_test(
        "workspace_test_and_shards_agree_including_unconditional_kernel_control",
    );
}

#[test]
fn workspace_test_and_shards_agree_including_unconditional_kernel_control() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = clean_command(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["--root", root.to_str().unwrap(), "check-test-shards"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn workspace_capture_with_artifact_and_no_cargo_environment() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let directory = tempfile::tempdir().unwrap();
    let artifact = directory.path().join("xtask artifact");
    carrick_test_support::executable::copy_executable(
        env!("CARGO_BIN_EXE_carrick-xtask"),
        &artifact,
        0o755,
    );
    let output = clean_command(&artifact)
        .args(["--root", root.to_str().unwrap(), "check-test-shards"])
        .env("CARRICK_XTASK_BIN", &artifact)
        .env_remove("CARGO")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn capture_refuses_unlocked_or_online_cargo_before_execution() {
    for invocation in [
        "cargo test",
        "env CARGO_NET_OFFLINE=false cargo test --locked",
        "cargo test --offline",
        "cargo test -- --locked --offline",
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("justfile"),
            format!("test:\n    {invocation}\ntest-shard-a:\n    {invocation}\n"),
        )
        .unwrap();
        let output = clean_command(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args(["--root", dir.path().to_str().unwrap(), "check-test-shards"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted {invocation}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("refusing cargo spawn"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn cache_preparation_failure_is_infrastructure_and_offline_gate_never_fetches() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let fixture = root.join("fixtures/probe");
    std::fs::create_dir_all(&fixture).unwrap();
    std::fs::write(fixture.join("Cargo.toml"), "[workspace]\n").unwrap();
    std::fs::write(fixture.join("Cargo.lock"), "version = 4\n").unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let cargo = bin.join("cargo");
    let log = dir.path().join("calls");
    carrick_test_support::executable::write_executable(
        &cargo,
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CALL_LOG\"\necho 'missing registry cache' >&2\nexit 101\n",
    );
    // The fixture-only fake repository needs a real index for --prepare's scan.
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .arg(&root)
            .status()
            .unwrap()
            .success()
    );
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/check-fixture-lockfiles.sh");
    let path = std::env::join_paths(
        std::iter::once(bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let run = |prepare: bool| {
        let mut command = clean_command("bash");
        command.arg(&script);
        if prepare {
            command.arg("--prepare");
        }
        command
            .arg(&root)
            .env("PATH", &path)
            .env("CALL_LOG", &log)
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_PREPARE_RETRY_DELAY", "0")
            .output()
            .unwrap()
    };
    let preparation = run(true);
    assert_eq!(preparation.status.code(), Some(75));
    assert!(
        String::from_utf8_lossy(&preparation.stderr).contains("::error title=Infrastructure::")
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    // 1 offline attempt + 3 bounded online attempts (default max attempts).
    assert_eq!(calls.lines().count(), 4);
    assert!(
        calls
            .lines()
            .next()
            .unwrap()
            .starts_with("fetch --locked --offline")
    );
    for attempt in calls.lines().skip(1) {
        assert!(attempt.starts_with("fetch --locked --manifest-path"));
    }
    std::fs::write(&log, "").unwrap();
    assert!(!run(false).status.success());
    let calls = std::fs::read_to_string(&log).unwrap();
    assert_eq!(calls.lines().count(), 1);
    assert!(calls.starts_with("metadata --locked --format-version"));
}

#[test]
fn cache_preparation_repairs_missing_fixture_crate_and_tolerates_transient_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let fixture = root.join("crates/carrick-conformance-next/tests/fixtures/elf-exec-errno");
    std::fs::create_dir_all(&fixture).unwrap();
    std::fs::create_dir_all(root.join("fixtures/probe")).unwrap();
    std::fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
    std::fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();
    std::fs::write(root.join("fixtures/probe/Cargo.toml"), "[workspace]\n").unwrap();
    std::fs::write(root.join("fixtures/probe/Cargo.lock"), "version = 4\n").unwrap();
    std::fs::write(fixture.join("Cargo.toml"), "[workspace]\n").unwrap();
    std::fs::write(fixture.join("Cargo.lock"), "version = 4\n").unwrap();

    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }

    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let cargo = bin.join("cargo");
    let log = dir.path().join("calls");
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    // Root and probe are already warm; elf-exec-errno is missing from the restored cache,
    // and its first online fetch times out (simulating static.crates.io 30s timeout).
    carrick_test_support::executable::write_executable(
        &cargo,
        r#"#!/bin/sh
set -eu
printf '%s retry=%s offline=%s\n' "$*" "${CARGO_NET_RETRY:-unset}" "${CARGO_NET_OFFLINE:-unset}" >> "$CALL_LOG"
manifest=""
offline=0
for arg in "$@"; do
  if [ "$arg" = "--offline" ]; then
    offline=1
  elif [ "${prev:-}" = "--manifest-path" ]; then
    manifest="$arg"
  fi
  prev="$arg"
done
case "$manifest" in
  */elf-exec-errno/Cargo.toml)
    if [ "$offline" = 1 ]; then
      if [ -f "$STATE_DIR/elf-exec-errno.cached" ]; then
        exit 0
      fi
      echo "error: no matching package named \`libc\` found (offline)" >&2
      exit 101
    fi
    if [ ! -f "$STATE_DIR/elf-exec-errno.timed_out" ]; then
      : > "$STATE_DIR/elf-exec-errno.timed_out"
      echo "error: failed to download libc v0.2.190: [28] Timeout was reached" >&2
      exit 101
    fi
    : > "$STATE_DIR/elf-exec-errno.cached"
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
    );

    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/check-fixture-lockfiles.sh");
    let path = std::env::join_paths(
        std::iter::once(bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();

    let run = || {
        clean_command("bash")
            .arg(&script)
            .arg("--prepare")
            .arg(&root)
            .env("PATH", &path)
            .env("CALL_LOG", &log)
            .env("STATE_DIR", &state)
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_PREPARE_RETRY_DELAY", "0")
            .output()
            .unwrap()
    };

    // First run: transient timeout on elf-exec-errno is retried and repaired.
    let first = run();
    assert!(
        first.status.success(),
        "transient registry timeout must be retried, not eject the job:\nstderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    let elf_online: Vec<&str> = calls
        .lines()
        .filter(|line| line.contains("elf-exec-errno/Cargo.toml") && line.contains("offline=false"))
        .collect();
    assert_eq!(
        elf_online.len(),
        2,
        "expected 1 timed-out online attempt + 1 retry:\n{calls}"
    );
    assert!(
        elf_online.iter().all(|line| !line.contains("retry=0")),
        "online fetch must not disable CARGO_NET_RETRY:\n{calls}"
    );

    // Second run: cache is now repaired; every manifest succeeds 100% offline.
    std::fs::write(&log, "").unwrap();
    let second = run();
    assert!(second.status.success());
    let calls_after = std::fs::read_to_string(&log).unwrap();
    assert!(
        !calls_after.contains("offline=false"),
        "repaired cache must satisfy all manifests offline:\n{calls_after}"
    );
}

#[test]
fn fixture_lockfile_gate_rejects_missing_nested_lock_before_cargo() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("crates/backend/fixtures/probe");
    std::fs::create_dir_all(&fixture).unwrap();
    std::fs::write(fixture.join("Cargo.toml"), "[workspace]\n").unwrap();
    let output = clean_command("bash")
        .arg(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../scripts/check-fixture-lockfiles.sh"),
        )
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing lockfile:"));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("crates/backend/fixtures/probe/Cargo.toml")
    );
}

/// Every `rust-toolchain.toml` target installs on every host, the Mac gate
/// runners included, so a target only one Linux job uses is declared by that
/// job instead (#2854). The host authority census pins its Linux profiles to
/// one triple: the host on x86_64 Linux, a cross target on Linux arm64. Its
/// live test (`authority_debt`'s `cfg(target_os = "linux")` case) needs that
/// triple's `rust-std` only on `linux-unit-arm`.
#[test]
fn census_linux_triple_installs_only_on_the_arm64_unit_lane() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let census =
        std::fs::read_to_string(root.join("scripts/migrate/check-host-authority-transitions.py"))
            .unwrap();
    let triple = census
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("\"linux\": \"")?
                .strip_suffix("\",")
        })
        .expect("the census's HOST_TRIPLES names a linux triple");
    let pin: toml::Table = std::fs::read_to_string(root.join("rust-toolchain.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let targets = pin["toolchain"]["targets"].as_array().unwrap();
    assert!(
        !targets.iter().any(|t| t.as_str() == Some(triple)),
        "rust-toolchain.toml must not declare {triple}: every host installs its targets, \
         and the Mac runners refuse this one (#2854)"
    );
    let workflow = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let documents = yaml_rust2::YamlLoader::load_from_str(&workflow).unwrap();
    let steps = documents[0]["jobs"]["linux-unit-arm"]["steps"]
        .as_vec()
        .unwrap();
    let position = |run: &str| steps.iter().position(|s| s["run"].as_str() == Some(run));
    let toolchain = position("just ci-toolchain").expect("linux-unit-arm installs the pin");
    let census_target = position(&format!("rustup target add {triple}"))
        .unwrap_or_else(|| panic!("linux-unit-arm must install {triple} for the census test"));
    let shard = position("just test-shard-${{ matrix.shard }}").unwrap();
    assert!(
        toolchain < census_target && census_target < shard,
        "linux-unit-arm installs {triple} on the pinned toolchain, before the shard runs"
    );
}
