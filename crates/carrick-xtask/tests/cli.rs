#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::Command;

use carrick_xtask::cli::{self, CliError, RepoInfo};
use carrick_xtask::command::{self, CommandError};

fn init_git_repo(dir: &Path) {
    let output = Command::new("git")
        .args(["init"])
        .current_dir(dir)
        .output()
        .expect("git init");
    assert!(output.status.success(), "git init failed: {:?}", output);

    let _ = Command::new("git")
        .args(["config", "user.name", "Carrick Test"])
        .current_dir(dir)
        .output();
    let _ = Command::new("git")
        .args(["config", "user.email", "test@carrick.sh"])
        .current_dir(dir)
        .output();

    let output = Command::new("git")
        .args(["commit", "--allow-empty", "-m", "initial commit"])
        .current_dir(dir)
        .output()
        .expect("git commit");
    assert!(output.status.success(), "git commit failed: {:?}", output);
}

fn add_worktree(repo: &Path, wt: &Path, branch: &str) {
    let output = Command::new("git")
        .args(["worktree", "add", wt.to_str().unwrap(), "-b", branch])
        .current_dir(repo)
        .output()
        .expect("git worktree add");
    assert!(
        output.status.success(),
        "git worktree add failed: {:?}",
        output
    );
}

fn get_head(repo: &Path) -> String {
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .output()
        .expect("git rev-parse HEAD");
    assert!(
        output.status.success(),
        "git rev-parse HEAD failed: {:?}",
        output
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
fn info_resolves_linked_worktree() {
    let temp = tempfile::tempdir().unwrap();
    let main_repo = temp.path().join("main_repo");
    std::fs::create_dir_all(&main_repo).unwrap();
    init_git_repo(&main_repo);

    let wt = temp.path().join("linked_wt");
    add_worktree(&main_repo, &wt, "branch-wt");
    let expected_head = get_head(&wt);
    let canonical_wt = std::fs::canonicalize(&wt).unwrap();

    let bin = env!("CARGO_BIN_EXE_carrick-xtask");

    // Test with explicit --root
    let output = Command::new(bin)
        .args(["--root", wt.to_str().unwrap(), "info"])
        .output()
        .expect("spawn carrick-xtask");
    assert!(
        output.status.success(),
        "carrick-xtask failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let info: RepoInfo = serde_json::from_str(&String::from_utf8_lossy(&output.stdout)).unwrap();
    assert_eq!(info.schema_version, 1);
    assert_eq!(info.repository_root, canonical_wt);
    assert_eq!(info.head, expected_head);

    // Test with cwd inside linked worktree (default root)
    let output_cwd = Command::new(bin)
        .arg("info")
        .current_dir(&wt)
        .output()
        .expect("spawn carrick-xtask with cwd");
    assert!(
        output_cwd.status.success(),
        "carrick-xtask with cwd failed: {}",
        String::from_utf8_lossy(&output_cwd.stderr)
    );
    let info_cwd: RepoInfo =
        serde_json::from_str(&String::from_utf8_lossy(&output_cwd.stdout)).unwrap();
    assert_eq!(info_cwd.schema_version, 1);
    assert_eq!(info_cwd.repository_root, canonical_wt);
    assert_eq!(info_cwd.head, expected_head);
}

#[test]
fn info_handles_space_in_root() {
    let temp = tempfile::tempdir().unwrap();
    let spaced_repo = temp.path().join("repo with spaces");
    std::fs::create_dir_all(&spaced_repo).unwrap();
    init_git_repo(&spaced_repo);

    let expected_head = get_head(&spaced_repo);
    let canonical_spaced = std::fs::canonicalize(&spaced_repo).unwrap();

    let bin = env!("CARGO_BIN_EXE_carrick-xtask");

    let output = Command::new(bin)
        .args(["--root", spaced_repo.to_str().unwrap(), "info"])
        .output()
        .expect("spawn carrick-xtask");
    assert!(
        output.status.success(),
        "carrick-xtask failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let info: RepoInfo = serde_json::from_str(&String::from_utf8_lossy(&output.stdout)).unwrap();
    assert_eq!(info.schema_version, 1);
    assert_eq!(info.repository_root, canonical_spaced);
    assert_eq!(info.head, expected_head);
}

#[test]
fn invalid_root_fails() {
    let temp = tempfile::tempdir().unwrap();
    let non_repo = temp.path().join("not_a_repo");
    std::fs::create_dir_all(&non_repo).unwrap();

    let bin = env!("CARGO_BIN_EXE_carrick-xtask");

    // Subprocess execution test
    let output = Command::new(bin)
        .args(["--root", non_repo.to_str().unwrap(), "info"])
        .output()
        .expect("spawn carrick-xtask");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid git repository") || stderr.contains("not a git repository"),
        "unexpected stderr: {stderr}"
    );

    // Typed Result test on cli::run
    let res = cli::run([
        "carrick-xtask",
        "--root",
        non_repo.to_str().unwrap(),
        "info",
    ]);
    match res {
        Err(CliError::InvalidRepository { .. }) => {}
        other => panic!("expected InvalidRepository error, got {other:?}"),
    }
}

#[test]
fn unknown_command_fails() {
    let bin = env!("CARGO_BIN_EXE_carrick-xtask");

    // Subprocess execution test
    let output = Command::new(bin)
        .arg("unknown-command")
        .output()
        .expect("spawn carrick-xtask");
    assert!(!output.status.success());

    // Typed Result test on cli::run
    let res = cli::run(["carrick-xtask", "unknown-command"]);
    match res {
        Err(CliError::Clap(..)) => {}
        other => panic!("expected Clap error, got {other:?}"),
    }
}

#[test]
fn checked_command_preserves_failure_status_and_stderr() {
    let res = command::run_checked(
        "git",
        ["rev-parse", "--verify", "nonexistent_ref_12345"],
        None,
    );
    match res {
        Err(CommandError::NonZeroExit { status, stderr, .. }) => {
            assert!(!status.success());
            assert!(
                stderr.contains("fatal:"),
                "expected 'fatal:' in stderr, got: {stderr}"
            );
        }
        other => panic!("expected NonZeroExit, got {other:?}"),
    }
}

#[test]
fn remote_accept_cli_help() {
    let bin = env!("CARGO_BIN_EXE_carrick-xtask");
    let output = Command::new(bin)
        .args(["remote-accept", "--help"])
        .output()
        .expect("spawn carrick-xtask remote-accept --help");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("--ref"));
    assert!(combined.contains("--phase"));
    assert!(combined.contains("--host"));
    assert!(combined.contains("--remote-root"));
    assert!(combined.contains("--attach"));
    assert!(!combined.contains("--keep-worktree"));
}

fn worktree_command_status(script: &str, leased: bool) -> std::process::ExitStatus {
    let repo = tempfile::tempdir().unwrap();
    init_git_repo(repo.path());
    let lock = tempfile::NamedTempFile::new().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
    command
        .arg("--root")
        .arg(repo.path())
        .args(["worktree-run", "--"]);
    if leased {
        command
            .arg(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args(["host-lease", "--mode", "gate", "--"])
            .env("CARRICK_HOST_LEASE_PATH", lock.path())
            .env_remove("CARRICK_HOST_LEASE_SOCKET")
            .env_remove("CARRICK_HOST_LEASE_FD");
    }
    command.args(["/bin/sh", "-c", script]).status().unwrap()
}

#[test]
fn worktree_run_preserves_exit_code() {
    for leased in [false, true] {
        assert_eq!(worktree_command_status("exit 37", leased).code(), Some(37));
    }
}

#[test]
fn worktree_run_preserves_signal_status() {
    for leased in [false, true] {
        let status = worktree_command_status("kill -TERM $$", leased);
        assert_eq!(
            carrick_xtask::host_lease::extract_exit_code(&status),
            128 + libc::SIGTERM
        );
        if leased {
            assert_eq!(status.code(), Some(128 + libc::SIGTERM));
        } else {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(status.signal(), Some(libc::SIGTERM));
        }
    }
}

#[test]
fn worktree_run_keeps_build_settings_without_package_metadata() {
    let repo = tempfile::tempdir().unwrap();
    init_git_repo(repo.path());
    let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(repo.path())
        .args([
            "worktree-run",
            "--",
            "/bin/sh",
            "-c",
            r#"printf '%s\n' "${CARGO_MANIFEST_DIR-unset}" "${CARGO_PKG_NAME-unset}" "${CARGO_PKG_VERSION-unset}" "$CARGO_BUILD_JOBS" "$CARGO_TARGET_DIR""#,
        ])
        .env("CARGO_MANIFEST_DIR", "/outer/package")
        .env("CARGO_PKG_NAME", "outer-package")
        .env("CARGO_PKG_VERSION", "9.9.9")
        .env("CARGO_BUILD_JOBS", "2")
        .env("CARGO_TARGET_DIR", "retained-target")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "unset\nunset\nunset\n2\nretained-target\n"
    );
}

#[test]
fn subcommand_help_exits_zero_on_stdout() {
    let bin = env!("CARGO_BIN_EXE_carrick-xtask");
    let output = Command::new(bin)
        .args(["ci-scaler", "admit-job", "--help"])
        .output()
        .expect("spawn carrick-xtask ci-scaler admit-job --help");
    assert!(output.status.success(), "help exited {:?}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--controller"), "stdout: {stdout}");
    assert!(output.stderr.is_empty());

    let mut out = Vec::new();
    cli::run_with_writer(["carrick-xtask", "remote-accept", "--help"], &mut out)
        .expect("help is not an error");
    assert!(String::from_utf8_lossy(&out).contains("--ref"));
}

/// A copy of every tracked source file, outside any git repository.
fn full_source_fixture() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixture = tempfile::tempdir().unwrap();
    let files = command::run_checked("git", ["ls-files", "-z"], Some(&root)).unwrap();
    for relative in files.stdout.split('\0').filter(|path| !path.is_empty()) {
        // This fixture isolates the source ratchets from staged workflow work.
        if relative.starts_with("docs/ci/patches/") {
            continue;
        }
        let source = root.join(relative);
        let target = fixture.path().join(relative);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        if source.symlink_metadata().unwrap().file_type().is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(source).unwrap(), target).unwrap();
        } else {
            std::fs::copy(source, target).unwrap();
        }
    }
    fixture
}

#[test]
fn lint_source_reports_later_checks_after_a_ratchet_failure() {
    // Exercise the real entry points against a complete source fixture, without
    // compiling a second xtask or changing the developer's checkout or env.
    let fixture = full_source_fixture();
    init_git_repo(fixture.path());
    let policy_path = fixture
        .path()
        .join("scripts/terminal-custody-ceilings.json");
    std::fs::write(&policy_path, "invalid JSON").unwrap();

    let failed = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(fixture.path())
        .arg("lint-source")
        .env_remove("CARRICK_AUTHORITY_BASE")
        .env_remove("CARRICK_PROBE_COVERAGE_BASE")
        // This witnesses lint-source's reporting order, not compiler loads:
        // reading them would compile a cold copy of the whole workspace.
        // `lint_source_runs_the_ratchet` drives loads through lint-source.
        .env("CARRICK_NEUTRAL_DEBT_LOADS", "0")
        // This fixture has no origin/main; the opt-out keeps it base-less.
        .env("CARRICK_LINT_NO_BASE", "1")
        .output()
        .unwrap();
    assert!(!failed.status.success());
    let stdout = String::from_utf8_lossy(&failed.stdout);
    assert!(
        stdout.contains(
            "lint-source: SKIPPED: CARRICK_AUTHORITY_BASE, CARRICK_PROBE_COVERAGE_BASE unset"
        ),
        "stdout: {stdout}"
    );
    assert_eq!(
        lint_verdicts(&stdout),
        [
            "lint-source: workflow-patches: ok",
            "lint-source: terminal-custody: FAIL",
            "lint-source: neutral-debt: ok",
            "lint-source: executor-census --check: ok",
            "lint-source: copyout-debt: ok",
            "lint-source: guest-copy-debt: ok",
            "lint-source: test-lanes check: ok",
            "lint-source: probe-coverage: ok",
            "lint-source: probe-emitters check: ok",
            "lint-source: authority-debt --source-only: ok",
            "lint-source: retired-tests: ok",
        ],
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(
        stdout.contains("expected value"),
        "ratchet diagnostic: {stdout}"
    );
}

fn fixture_git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn fixture_commit(root: &Path, message: &str) -> String {
    fixture_git(root, &["add", "."]);
    fixture_git(root, &["commit", "-q", "--allow-empty", "-m", message]);
    fixture_git(root, &["rev-parse", "HEAD"])
}

/// `lint-source` as a developer runs it: no base variables, no opt-out.
fn lint_source_without_env(root: &Path) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(root)
        .arg("lint-source")
        .env_remove("CARRICK_AUTHORITY_BASE")
        .env_remove("CARRICK_PROBE_COVERAGE_BASE")
        .env_remove("CARRICK_LINT_NO_BASE")
        .env("CARRICK_NEUTRAL_DEBT_LOADS", "0")
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn lint_verdicts(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .filter(|line| line.starts_with("lint-source: ") && !line.contains(" unset"))
        .collect()
}

#[test]
fn lint_source_without_a_base_derives_the_ci_range_and_fails_dropped_tests() {
    // #3770: with no base variable set, the range checks printed "not
    // applicable" and passed, so a local `just lint-domains-source` passed a
    // PR that CI's base-set run failed. The branch drops a kvm-lane test with
    // no `[[retired]]` entry and removes a probe with no reviewed retirement:
    // each range check must see it through the base derived from origin/main.
    let fixture = full_source_fixture();
    let root = fixture.path();
    fixture_git(root, &["init", "-q"]);
    let base = fixture_commit(root, "main");
    fixture_git(root, &["update-ref", "refs/remotes/origin/main", &base]);

    let kvm = root.join("crates/carrick-cli/tests/x86_kvm_run.rs");
    let source = std::fs::read_to_string(&kvm).unwrap();
    let old = "fn image_path_and_shebang_entrypoints_use_the_shared_resolver()";
    assert!(source.contains(old), "fixture test moved; pick another");
    std::fs::write(
        &kvm,
        source.replace(old, "fn image_paths_and_shebangs_share_one_resolver()"),
    )
    .unwrap();
    let inventory_path = root.join("conformance-probes/probe-inventory.json");
    let mut inventory: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&inventory_path).unwrap()).unwrap();
    assert!(inventory.remove("abortdeath").is_some());
    std::fs::write(
        &inventory_path,
        serde_json::to_string_pretty(&inventory).unwrap() + "\n",
    )
    .unwrap();
    std::fs::remove_file(root.join("conformance-probes/src/bin/abortdeath.rs")).unwrap();
    fixture_commit(root, "branch drops a test and a probe");

    let (ok, stdout, stderr) = lint_source_without_env(root);
    assert!(!ok, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains(&format!(
            "lint-source: CARRICK_AUTHORITY_BASE, CARRICK_PROBE_COVERAGE_BASE unset; derived range base {base} (git merge-base origin/main HEAD)"
        )),
        "stdout: {stdout}"
    );
    assert_eq!(
        lint_verdicts(&stdout),
        [
            "lint-source: workflow-patches: ok",
            "lint-source: terminal-custody: ok",
            "lint-source: neutral-debt: ok",
            "lint-source: executor-census --check: ok",
            "lint-source: copyout-debt: ok",
            "lint-source: guest-copy-debt: ok",
            "lint-source: test-lanes check: ok",
            "lint-source: probe-coverage: FAIL",
            "lint-source: probe-emitters check: ok",
            "lint-source: authority-debt --source-only: ok",
            "lint-source: retired-tests: FAIL",
        ],
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("image_path_and_shebang_entrypoints_use_the_shared_resolver"),
        "retired-tests names the dropped test: {stdout}"
    );
    assert!(
        stdout.contains("abortdeath"),
        "probe-coverage names the removed probe: {stdout}"
    );
}

#[test]
fn lint_source_without_a_derivable_base_fails_closed_unless_opted_out() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fixture_git(root, &["init", "-q"]);
    fixture_commit(root, "only");

    // No origin/main: refuse before any check runs, naming the variables.
    let (ok, stdout, stderr) = lint_source_without_env(root);
    assert!(!ok);
    assert!(lint_verdicts(&stdout).is_empty(), "nothing ran: {stdout}");
    for needle in [
        "lint-source: no change-range base",
        "CARRICK_AUTHORITY_BASE",
        "CARRICK_PROBE_COVERAGE_BASE",
        "git merge-base origin/main HEAD",
        "CARRICK_LINT_NO_BASE=1",
    ] {
        assert!(stderr.contains(needle), "{needle} missing: {stderr}");
    }

    // Only the exact `=1` opts out; any other value still fails closed.
    let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(root)
        .arg("lint-source")
        .env_remove("CARRICK_AUTHORITY_BASE")
        .env_remove("CARRICK_PROBE_COVERAGE_BASE")
        .env("CARRICK_LINT_NO_BASE", "0")
        .env("CARRICK_NEUTRAL_DEBT_LOADS", "0")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(lint_verdicts(&String::from_utf8_lossy(&out.stdout)).is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no change-range base"));

    // The opt-out runs the checks without a base and says so loudly.
    let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(root)
        .arg("lint-source")
        .env_remove("CARRICK_AUTHORITY_BASE")
        .env_remove("CARRICK_PROBE_COVERAGE_BASE")
        .env("CARRICK_LINT_NO_BASE", "1")
        .env("CARRICK_NEUTRAL_DEBT_LOADS", "0")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let skipped = "lint-source: SKIPPED: CARRICK_AUTHORITY_BASE, CARRICK_PROBE_COVERAGE_BASE unset and CARRICK_LINT_NO_BASE=1";
    assert!(stdout.contains(skipped), "stdout: {stdout}");
    assert!(stderr.contains(skipped), "stderr: {stderr}");
    assert_eq!(
        lint_verdicts(&stdout).len(),
        11,
        "every check ran: {stdout}"
    );
    assert!(!stderr.contains("no change-range base"), "stderr: {stderr}");
}

#[test]
fn lint_source_on_main_itself_compares_the_tip_commit() {
    // HEAD at origin/main is its own merge base; CI's push run compares the
    // previous tip, so the derived base is HEAD's first parent, and the banner
    // names that derivation.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fixture_git(root, &["init", "-q"]);
    let parent = fixture_commit(root, "parent");
    let tip = fixture_commit(root, "tip");
    fixture_git(root, &["update-ref", "refs/remotes/origin/main", &tip]);

    let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(root)
        .arg("lint-source")
        .env("CARRICK_AUTHORITY_BASE", &parent)
        .env_remove("CARRICK_PROBE_COVERAGE_BASE")
        .env_remove("CARRICK_LINT_NO_BASE")
        .env("CARRICK_NEUTRAL_DEBT_LOADS", "0")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "lint-source: CARRICK_PROBE_COVERAGE_BASE unset; derived range base {parent} (HEAD^1: HEAD is the merge base with origin/main)"
        )),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn lint_source_keeps_a_set_base_and_derives_only_the_unset_one() {
    // A base that is set stays authoritative: only the unset variable is
    // derived. History: origin/main -> `mid` drops a kvm-lane test -> `tip`
    // removes a probe. CARRICK_AUTHORITY_BASE=mid, so retired-tests compares
    // mid..tip and sees no dropped test; overriding it with the derived base
    // (origin/main) would fail it. CARRICK_PROBE_COVERAGE_BASE is the empty
    // string, as on CI's nightly and dispatch runs: it counts as unset, so
    // probe-coverage compares origin/main..tip and fails on the probe.
    let fixture = full_source_fixture();
    let root = fixture.path();
    fixture_git(root, &["init", "-q"]);
    let base = fixture_commit(root, "main");
    fixture_git(root, &["update-ref", "refs/remotes/origin/main", &base]);

    let kvm = root.join("crates/carrick-cli/tests/x86_kvm_run.rs");
    let source = std::fs::read_to_string(&kvm).unwrap();
    let old = "fn image_path_and_shebang_entrypoints_use_the_shared_resolver()";
    assert!(source.contains(old), "fixture test moved; pick another");
    std::fs::write(
        &kvm,
        source.replace(old, "fn image_paths_and_shebangs_share_one_resolver()"),
    )
    .unwrap();
    let mid = fixture_commit(root, "mid drops a test");
    assert_ne!(mid, base);

    let inventory_path = root.join("conformance-probes/probe-inventory.json");
    let mut inventory: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&inventory_path).unwrap()).unwrap();
    assert!(inventory.remove("abortdeath").is_some());
    std::fs::write(
        &inventory_path,
        serde_json::to_string_pretty(&inventory).unwrap() + "\n",
    )
    .unwrap();
    std::fs::remove_file(root.join("conformance-probes/src/bin/abortdeath.rs")).unwrap();
    fixture_commit(root, "tip removes a probe");

    let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(root)
        .arg("lint-source")
        .env("CARRICK_AUTHORITY_BASE", &mid)
        .env("CARRICK_PROBE_COVERAGE_BASE", "")
        .env_remove("CARRICK_LINT_NO_BASE")
        .env("CARRICK_NEUTRAL_DEBT_LOADS", "0")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains(&format!(
            "lint-source: CARRICK_PROBE_COVERAGE_BASE unset; derived range base {base} (git merge-base origin/main HEAD)"
        )),
        "stdout: {stdout}"
    );
    assert_eq!(
        lint_verdicts(&stdout),
        [
            "lint-source: workflow-patches: ok",
            "lint-source: terminal-custody: ok",
            "lint-source: neutral-debt: ok",
            "lint-source: executor-census --check: ok",
            "lint-source: copyout-debt: ok",
            "lint-source: guest-copy-debt: ok",
            "lint-source: test-lanes check: ok",
            "lint-source: probe-coverage: FAIL",
            "lint-source: probe-emitters check: ok",
            "lint-source: authority-debt --source-only: ok",
            "lint-source: retired-tests: ok",
        ],
        "the set CARRICK_AUTHORITY_BASE governs retired-tests: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stdout.contains("image_path_and_shebang_entrypoints_use_the_shared_resolver"),
        "retired-tests compared mid..tip, not the derived base: {stdout}"
    );
    assert!(stdout.contains("abortdeath"), "stdout: {stdout}");
}

#[test]
fn impact_is_an_explicit_feature_while_ci_changes_is_always_available() {
    use clap::CommandFactory;
    let command = carrick_xtask::cli::Cli::command();
    assert!(command.find_subcommand("ci-changes").is_some());
    assert_eq!(
        command.find_subcommand("impact").is_some(),
        cfg!(feature = "impact")
    );
}

#[test]
fn lease_socket_rejoins_gate_after_tool_runner_closes_descriptors() {
    use std::time::{Duration, Instant};
    let lock = tempfile::NamedTempFile::new().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["host-lease", "--mode", "gate", "--"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "lease_closed_descriptors_fixture",
            "--ignored",
            "--nocapture",
        ])
        .env("CARRICK_HOST_LEASE_PATH", lock.path())
        .env_remove("CARRICK_HOST_LEASE_SOCKET")
        .env_remove("CARRICK_HOST_LEASE_FD")
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(
                status.success(),
                "nested CLI lease or scope cleanup failed: {status}"
            );
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("nested CLI lease exceeded its bounded witness");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore = "isolated tool-runner fixture invoked under a real supervised gate"]
fn lease_closed_descriptors_fixture() {
    use std::os::unix::process::CommandExt;
    for mode in ["carrick", "gate"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
        command.args(["host-lease", "--mode", mode, "--", "/usr/bin/true"]);
        // SAFETY: close is async-signal-safe; this models the tool runner's
        // descriptor stripping, including fd 3, before the nested CLI exec.
        unsafe {
            command.pre_exec(|| {
                for fd in 3..1024 {
                    libc::close(fd);
                }
                Ok(())
            });
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("host-lease: acquired"),
            "nested command reacquired the lock"
        );
    }
}

#[test]
fn workflow_patches_require_application_in_the_same_tree() {
    let fixture = tempfile::tempdir().unwrap();
    init_git_repo(fixture.path());
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(fixture.path())
            .arg("workflow-patches")
            .output()
            .unwrap()
    };
    assert!(run().status.success(), "no patches passes");
    std::fs::create_dir_all(fixture.path().join("docs/ci/patches")).unwrap();
    std::fs::create_dir_all(fixture.path().join(".github/workflows")).unwrap();
    let workflow = fixture.path().join(".github/workflows/example.yml");
    std::fs::write(&workflow, "old\n").unwrap();
    std::fs::write(fixture.path().join("docs/ci/patches/example.patch"),
        "--- a/.github/workflows/example.yml\n+++ b/.github/workflows/example.yml\n@@ -1 +1 @@\n-old\n+new\n").unwrap();
    let failed = run();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains(
        "workflow patch not applied: docs/ci/patches/example.patch; the director applies it on this branch before landing"));
    // Exercise the aggregate CI entry point as well as the focused command.
    let lint_source = || {
        Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(fixture.path())
            .arg("lint-source")
            // No origin/main here: this exercises workflow-patches, not a range.
            .env_remove("CARRICK_AUTHORITY_BASE")
            .env_remove("CARRICK_PROBE_COVERAGE_BASE")
            .env("CARRICK_LINT_NO_BASE", "1")
            .output()
            .unwrap()
    };
    let lint_failed = lint_source();
    assert!(!lint_failed.status.success());
    assert!(
        String::from_utf8_lossy(&lint_failed.stdout)
            .contains("lint-source: workflow-patches: FAIL")
    );
    command::run_checked(
        "git",
        ["apply", "docs/ci/patches/example.patch"],
        Some(fixture.path()),
    )
    .unwrap();
    assert!(run().status.success(), "applied patch passes");
    assert!(
        String::from_utf8_lossy(&lint_source().stdout)
            .contains("lint-source: workflow-patches: ok")
    );
    std::fs::write(&workflow, "drift\n").unwrap();
    assert!(!run().status.success(), "subsequent workflow drift fails");
}

#[test]
fn workflow_patches_reject_patches_without_workflow_files() {
    let fixture = tempfile::tempdir().unwrap();
    init_git_repo(fixture.path());
    std::fs::create_dir_all(fixture.path().join("docs/ci/patches")).unwrap();
    std::fs::write(fixture.path().join("README.md"), "new\n").unwrap();
    std::fs::write(
        fixture.path().join("docs/ci/patches/readme.patch"),
        "--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-old\n+new\n",
    )
    .unwrap();
    for command in ["workflow-patches", "lint-source"] {
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(fixture.path())
            .arg(command)
            // No origin/main here: this exercises workflow-patches, not a range.
            .env_remove("CARRICK_AUTHORITY_BASE")
            .env_remove("CARRICK_PROBE_COVERAGE_BASE")
            .env("CARRICK_LINT_NO_BASE", "1")
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "{command} accepted a non-workflow patch"
        );
        let diagnostic = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            diagnostic
                .contains("patch touches no workflow files; it doesnt belong in docs/ci/patches"),
            "{diagnostic}"
        );
    }
}

#[test]
fn workflow_patches_check_cross_boundary_renames() {
    let fixture = tempfile::tempdir().unwrap();
    init_git_repo(fixture.path());
    std::fs::create_dir_all(fixture.path().join("docs/ci/patches")).unwrap();
    std::fs::write(fixture.path().join("docs/ci/patches/rename.patch"),
        "diff --git a/outside.yml b/.github/workflows/in.yml\nsimilarity index 100%\nrename from outside.yml\nrename to .github/workflows/in.yml\ndiff --git a/.github/other.yml b/.github/other.yml\n--- a/.github/other.yml\n+++ b/.github/other.yml\n@@ -1 +1 @@\n-old\n+new\n").unwrap();
    std::fs::create_dir_all(fixture.path().join(".github/workflows")).unwrap();
    std::fs::write(fixture.path().join(".github/other.yml"), "new\n").unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(fixture.path())
            .arg("workflow-patches")
            .output()
            .unwrap()
    };
    let output = run();
    assert!(
        !output.status.success(),
        "accepted an unapplied cross-boundary rename"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("workflow patch not applied"));
    std::fs::write(
        fixture.path().join(".github/workflows/in.yml"),
        "contents\n",
    )
    .unwrap();
    assert!(
        run().status.success(),
        "applied cross-boundary rename passes"
    );
}

#[test]
fn guest_copy_debt_cli_rejects_new_bool_trait_and_existing_call_collapse() {
    let temp = tempfile::tempdir().unwrap();
    init_git_repo(temp.path());
    for name in [
        "carrick-core",
        "carrick-el1",
        "carrick-el1-linux",
        "carrick-personality-linux",
        "carrick-kernel",
        "carrick-x86",
    ] {
        std::fs::create_dir_all(temp.path().join("crates").join(name).join("src")).unwrap();
    }
    std::fs::create_dir(temp.path().join("scripts")).unwrap();
    std::fs::write(
        temp.path().join("scripts/guest-copy-debt-ceilings.json"),
        "{}",
    )
    .unwrap();
    let source = temp.path().join("crates/carrick-kernel/src/lib.rs");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args(["--root", temp.path().to_str().unwrap(), "guest-copy-debt"])
            .env_remove("CARRICK_AUTHORITY_BASE")
            .output()
            .unwrap()
    };
    std::fs::write(&source, "fn f() { m.read_bytes(a,n)?; }").unwrap();
    let clean = run();
    assert!(
        clean.status.success(),
        "{}",
        String::from_utf8_lossy(&clean.stderr)
    );
    for mutation in [
        "trait NewCopy { fn copy_from_user(&mut self, dst: &mut [u8], address: u64) -> bool; }",
        "fn f() { match m.read_bytes(a,n) { Ok(v) => v, Err(_) => return LINUX_EFAULT }; }",
    ] {
        std::fs::write(&source, mutation).unwrap();
        let refused = run();
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("guest-copy debt differs"));
    }
}

#[test]
fn crates_readme_matches_workspace_member_count() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root");
    let readme =
        std::fs::read_to_string(root.join("crates/README.md")).expect("read crates/README.md");
    let stated: usize = readme
        .split_whitespace()
        .find_map(|token| {
            let digits = token.strip_suffix("-crate")?;
            digits.parse::<usize>().ok()
        })
        .expect("crates/README.md must state '<N>-crate' count");

    let output = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(root)
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let meta: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON");
    let actual = meta["workspace_members"]
        .as_array()
        .expect("workspace_members array")
        .len();
    assert_eq!(
        stated, actual,
        "crates/README.md states {stated}-crate workspace, but Cargo workspace has {actual} workspace members"
    );
}

#[test]
fn language_suites_render_table_cli_exits_nonzero_on_hung_row_after_writing_table() {
    let dir = tempfile::tempdir().expect("tempdir");
    let hung_jsonl = dir.path().join("hung.jsonl");
    std::fs::write(
        &hung_jsonl,
        concat!(
            r#"{"name":"cpython-test_ok","verdict":"match","carrick":{"result":"success","totals":{"passed":5,"failed":0,"skipped":0}},"docker":{"result":"success","totals":{"passed":5,"failed":0,"skipped":0}},"carrick_run_id":"sb-1"}"#,
            "\n",
            r#"{"name":"cpython-test_hang","verdict":"hung","carrick":{"result":"truncated","totals":{"passed":0,"failed":0,"skipped":0}},"docker":{"result":"success","totals":{"passed":3,"failed":0,"skipped":0}},"carrick_run_id":"sb-2"}"#,
            "\n"
        ),
    )
    .expect("write hung fixture");

    let hung_out = dir.path().join("hung-out");
    let hung = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args([
            "language-suites",
            "render-table",
            "--backend",
            "soft-x86",
            "--suite",
            "cpython",
            "--jsonl",
            hung_jsonl.to_str().expect("utf8"),
            "--head",
            "0123456789abcdef0123456789abcdef01234567",
            "--carrick-sha256",
            "deadbeef",
            "--image-pin",
            "localhost:5050/cpython-test@sha256:0000",
            "--total-manifest-rows",
            "2",
            "--out-dir",
            hung_out.to_str().expect("utf8"),
        ])
        .output()
        .expect("run render-table on hung fixture");
    assert!(
        !hung.status.success(),
        "hung row must cause non-zero exit (got {:?})",
        hung.status
    );
    let hung_md = std::fs::read_to_string(hung_out.join("row-table.md"))
        .expect("row-table.md must be written before exiting non-zero");
    assert!(
        hung_md.contains("hung: 1, incomplete: 0, divergent: 0"),
        "missing summary line: {hung_md}"
    );
    assert!(hung_out.join("row-table.tsv").is_file());
    assert!(hung_out.join("summary.json").is_file());

    let clean_jsonl = dir.path().join("clean.jsonl");
    std::fs::write(
        &clean_jsonl,
        concat!(
            r#"{"name":"cpython-test_ok","verdict":"match","carrick":{"result":"success","totals":{"passed":5,"failed":0,"skipped":0}},"docker":{"result":"success","totals":{"passed":5,"failed":0,"skipped":0}},"carrick_run_id":"sb-1"}"#,
            "\n",
            r#"{"name":"cpython-test_diff","verdict":"diff","carrick":{"result":"failure","totals":{"passed":2,"failed":1,"skipped":0}},"docker":{"result":"success","totals":{"passed":3,"failed":0,"skipped":0}},"carrick_run_id":"sb-2"}"#,
            "\n"
        ),
    )
    .expect("write clean fixture");

    let clean_out = dir.path().join("clean-out");
    let clean = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args([
            "language-suites",
            "render-table",
            "--backend",
            "soft-x86",
            "--suite",
            "cpython",
            "--jsonl",
            clean_jsonl.to_str().expect("utf8"),
            "--head",
            "0123456789abcdef0123456789abcdef01234567",
            "--carrick-sha256",
            "deadbeef",
            "--image-pin",
            "localhost:5050/cpython-test@sha256:0000",
            "--total-manifest-rows",
            "2",
            "--out-dir",
            clean_out.to_str().expect("utf8"),
        ])
        .output()
        .expect("run render-table on clean fixture");
    assert!(
        clean.status.success(),
        "fixture without hung rows must exit 0 (stderr: {})",
        String::from_utf8_lossy(&clean.stderr)
    );
    let clean_md =
        std::fs::read_to_string(clean_out.join("row-table.md")).expect("clean row-table.md");
    assert!(
        clean_md.contains("hung: 0, incomplete: 0, divergent: 1"),
        "missing summary line: {clean_md}"
    );
}

#[test]
fn witness_hunks_cli_ignores_inherited_git_env_and_preserves_caller_checkout_and_index() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    git(&["init", "-q"]);
    git(&["config", "user.email", "t@e"]);
    git(&["config", "user.name", "t@e"]);
    git(&["config", "diff.noprefix", "true"]);

    std::fs::create_dir_all(root.join("crates/mini/src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/mini\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/mini/Cargo.toml"),
        "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let base_lib = concat!(
        "pub fn w() -> u32 { 0 }\n",
        "#[cfg(test)]\nmod t {\n",
        "    #[test]\n    fn check_w() { assert_eq!(super::w(), 0); }\n",
        "}\n",
    );
    let head_lib = concat!(
        "pub fn w() -> u32 { 42 }\n",
        "#[cfg(test)]\nmod t {\n",
        "    #[test]\n    fn check_w() { assert_eq!(super::w(), 42); }\n",
        "}\n",
    );
    std::fs::write(root.join("crates/mini/src/lib.rs"), base_lib).unwrap();
    let gen_st = std::process::Command::new("cargo")
        .arg("generate-lockfile")
        .current_dir(root)
        .status()
        .expect("cargo generate-lockfile");
    assert!(gen_st.success());
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "base"]);
    let base = git(&["rev-parse", "HEAD"]).trim().to_owned();

    std::fs::write(root.join("crates/mini/src/lib.rs"), head_lib).unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "head"]);
    let head = git(&["rev-parse", "HEAD"]).trim().to_owned();

    // Dirty the caller's working tree on the exact changed file AND stage a
    // separate file in the caller's git index.
    let dirty_lib = format!("{head_lib}// UNCOMMITTED CALLER MARKER\n");
    std::fs::write(root.join("crates/mini/src/lib.rs"), &dirty_lib).unwrap();
    std::fs::write(
        root.join("STAGED_MARKER.txt"),
        "staged-bytes-must-survive\n",
    )
    .unwrap();
    git(&["add", "STAGED_MARKER.txt"]);
    let index_before = std::fs::read(root.join(".git/index")).unwrap();
    let cached_before = git(&["diff", "--cached"]);

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .current_dir(root)
        .env("GIT_DIR", root.join(".git"))
        .env("GIT_WORK_TREE", root)
        .env("GIT_INDEX_FILE", root.join(".git/index"))
        .env("GIT_COMMON_DIR", root.join(".git"))
        .env(
            "GIT_CONFIG_PARAMETERS",
            format!("'core.worktree={}'", root.display()),
        )
        .args([
            "witness-hunks",
            "--base",
            &base,
            "--head",
            &head,
            "--tests",
            "check_w",
            "--target-dir",
        ])
        .arg(dir.path().join("target"))
        .output()
        .expect("spawn carrick-xtask witness-hunks");
    assert!(
        out.status.success(),
        "witness-hunks failed under inherited GIT_* env:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(root.join("crates/mini/src/lib.rs")).unwrap(),
        dirty_lib,
        "caller working tree bytes were modified!"
    );
    assert_eq!(
        std::fs::read(root.join(".git/index")).unwrap(),
        index_before,
        "caller git index bytes were modified!"
    );
    assert_eq!(
        git(&["diff", "--cached"]),
        cached_before,
        "caller staged diff changed!"
    );

    // Also verify invoking with `--root` while GIT_DIR + GIT_WORK_TREE point
    // to a DIFFERENT repository still discovers `--root` cleanly and leaves
    // both repositories untouched.
    let decoy = tempfile::tempdir().expect("decoy tempdir");
    let decoy_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(decoy.path())
        .status()
        .expect("init decoy git");
    assert!(decoy_init.success());
    let out2 = std::process::Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .current_dir(decoy.path())
        .env("GIT_DIR", decoy.path().join(".git"))
        .env("GIT_WORK_TREE", decoy.path())
        .arg("--root")
        .arg(root)
        .args([
            "witness-hunks",
            "--base",
            &base,
            "--head",
            &head,
            "--tests",
            "check_w",
            "--target-dir",
        ])
        .arg(dir.path().join("target"))
        .output()
        .expect("spawn carrick-xtask --root witness-hunks with foreign GIT_DIR");
    assert!(
        out2.status.success(),
        "witness-hunks --root failed under foreign GIT_DIR/GIT_WORK_TREE:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(root.join("crates/mini/src/lib.rs")).unwrap(),
        dirty_lib,
        "caller working tree bytes were modified on --root run!"
    );
    assert_eq!(
        std::fs::read(root.join(".git/index")).unwrap(),
        index_before,
        "caller git index bytes were modified on --root run!"
    );
}
