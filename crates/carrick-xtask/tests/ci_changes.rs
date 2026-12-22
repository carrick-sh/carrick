#![allow(clippy::unwrap_used, clippy::expect_used)]
use carrick_xtask::ci_changes::{
    CiChangesOutputs, El1NativeClosure, GatedLane, LaneClosure, PathClass, ReferencedDocs,
    child_from_pulls, child_lookup_allowed, classify_path, evaluate_changes,
    evaluate_changes_with_closure, evaluate_changes_with_closures, path_affects_el1_native,
    path_affects_lane, scan_script_or_workflow,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

struct TempRepo {
    dir: TempDir,
    base_sha: String,
}

impl TempRepo {
    fn new(files: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test"]);

        fs::write(dir.path().join("README.md"), "initial").unwrap();
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-m", "initial"]);
        let base_sha = run_git(&["rev-parse", "HEAD"]);

        for (rel_path, content) in files {
            let full_path = dir.path().join(rel_path);
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&full_path, content).unwrap();
            run_git(&["add", rel_path]);
        }
        run_git(&["commit", "-m", "change"]);

        Self { dir, base_sha }
    }

    fn run_ci_changes(&self, event: &str, draft: Option<&str>, base_ref: Option<&str>) -> String {
        self.run_ci_changes_with_env(event, draft, base_ref, &[])
    }

    fn run_ci_changes_with_env(
        &self,
        event: &str,
        draft: Option<&str>,
        base_ref: Option<&str>,
        extra_env: &[(&str, &str)],
    ) -> String {
        let output_file = self.dir.path().join("github_output.txt");
        let class_json = self.dir.path().join("ci-class.json");
        let _ = fs::remove_file(&output_file);
        let _ = fs::remove_file(&class_json);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
        cmd.arg("--root")
            .arg(self.dir.path())
            .arg("ci-changes")
            .env_remove("CI_DRAFT")
            .env_remove("CI_BASE_REF")
            .env_remove("CI_HEAD_REF")
            .env_remove("GITHUB_STEP_SUMMARY")
            .env("CI_EVENT", event)
            .env("CI_BASE", &self.base_sha)
            .env("GITHUB_OUTPUT", &output_file)
            .env("CI_CLASS_JSON", &class_json);
        if let Some(d) = draft {
            cmd.env("CI_DRAFT", d);
        }
        if let Some(br) = base_ref {
            cmd.env("CI_BASE_REF", br);
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("carrick-xtask ci-changes");
        assert!(
            out.status.success(),
            "carrick-xtask ci-changes failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let written_json: CiChangesOutputs =
            serde_json::from_slice(&fs::read(&class_json).expect("ci-class.json")).unwrap();
        let text = fs::read_to_string(&output_file).expect("read GITHUB_OUTPUT");
        let text_without_child_pr: String = text
            .lines()
            .filter(|line| !line.starts_with("child_pr="))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_eq!(text_without_child_pr, written_json.format_github_output());
        text
    }
}

fn run_ci_results(event: &str, draft: Option<&str>, ci_needs_json: &str) -> bool {
    run_ci_results_with_env(event, draft, ci_needs_json, &[]).0
}

fn run_ci_results_with_env(
    event: &str,
    draft: Option<&str>,
    ci_needs_json: &str,
    extra_env: &[(&str, &str)],
) -> (bool, String) {
    let justfile = workspace_root().join("justfile");
    let mut cmd = Command::new("just");
    cmd.arg("--justfile")
        .arg(&justfile)
        .arg("--working-directory")
        .arg(workspace_root())
        .arg("ci-results")
        .env_remove("CI_DRAFT")
        .env_remove("CI_LOWER_LAYER")
        .env_remove("CI_CHILD_PR")
        .env_remove("GITHUB_STEP_SUMMARY")
        .env("CI_EVENT", event)
        .env("CI_NEEDS", ci_needs_json);
    if let Some(d) = draft {
        cmd.env("CI_DRAFT", d);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("just ci-results");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn referenced_docs_and_census_files_in_workspace_flip_to_heavy() {
    let root = workspace_root();
    let refs = ReferencedDocs::discover(&root).expect("discover referenced docs in workspace");

    // Required by review P1-1:
    // - `docs/design/arm-ring-first-flip.tsv` (`include_str!` in `crossing.rs`)
    // - `docs/design/arm-ring-first-flip.md` (`include_str!` in `native_process_runtime.rs`)
    // - `docs/design/arm-fork-stock-crossing.md` (`include_str!` in `cpl0_boot.rs`)
    // - `docs/superpowers/plans/2026-08-12-per-run-file-authority-atomic-migration.md` (`include_str!` in `file_authority/root.rs`)
    // - `docs/support-matrix.md` (`read_to_string` in `carrick-conformance`)
    // - `docs/conformance-contracts.md` (`scripts/tests/test_conformance_contract_policy.py`)
    // - `AGENTS.md` (`scripts/tests/test_conformance_contract_policy.py`)
    for referenced in [
        "docs/design/arm-ring-first-flip.tsv",
        "docs/design/arm-ring-first-flip.md",
        "docs/design/arm-fork-stock-crossing.md",
        "docs/superpowers/plans/2026-08-12-per-run-file-authority-atomic-migration.md",
        "docs/support-matrix.md",
        "docs/conformance-contracts.md",
        "AGENTS.md",
        ".agents/skills/carrick-conformance-contract/SKILL.md",
    ] {
        assert_eq!(
            classify_path(referenced, &refs),
            PathClass::Full,
            "`{referenced}` is compiled or read by code/tests/scripts and must classify as Full (heavy)"
        );
        let pr_out = evaluate_changes(
            "pull_request",
            false,
            false,
            Some(&[referenced.to_string()]),
            &refs,
        );
        assert_eq!(
            pr_out,
            CiChangesOutputs {
                heavy: true,
                macos: true,
                el1_native: true,
                x86_kvm: true,
                workflows: false,
                hardware: true,
                lower_layer: false,
            },
            "PR touching `{referenced}` must set heavy=true, el1_native=true, x86_kvm=true, hardware=true"
        );
        let mg_out = evaluate_changes(
            "merge_group",
            false,
            false,
            Some(&[referenced.to_string()]),
            &refs,
        );
        assert_eq!(
            mg_out,
            CiChangesOutputs {
                heavy: true,
                macos: true,
                el1_native: true,
                x86_kvm: true,
                workflows: true,
                hardware: true,
                lower_layer: false,
            },
            "merge_group touching `{referenced}` must set heavy=true, macos=true, el1_native=true, x86_kvm=true, workflows=true, hardware=true"
        );
    }

    // Piecewise path joins in `scripts/conformance/check-contract-change.py`
    // (`root / "docs" / "conformance-exemptions"`) and `scripts/coverage-metric.py`
    // (`os.path.join(ROOT, "docs", "conformance-coverage.md")`) resolve to their exact
    // directory prefix and file path.
    assert_eq!(
        classify_path("docs/conformance-exemptions/example.toml", &refs),
        PathClass::Full
    );
    assert_eq!(
        classify_path("docs/conformance-exemptions/README.md", &refs),
        PathClass::Full
    );
    assert_eq!(
        classify_path("docs/conformance-coverage.md", &refs),
        PathClass::Full
    );

    // Unreferenced prose under `docs/**`, `.agents/**`, root `README.md`, and `LICENSE*` remain Prose!
    for prose in [
        "README.md",
        "docs/unreferenced-prose-note.md",
        ".agents/notes/unreferenced-note.md",
        "LICENSE",
    ] {
        assert_eq!(
            classify_path(prose, &refs),
            PathClass::Prose,
            "`{prose}` is unreferenced prose and must classify as Prose"
        );
    }
}

#[test]
fn piecewise_path_joins_in_check_contract_change_and_coverage_metric_mark_docs_heavy() {
    let root = workspace_root();
    let check_contract_script =
        fs::read_to_string(root.join("scripts/conformance/check-contract-change.py"))
            .expect("read check-contract-change.py");
    let coverage_metric_script = fs::read_to_string(root.join("scripts/coverage-metric.py"))
        .expect("read coverage-metric.py");

    let mut check_refs = ReferencedDocs::default();
    scan_script_or_workflow(&check_contract_script, true, &mut check_refs);
    assert_eq!(
        classify_path("docs/conformance-exemptions/any.md", &check_refs),
        PathClass::Full,
        "check-contract-change.py `root / \"docs\" / \"conformance-exemptions\"` must mark `docs/conformance-exemptions/**` heavy"
    );

    let mut cov_refs = ReferencedDocs::default();
    scan_script_or_workflow(&coverage_metric_script, true, &mut cov_refs);
    assert_eq!(
        classify_path("docs/conformance-coverage.md", &cov_refs),
        PathClass::Full,
        "coverage-metric.py `os.path.join(ROOT, \"docs\", \"conformance-coverage.md\")` must mark `docs/conformance-coverage.md` heavy"
    );

    // A bare `docs` path segment or unresolvable dynamic join (`root / "docs" / dynamic_var` or
    // `os.path.join(ROOT, "docs", dynamic_var)`) marks every `docs/**` file heavy.
    for dynamic_script in [
        "target = root / \"docs\" / dynamic_subpath\n",
        "target = os.path.join(ROOT, \"docs\", dynamic_subpath)\n",
        "docs_root = root / \"docs\"\n",
    ] {
        let mut dyn_refs = ReferencedDocs::default();
        scan_script_or_workflow(dynamic_script, true, &mut dyn_refs);
        assert!(
            dyn_refs.dir_prefixes.contains("docs"),
            "unresolvable join `{dynamic_script}` must add bare `docs` prefix"
        );
        assert_eq!(
            classify_path("docs/any-prose-doc.md", &dyn_refs),
            PathClass::Full,
            "unresolvable join `{dynamic_script}` must flip every `docs/**` file to Full (heavy)"
        );
    }
}

#[test]
fn scripts_justfile_and_xtask_classify_as_full_heavy_macos_and_hardware() {
    let refs = ReferencedDocs::default();
    for full_path in [
        "scripts/test-signed.sh",
        "scripts/build-signed.sh",
        "scripts/entitlements.plist",
        "scripts/lib/post-link-sign.sh",
        "scripts/ci/runner-once.sh",
        "justfile",
        "crates/carrick-xtask/src/accept.rs",
        "crates/carrick-xtask/src/ci_receipt.rs",
        "crates/carrick-xtask/src/test_batch.rs",
        "crates/carrick-xtask/src/test_lanes.rs",
        "crates/carrick-xtask/src/test_shards.rs",
    ] {
        assert_eq!(
            classify_path(full_path, &refs),
            PathClass::Full,
            "`{full_path}` must classify as Full so heavy, macos, and hardware all run"
        );
        let pr_out = evaluate_changes(
            "pull_request",
            false,
            false,
            Some(&[full_path.to_string()]),
            &refs,
        );
        assert_eq!(
            pr_out,
            CiChangesOutputs {
                heavy: true,
                macos: true,
                el1_native: true,
                x86_kvm: true,
                workflows: false,
                hardware: true,
                lower_layer: false,
            },
            "PR touching `{full_path}` must run heavy=true, el1_native=true, x86_kvm=true, hardware=true"
        );
        let mg_out = evaluate_changes(
            "merge_group",
            false,
            false,
            Some(&[full_path.to_string()]),
            &refs,
        );
        assert_eq!(
            mg_out,
            CiChangesOutputs {
                heavy: true,
                macos: true,
                el1_native: true,
                x86_kvm: true,
                workflows: true,
                hardware: true,
                lower_layer: false,
            },
            "merge_group touching `{full_path}` must run heavy=true, macos=true, el1_native=true, x86_kvm=true, workflows=true, hardware=true"
        );
    }
}

#[test]
fn prose_only_pr_skips_heavy_macos_and_hardware_but_merge_group_runs_full() {
    let repo = TempRepo::new(&[
        ("README.md", "updated readme"),
        ("docs/architecture.md", "some docs"),
        (".agents/skills/foo/SKILL.md", "skill doc"),
        ("LICENSE-MIT", "license text"),
    ]);

    assert_eq!(
        repo.run_ci_changes("pull_request", Some("false"), None),
        "heavy=false\nmacos=false\nel1_native=false\nx86_kvm=false\nworkflows=false\nhardware=false\nlower_layer=false\n"
    );
    assert_eq!(
        repo.run_ci_changes("merge_group", None, None),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=true\nhardware=true\nlower_layer=false\n"
    );
}

#[test]
fn workflows_run_full_heavy_macos_hardware_plus_actionlint() {
    let ci_yml_repo = TempRepo::new(&[(".github/workflows/ci.yml", "name: CI\n")]);
    assert_eq!(
        ci_yml_repo.run_ci_changes("pull_request", Some("false"), None),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=true\nhardware=true\nlower_layer=false\n"
    );
    assert_eq!(
        ci_yml_repo.run_ci_changes("merge_group", None, None),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=true\nhardware=true\nlower_layer=false\n"
    );

    let kr_yml_repo = TempRepo::new(&[(
        ".github/workflows/kernel-runtime.yml",
        "name: Kernel runtime\n",
    )]);
    assert_eq!(
        kr_yml_repo.run_ci_changes("pull_request", Some("false"), None),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=true\nhardware=true\nlower_layer=false\n"
    );
    assert_eq!(
        kr_yml_repo.run_ci_changes("merge_group", None, None),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=true\nhardware=true\nlower_layer=false\n"
    );
}

#[test]
fn unknown_or_rust_product_path_fails_safe_and_runs_everything() {
    let rust_repo = TempRepo::new(&[("crates/carrick-kernel/src/lib.rs", "pub fn f() {}\n")]);
    assert_eq!(
        rust_repo.run_ci_changes("pull_request", Some("false"), None),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=false\nhardware=true\nlower_layer=false\n"
    );
    assert_eq!(
        rust_repo.run_ci_changes("merge_group", None, None),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=true\nhardware=true\nlower_layer=false\n"
    );

    let unknown_repo = TempRepo::new(&[("Cargo.lock", "# lockfile\n")]);
    assert_eq!(
        unknown_repo.run_ci_changes("merge_group", None, None),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=true\nhardware=true\nlower_layer=false\n"
    );
}

#[test]
fn cumulative_merge_group_diff_runs_everything_when_ahead_entry_touched_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .output()
            .expect("git command");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);

    fs::write(dir.path().join("README.md"), "base\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-m", "main tip"]);
    let main_sha = run_git(&["rev-parse", "HEAD"]);

    // Entry 1 in queue changes Rust code.
    fs::create_dir_all(dir.path().join("crates/foo/src")).unwrap();
    fs::write(dir.path().join("crates/foo/src/lib.rs"), "pub fn a() {}\n").unwrap();
    run_git(&["add", "crates/foo/src/lib.rs"]);
    run_git(&["commit", "-m", "entry 1: code"]);
    let entry1_sha = run_git(&["rev-parse", "HEAD"]);

    // Entry 2 in queue only changes README.md on top of Entry 1.
    fs::write(dir.path().join("README.md"), "entry 2: docs only\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-m", "entry 2: docs"]);

    let repo = TempRepo {
        dir,
        base_sha: entry1_sha,
    };

    // Merge group always runs everything: heavy, macos, el1_native, x86_kvm, workflows, and hardware are all true.
    assert_eq!(
        repo.run_ci_changes("merge_group", None, Some(&main_sha)),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=true\nhardware=true\nlower_layer=false\n"
    );
}

#[test]
fn draft_pr_runs_cheap_linux_checks_and_its_ci_ok_cannot_land() {
    let repo = TempRepo::new(&[(
        "crates/carrick-kernel/src/lib.rs",
        "pub fn draft_change() {}\n",
    )]);

    assert_eq!(
        repo.run_ci_changes("pull_request", Some("true"), None),
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=false\nhardware=true\nlower_layer=false\n"
    );

    let draft_needs = r#"{
      "xtask-build": { "result": "success" },
      "changes": {
        "result": "success",
        "outputs": { "heavy": "true", "macos": "false", "el1_native": "true", "x86_kvm": "true", "workflows": "false", "hardware": "true", "lower_layer": "false" }
      },
      "actionlint": { "result": "skipped" },
      "linked-issue": { "result": "success" },
      "commit-trailers": { "result": "success" },
      "trusted-steps": { "result": "success" },
      "lint-clippy": { "result": "success" },
      "lint-gates": { "result": "success" },
      "xtask-tests-build": { "result": "success" },
      "lint-domains": { "result": "success" },
      "portable": { "result": "success" },
      "loom": { "result": "success" },
      "x86-host-tests": { "result": "success" },
      "x86-soft-tests": { "result": "success" },
      "x86-kvm-tests": { "result": "success" },
      "linux-doc": { "result": "success" },
      "macos-authority": { "result": "skipped" },
      "macos-clippy": { "result": "skipped" },
      "macos-build": { "result": "skipped" },
      "macos-unit-a": { "result": "skipped" },
      "macos-unit-b": { "result": "skipped" },
      "macos-integration": { "result": "skipped" },
      "cross-check-freebsd": { "result": "success" },
      "cross-check-netbsd": { "result": "success" },
      "cross-check-macos": { "result": "success" },
      "cross-check-linux": { "result": "success" },
      "kernel-linux-native": { "result": "success" },
      "el1-native-tests": { "result": "success" },
      "el1-native-gate": { "result": "success" }
    }"#;
    // #1321: a draft run's ci-ok is never a landing signal. When everything
    // it ran passed it still fails, and says why, so auto-merge can't take a
    // green ci-ok that skipped the macOS unit shards.
    let (ok, out) = run_ci_results_with_env("pull_request", Some("true"), draft_needs, &[]);
    assert!(!ok, "a draft PR's ci-results must not pass: {out}");
    assert!(out.contains("draft run: the jobs that ran passed"), "{out}");
    assert!(
        !run_ci_results(
            "pull_request",
            Some("false"),
            &draft_needs.replace(r#""macos": "false""#, r#""macos": "true""#)
        ),
        "non-draft PR with skipped Mac jobs must fail ci-results"
    );

    let draft_failed_lint = draft_needs.replace(
        r#""lint-clippy": { "result": "success" }"#,
        r#""lint-clippy": { "result": "failure" }"#,
    );
    let (ok, out) = run_ci_results_with_env("pull_request", Some("true"), &draft_failed_lint, &[]);
    assert!(!ok, "draft PR with failing lint must fail ci-results");
    assert!(
        !out.contains("draft run:"),
        "a real failure fails on the failure, not the draft notice: {out}"
    );

    let draft_failed_lint_domains = draft_needs.replace(
        r#""lint-domains": { "result": "success" }"#,
        r#""lint-domains": { "result": "failure" }"#,
    );
    assert!(
        !run_ci_results("pull_request", Some("true"), &draft_failed_lint_domains),
        "draft PR with failing lint-domains must fail ci-results"
    );

    // The cheap hosted jobs run on a draft, so a skipped one on a heavy draft
    // is a broken gate, and a red one is a red ci-results.
    for job in [
        "portable",
        "loom",
        "x86-host-tests",
        "x86-soft-tests",
        "x86-kvm-tests",
        "linux-doc",
        "kernel-linux-native",
        "cross-check-freebsd",
        "cross-check-netbsd",
        "cross-check-macos",
        "el1-native-tests",
        "el1-native-gate",
    ] {
        let needle = format!(r#""{job}": {{ "result": "success" }}"#);
        for result in ["failure", "skipped"] {
            let replaced =
                draft_needs.replace(&needle, &format!(r#""{job}": {{ "result": "{result}" }}"#));
            let (ok, out) = run_ci_results_with_env("pull_request", Some("true"), &replaced, &[]);
            assert!(!ok, "draft PR with {job} {result} must fail ci-results");
            assert!(
                !out.contains("draft run:"),
                "{job} {result} must fail on the job, not the draft notice: {out}"
            );
        }
    }

    let draft_skipped_lint_domains = draft_needs.replace(
        r#""lint-domains": { "result": "success" }"#,
        r#""lint-domains": { "result": "skipped" }"#,
    );
    assert!(
        !run_ci_results("pull_request", Some("true"), &draft_skipped_lint_domains),
        "draft PR with skipped lint-domains on heavy PR must fail ci-results"
    );
}

/// The jobs a draft PR runs: hosted, cheap, and the failures `ci-ok` would
/// raise at ready time. A self-hosted Mac or gate runner never takes a draft.
const DRAFT_JOBS: &[&str] = &[
    "portable",
    "loom",
    "x86-host-tests",
    "x86-soft-tests",
    "x86-kvm-tests",
    "linux-doc",
    "kernel-linux-native",
    "cross-check-freebsd",
    "cross-check-netbsd",
    "cross-check-macos",
    "cross-check-linux",
    "x86-test-list",
    "el1-native-tests",
    "el1-native-gate",
];

/// The hosted Linux jobs that wait for ready-for-review (#2846). The unit lane
/// is four jobs of 10 to 40 minutes; on a draft, whose `ci-ok` cannot land,
/// they take hosted runners from the merge queue. A ready pull request and a
/// merge group both run them, so nothing lands without the lane.
const READY_ONLY_HOSTED_JOBS: &[&str] = &["linux-unit-arm", "linux-unit-x86"];

const DRAFT_GATED_JOBS: &[&str] = &[
    "macos-clippy",
    "macos-build",
    "macos-unit-a",
    "macos-unit-b",
    "macos-integration",
    "arm-test-list",
];

const HOSTED_KVM_PATCH_PATH: &str = "docs/ci/patches/3916-hosted-kvm-pr-gate.patch";

fn hosted_kvm_patch_already_applied(root: &Path, patch: &Path) -> bool {
    Command::new("git")
        .current_dir(root)
        .args(["apply", "--reverse", "--check", patch.to_str().unwrap()])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Loads `.github/workflows/ci.yml`, applying the pending director workflow
/// patch in an isolated temporary git tree while `HOSTED_KVM_PATCH_PATH` is
/// still unapplied (same handoff pattern as #3705/#1648). Once the director
/// applies (and removes) the patch file, this reads live `ci.yml`.
fn load_ci_workflow_text_for_hosted_kvm() -> String {
    let root = workspace_root();
    let patch = root.join(HOSTED_KVM_PATCH_PATH);
    if patch.exists() && !hosted_kvm_patch_already_applied(&root, &patch) {
        let temp = tempfile::tempdir().unwrap();
        let init = Command::new("git")
            .current_dir(temp.path())
            .args(["init", "-q"])
            .output()
            .unwrap();
        assert!(init.status.success(), "git init failed in tempdir");
        let workflows_dir = temp.path().join(".github/workflows");
        fs::create_dir_all(&workflows_dir).unwrap();
        fs::copy(
            root.join(".github/workflows/ci.yml"),
            workflows_dir.join("ci.yml"),
        )
        .unwrap();
        let applied = Command::new("git")
            .current_dir(temp.path())
            .args(["apply", patch.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            applied.status.success(),
            "git apply {} failed: {}",
            HOSTED_KVM_PATCH_PATH,
            String::from_utf8_lossy(&applied.stderr)
        );
        fs::read_to_string(workflows_dir.join("ci.yml")).unwrap()
    } else {
        fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap()
    }
}

#[test]
fn ci_workflow_runs_cheap_hosted_jobs_on_drafts_and_keeps_mac_jobs_off_them() {
    let text = load_ci_workflow_text_for_hosted_kvm();
    let docs = yaml_rust2::YamlLoader::load_from_str(&text).unwrap();
    let jobs = docs[0]["jobs"].as_hash().unwrap();
    let job = |name: &str| {
        jobs.iter()
            .find(|(k, _)| k.as_str() == Some(name))
            .unwrap_or_else(|| panic!("job {name} missing from ci.yml"))
            .1
    };
    for name in DRAFT_JOBS {
        let j = job(name);
        let cond = j["if"].as_str().unwrap_or("");
        assert!(
            !cond.contains("draft"),
            "{name} must run on draft PRs, but its condition names draft: {cond}"
        );
        let runs_on = j["runs-on"].as_str().unwrap_or("");
        assert!(
            runs_on.starts_with("ubuntu-"),
            "{name} runs on a draft, so it must be a GitHub-hosted Linux job, not {runs_on}"
        );
    }
    for name in READY_ONLY_HOSTED_JOBS {
        let j = job(name);
        let cond = j["if"].as_str().unwrap_or("");
        assert!(
            cond.contains(
                "(github.event_name != 'pull_request' || github.event.pull_request.draft == false)"
            ),
            "{name} must stay off draft PRs and run on ready PRs and merge groups: {cond}"
        );
        assert!(
            !cond.contains("merge_group"),
            "{name} must run on merge groups: {cond}"
        );
        assert!(
            j["runs-on"].as_str().unwrap_or("").starts_with("ubuntu-"),
            "{name} is pinned as a GitHub-hosted Linux job"
        );
    }
    for name in DRAFT_GATED_JOBS {
        let j = job(name);
        let cond = j["if"].as_str().unwrap_or("");
        assert!(
            cond.contains("github.event.pull_request.draft == false"),
            "{name} runs on the Mac runners and must stay off draft PRs: {cond}"
        );
        assert!(
            j["runs-on"].as_str().unwrap_or("").contains("macos_runner"),
            "{name} is pinned as a Mac job"
        );
    }
    // The macOS authority census is merge-group only, never a draft job.
    let authority = job("macos-authority")["if"].as_str().unwrap_or("");
    assert!(
        authority.contains("github.event_name == 'merge_group'"),
        "{authority}"
    );
    // The rule, so a new job needs no edit here: a GitHub-hosted Linux job
    // never waits for ready-for-review, and a job that still names draft is a
    // self-hosted Mac job. The named exception is the Linux unit lane.
    for (name, body) in jobs {
        let name = name.as_str().unwrap();
        if READY_ONLY_HOSTED_JOBS.contains(&name) {
            continue;
        }
        let cond = body["if"].as_str().unwrap_or("");
        let runs_on = body["runs-on"].as_str().unwrap_or("");
        if runs_on.starts_with("ubuntu-") {
            assert!(
                !cond.contains("draft"),
                "{name} is a hosted Linux job and must run on drafts: {cond}"
            );
        }
        if cond.contains("draft") {
            assert!(
                runs_on.contains("macos_runner"),
                "{name} names draft but is not a self-hosted Mac job ({runs_on})"
            );
        }
    }
}

#[cfg(unix)]
fn write_mock_gh(bin_dir: &Path, body: &str) -> String {
    let gh_path = bin_dir.join("gh");
    carrick_test_support::executable::write_executable(&gh_path, body);
    let old_path = std::env::var("PATH").unwrap_or_default();
    format!("{}:{old_path}", bin_dir.display())
}

#[test]
#[cfg(unix)]
fn stack_layer_detection_and_ci_results_gating() {
    let refs = ReferencedDocs::default();
    let code_paths = vec!["crates/carrick-kernel/src/lib.rs".to_string()];

    // 1. Unit-level evaluate_changes checks:
    // Lower layer on pull_request -> lower_layer=true, heavy=true (so lint still runs, expensive jobs gated by lower_layer != 'true').
    assert_eq!(
        evaluate_changes("pull_request", false, true, Some(&code_paths), &refs),
        CiChangesOutputs {
            heavy: true,
            macos: true,
            el1_native: true,
            x86_kvm: true,
            workflows: false,
            hardware: true,
            lower_layer: true,
        }
    );
    // Top layer on pull_request -> lower_layer=false, heavy=true.
    assert_eq!(
        evaluate_changes("pull_request", false, false, Some(&code_paths), &refs),
        CiChangesOutputs {
            heavy: true,
            macos: true,
            el1_native: true,
            x86_kvm: true,
            workflows: false,
            hardware: true,
            lower_layer: false,
        }
    );
    // merge_group, push, schedule with a child -> lower_layer=false, full suite.
    for non_pr_event in ["merge_group", "push", "schedule"] {
        assert_eq!(
            evaluate_changes(non_pr_event, false, true, Some(&code_paths), &refs),
            CiChangesOutputs {
                heavy: true,
                macos: true,
                el1_native: true,
                x86_kvm: true,
                workflows: true,
                hardware: true,
                lower_layer: false,
            },
            "{non_pr_event} with a child must run full suite with lower_layer=false"
        );
    }

    // 2. Subprocess ci-changes checks with mock gh:
    let repo = TempRepo::new(&[("crates/carrick-kernel/src/lib.rs", "pub fn layer() {}\n")]);
    let bin_dir = tempfile::tempdir().expect("mock gh bin dir");
    let summary_file = repo.dir.path().join("step_summary.md");

    // 2a. Lower layer (ready child PR #610 open against work/layer-1; a draft child is not one)
    let path_with_child = write_mock_gh(
        bin_dir.path(),
        "#!/usr/bin/env bash\nprintf '[{\"number\":610,\"state\":\"open\",\"draft\":false,\"base\":{\"ref\":\"work/layer-1\"}}]\\n'\n",
    );
    let _ = fs::remove_file(&summary_file);
    let out_lower = repo.run_ci_changes_with_env(
        "pull_request",
        Some("false"),
        None,
        &[
            ("CI_HEAD_REF", "work/layer-1"),
            ("CI_HEAD_REPO", "carrick-sh/carrick"),
            ("PATH", &path_with_child),
            ("GITHUB_STEP_SUMMARY", summary_file.to_str().unwrap()),
        ],
    );
    assert_eq!(
        out_lower,
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=false\nhardware=true\nlower_layer=true\nchild_pr=610\n"
    );
    let summary_text = fs::read_to_string(&summary_file).expect("step summary written");
    assert!(
        summary_text.contains("lower stack layer: child PR #610"),
        "expected lower stack layer reason in summary, got: {summary_text}"
    );

    // 2b. Top layer (no open child PR)
    let path_top = write_mock_gh(bin_dir.path(), "#!/usr/bin/env bash\nprintf '[]\\n'\n");
    let _ = fs::remove_file(&summary_file);
    let out_top = repo.run_ci_changes_with_env(
        "pull_request",
        Some("false"),
        None,
        &[
            ("CI_HEAD_REF", "work/layer-top"),
            ("CI_HEAD_REPO", "carrick-sh/carrick"),
            ("PATH", &path_top),
            ("GITHUB_STEP_SUMMARY", summary_file.to_str().unwrap()),
        ],
    );
    assert_eq!(
        out_top,
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=false\nhardware=true\nlower_layer=false\n"
    );
    assert!(
        !summary_file.exists(),
        "top layer should not write lower stack layer summary"
    );

    // 2c. Lookup error fails closed to full suite (heavy=true, el1_native=true, x86_kvm=true, lower_layer=false) even on prose-only PR
    let path_err = write_mock_gh(
        bin_dir.path(),
        "#!/usr/bin/env bash\necho 'HTTP 502 Bad Gateway' >&2\nexit 1\n",
    );
    let out_err = repo.run_ci_changes_with_env(
        "pull_request",
        Some("false"),
        None,
        &[
            ("CI_HEAD_REF", "work/layer-1"),
            ("CI_HEAD_REPO", "carrick-sh/carrick"),
            ("PATH", &path_err),
        ],
    );
    assert_eq!(
        out_err,
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=false\nhardware=true\nlower_layer=false\n"
    );
    let prose_repo = TempRepo::new(&[("docs/unreferenced-note.md", "prose only\n")]);
    let out_prose_err = prose_repo.run_ci_changes_with_env(
        "pull_request",
        Some("false"),
        None,
        &[
            ("CI_HEAD_REF", "work/layer-prose"),
            ("CI_HEAD_REPO", "carrick-sh/carrick"),
            ("PATH", &path_err),
        ],
    );
    assert_eq!(
        out_prose_err,
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=false\nhardware=true\nlower_layer=false\n",
        "child lookup error on prose PR must fail closed to heavy=true, el1_native=true, x86_kvm=true, hardware=true, lower_layer=false"
    );

    // 2d. merge_group with a child PR still runs full suite
    let out_mg_with_child = repo.run_ci_changes_with_env(
        "merge_group",
        None,
        None,
        &[
            ("CI_HEAD_REF", "work/layer-1"),
            ("CI_HEAD_REPO", "carrick-sh/carrick"),
            ("PATH", &path_with_child),
        ],
    );
    assert_eq!(
        out_mg_with_child,
        "heavy=true\nmacos=true\nel1_native=true\nx86_kvm=true\nworkflows=true\nhardware=true\nlower_layer=false\n"
    );

    // 3. ci-results check: lower layer passes with skipped heavy jobs and writes reason to summary;
    // top layer does not.
    let lower_layer_needs = r#"{
      "xtask-build": { "result": "success" },
      "changes": {
        "result": "success",
        "outputs": {
          "heavy": "true",
          "macos": "false",
          "el1_native": "true",
          "x86_kvm": "true",
          "workflows": "false",
          "hardware": "true",
          "lower_layer": "true",
          "child_pr": "610"
        }
      },
      "actionlint": { "result": "skipped" },
      "linked-issue": { "result": "success" },
      "commit-trailers": { "result": "success" },
      "trusted-steps": { "result": "success" },
      "lint-clippy": { "result": "success" },
      "lint-gates": { "result": "success" },
      "xtask-tests-build": { "result": "success" },
      "lint-domains": { "result": "success" },
      "portable": { "result": "skipped" },
      "loom": { "result": "skipped" },
      "x86-kvm-tests": { "result": "skipped" },
      "linux-doc": { "result": "skipped" },
      "macos-authority": { "result": "skipped" },
      "macos-clippy": { "result": "skipped" },
      "macos-build": { "result": "skipped" },
      "macos-unit-a": { "result": "skipped" },
      "macos-unit-b": { "result": "skipped" },
      "macos-integration": { "result": "skipped" },
      "cross-check-linux": { "result": "skipped" },
      "cross-check-freebsd": { "result": "skipped" },
      "cross-check-netbsd": { "result": "skipped" },
      "kernel-linux-native": { "result": "skipped" },
      "el1-native-tests": { "result": "skipped" },
      "el1-native-gate": { "result": "skipped" }
    }"#;
    let ci_ok_summary = repo.dir.path().join("ci_ok_summary.md");
    let _ = fs::remove_file(&ci_ok_summary);
    let (ok_lower, stdout_lower) = run_ci_results_with_env(
        "pull_request",
        Some("false"),
        lower_layer_needs,
        &[("GITHUB_STEP_SUMMARY", ci_ok_summary.to_str().unwrap())],
    );
    assert!(
        ok_lower,
        "lower layer PR with passing cheap checks and skipped heavy jobs must pass ci-results"
    );
    assert!(
        stdout_lower.contains("lower stack layer: child PR #610"),
        "ci-results stdout must report lower stack layer reason, got: {stdout_lower}"
    );
    let ci_ok_summary_text = fs::read_to_string(&ci_ok_summary).expect("ci-ok step summary");
    assert!(
        ci_ok_summary_text.contains("lower stack layer: child PR #610"),
        "ci-results step summary must contain lower stack layer reason, got: {ci_ok_summary_text}"
    );

    let lower_layer_skipped_lint_domains = lower_layer_needs.replace(
        r#""lint-domains": { "result": "success" }"#,
        r#""lint-domains": { "result": "skipped" }"#,
    );
    assert!(
        !run_ci_results(
            "pull_request",
            Some("false"),
            &lower_layer_skipped_lint_domains
        ),
        "lower layer PR with skipped lint-domains must fail ci-results"
    );

    let top_layer_needs_with_skips =
        lower_layer_needs.replace(r#""lower_layer": "true""#, r#""lower_layer": "false""#);
    assert!(
        !run_ci_results("pull_request", Some("false"), &top_layer_needs_with_skips),
        "top layer PR with skipped heavy jobs must fail ci-results"
    );
}

#[test]
fn merge_group_runs_macos_skew_check_and_push_runs_full_macos_suite() {
    let full_needs = r#"{
      "xtask-build": { "result": "success" },
      "changes": {
        "result": "success",
        "outputs": { "heavy": "true", "macos": "true", "el1_native": "true", "x86_kvm": "true", "workflows": "true", "hardware": "true", "lower_layer": "false" }
      },
      "actionlint": { "result": "success" },
      "linked-issue": { "result": "success" },
      "commit-trailers": { "result": "success" },
      "trusted-steps": { "result": "success" },
      "lint-clippy": { "result": "success" },
      "lint-gates": { "result": "success" },
      "xtask-tests-build": { "result": "success" },
      "lint-domains": { "result": "success" },
      "portable": { "result": "success" },
      "loom": { "result": "success" },
      "x86-kvm-tests": { "result": "success" },
      "linux-doc": { "result": "success" },
      "macos-authority": { "result": "skipped" },
      "macos-clippy": { "result": "success" },
      "macos-build": { "result": "success" },
      "macos-unit-a": { "result": "success" },
      "macos-unit-b": { "result": "success" },
      "macos-integration": { "result": "success" },
      "cross-check-linux": { "result": "success" },
      "cross-check-freebsd": { "result": "success" },
      "cross-check-netbsd": { "result": "success" },
      "cross-check-macos": { "result": "success" },
      "cross-check-linux": { "result": "success" },
      "kernel-linux-native": { "result": "success" },
      "el1-native-tests": { "result": "skipped" },
      "el1-native-gate": { "result": "skipped" }
    }"#;
    // Push to main (and schedule) runs the full macOS suite; el1-native runs in kernel-runtime.yml on main.
    assert!(
        run_ci_results("push", None, full_needs),
        "full push must pass ci-results"
    );

    let push_failed_lint_domains = full_needs.replace(
        r#""lint-domains": { "result": "success" }"#,
        r#""lint-domains": { "result": "failure" }"#,
    );
    assert!(
        !run_ci_results("push", None, &push_failed_lint_domains),
        "push with failing lint-domains must fail ci-results"
    );

    // Merge groups run macos-build, macos-clippy, macos-authority, and the el1-native receipt gate:
    // the macOS unit and integration suites ran on the PR and run again on push (#650, #1303).
    let mg_needs = full_needs
        .replace(
            r#""macos-authority": { "result": "skipped" }"#,
            r#""macos-authority": { "result": "success" }"#,
        )
        .replace(
            r#""el1-native-tests": { "result": "skipped" }"#,
            r#""el1-native-tests": { "result": "success" }"#,
        )
        .replace(
            r#""el1-native-gate": { "result": "skipped" }"#,
            r#""el1-native-gate": { "result": "success" }"#,
        )
        .replace(
            r#""macos-unit-a": { "result": "success" }"#,
            r#""macos-unit-a": { "result": "skipped" }"#,
        )
        .replace(
            r#""macos-unit-b": { "result": "success" }"#,
            r#""macos-unit-b": { "result": "skipped" }"#,
        )
        .replace(
            r#""macos-integration": { "result": "success" }"#,
            r#""macos-integration": { "result": "skipped" }"#,
        );
    assert!(
        run_ci_results("merge_group", None, &mg_needs),
        "merge_group with macOS skew check and el1-native gate must pass ci-results"
    );
    for job in [
        "lint-clippy",
        "lint-gates",
        "xtask-tests-build",
        "loom",
        "macos-authority",
        "el1-native-tests",
        "el1-native-gate",
        "x86-kvm-tests",
    ] {
        let mut missing: serde_json::Value = serde_json::from_str(&mg_needs).unwrap();
        missing.as_object_mut().unwrap().remove(job);
        assert!(
            !run_ci_results("merge_group", None, &missing.to_string()),
            "missing {job}"
        );
        for verdict in ["skipped", "failure", "cancelled"] {
            let broken = mg_needs.replace(
                &format!(r#""{job}": {{ "result": "success" }}"#),
                &format!(r#""{job}": {{ "result": "{verdict}" }}"#),
            );
            assert!(
                !run_ci_results("merge_group", None, &broken),
                "{job}: {verdict}"
            );
        }
    }
    let mg_failed_lint_domains = mg_needs.replace(
        r#""lint-domains": { "result": "success" }"#,
        r#""lint-domains": { "result": "failure" }"#,
    );
    assert!(
        !run_ci_results("merge_group", None, &mg_failed_lint_domains),
        "merge_group with failing lint-domains must fail ci-results"
    );
    assert!(
        !run_ci_results("push", None, &mg_needs),
        "push with skipped macOS unit/integration suites must fail ci-results"
    );
    let skipped_skew_mg_needs = mg_needs.replace(
        r#""macos-build": { "result": "success" }"#,
        r#""macos-build": { "result": "skipped" }"#,
    );
    assert!(
        !run_ci_results("merge_group", None, &skipped_skew_mg_needs),
        "merge_group without macos-build must fail ci-results"
    );

    let skipped_heavy_mg_needs = mg_needs.replace(
        r#""portable": { "result": "success" }"#,
        r#""portable": { "result": "skipped" }"#,
    );
    assert!(
        !run_ci_results("merge_group", None, &skipped_heavy_mg_needs),
        "skipped heavy job on merge_group must fail ci-results"
    );

    let docs_mg_needs = mg_needs.replace(
        r#""heavy": "true", "macos": "true""#,
        r#""heavy": "false", "macos": "false""#,
    );
    assert!(
        !run_ci_results("merge_group", None, &docs_mg_needs),
        "docs-only merge_group must fail ci-results"
    );
}

#[test]
fn heavy_same_repo_pr_requires_the_full_macos_suite() {
    let pr_needs = r#"{
      "xtask-build": { "result": "success" },
      "changes": {
        "result": "success",
        "outputs": { "heavy": "true", "macos": "true", "el1_native": "true", "x86_kvm": "true", "workflows": "false", "hardware": "true", "lower_layer": "false" }
      },
      "actionlint": { "result": "skipped" },
      "linked-issue": { "result": "success" },
      "commit-trailers": { "result": "success" },
      "trusted-steps": { "result": "success" },
      "lint-clippy": { "result": "success" },
      "lint-gates": { "result": "success" },
      "xtask-tests-build": { "result": "success" },
      "lint-domains": { "result": "success" },
      "portable": { "result": "success" },
      "loom": { "result": "success" },
      "x86-kvm-tests": { "result": "success" },
      "linux-doc": { "result": "success" },
      "macos-authority": { "result": "skipped" },
      "macos-clippy": { "result": "success" },
      "macos-build": { "result": "success" },
      "macos-unit-a": { "result": "success" },
      "macos-unit-b": { "result": "success" },
      "macos-integration": { "result": "success" },
      "cross-check-linux": { "result": "success" },
      "cross-check-freebsd": { "result": "success" },
      "cross-check-netbsd": { "result": "success" },
      "cross-check-macos": { "result": "success" },
      "cross-check-linux": { "result": "success" },
      "kernel-linux-native": { "result": "success" },
      "el1-native-tests": { "result": "success" },
      "el1-native-gate": { "result": "success" }
    }"#;
    assert!(
        run_ci_results("pull_request", Some("false"), pr_needs),
        "heavy PR with the full macOS suite must pass ci-results"
    );
    let skipped_unit = pr_needs.replace(
        r#""macos-unit-b": { "result": "success" }"#,
        r#""macos-unit-b": { "result": "skipped" }"#,
    );
    assert!(
        !run_ci_results("pull_request", Some("false"), &skipped_unit),
        "heavy PR with a skipped macOS suite job must fail ci-results"
    );
}

#[test]
fn fork_prs_never_look_up_child_layers() {
    let repo = "carrick-sh/carrick";
    // Same-repository PR with a head branch: lookup allowed.
    assert!(child_lookup_allowed(
        "pull_request",
        "work/x-1",
        "carrick-sh/carrick",
        repo
    ));
    assert!(child_lookup_allowed(
        "pull_request",
        "work/x-1",
        "Carrick-sh/Carrick",
        repo
    ));
    // A fork whose branch is named like one of our base branches must never match.
    assert!(!child_lookup_allowed(
        "pull_request",
        "main",
        "someone/carrick",
        repo
    ));
    assert!(!child_lookup_allowed(
        "pull_request",
        "work/x-1",
        "someone/carrick",
        repo
    ));
    // Unknown head repo or empty head ref fails closed to the full suite.
    assert!(!child_lookup_allowed("pull_request", "work/x-1", "", repo));
    assert!(!child_lookup_allowed("pull_request", "", repo, repo));
    // Non-PR events never take the lower-layer path.
    for event in ["merge_group", "push", "schedule", "workflow_dispatch"] {
        assert!(!child_lookup_allowed(event, "work/x-1", repo, repo));
    }
}

/// `just ci-results` requires every heavy pull-request job except `lint` and `lint-domains` (and
/// the `macos-*` jobs, which never run on pull requests) to be skipped on a
/// lower stack layer. A heavy job without the matching `lower_layer` guard runs
/// anyway and turns `ci-ok` red on every lower layer, which blocks the stack.
#[test]
fn every_heavy_pr_job_skips_on_lower_stack_layers() {
    let workflow = load_ci_workflow_text_for_hosted_kvm();
    let mut unguarded = Vec::new();
    let mut job: Option<String> = None;
    let mut in_jobs = false;
    for line in workflow.lines() {
        if line == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if let Some(name) = line
            .strip_prefix("  ")
            .filter(|rest| !rest.starts_with(' '))
            .and_then(|rest| rest.strip_suffix(':'))
        {
            job = Some(name.to_owned());
            continue;
        }
        let Some(condition) = line.trim_start().strip_prefix("if:") else {
            continue;
        };
        let Some(name) = job.as_deref() else {
            continue;
        };
        if name == "lint-clippy"
            || name == "lint-gates"
            || name == "lint-domains"
            || name == "xtask-tests-build"
            || name.starts_with("macos-")
        {
            continue;
        }
        if condition.contains("needs.changes.outputs.heavy == 'true'")
            && !condition.contains("needs.changes.outputs.lower_layer != 'true'")
        {
            unguarded.push(name.to_owned());
        }
    }
    assert!(
        unguarded.is_empty(),
        "heavy jobs without a lower_layer guard: {unguarded:?}"
    );
}

/// #1283: a Hosted CI run that workflow concurrency cancelled because a
/// newer run started on the same head reports `ci-ok` as a pass, not a
/// failure that blocks the merge queue. Newer means its latest attempt
/// started later, not a higher run id (#1260: re-running an older run
/// cancelled a higher-id one). Any other cancellation stays red.
#[test]
fn a_superseded_cancelled_run_passes_ci_ok_and_any_other_cancel_stays_red() {
    let dir = tempfile::tempdir().unwrap();
    // A `gh` that answers `gh api <endpoint> --jq <filter>` by applying the
    // recipe's own filter: `actions/runs/<id>` reads this run's fixture,
    // anything else the runs list.
    let gh = dir.path().join("gh");
    carrick_test_support::executable::write_executable(
        &gh,
        "#!/bin/sh\nfile=\"$FAKE_RUNS\"\ncase \"$2\" in */actions/runs/[0-9]*) file=\"$FAKE_SELF\";; esac\nwhile [ $# -gt 0 ]; do if [ \"$1\" = --jq ]; then shift; exec jq -r \"$1\" \"$file\"; fi; shift; done\nexit 1\n",
    );
    // `at` is the minute after 03:00 at which a run's latest attempt began.
    let run = |id: u64, conclusion: Option<&str>, at: u32| {
        serde_json::json!({"id": id, "event": "pull_request", "conclusion": conclusion,
            "run_started_at": format!("2026-11-01T03:{at:02}:00Z")})
    };
    // This run is id 100, its attempt began at 03:15.
    let me = dir.path().join("self.json");
    std::fs::write(&me, run(100, None, 15).to_string()).unwrap();
    let runs = |name: &str, list: serde_json::Value| {
        let path = dir.path().join(format!("runs-{name}.json"));
        std::fs::write(
            &path,
            serde_json::json!({"workflow_runs": list}).to_string(),
        )
        .unwrap();
        path
    };
    let cancelled = r#"{"changes":{"result":"success"},"loom":{"result":"cancelled"}}"#;
    let finished = r#"{"changes":{"result":"success"},"loom":{"result":"success"}}"#;
    let failed = r#"{"changes":{"result":"success"},"loom":{"result":"cancelled"},"portable":{"result":"failure"}}"#;
    let superseded = |event: &str, needs: &str, fixture: &std::path::Path| {
        let path = format!(
            "{}:{}",
            dir.path().display(),
            std::env::var("PATH").unwrap()
        );
        let out = Command::new("just")
            .arg("--justfile")
            .arg(workspace_root().join("justfile"))
            .arg("--working-directory")
            .arg(workspace_root())
            .arg("ci-superseded")
            .env("PATH", path)
            .env("FAKE_RUNS", fixture)
            .env("FAKE_SELF", &me)
            .env("CI_NEEDS", needs)
            .env("CI_RUN_ID", "100")
            .env("CI_HEAD_SHA", "a".repeat(40))
            .env("CI_REPOSITORY", "carrick-sh/carrick")
            .env("CI_EVENT", event)
            .env_remove("GITHUB_OUTPUT")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).contains("superseded=true")
    };
    let newer_running = runs(
        "newer",
        serde_json::json!([run(100, Some("cancelled"), 15), run(101, None, 20)]),
    );
    let none_newer = runs(
        "none",
        serde_json::json!([run(99, Some("success"), 10), run(100, None, 15)]),
    );
    let newer_cancelled = runs(
        "cancelled",
        serde_json::json!([run(101, Some("cancelled"), 20)]),
    );
    let newer_held = runs(
        "held",
        serde_json::json!([run(101, Some("action_required"), 20)]),
    );
    // #1260: the older run (id 99) was re-run; its attempt 2 began at 03:35,
    // rejoined the concurrency group and cancelled this higher-id run.
    let older_rerun = runs(
        "rerun",
        serde_json::json!([run(99, None, 35), run(100, Some("cancelled"), 15)]),
    );
    // A higher-id run whose latest attempt began before this one is older.
    let higher_earlier = runs("earlier", serde_json::json!([run(101, Some("success"), 5)]));
    // Cancelled, and a run started after this attempt: superseded.
    assert!(superseded("pull_request", cancelled, &newer_running));
    assert!(
        superseded("pull_request", cancelled, &older_rerun),
        "an older run's re-run supersedes"
    );
    // Cancelled with no later run (a manual cancel on the newest): not.
    assert!(!superseded("pull_request", cancelled, &none_newer));
    assert!(
        !superseded("pull_request", cancelled, &higher_earlier),
        "a higher id is not later"
    );
    // Not cancelled: never superseded, whatever runs exist.
    assert!(!superseded("pull_request", finished, &newer_running));
    // A failed job is never excused by a later run.
    assert!(!superseded("pull_request", failed, &newer_running));
    // The later run must be live or finished, not cancelled or held.
    assert!(!superseded("pull_request", cancelled, &newer_cancelled));
    assert!(!superseded("pull_request", cancelled, &newer_held));
    // Only pull_request runs defer (merge groups and pushes never do).
    assert!(!superseded("merge_group", cancelled, &newer_running));
    // ci-results passes a superseded run and still fails the same needs
    // when the run is not superseded.
    let (passed, _) = run_ci_results_with_env(
        "pull_request",
        Some("false"),
        cancelled,
        &[("CI_SUPERSEDED", "true")],
    );
    assert!(passed, "a superseded run's ci-ok passes");
    let (passed, _) = run_ci_results_with_env(
        "pull_request",
        Some("false"),
        cancelled,
        &[("CI_SUPERSEDED", "false")],
    );
    assert!(!passed, "a cancelled, unsuperseded run's ci-ok fails");
}

#[test]
fn el1_native_closure_gates_pr_surfaces_and_refuses_new_failures_before_landing() {
    let root = workspace_root();
    let refs = ReferencedDocs::discover(&root).expect("discover referenced docs");
    let closure =
        El1NativeClosure::discover(&root).expect("discover carrick-el1-linux workspace closure");

    for in_closure in [
        "carrick-el1-linux",
        "carrick-el1",
        "carrick-kernel",
        "carrick-core",
        "carrick-personality-linux",
        "carrick-xtask",
    ] {
        assert!(
            closure.closure_packages.contains(in_closure),
            "expected `{in_closure}` in carrick-el1-linux closure"
        );
    }
    for out_of_closure in [
        "carrick-cli",
        "carrick-vmm-bhyve",
        "carrick-vmm-kvm",
        "carrick-softcpu-x86",
        "carrick-embed",
        "carrick-x86-cpl0-host",
    ] {
        assert!(
            !closure.closure_packages.contains(out_of_closure),
            "`{out_of_closure}` is outside carrick-el1-linux's dependency closure"
        );
    }

    for affecting_path in [
        "crates/carrick-el1-linux/src/native_process_runtime.rs",
        "crates/carrick-kernel/src/lib.rs",
        "crates/carrick-xtask/src/ci_receipt.rs",
        "justfile",
        ".github/retired-tests/example--retired_test.toml",
        ".github/workflows/ci.yml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "docs/design/arm-ring-first-flip.md",
    ] {
        assert!(
            path_affects_el1_native(affecting_path, &refs, Some(&closure)),
            "`{affecting_path}` must trigger el1_native"
        );
        let pr_out = evaluate_changes_with_closure(
            "pull_request",
            false,
            false,
            Some(&[affecting_path.to_string()]),
            &refs,
            Some(&closure),
        );
        assert!(pr_out.heavy && pr_out.el1_native, "{affecting_path}");
    }

    for unrelated_heavy_path in [
        "crates/carrick-cli/src/main.rs",
        "crates/carrick-vmm-bhyve/src/lib.rs",
        "crates/carrick-softcpu-x86/src/lib.rs",
        "conformance-probes/src/main.rs",
        "fuzz/Cargo.toml",
    ] {
        assert!(
            !path_affects_el1_native(unrelated_heavy_path, &refs, Some(&closure)),
            "`{unrelated_heavy_path}` is outside carrick-el1-linux closure"
        );
        let pr_out = evaluate_changes_with_closure(
            "pull_request",
            false,
            false,
            Some(&[unrelated_heavy_path.to_string()]),
            &refs,
            Some(&closure),
        );
        assert!(
            pr_out.heavy && !pr_out.el1_native,
            "PR touching only `{unrelated_heavy_path}` runs heavy jobs without el1-native"
        );
        let mg_out = evaluate_changes_with_closure(
            "merge_group",
            false,
            false,
            Some(&[unrelated_heavy_path.to_string()]),
            &refs,
            Some(&closure),
        );
        assert!(
            mg_out.heavy && mg_out.el1_native,
            "merge_group always runs el1-native regardless of path"
        );
    }

    // PR with el1_native=false passes ci-ok when both el1-native jobs skip, and
    // fails if only one skipped or if el1_native=true skipped them.
    let non_el1_pr_needs = r#"{
      "xtask-build": { "result": "success" },
      "changes": {
        "result": "success",
        "outputs": { "heavy": "true", "macos": "true", "el1_native": "false", "x86_kvm": "true", "workflows": "false", "hardware": "true", "lower_layer": "false" }
      },
      "actionlint": { "result": "skipped" },
      "linked-issue": { "result": "success" },
      "commit-trailers": { "result": "success" },
      "trusted-steps": { "result": "success" },
      "lint-clippy": { "result": "success" },
      "lint-gates": { "result": "success" },
      "xtask-tests-build": { "result": "success" },
      "lint-domains": { "result": "success" },
      "portable": { "result": "success" },
      "loom": { "result": "success" },
      "x86-kvm-tests": { "result": "success" },
      "linux-doc": { "result": "success" },
      "macos-authority": { "result": "skipped" },
      "macos-clippy": { "result": "success" },
      "macos-build": { "result": "success" },
      "macos-unit-a": { "result": "success" },
      "macos-unit-b": { "result": "success" },
      "macos-integration": { "result": "success" },
      "cross-check-linux": { "result": "success" },
      "cross-check-freebsd": { "result": "success" },
      "cross-check-netbsd": { "result": "success" },
      "cross-check-macos": { "result": "success" },
      "cross-check-linux": { "result": "success" },
      "kernel-linux-native": { "result": "success" },
      "el1-native-tests": { "result": "skipped" },
      "el1-native-gate": { "result": "skipped" }
    }"#;
    assert!(
        run_ci_results("pull_request", Some("false"), non_el1_pr_needs),
        "PR outside carrick-el1-linux closure with skipped el1-native jobs must pass ci-results"
    );
    let half_skipped = non_el1_pr_needs.replace(
        r#""el1-native-tests": { "result": "skipped" }"#,
        r#""el1-native-tests": { "result": "success" }"#,
    );
    assert!(
        !run_ci_results("pull_request", Some("false"), &half_skipped),
        "el1-native-tests without el1-native-gate must fail ci-results"
    );
    let el1_pr_skipped =
        non_el1_pr_needs.replace(r#""el1_native": "false""#, r#""el1_native": "true""#);
    assert!(
        !run_ci_results("pull_request", Some("false"), &el1_pr_skipped),
        "PR with el1_native=true and skipped el1-native jobs must fail ci-results"
    );

    // Acceptance: a PR or merge_group entry whose el1-native-tests uploaded a
    // receipt with a NEW native-process failure causes el1-native-gate to fail,
    // and ci-ok refuses it in both PR checks and the merge queue.
    let el1_pr_new_failure = non_el1_pr_needs
        .replace(r#""el1_native": "false""#, r#""el1_native": "true""#)
        .replace(
            r#""el1-native-tests": { "result": "skipped" }"#,
            r#""el1-native-tests": { "result": "success" }"#,
        )
        .replace(
            r#""el1-native-gate": { "result": "skipped" }"#,
            r#""el1-native-gate": { "result": "failure" }"#,
        );
    assert!(
        !run_ci_results("pull_request", Some("false"), &el1_pr_new_failure),
        "PR with NEW native-process failure (el1-native-gate=failure) must be refused by ci-ok"
    );
    let mg_new_failure = el1_pr_new_failure
        .replace(r#""workflows": "false""#, r#""workflows": "true""#)
        .replace(
            r#""actionlint": { "result": "skipped" }"#,
            r#""actionlint": { "result": "success" }"#,
        )
        .replace(
            r#""macos-authority": { "result": "skipped" }"#,
            r#""macos-authority": { "result": "success" }"#,
        )
        .replace(
            r#""macos-unit-a": { "result": "success" }"#,
            r#""macos-unit-a": { "result": "skipped" }"#,
        )
        .replace(
            r#""macos-unit-b": { "result": "success" }"#,
            r#""macos-unit-b": { "result": "skipped" }"#,
        )
        .replace(
            r#""macos-integration": { "result": "success" }"#,
            r#""macos-integration": { "result": "skipped" }"#,
        );
    assert!(
        !run_ci_results("merge_group", None, &mg_new_failure),
        "merge_group entry with NEW native-process failure (el1-native-gate=failure) must be refused by ci-ok"
    );
}

#[test]
fn starved_jobs_cli_classifies_without_excusing_execution_failures() {
    let dir = tempfile::tempdir().unwrap();
    let jobs = dir.path().join("jobs.json");
    fs::write(&jobs, serde_json::json!({"total_count": 3, "jobs": [
        {"id": 1, "name": "never-assigned", "status": "completed", "conclusion": "cancelled", "runner_name": "", "steps": []},
        {"id": 2, "name": "started-failed", "status": "completed", "conclusion": "failure", "runner_name": "runner", "steps": []},
        {"id": 3, "name": "started-cancelled", "status": "completed", "conclusion": "cancelled", "runner_name": "runner", "steps": []}
    ]}).to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["ci-starved-jobs", "--jobs"])
        .arg(&jobs)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("never-assigned (1): infrastructure-failure candidate"));
    assert!(!stdout.contains("retry-eligible"));
    assert!(stdout.contains("no in-run retry"));
    assert!(stdout.contains("started-failed (2): fail"));
    assert!(stdout.contains("started-cancelled (3): fail"));

    fs::write(&jobs, r#"{"total_count":101,"jobs":[]}"#).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["ci-starved-jobs", "--jobs"])
        .arg(&jobs)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("incomplete jobs response"));
}

#[test]
fn only_a_ready_upper_layer_makes_its_base_a_lower_layer() {
    // 2026-11-14: draft upper layers (#2343, #2342) skipped the ready bottoms' heavy jobs,
    // and land-when-green parked #2273 and #2278.
    let pr = |number: u64, draft: serde_json::Value| {
        serde_json::json!({"number": number, "state": "open", "draft": draft,
            "base": {"ref": "fix/bottom"}})
    };
    let listing = serde_json::json!([pr(2343, serde_json::json!(true))]);
    assert_eq!(
        child_from_pulls(&listing, "fix/bottom").unwrap(),
        None,
        "a draft keeps the full suite"
    );
    let listing = serde_json::json!([
        pr(2343, serde_json::json!(true)),
        pr(2350, serde_json::json!(false))
    ]);
    assert_eq!(
        child_from_pulls(&listing, "fix/bottom").unwrap(),
        Some(2350),
        "a ready one skips it"
    );
    let listing = serde_json::json!([pr(2343, serde_json::Value::Null)]);
    assert_eq!(
        child_from_pulls(&listing, "fix/bottom").unwrap(),
        None,
        "unknown draft state counts as draft"
    );
}

/// The Linux unit lane (`linux-unit-arm`, `linux-unit-x86`: `just test`'s
/// shards on hosted arm64 and x86_64 runners) is the only lane that runs the
/// host unit set while the macOS jobs are off (owner, 2026-11-22, #231). It
/// runs on ready pull requests and merge groups, and skips drafts (#2846).
///
/// `ci-results` judges only the jobs `ci-ok` lists in `needs`. The lane is
/// advisory until `ci-ok` lists it (#2809), so this drives `ci-results` with
/// needs that already carry the two jobs: it must then reject a lane job that
/// is not green on a ready pull request and on a merge group, require the
/// lane skipped on a draft, and accept it skipped where the heavy jobs are.
#[test]
fn ci_results_rejects_a_needed_linux_unit_lane_job_that_is_not_green() {
    const LANE: [&str; 2] = ["linux-unit-arm", "linux-unit-x86"];
    const NOT_GREEN: [&str; 3] = ["failure", "cancelled", "skipped"];
    // A Linux-only pull request: `changes.outputs.macos` is false, every
    // macOS job is skipped, and every hosted Linux job ran.
    let needs: serde_json::Value = serde_json::from_str(
        r#"{
      "xtask-build": { "result": "success" },
      "changes": {
        "result": "success",
        "outputs": { "heavy": "true", "macos": "false", "el1_native": "true", "x86_kvm": "true", "workflows": "false", "hardware": "true", "lower_layer": "false" }
      },
      "actionlint": { "result": "skipped" },
      "linked-issue": { "result": "success" },
      "commit-trailers": { "result": "success" },
      "trusted-steps": { "result": "success" },
      "lint-clippy": { "result": "success" },
      "lint-gates": { "result": "success" },
      "xtask-tests-build": { "result": "success" },
      "lint-domains": { "result": "success" },
      "portable": { "result": "success" },
      "loom": { "result": "success" },
      "x86-host-tests": { "result": "success" },
      "x86-soft-tests": { "result": "success" },
      "x86-kvm-tests": { "result": "success" },
      "linux-doc": { "result": "success" },
      "linux-unit-arm": { "result": "success" },
      "linux-unit-x86": { "result": "success" },
      "macos-authority": { "result": "skipped" },
      "macos-clippy": { "result": "skipped" },
      "macos-build": { "result": "skipped" },
      "macos-unit-a": { "result": "skipped" },
      "macos-unit-b": { "result": "skipped" },
      "macos-integration": { "result": "skipped" },
      "cross-check-linux": { "result": "success" },
      "cross-check-freebsd": { "result": "success" },
      "cross-check-netbsd": { "result": "success" },
      "cross-check-macos": { "result": "success" },
      "kernel-linux-native": { "result": "success" },
      "el1-native-tests": { "result": "success" },
      "el1-native-gate": { "result": "success" }
    }"#,
    )
    .unwrap();
    let with = |base: &serde_json::Value, job: &str, result: &str| {
        let mut value = base.clone();
        value[job]["result"] = result.into();
        value.to_string()
    };
    let skip_heavy = |base: &serde_json::Value| {
        let mut value = base.clone();
        for (job, body) in value.as_object_mut().unwrap() {
            if matches!(
                job.as_str(),
                "portable"
                    | "loom"
                    | "x86-host-tests"
                    | "x86-soft-tests"
                    | "x86-kvm-tests"
                    | "linux-doc"
                    | "linux-unit-arm"
                    | "linux-unit-x86"
                    | "cross-check-linux"
                    | "cross-check-freebsd"
                    | "cross-check-netbsd"
                    | "cross-check-macos"
                    | "kernel-linux-native"
                    | "el1-native-tests"
                    | "el1-native-gate"
            ) {
                body["result"] = "skipped".into();
            }
        }
        value
    };

    // Ready for review: green only when both runners' shards succeeded.
    assert!(
        run_ci_results("pull_request", Some("false"), &needs.to_string()),
        "a ready Linux-only PR with a green unit lane passes"
    );
    for job in LANE {
        for result in NOT_GREEN {
            assert!(
                !run_ci_results("pull_request", Some("false"), &with(&needs, job, result)),
                "a ready PR with {job} {result} must fail ci-results"
            );
        }
    }

    // Draft: the lane waits for ready-for-review (#2846), so both jobs are
    // skipped and the run reaches the draft notice. A lane job that ran on a
    // draft, whatever its result, is a broken gate and fails on the job.
    let mut draft = needs.clone();
    for job in LANE {
        draft[job]["result"] = "skipped".into();
    }
    let (ok, out) = run_ci_results_with_env("pull_request", Some("true"), &draft.to_string(), &[]);
    assert!(!ok, "a draft's ci-results never passes: {out}");
    assert!(
        out.contains("draft run: the jobs that ran passed"),
        "a draft with the unit lane skipped fails only on the draft notice: {out}"
    );
    for job in LANE {
        for result in ["success", "failure", "cancelled"] {
            let (ok, out) = run_ci_results_with_env(
                "pull_request",
                Some("true"),
                &with(&draft, job, result),
                &[],
            );
            assert!(!ok, "a draft with {job} {result} must fail ci-results");
            assert!(
                !out.contains("draft run:"),
                "{job} {result} on a draft must fail on the job, not the draft notice: {out}"
            );
        }
    }

    // A lower stack layer skips every heavy job, this lane included.
    let mut lower = skip_heavy(&needs);
    lower["changes"]["outputs"]["lower_layer"] = "true".into();
    assert!(
        run_ci_results("pull_request", Some("false"), &lower.to_string()),
        "a lower layer with the unit lane skipped passes"
    );
    // Unreferenced prose (heavy=false) skips it with the other heavy jobs.
    let mut prose = skip_heavy(&needs);
    prose["changes"]["outputs"]["heavy"] = "false".into();
    prose["changes"]["outputs"]["el1_native"] = "false".into();
    prose["changes"]["outputs"]["x86_kvm"] = "false".into();
    for job in [
        "lint-clippy",
        "lint-gates",
        "xtask-tests-build",
        "lint-domains",
    ] {
        prose[job]["result"] = "skipped".into();
    }
    assert!(
        run_ci_results("pull_request", Some("false"), &prose.to_string()),
        "a prose-only PR with the unit lane skipped passes"
    );
    for job in LANE {
        assert!(
            !run_ci_results("pull_request", Some("false"), &with(&lower, job, "failure")),
            "a lower layer with a failed {job} must fail ci-results"
        );
        assert!(
            !run_ci_results("pull_request", Some("false"), &with(&prose, job, "failure")),
            "a prose-only PR with a failed {job} must fail ci-results"
        );
    }

    // Merge groups run it too: the merged tree is tested nowhere else. With
    // macOS on, the group also runs the macOS build, clippy and census; with
    // macOS off (#2804) the Linux jobs are all there is.
    let mut linux_group = needs.clone();
    linux_group["actionlint"]["result"] = "success".into();
    let mut macos_group = linux_group.clone();
    macos_group["changes"]["outputs"]["macos"] = "true".into();
    for job in ["macos-authority", "macos-clippy", "macos-build"] {
        macos_group[job]["result"] = "success".into();
    }
    for (name, group) in [("macOS", &macos_group), ("Linux-only", &linux_group)] {
        assert!(
            run_ci_results("merge_group", None, &group.to_string()),
            "a {name} merge group with a green unit lane passes"
        );
        for job in LANE {
            for result in NOT_GREEN {
                assert!(
                    !run_ci_results("merge_group", None, &with(group, job, result)),
                    "a {name} merge group with {job} {result} must fail ci-results"
                );
            }
        }
    }
}

/// #2818 known answer: `ci-ok` fails a pull request that changes an
/// owner-approved file unless the CODEOWNERS owner's latest decisive review
/// approves the head. Every other change passes untouched.
#[test]
fn an_owner_approved_file_needs_the_owners_approval_at_the_head() {
    use carrick_xtask::ci_changes::{
        OWNER_APPROVED_PATHS, exact_codeowners, owner_approval_violations,
    };
    let codeowners = std::fs::read_to_string(workspace_root().join(".github/CODEOWNERS")).unwrap();
    let path = ".github/accepted-failures.toml";
    assert!(OWNER_APPROVED_PATHS.contains(&path));
    let owners = exact_codeowners(&codeowners, path);
    assert_eq!(
        owners.len(),
        1,
        "the checked-in CODEOWNERS names one owner for /{path}"
    );
    let owner = owners[0].as_str();
    let (head, old) = ("a".repeat(40), "b".repeat(40));
    let review = |login: &str, state: &str, commit: &str| serde_json::json!({"user": {"login": login}, "state": state, "commit_id": commit});
    let touches = vec!["crates/x.rs".to_owned(), path.to_owned()];
    let check = |changed: &[String], reviews: &[serde_json::Value]| {
        owner_approval_violations(changed, reviews, &head, &codeowners)
    };

    // Untouched: passes with no reviews at all.
    assert!(check(&["crates/x.rs".to_owned()], &[]).is_empty());
    // Touched: red without the owner, with someone else's approval, or with
    // the owner's approval of an older head.
    assert_eq!(check(&touches, &[]).len(), 1);
    assert_eq!(
        check(&touches, &[review("someone-else", "APPROVED", &head)]).len(),
        1
    );
    assert_eq!(check(&touches, &[review(owner, "APPROVED", &old)]).len(), 1);
    // The owner's approval at the head passes; a later comment doesn't undo it.
    assert!(check(&touches, &[review(owner, "APPROVED", &head)]).is_empty());
    assert!(
        check(
            &touches,
            &[
                review(owner, "APPROVED", &head),
                review(owner, "COMMENTED", &head)
            ]
        )
        .is_empty()
    );
    // A later request for changes or a dismissal does.
    for later in ["CHANGES_REQUESTED", "DISMISSED"] {
        assert_eq!(
            check(
                &touches,
                &[
                    review(owner, "APPROVED", &head),
                    review(owner, later, &head)
                ]
            )
            .len(),
            1,
            "{later}"
        );
    }
    // No CODEOWNERS line for the file is a violation, never an exemption.
    assert_eq!(
        owner_approval_violations(&touches, &[review(owner, "APPROVED", &head)], &head, "").len(),
        1
    );
}

/// #3916: hosted x86 KVM lane (`x86-kvm-tests`) runs on PRs touching the KVM
/// crate closure and on every merge group, wired into `ci-ok` via `ci-results`.
#[test]
fn x86_kvm_closure_gates_pr_surfaces_and_ci_ok_refuses_failures() {
    let root = workspace_root();
    let refs = ReferencedDocs::discover(&root).expect("discover referenced docs");
    let closure = LaneClosure::discover_lane(&root, GatedLane::X86Kvm)
        .expect("discover just test-kvm Linux x86_64 closure");

    for in_closure in [
        "carrick-vmm-kvm",
        "carrick-x86-cpl0",
        "carrick-x86-cpl0-host",
        "carrick-vmm-soft",
        "carrick-el1",
        "carrick-kernel",
        "carrick-core",
        "carrick-mmu-core",
        "carrick-personality-linux",
        "carrick-runtime",
        "carrick-cli",
        "carrick-xtask",
    ] {
        assert!(
            closure.closure_packages.contains(in_closure),
            "expected `{in_closure}` in x86 KVM closure"
        );
    }
    for out_of_closure in [
        "carrick-vmm-hvf",
        "carrick-vmm-bhyve",
        "carrick-vmm-nvmm",
        "carrick-host-bsd",
        "carrick-conformance-next",
        "carrick-investigation",
        "carrick-kernel-example",
        "carrick-model",
    ] {
        assert!(
            !closure.closure_packages.contains(out_of_closure),
            "`{out_of_closure}` is outside Linux x86_64 KVM closure"
        );
    }

    for affecting_path in [
        "crates/carrick-el1/src/isa/x86/interrupt.rs",
        "crates/carrick-vmm-kvm/tests/cpl0_timer_programming.rs",
        "crates/carrick-x86-cpl0/src/main.rs",
        "crates/carrick-x86-cpl0-host/src/cpl0_boot.rs",
        "crates/carrick-kernel/src/lib.rs",
        "crates/carrick-vmm-bhyve/fixtures/hello-x86_64/src/main.rs",
        "conformance-contracts/contracts/x86-apic-timer-cost.toml",
        "justfile",
        "scripts/ci/setup-hosted-kvm.sh",
        ".github/workflows/ci.yml",
        "Cargo.lock",
        "rust-toolchain.toml",
    ] {
        assert!(
            path_affects_lane(affecting_path, &refs, Some(&closure)),
            "`{affecting_path}` must trigger x86_kvm"
        );
        let pr_out = evaluate_changes_with_closures(
            "pull_request",
            false,
            false,
            Some(&[affecting_path.to_string()]),
            &refs,
            None,
            Some(&closure),
        );
        assert!(pr_out.heavy && pr_out.x86_kvm, "{affecting_path}");
    }

    for unrelated_heavy_path in [
        "crates/carrick-vmm-hvf/src/lib.rs",
        "crates/carrick-vmm-bhyve/src/lib.rs",
        "crates/carrick-vmm-nvmm/src/lib.rs",
        "crates/carrick-host-bsd/src/lib.rs",
        "crates/carrick-conformance-next/src/lib.rs",
        "conformance-probes/src/main.rs",
        "fuzz/Cargo.toml",
    ] {
        assert!(
            !path_affects_lane(unrelated_heavy_path, &refs, Some(&closure)),
            "`{unrelated_heavy_path}` is outside Linux x86_64 KVM closure"
        );
        let pr_out = evaluate_changes_with_closures(
            "pull_request",
            false,
            false,
            Some(&[unrelated_heavy_path.to_string()]),
            &refs,
            None,
            Some(&closure),
        );
        assert!(
            pr_out.heavy && !pr_out.x86_kvm,
            "PR touching only `{unrelated_heavy_path}` runs heavy jobs without x86-kvm-tests"
        );
        let mg_out = evaluate_changes_with_closures(
            "merge_group",
            false,
            false,
            Some(&[unrelated_heavy_path.to_string()]),
            &refs,
            None,
            Some(&closure),
        );
        assert!(
            mg_out.heavy && mg_out.x86_kvm,
            "merge_group always runs x86-kvm-tests regardless of path"
        );
    }

    // Workflow wiring witness: changes exports x86_kvm, x86-kvm-tests runs
    // `just test-kvm` on hosted ubuntu-24.04, and ci-ok depends on it.
    let ci_text = load_ci_workflow_text_for_hosted_kvm();
    let docs = yaml_rust2::YamlLoader::load_from_str(&ci_text).unwrap();
    let jobs = &docs[0]["jobs"];
    assert_eq!(
        jobs["changes"]["outputs"]["x86_kvm"].as_str(),
        Some("${{ steps.filter.outputs.x86_kvm }}")
    );
    let kvm_job = &jobs["x86-kvm-tests"];
    assert_eq!(kvm_job["runs-on"].as_str(), Some("ubuntu-24.04"));
    let kvm_if = kvm_job["if"].as_str().unwrap_or("");
    assert!(kvm_if.contains("needs.changes.outputs.lower_layer != 'true'"));
    assert!(kvm_if.contains("needs.changes.outputs.heavy == 'true'"));
    assert!(kvm_if.contains("needs.changes.outputs.x86_kvm == 'true'"));
    let kvm_steps = kvm_job["steps"].as_vec().unwrap();
    assert!(
        kvm_steps.iter().any(|s| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.contains("scripts/ci/setup-hosted-kvm.sh"))
        }),
        "x86-kvm-tests must prepare the hosted KVM environment"
    );
    assert!(
        kvm_steps.iter().any(|s| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.contains("just test-kvm"))
        }),
        "x86-kvm-tests must invoke `just test-kvm`"
    );
    // Hosted runners have no instruction counter (#4336), so both hosted lanes
    // leave out the counting tests by name. The Willow lane must never do so.
    let step_running = |job: &yaml_rust2::Yaml, command: &str| {
        job["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .find(|s| s["run"].as_str().is_some_and(|r| r.contains(command)))
            .unwrap_or_else(|| panic!("no step runs `{command}`"))
            .clone()
    };
    let parse = |text: &str| yaml_rust2::YamlLoader::load_from_str(text).unwrap()[0].clone();
    let dispatch = parse(include_str!(
        "../../../.github/workflows/x86-kvm-dispatch.yml"
    ));
    for job in [kvm_job, &dispatch["jobs"]["x86-kvm"]] {
        assert_eq!(
            step_running(job, "just test-kvm")["env"]["CARRICK_KVM_COUNTER_TESTS"].as_str(),
            Some("0")
        );
    }
    let kernel_runtime = include_str!("../../../.github/workflows/kernel-runtime.yml");
    assert!(
        !kernel_runtime.contains("CARRICK_KVM_COUNTER_TESTS"),
        "the Willow KVM lane is the only one that counts instructions"
    );
    // Counting the kernel's instructions needs 1 or lower. The clone template
    // sets it and the Willow lane refuses a clone that has more.
    let willow = &parse(kernel_runtime)["jobs"]["kvm-tests-willow"];
    let verify = step_running(willow, "/proc/sys/kernel/perf_event_paranoid");
    let verify = verify["run"].as_str().unwrap();
    assert!(
        verify.contains("if (( paranoid > 1 )); then") && verify.contains("exit 1"),
        "{verify}"
    );
    assert!(
        include_str!("../../../scripts/ci/build-template-debian.sh")
            .contains("'kernel.perf_event_paranoid = 1' > /etc/sysctl.d/"),
        "the KVM clone template must let the lane count the kernel's instructions"
    );
    let ci_ok_needs = jobs["ci-ok"]["needs"].as_vec().unwrap();
    assert!(
        ci_ok_needs
            .iter()
            .any(|n| n.as_str() == Some("x86-kvm-tests")),
        "ci-ok must depend on x86-kvm-tests"
    );

    // ci-results positive and negative witnesses for x86-kvm-tests.
    let non_kvm_pr_needs = r#"{
      "xtask-build": { "result": "success" },
      "changes": {
        "result": "success",
        "outputs": { "heavy": "true", "macos": "true", "el1_native": "true", "x86_kvm": "false", "workflows": "false", "hardware": "true", "lower_layer": "false" }
      },
      "actionlint": { "result": "skipped" },
      "linked-issue": { "result": "success" },
      "commit-trailers": { "result": "success" },
      "trusted-steps": { "result": "success" },
      "lint-clippy": { "result": "success" },
      "lint-gates": { "result": "success" },
      "xtask-tests-build": { "result": "success" },
      "lint-domains": { "result": "success" },
      "portable": { "result": "success" },
      "loom": { "result": "success" },
      "x86-host-tests": { "result": "success" },
      "x86-soft-tests": { "result": "success" },
      "x86-kvm-tests": { "result": "skipped" },
      "linux-doc": { "result": "success" },
      "macos-authority": { "result": "skipped" },
      "macos-clippy": { "result": "success" },
      "macos-build": { "result": "success" },
      "macos-unit-a": { "result": "success" },
      "macos-unit-b": { "result": "success" },
      "macos-integration": { "result": "success" },
      "cross-check-linux": { "result": "success" },
      "cross-check-freebsd": { "result": "success" },
      "cross-check-netbsd": { "result": "success" },
      "cross-check-macos": { "result": "success" },
      "kernel-linux-native": { "result": "success" },
      "el1-native-tests": { "result": "success" },
      "el1-native-gate": { "result": "success" }
    }"#;
    assert!(
        run_ci_results("pull_request", Some("false"), non_kvm_pr_needs),
        "PR outside x86 KVM closure with skipped x86-kvm-tests must pass ci-results"
    );
    let non_kvm_failed = non_kvm_pr_needs.replace(
        r#""x86-kvm-tests": { "result": "skipped" }"#,
        r#""x86-kvm-tests": { "result": "failure" }"#,
    );
    assert!(
        !run_ci_results("pull_request", Some("false"), &non_kvm_failed),
        "PR with x86_kvm=false and failing x86-kvm-tests must fail ci-results"
    );
    let kvm_pr_skipped = non_kvm_pr_needs.replace(r#""x86_kvm": "false""#, r#""x86_kvm": "true""#);
    assert!(
        !run_ci_results("pull_request", Some("false"), &kvm_pr_skipped),
        "PR with x86_kvm=true and skipped x86-kvm-tests must fail ci-results"
    );
    for verdict in ["failure", "cancelled"] {
        let kvm_pr_bad = kvm_pr_skipped.replace(
            r#""x86-kvm-tests": { "result": "skipped" }"#,
            &format!(r#""x86-kvm-tests": {{ "result": "{verdict}" }}"#),
        );
        assert!(
            !run_ci_results("pull_request", Some("false"), &kvm_pr_bad),
            "PR with x86_kvm=true and x86-kvm-tests={verdict} must fail ci-results"
        );
    }
    let kvm_pr_green = kvm_pr_skipped.replace(
        r#""x86-kvm-tests": { "result": "skipped" }"#,
        r#""x86-kvm-tests": { "result": "success" }"#,
    );
    assert!(
        run_ci_results("pull_request", Some("false"), &kvm_pr_green),
        "PR with x86_kvm=true and green x86-kvm-tests must pass ci-results"
    );
}
