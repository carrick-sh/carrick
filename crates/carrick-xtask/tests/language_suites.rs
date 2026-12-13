#![allow(clippy::expect_used, clippy::unwrap_used)]

use carrick_xtask::soft_a64_suites::{
    GITHUB_ACTIONS_MAX_MATRIX_JOBS, MatrixMode, NIGHTLY_SUMMARY_MARKER, PopulationSummaryReport,
    PublishCommentResult, SuiteMatrixPlan,
};
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sample_fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/language_suites_sample")
}

fn xtask_bin() -> &'static str {
    env!("CARGO_BIN_EXE_carrick-xtask")
}

#[test]
fn summarize_checked_in_sample_reproduces_population_table_and_missing_rows() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out_md = tmp.path().join("summary.md");
    let out_json = tmp.path().join("summary.json");

    let output = Command::new(xtask_bin())
        .args([
            "language-suites",
            "summarize",
            "--results-dir",
            sample_fixture_dir().to_str().expect("utf8 path"),
            "--date",
            "2026-12-12",
            "--run-url",
            "https://github.com/carrick-sh/carrick/actions/runs/12345",
            "--out-md",
            out_md.to_str().expect("utf8 path"),
            "--out-json",
            out_json.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run carrick-xtask summarize");
    assert!(
        output.status.success(),
        "summarize failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let md = std::fs::read_to_string(&out_md).expect("read out_md");
    assert_eq!(md, String::from_utf8_lossy(&output.stdout));
    assert!(
        md.starts_with(
            "**Nightly full-population language suites on main `f3870e0c2e` (2026-12-12)**\n"
        ),
        "{md}"
    );
    assert!(md.contains("| Population | Rows | Pass | Fail | Timeout | Median guest/Docker | Worst | Rows at or under 2x |"), "{md}");
    assert!(
        md.contains("| Go, KVM x86 | 5 | 2 | 1 | 1 | 27.6x | 77x | 1 |"),
        "{md}"
    );
    assert!(
        md.contains("| Go, soft x86 | 6 | 4 | 1 | 1 | 50.1x | 438x | 0 |"),
        "{md}"
    );
    assert!(
        md.contains("| CPython, KVM x86 | 5 | 4 | 0 | 0 | 6.3x | 16x | 1 |"),
        "{md}"
    );
    assert!(
        md.contains("| Node, KVM x86 | 3 | 1 | 2 | 0 | 62.6x (1 row) | | 0 |"),
        "{md}"
    );
    assert!(
        md.contains("| Node, soft x86 | 3 | 1 | 1 | 1 | 117x (1 row) | | 0 |"),
        "{md}"
    );
    assert!(
        md.contains("| Node, soft AArch64 | 2/3 | 0 | 2 | 0 | — | | 0 |"),
        "{md}"
    );
    assert!(
        md.contains("Node, soft AArch64: capped=0, not_run=1, shard_crash=0"),
        "{md}"
    );
    assert!(
        md.contains("- **Run**: https://github.com/carrick-sh/carrick/actions/runs/12345"),
        "{md}"
    );
    assert!(md.trim_end().ends_with(NIGHTLY_SUMMARY_MARKER), "{md}");

    let report: PopulationSummaryReport =
        serde_json::from_slice(&std::fs::read(&out_json).expect("read out_json"))
            .expect("parse report json");
    assert_eq!(report.rows.len(), 6);
    assert_eq!(
        report.head.as_deref(),
        Some("f3870e0c2e13d021c2f830f418e363c307b76c4d")
    );
    let go_kvm = &report.rows[0];
    assert_eq!(go_kvm.population, "Go, KVM x86");
    assert_eq!(go_kvm.pass, Some(2));
    assert_eq!(go_kvm.fail, Some(1));
    assert_eq!(go_kvm.timeout, Some(1));
    assert_eq!(go_kvm.skip, Some(1));
    assert_eq!(go_kvm.rows_at_or_under_2x, Some(1));

    // With --all-populations, all 9 canonical rows appear and the 3 absent ones
    // are flagged explicitly instead of silently dropped.
    let all_out = Command::new(xtask_bin())
        .args([
            "language-suites",
            "summarize",
            "--results-dir",
            sample_fixture_dir().to_str().expect("utf8 path"),
            "--all-populations",
            "--date",
            "2026-12-12",
        ])
        .output()
        .expect("run summarize --all-populations");
    assert!(all_out.status.success());
    let all_md = String::from_utf8_lossy(&all_out.stdout);
    assert!(
        all_md.contains("| Go, soft AArch64 | missing (run failed or not uploaded) | | | | | | |"),
        "{all_md}"
    );
    assert!(
        all_md.contains("| CPython, soft x86 | missing (run failed or not uploaded) | | | | | | |"),
        "{all_md}"
    );
    assert!(
        all_md.contains(
            "| CPython, soft AArch64 | missing (run failed or not uploaded) | | | | | | |"
        ),
        "{all_md}"
    );
    assert!(
        all_md.contains("3 expected population(s) produced no results artifact"),
        "{all_md}"
    );
}

#[test]
fn summarize_rejects_empty_duplicates_mismatched_identity_and_legacy_summary_without_jsonl() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Empty directory must be refused.
    let empty_dir = tmp.path().join("empty");
    std::fs::create_dir(&empty_dir).expect("mkdir empty");
    let empty = Command::new(xtask_bin())
        .args([
            "language-suites",
            "summarize",
            "--results-dir",
            empty_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run empty summarize");
    assert!(!empty.status.success(), "empty dir must fail");
    assert!(
        String::from_utf8_lossy(&empty.stderr).contains("no language-suite result artifacts"),
        "{}",
        String::from_utf8_lossy(&empty.stderr)
    );

    // 2. Duplicate (backend, suite) across two --results-dir args must be refused.
    let go_dir = sample_fixture_dir().join("language-suites-kvm-x86-go-results");
    let dup = Command::new(xtask_bin())
        .args([
            "language-suites",
            "summarize",
            "--results-dir",
            go_dir.to_str().expect("utf8"),
            "--results-dir",
            go_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run duplicate summarize");
    assert!(!dup.status.success(), "duplicate population must fail");
    assert!(
        String::from_utf8_lossy(&dup.stderr).contains("duplicate language-suite artifact"),
        "{}",
        String::from_utf8_lossy(&dup.stderr)
    );

    // 3. Directory name identity disagreeing with summary.json must be refused.
    let mismatch_dir = tmp.path().join("language-suites-soft-x86-go-results");
    std::fs::create_dir(&mismatch_dir).expect("mkdir mismatch");
    std::fs::copy(
        go_dir.join("summary.json"),
        mismatch_dir.join("summary.json"),
    )
    .expect("copy summary");
    std::fs::copy(
        go_dir.join("merged.jsonl"),
        mismatch_dir.join("merged.jsonl"),
    )
    .expect("copy merged");
    let mismatch = Command::new(xtask_bin())
        .args([
            "language-suites",
            "summarize",
            "--results-dir",
            mismatch_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run mismatch summarize");
    assert!(!mismatch.status.success(), "identity mismatch must fail");
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("disagrees with summary.json"),
        "{}",
        String::from_utf8_lossy(&mismatch.stderr)
    );

    // 4. Legacy summary.json without merged.jsonl (and missing median) must be refused.
    let legacy_only = tmp.path().join("legacy-only");
    std::fs::create_dir(&legacy_only).expect("mkdir legacy");
    std::fs::copy(
        go_dir.join("summary.json"),
        legacy_only.join("summary.json"),
    )
    .expect("copy summary");
    let legacy = Command::new(xtask_bin())
        .args([
            "language-suites",
            "summarize",
            "--results-dir",
            legacy_only.to_str().expect("utf8"),
        ])
        .output()
        .expect("run legacy summarize");
    assert!(
        !legacy.status.success(),
        "legacy summary without merged.jsonl must fail"
    );
    assert!(
        String::from_utf8_lossy(&legacy.stderr).contains("merged.jsonl is missing"),
        "{}",
        String::from_utf8_lossy(&legacy.stderr)
    );

    // 5. Unidentifiable directory with only merged.jsonl must be refused.
    let anon_dir = tmp.path().join("unknown-folder");
    std::fs::create_dir(&anon_dir).expect("mkdir anon");
    std::fs::copy(go_dir.join("merged.jsonl"), anon_dir.join("merged.jsonl")).expect("copy merged");
    let anon = Command::new(xtask_bin())
        .args([
            "language-suites",
            "summarize",
            "--results-dir",
            anon_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run anon summarize");
    assert!(!anon.status.success(), "unidentifiable dir must fail");
    assert!(
        String::from_utf8_lossy(&anon.stderr).contains("cannot identify backend/suite"),
        "{}",
        String::from_utf8_lossy(&anon.stderr)
    );
}

#[test]
fn plan_matrix_nightly_covers_all_9_populations_and_refuses_invalid_args() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let gh_out = tmp.path().join("github_output.txt");

    let output = Command::new(xtask_bin())
        .args([
            "--root",
            repo_root().to_str().expect("utf8"),
            "language-suites",
            "plan-matrix",
            "--mode",
            "nightly",
            "--github-output",
            gh_out.to_str().expect("utf8"),
        ])
        .output()
        .expect("run plan-matrix nightly");
    assert!(
        output.status.success(),
        "plan-matrix nightly failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let plan: SuiteMatrixPlan =
        serde_json::from_slice(&output.stdout).expect("parse SuiteMatrixPlan");
    assert_eq!(plan.mode, MatrixMode::Nightly);
    assert_eq!(plan.targets.len(), 9);
    let expected_shard_sum: usize = plan.targets.iter().map(|t| t.shard_count).sum();
    assert_eq!(plan.shards.len(), expected_shard_sum);
    assert!(
        plan.shards.len() <= GITHUB_ACTIONS_MAX_MATRIX_JOBS,
        "nightly shard matrix {} exceeds GitHub Actions limit {}",
        plan.shards.len(),
        GITHUB_ACTIONS_MAX_MATRIX_JOBS
    );
    for target in &plan.targets {
        let expected_runner = if target.backend == "soft-a64" {
            "ubuntu-24.04-arm"
        } else {
            "ubuntu-24.04"
        };
        assert_eq!(target.runner, expected_runner);
        assert!(!target.filtered);
    }

    let gh_out_text = std::fs::read_to_string(&gh_out).expect("read github_output");
    assert!(gh_out_text.contains("targets=["));
    assert!(gh_out_text.contains("shards=["));
    assert!(gh_out_text.contains("target_count=9\n"));

    // Single mode plans exactly 1 target and respects row filtering.
    let single = Command::new(xtask_bin())
        .args([
            "--root",
            repo_root().to_str().expect("utf8"),
            "language-suites",
            "plan-matrix",
            "--mode",
            "single",
            "--backend",
            "kvm-x86",
            "--suite",
            "go",
            "--rows",
            "go-archive_tar,go-bufio",
        ])
        .output()
        .expect("run plan-matrix single");
    assert!(single.status.success());
    let single_plan: SuiteMatrixPlan = serde_json::from_slice(&single.stdout).expect("parse");
    assert_eq!(single_plan.targets.len(), 1);
    assert!(single_plan.targets[0].filtered);
    assert_eq!(single_plan.targets[0].row_count, 2);
    assert_eq!(single_plan.shards.len(), 1);

    // Negative witnesses: nightly rejects --rows and --shards; single requires --backend/--suite.
    for (bad_args, expected_err) in [
        (
            vec![
                "language-suites",
                "plan-matrix",
                "--mode",
                "nightly",
                "--rows",
                "go-bufio",
            ],
            "--rows is not allowed in --mode nightly",
        ),
        (
            vec![
                "language-suites",
                "plan-matrix",
                "--mode",
                "nightly",
                "--shards",
                "4",
            ],
            "--shards is not allowed in --mode nightly",
        ),
        (
            vec![
                "language-suites",
                "plan-matrix",
                "--mode",
                "single",
                "--backend",
                "kvm-x86",
            ],
            "--suite is required",
        ),
        (
            vec![
                "language-suites",
                "plan-matrix",
                "--mode",
                "single",
                "--suite",
                "go",
            ],
            "--backend is required",
        ),
    ] {
        let out = Command::new(xtask_bin())
            .arg("--root")
            .arg(repo_root())
            .args(&bad_args)
            .output()
            .expect("run invalid plan-matrix");
        assert!(
            !out.status.success(),
            "expected failure for {bad_args:?}, got success"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_err),
            "expected {expected_err:?} in stderr for {bad_args:?}, got: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn publish_comment_creates_updates_dry_runs_and_refuses_bad_inputs() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_bin = tmp.path().join("bin");
    std::fs::create_dir(&fake_bin).expect("mkdir bin");
    let gh_path = fake_bin.join("gh");
    let log_path = tmp.path().join("gh-calls.log");
    let list_fixture_path = tmp.path().join("list-response.json");

    let script = format!(
        r#"#!/usr/bin/env python3
import json, os, sys

log_path = {log_path:?}
list_fixture_path = {list_fixture_path:?}
args = sys.argv[1:]
stdin_data = sys.stdin.read() if "--input" in args else ""

with open(log_path, "a") as f:
    f.write(json.dumps({{"args": args, "stdin": stdin_data}}) + "\n")

if "--paginate" in args:
    with open(list_fixture_path) as f:
        sys.stdout.write(f.read())
    sys.exit(0)

if "POST" in args:
    sys.stdout.write(json.dumps({{"id": 9001, "html_url": "https://example.invalid/9001"}}))
    sys.exit(0)

if "PATCH" in args:
    sys.stdout.write(json.dumps({{"id": 7777, "html_url": "https://example.invalid/7777"}}))
    sys.exit(0)

sys.stderr.write(f"unexpected gh args: {{args}}\n")
sys.exit(2)
"#,
        log_path = log_path.to_str().expect("utf8"),
        list_fixture_path = list_fixture_path.to_str().expect("utf8"),
    );
    std::fs::write(&gh_path, script).expect("write fake gh");
    let mut perms = std::fs::metadata(&gh_path).expect("meta").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&gh_path, perms).expect("chmod");

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let body_path = tmp.path().join("body.md");
    std::fs::write(
        &body_path,
        format!("**Nightly summary**\n\n{NIGHTLY_SUMMARY_MARKER}\n"),
    )
    .expect("write body");

    // 1. No bot marker comment (even when a human quotes the marker) -> POST create.
    let create_list = serde_json::json!([[
        {"id": 100, "user": {"login": "reviewer"}, "body": "unrelated comment"},
        {"id": 101, "user": {"login": "reviewer"}, "body": format!("quoting {NIGHTLY_SUMMARY_MARKER}")}
    ]]);
    std::fs::write(&list_fixture_path, create_list.to_string()).expect("write list");
    let create_out = Command::new(xtask_bin())
        .env("PATH", &path_env)
        .args([
            "language-suites",
            "publish-comment",
            "--repo",
            "carrick-sh/carrick",
            "--issue",
            "3948",
            "--body-file",
            body_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run publish-comment create");
    assert!(
        create_out.status.success(),
        "{}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_res: PublishCommentResult =
        serde_json::from_slice(&create_out.stdout).expect("parse create result");
    assert_eq!(create_res.action, "create");
    assert_eq!(create_res.comment_id, Some(9001));
    assert!(!create_res.dry_run);
    let calls: Vec<serde_json::Value> = std::fs::read_to_string(&log_path)
        .expect("read log")
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(calls.len(), 2);
    assert!(
        calls[1]["args"]
            .as_array()
            .expect("arr")
            .iter()
            .any(|v| v == "POST")
    );
    assert!(
        calls[1]["args"]
            .as_array()
            .expect("arr")
            .iter()
            .any(|v| v == "repos/carrick-sh/carrick/issues/3948/comments")
    );

    // 2. Human quote on page 1 + bot marker comment on page 2 -> PATCH bot comment in place (never POST, never duplicate).
    std::fs::write(&log_path, "").expect("clear log");
    let page_json = serde_json::json!([
        [
            {"id": 100, "user": {"login": "reviewer"}, "body": "page 1 comment"},
            {"id": 101, "user": {"login": "reviewer"}, "body": format!("review quoting {NIGHTLY_SUMMARY_MARKER}")}
        ],
        [
            {"id": 7777, "user": {"login": "github-actions[bot]"}, "body": format!("old table\n{NIGHTLY_SUMMARY_MARKER}")}
        ]
    ]);
    std::fs::write(&list_fixture_path, page_json.to_string()).expect("write paginated list");
    let update_out = Command::new(xtask_bin())
        .env("PATH", &path_env)
        .args([
            "language-suites",
            "publish-comment",
            "--repo",
            "carrick-sh/carrick",
            "--issue",
            "3948",
            "--body-file",
            body_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run publish-comment update");
    assert!(
        update_out.status.success(),
        "{}",
        String::from_utf8_lossy(&update_out.stderr)
    );
    let update_res: PublishCommentResult =
        serde_json::from_slice(&update_out.stdout).expect("parse update result");
    assert_eq!(update_res.action, "update");
    assert_eq!(update_res.comment_id, Some(7777));
    let calls: Vec<serde_json::Value> = std::fs::read_to_string(&log_path)
        .expect("read log")
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(calls.len(), 2);
    assert!(
        calls[1]["args"]
            .as_array()
            .expect("arr")
            .iter()
            .any(|v| v == "PATCH")
    );
    assert!(
        calls[1]["args"]
            .as_array()
            .expect("arr")
            .iter()
            .any(|v| v == "repos/carrick-sh/carrick/issues/comments/7777")
    );

    // 3. --dry-run makes ONLY GET and zero mutating calls.
    std::fs::write(&log_path, "").expect("clear log");
    let dry_out = Command::new(xtask_bin())
        .env("PATH", &path_env)
        .args([
            "language-suites",
            "publish-comment",
            "--repo",
            "carrick-sh/carrick",
            "--issue",
            "3948",
            "--body-file",
            body_path.to_str().expect("utf8"),
            "--dry-run",
        ])
        .output()
        .expect("run publish-comment dry-run");
    assert!(dry_out.status.success());
    let dry_res: PublishCommentResult =
        serde_json::from_slice(&dry_out.stdout).expect("parse dry result");
    assert_eq!(dry_res.action, "update");
    assert_eq!(dry_res.comment_id, Some(7777));
    assert!(dry_res.dry_run);
    let dry_calls: Vec<String> = std::fs::read_to_string(&log_path)
        .expect("read log")
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(dry_calls.len(), 1, "dry-run must not mutate GitHub");

    // 4. Duplicate bot marker comments -> refused with zero mutating calls.
    std::fs::write(&log_path, "").expect("clear log");
    let dup_json = serde_json::json!([
        [
            {"id": 111, "user": {"login": "github-actions[bot]"}, "body": format!("a {NIGHTLY_SUMMARY_MARKER}")},
            {"id": 222, "user": {"login": "github-actions[bot]"}, "body": format!("b {NIGHTLY_SUMMARY_MARKER}")}
        ]
    ]);
    std::fs::write(&list_fixture_path, dup_json.to_string()).expect("write dup list");
    let dup_out = Command::new(xtask_bin())
        .env("PATH", &path_env)
        .args([
            "language-suites",
            "publish-comment",
            "--repo",
            "carrick-sh/carrick",
            "--issue",
            "3948",
            "--body-file",
            body_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run publish-comment duplicate");
    assert!(!dup_out.status.success(), "duplicate markers must fail");
    assert!(
        String::from_utf8_lossy(&dup_out.stderr).contains("ambiguous edit"),
        "{}",
        String::from_utf8_lossy(&dup_out.stderr)
    );
    let dup_calls: Vec<String> = std::fs::read_to_string(&log_path)
        .expect("read log")
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(dup_calls.len(), 1, "refused duplicate must not mutate");

    // 5. Body without marker -> refused before calling gh.
    std::fs::write(&log_path, "").expect("clear log");
    let no_marker_body = tmp.path().join("no-marker.md");
    std::fs::write(&no_marker_body, "**Summary without marker**\n").expect("write body");
    let missing_marker = Command::new(xtask_bin())
        .env("PATH", &path_env)
        .args([
            "language-suites",
            "publish-comment",
            "--repo",
            "carrick-sh/carrick",
            "--issue",
            "3948",
            "--body-file",
            no_marker_body.to_str().expect("utf8"),
        ])
        .output()
        .expect("run publish-comment missing marker");
    assert!(
        !missing_marker.status.success(),
        "body missing marker must fail"
    );
    assert!(
        std::fs::read_to_string(&log_path)
            .expect("read log")
            .is_empty(),
        "must reject before calling gh"
    );

    // 6. Malformed --repo -> refused before calling gh.
    let bad_repo = Command::new(xtask_bin())
        .env("PATH", &path_env)
        .args([
            "language-suites",
            "publish-comment",
            "--repo",
            "not-a-valid-repo",
            "--issue",
            "3948",
            "--body-file",
            body_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run publish-comment bad repo");
    assert!(!bad_repo.status.success(), "bad repo must fail");
    assert!(
        std::fs::read_to_string(&log_path)
            .expect("read log")
            .is_empty(),
        "must reject bad repo before calling gh"
    );

    // 7. Empty --author -> refused before calling gh.
    let bad_author = Command::new(xtask_bin())
        .env("PATH", &path_env)
        .args([
            "language-suites",
            "publish-comment",
            "--repo",
            "carrick-sh/carrick",
            "--issue",
            "3948",
            "--author",
            "   ",
            "--body-file",
            body_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run publish-comment empty author");
    assert!(!bad_author.status.success(), "empty author must fail");
    assert!(
        std::fs::read_to_string(&log_path)
            .expect("read log")
            .is_empty(),
        "must reject empty author before calling gh"
    );
}
