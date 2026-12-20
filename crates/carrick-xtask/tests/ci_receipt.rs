#![allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "support/cargo_env.rs"]
mod cargo_env;

use carrick_xtask::accept::{
    AcceptReceipt, CLEANUP_UNKNOWN, CleanupCount, ProbeDiff, StepResult, evaluate_el1_step,
    parse_failed_tests, parse_test_log, parse_unitemized_failures, populate_step_from_log,
};
use carrick_xtask::ci_receipt::{
    Baseline, LEGACY_RETIRED_TESTS_PATH, Lane, RETIRED_TESTS_DIR, artifact_name, baseline_decision,
    diff, diff_trees, diff_with_retired, failure_keys, load_retired_tests, newest_receipt,
    parse_retired_test, pick_candidate, retired_test_filename, tree_has_macro_tests, tree_has_test,
    trusted_baseline_run,
};
use std::path::{Path, PathBuf};
use std::process::Command;

// Dispatch cannot publish workflow files. Exercise the exact director handoff
// until it has been applied; after landing, exercise the checked-in workflow.
fn prelanding_workflow() -> String {
    let ci = include_str!("../../../.github/workflows/ci.yml");
    if ci.contains("  el1-native-gate:") {
        return ci.to_owned();
    }
    let dir = tempfile::tempdir().unwrap();
    let workflows = dir.path().join(".github/workflows");
    std::fs::create_dir_all(&workflows).unwrap();
    std::fs::write(workflows.join("ci.yml"), ci).unwrap();
    let patch = dir.path().join("harvest.patch");
    let handoff = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../harvest.patch");
    std::fs::write(&patch, std::fs::read(handoff).unwrap()).unwrap();
    let output = Command::new("git")
        .current_dir(dir.path())
        .arg("apply")
        .arg(&patch)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read_to_string(workflows.join("ci.yml")).unwrap()
}

fn step(name: &str, passed: bool, failed: &[&str]) -> StepResult {
    StepResult {
        outcome: None,
        name: name.into(),
        command: format!("just {name}"),
        exit_code: Some(if passed { 0 } else { 101 }),
        log_path: PathBuf::from(format!("target/el1-gate/x/{name}.log")),
        duration_s: 1.0,
        passed,
        error: None,
        failed_tests: failed.iter().map(|t| (*t).to_owned()).collect(),
        not_run_tests: vec![],
        unitemized_failures: vec![],
        started_tests: failed.iter().map(|t| (*t).to_owned()).collect(),
        finished_binaries: vec![],
        unfinished_binaries: vec![],
    }
}

fn receipt(steps: Vec<StepResult>) -> AcceptReceipt {
    AcceptReceipt {
        schema_version: 1,
        timestamp: "20261010-000000".into(),
        head: "a".repeat(40),
        clean_tree: true,
        phase: "signed".into(),
        profile: "no-docker".into(),
        overall: "FAIL".into(),
        steps,
        skipped_steps: vec![],
        artifact: None,
        fixture_validation: None,
        el1: None,
        probe_diffs: vec![],
        cleanup_counts: vec![],
        host_identity: None,
        fixture_bundle: None,
        host_load: Default::default(),
        signed_admission: None,
        failures: vec![],
    }
}

#[test]
fn successful_python_banner_is_not_an_unfinished_cargo_binary() {
    let log = "Ran 4 tests in 2.487s\n\nOK\nRunning check-dispatch-lock-authority self-tests...\n";
    let mut policy = step("lint-domains-source", true, &[]);
    let mut failures = Vec::new();
    populate_step_from_log(&mut policy, log, &mut failures);
    assert!(policy.passed, "{failures:?}");
    assert!(policy.unfinished_binaries.is_empty());
    let crashed = parse_test_log(
        "Running tests/policy.rs (target/debug/deps/policy-0123abcd4567ef89)\nrunning 1 test\n",
    );
    assert_eq!(crashed.unfinished_binaries, vec!["policy"]);
}

#[test]
fn cargo_failures_are_qualified_by_their_test_binary() {
    let log = "\
     Running unittests src/lib.rs (target/debug/deps/carrick_vmm_kvm-0123abcd4567ef89)
test vcpu::boots ... ok
test vcpu::traps ... FAILED
     Running tests/live_vcpu_x86.rs (target/debug/deps/live_vcpu_x86-89abcdef01234567)
test traps ... FAILED
test traps ... FAILED

failures:
    vcpu::traps
";
    assert_eq!(
        parse_failed_tests(log),
        vec!["carrick_vmm_kvm::vcpu::traps", "live_vcpu_x86::traps"]
    );
}

#[test]
fn diff_reports_new_and_fixed_failures_by_identity() {
    let mut fresh = step("fresh-executable-page", true, &[]);
    fresh.started_tests = vec!["embed::fresh_page".into()];
    fresh.finished_binaries = vec!["embed".into()];
    let base = receipt(vec![
        step("el1-embed", true, &["embed::el1_a", "embed::el1_b"]),
        fresh.clone(),
    ]);
    let next = receipt(vec![
        step("el1-embed", false, &["embed::el1_b", "embed::el1_c"]),
        fresh.clone(),
    ]);
    let result = diff(&base, &next).unwrap();
    assert_eq!(result.new, vec!["test:el1-embed:embed::el1_c"]);
    assert_eq!(result.fixed, vec!["test:el1-embed:embed::el1_a"]);
    assert!(diff(&base, &base).unwrap().new.is_empty());
}

#[test]
fn a_crashed_step_probe_diff_leak_or_dirty_tree_is_a_failure_identity() {
    let mut next = receipt(vec![
        step("build", false, &[]),
        step("probe-cases", false, &[]),
    ]);
    next.probe_diffs.push(ProbeDiff {
        step: "probe-cases".into(),
        probe: "case_pipe".into(),
        line: "DIFF case_pipe".into(),
    });
    next.cleanup_counts.push(CleanupCount {
        step: "build".into(),
        run_id: "r".into(),
        remaining_count: 2,
    });
    next.clean_tree = false;
    let keys: Vec<_> = failure_keys(&next).into_iter().collect();
    assert_eq!(
        keys,
        vec![
            "dirty-checkout",
            "leak:build",
            "not-run:probe-cases:zero tests selected",
            "probe:probe-cases:case_pipe",
            "step:build"
        ]
    );
    let result = diff(&receipt(vec![]), &next).unwrap();
    assert_eq!(result.new.len(), 5);
}

#[test]
fn receipts_of_different_gates_are_not_comparable() {
    let base = receipt(vec![]);
    let mut kvm = receipt(vec![]);
    kvm.phase = "host".into();
    kvm.profile = "kvm".into();
    assert!(diff(&base, &kvm).is_err());
}

#[test]
fn receipt_json_round_trips_failed_tests_and_tolerates_older_receipts() {
    let original = receipt(vec![step("kvm-tests", false, &["live_vcpu_x86::traps"])]);
    let restored: AcceptReceipt =
        serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(restored.steps[0].failed_tests, ["live_vcpu_x86::traps"]);
    let mut value = serde_json::to_value(&original).unwrap();
    value["steps"][0]
        .as_object_mut()
        .unwrap()
        .remove("failed_tests");
    let older: AcceptReceipt = serde_json::from_value(value).unwrap();
    assert!(older.steps[0].failed_tests.is_empty());
}

fn run(event: &str, branch: &str, path: &str) -> serde_json::Value {
    serde_json::json!({
        "event": event,
        "actor": {"login": "tjfontaine"},
        "triggering_actor": {"login": "tjfontaine"},
        "head_branch": branch,
        "head_sha": "b".repeat(40),
        "path": path,
        "repository": {"full_name": "carrick-sh/carrick"},
        "head_repository": {"full_name": "carrick-sh/carrick"},
    })
}

#[test]
fn only_push_and_owner_dispatch_on_main_publish_baselines() {
    let sha = "b".repeat(40);
    let kernel = ".github/workflows/kernel-runtime.yml";
    assert!(trusted_baseline_run(&run("push", "main", kernel), &sha));
    // The owner's reseed path.
    assert!(trusted_baseline_run(
        &run("workflow_dispatch", "main", kernel),
        &sha
    ));
    for rejected in [
        run("merge_group", "gh-readonly-queue/main/pr-1-abc", kernel),
        run("workflow_dispatch", "work/x", kernel),
        run("pull_request", "main", kernel),
        run("push", "work/x", kernel),
        run("push", "main", ".github/workflows/ci.yml"),
    ] {
        assert!(!trusted_baseline_run(&rejected, &sha));
    }
    let mut fork = run("push", "main", kernel);
    fork["head_repository"]["full_name"] = "fork/carrick".into();
    assert!(!trusted_baseline_run(&fork, &sha));
    assert!(!trusted_baseline_run(
        &run("push", "main", kernel),
        &"c".repeat(40)
    ));
    assert_eq!(
        artifact_name(Lane::Hvf, &sha, 2),
        format!("receipt-hvf-{sha}-2")
    );
}

#[test]
fn dispatch_receipt_requires_both_owner_identities_even_with_matching_artifact() {
    let sha = "b".repeat(40);
    let name = artifact_name(Lane::Hvf, &sha, 1);
    for field in ["actor", "triggering_actor"] {
        for login in [Some("someone-else"), None] {
            let mut candidate = listed(7, "completed", "workflow_dispatch", "main");
            if let Some(login) = login {
                candidate[field] = serde_json::json!({"login":login});
            } else {
                candidate.as_object_mut().unwrap().remove(field);
            }
            assert_eq!(
                baseline_decision(&[(candidate, artifacts(&[&name]))], Lane::Hvf, &sha),
                Baseline::Missing,
                "must refuse {field}={login:?}"
            );
        }
    }
    let owner = listed(7, "completed", "workflow_dispatch", "main");
    assert_eq!(
        baseline_decision(&[(owner, artifacts(&[&name]))], Lane::Hvf, &sha),
        Baseline::Found(7, name)
    );
    let mut pushed = run("push", "main", ".github/workflows/kernel-runtime.yml");
    pushed["actor"] = serde_json::json!({"login":"a-contributor"});
    pushed.as_object_mut().unwrap().remove("triggering_actor");
    assert!(trusted_baseline_run(&pushed, &sha));
}

fn listed(id: u64, status: &str, event: &str, branch: &str) -> serde_json::Value {
    let mut value = run(event, branch, ".github/workflows/kernel-runtime.yml");
    value["id"] = id.into();
    value["status"] = status.into();
    value
}
fn artifacts(names: &[&str]) -> serde_json::Value {
    serde_json::json!({"artifacts": names.iter().map(|n| serde_json::json!({"name": n, "expired": false})).collect::<Vec<_>>()})
}

#[test]
fn baseline_waits_for_an_in_progress_base_run_and_fails_closed_when_finished() {
    let sha = "b".repeat(40);
    let one = format!("receipt-hvf-{sha}-1");
    let two = format!("receipt-hvf-{sha}-2");
    // The newest attempt of the newest trusted run wins.
    let found = baseline_decision(
        &[
            (listed(5, "completed", "push", "main"), artifacts(&[&one])),
            (
                listed(9, "completed", "workflow_dispatch", "main"),
                artifacts(&[&one, &two, &format!("receipt-kvm-{sha}-3")]),
            ),
        ],
        Lane::Hvf,
        &sha,
    );
    assert_eq!(found, Baseline::Found(9, two.clone()));
    assert_eq!(
        newest_receipt(&artifacts(&[&one, &two]), Lane::Hvf, &sha),
        Some((2, two))
    );
    // The parent main push has not uploaded yet.
    let pending = baseline_decision(
        &[(listed(9, "in_progress", "push", "main"), artifacts(&[]))],
        Lane::Hvf,
        &sha,
    );
    assert_eq!(pending, Baseline::Pending);
    // Finished without a receipt: fail closed, never wait.
    let missing = baseline_decision(
        &[(
            listed(9, "completed", "workflow_dispatch", "main"),
            artifacts(&[]),
        )],
        Lane::Hvf,
        &sha,
    );
    assert_eq!(missing, Baseline::Missing);
    assert_eq!(baseline_decision(&[], Lane::Hvf, &sha), Baseline::Missing);
    // An untrusted run never stands in, even with a matching artifact.
    let untrusted = baseline_decision(
        &[(
            listed(3, "completed", "pull_request", "main"),
            artifacts(&[&one]),
        )],
        Lane::Hvf,
        &sha,
    );
    assert_eq!(untrusted, Baseline::Missing);
}

#[cfg(unix)]
mod serial_host {
    use super::*;

    #[test]
    fn parent_receipt_is_used_and_missing_parent_is_visible_without_ancestor_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let fake_gh = bin.join("gh");
        carrick_test_support::executable::write_executable(
            &fake_gh,
            r#"#!/usr/bin/env python3
import json, os, pathlib, shutil, sys
main, head, middle = (os.environ[k] for k in ('CHAIN_MAIN', 'CHAIN_HEAD', 'CHAIN_MIDDLE'))
args = sys.argv[1:]
if args[0] == 'api' and '/runs?head_sha=' in args[-1]:
    sha = args[-1].split('head_sha=')[1].split('&')[0]
    event, branch = 'push', 'main'
    if os.environ.get('PARENT_MISSING') == 'cancelled':
        status = 'completed'
    elif os.environ.get('PARENT_MISSING') == 'pending':
        status = 'in_progress'
    else:
        status = 'completed'
    run = {'id': {main: 1, head: 2, middle: 3}[sha], 'status': status,
           'event': event, 'head_branch': branch, 'head_sha': sha,
           'conclusion': 'cancelled' if os.environ.get('PARENT_MISSING') == 'cancelled' else None,
           'path': '.github/workflows/kernel-runtime.yml',
           'repository': {'full_name': 'carrick-sh/carrick'},
           'head_repository': {'full_name': 'carrick-sh/carrick'}}
    print(json.dumps({'workflow_runs': [] if os.environ.get('PARENT_MISSING') == 'absent' else [run]}))
elif args[0] == 'api' and '/artifacts?' in args[-1]:
    names = [f'receipt-hvf-{main}-1'] if '/runs/1/' in args[-1] and not os.environ.get('PARENT_MISSING') else []
    print(json.dumps({'artifacts': [{'name': name, 'expired': False} for name in names]}))
elif args[:2] == ['run', 'download']:
    dest = pathlib.Path(args[args.index('--dir') + 1])
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(os.environ['CHAIN_BASE_RECEIPT'], dest / 'receipt.json')
else:
    raise SystemExit(f'unexpected gh invocation: {args}')
"#,
        );

        let main = "a".repeat(40);
        let head = "b".repeat(40);
        let middle = "c".repeat(40);
        let deep = "d".repeat(40);
        let mut baseline = receipt(vec![]);
        baseline.head = main.clone();
        let baseline_file = dir.path().join("base.json");
        std::fs::write(&baseline_file, serde_json::to_vec(&baseline).unwrap()).unwrap();
        let mut candidate = baseline;
        candidate.head = deep.clone();
        let candidate_dir = dir.path().join("candidate");
        let candidate_artifact = candidate_dir.join(artifact_name(Lane::Hvf, &deep, 1));
        std::fs::create_dir_all(&candidate_artifact).unwrap();
        std::fs::write(
            candidate_artifact.join("receipt.json"),
            serde_json::to_vec(&candidate).unwrap(),
        )
        .unwrap();

        let mut gate = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
        gate.args(["ci-receipt", "gate", "--lane", "hvf", "--base-sha", &main])
            .arg("--candidate-dir")
            .arg(&candidate_dir)
            .args(["--candidate-sha", &deep, "--run-attempt", "1"])
            .arg("--download-dir")
            .arg(dir.path().join("download"))
            .arg("--base-tree")
            .arg(dir.path())
            .arg("--candidate-tree")
            .arg(dir.path())
            .args(["--wait-minutes", "0"])
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .env("CHAIN_MAIN", &main)
            .env("CHAIN_HEAD", &head)
            .env("CHAIN_MIDDLE", &middle)
            .env("CHAIN_DEEP", &deep)
            .env("CHAIN_BASE_RECEIPT", &baseline_file);
        let output = gate.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains(&format!("receipt diff against {main}: 0 NEW"))
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains(&format!("selected baseline ancestor {main} (overall FAIL")),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );

        // This explicit record names attempt 2, but the trusted listing only
        // has attempt 1. The mismatch has to be rejected before writing a record.
        let mut prior = gate_record(
            &main,
            &artifact_name(Lane::Hvf, &main, 2),
            carrick_xtask::ci_receipt::RecordOrigin::Gate,
            &[],
        );
        prior.lane = Lane::Hvf;
        let prior_path = dir.path().join("prior.json");
        let record_dir = dir.path().join("new-record");
        gate.arg("--prior-record")
            .arg(&prior_path)
            .arg("--carry-record-dir")
            .arg(&record_dir);
        let mut compare = |prior: &carrick_xtask::ci_receipt::GateRecord| {
            std::fs::write(&prior_path, serde_json::to_vec(prior).unwrap()).unwrap();
            gate.output().unwrap()
        };
        let output = compare(&prior);
        assert!(
            !output.status.success(),
            "mismatched --prior-record was accepted"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(&format!(
                "judged {}, not hvf {main} receipt {}",
                prior.receipt,
                artifact_name(Lane::Hvf, &main, 1)
            )),
            "{output:?}"
        );
        assert!(!record_dir.join("gate-record.json").exists());

        prior.receipt = artifact_name(Lane::Hvf, &main, 1);
        let output = compare(&prior);
        assert!(output.status.success(), "{output:?}");
        assert!(record_dir.join("gate-record.json").is_file());

        // A missing parent never falls back to an older receipt or GraphQL.
        // Both lanes report a distinct non-success outcome, including summary.
        for lane in ["hvf", "kvm"] {
            let lane_value = if lane == "hvf" { Lane::Hvf } else { Lane::Kvm };
            let artifact = candidate_dir.join(artifact_name(lane_value, &deep, 1));
            std::fs::create_dir_all(&artifact).unwrap();
            std::fs::write(
                artifact.join("receipt.json"),
                serde_json::to_vec(&candidate).unwrap(),
            )
            .unwrap();
            for missing in ["absent", "cancelled", "pending"] {
                let summary = dir.path().join(format!("summary-{lane}-{missing}.md"));
                let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
                    .args(["ci-receipt", "gate", "--lane", lane, "--base-sha", &main])
                    .arg("--candidate-dir")
                    .arg(&candidate_dir)
                    .args(["--candidate-sha", &deep, "--run-attempt", "1"])
                    .arg("--download-dir")
                    .arg(dir.path().join("missing-download"))
                    .args(["--wait-minutes", "0"])
                    .env(
                        "PATH",
                        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
                    )
                    .env("CHAIN_MAIN", &main)
                    .env("CHAIN_HEAD", &head)
                    .env("CHAIN_MIDDLE", &middle)
                    .env("CHAIN_DEEP", &deep)
                    .env("PARENT_MISSING", missing)
                    .env("GITHUB_STEP_SUMMARY", &summary)
                    .output()
                    .unwrap();
                assert!(!output.status.success(), "{lane} {missing}");
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    stdout.contains(&format!(
                        "::error title={} receipt gate: No baseline::",
                        lane.to_uppercase()
                    )),
                    "{stdout}"
                );
                assert!(
                    stderr.contains("no baseline:") && stderr.contains(&main),
                    "{stderr}"
                );
                assert!(
                    !stdout.contains(" NEW"),
                    "missing baseline is not a regression: {stdout}"
                );
                let summary = std::fs::read_to_string(summary).unwrap();
                assert!(summary.contains("No baseline"), "{summary}");
                assert!(summary.contains(&main), "{summary}");
                assert!(
                    summary.contains("No regression comparison was made"),
                    "{summary}"
                );
                assert!(
                    summary.contains("gh workflow run kernel-runtime.yml"),
                    "{summary}"
                );
            }
        }

        // Verify `ci-receipt gate` fetches `candidate_sha` from `origin` and reads
        // `.github/retired-tests/` from the candidate commit when checked out at `base_sha`.
        let origin = dir.path().join("origin.git");
        let work = dir.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let git = |cwd: &Path, args: &[&str]| -> String {
            let out = Command::new("git")
                .current_dir(cwd)
                .args(args)
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@e")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@e")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(dir.path(), &["init", "--bare", origin.to_str().unwrap()]);
        git(&work, &["init"]);
        git(
            &work,
            &["remote", "add", "origin", origin.to_str().unwrap()],
        );
        write_test_tree(
            &work,
            "#[test]\nfn wait4_rejects_unwritable_rusage_without_writing_status() {}\n",
            None,
        );
        write_source(
            &work,
            "crates/carrick-vmm-kvm/src/lib.rs",
            "macro_rules! declare_static { () => { static CELL: u8 = 0; }; } declare_static!();",
        );
        git(&work, &["add", "."]);
        git(&work, &["commit", "-m", "base"]);
        let base_sha = git(&work, &["rev-parse", "HEAD"]);
        git(&work, &["push", "origin", "HEAD:refs/heads/main"]);
        write_test_tree(
            &work,
            "#[test]\nfn wait4_writes_status_before_unwritable_rusage_efault() {}\n",
            Some(PR583_RETIRED_TOML),
        );
        git(&work, &["add", "."]);
        git(&work, &["commit", "-m", "cand"]);
        let cand_sha = git(&work, &["rev-parse", "HEAD"]);
        git(&work, &["push", "origin", "HEAD:refs/heads/candidate"]);
        let checkout = dir.path().join("gate-checkout");
        git(
            dir.path(),
            &[
                "clone",
                "--no-tags",
                "--branch",
                "main",
                "--single-branch",
                origin.to_str().unwrap(),
                checkout.to_str().unwrap(),
            ],
        );
        assert!(!checkout.join(RETIRED_TESTS_DIR).exists());

        let mut git_base = cpl0_receipt(&[OLD_WAIT4], &[]);
        git_base.head = base_sha.clone();
        std::fs::write(&baseline_file, serde_json::to_vec(&git_base).unwrap()).unwrap();
        let mut git_cand = cpl0_receipt(&[NEW_WAIT4], &[]);
        git_cand.head = cand_sha.clone();
        let cand_art = candidate_dir.join(artifact_name(Lane::Hvf, &cand_sha, 1));
        std::fs::create_dir_all(&cand_art).unwrap();
        std::fs::write(
            cand_art.join("receipt.json"),
            serde_json::to_vec(&git_cand).unwrap(),
        )
        .unwrap();

        let fetched = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .current_dir(&checkout)
            .args([
                "ci-receipt",
                "gate",
                "--lane",
                "hvf",
                "--base-sha",
                &base_sha,
            ])
            .arg("--candidate-dir")
            .arg(&candidate_dir)
            .args(["--candidate-sha", &cand_sha, "--run-attempt", "1"])
            .arg("--download-dir")
            .arg(dir.path().join("git-download"))
            .args(["--wait-minutes", "0"])
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .env("CHAIN_MAIN", &base_sha)
            .env("CHAIN_HEAD", &head)
            .env("CHAIN_MIDDLE", &middle)
            .env("CHAIN_DEEP", &cand_sha)
            .env("CHAIN_BASE_RECEIPT", &baseline_file)
            .output()
            .unwrap();
        assert!(
            fetched.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&fetched.stderr)
        );
        assert!(
            String::from_utf8_lossy(&fetched.stdout)
                .contains(&format!("receipt diff against {base_sha}: 0 NEW"))
        );
    }
}

#[test]
fn crashes_and_unknown_cleanup_are_failure_identities_beside_itemized_tests() {
    let log = "\
test a::b ... FAILED
error: test failed, to rerun pass `-p x --test t`
Caused by:
  process didn't exit successfully: `/w/target/debug/deps/t-0123abcd --nocapture` (signal: 11, SIGSEGV: invalid memory reference)
  process didn't exit successfully: `/w/target/debug/deps/u-0123abcd` (exit status: 101)
error: could not compile `carrick-embed` (test \"x\") due to 1 previous error
";
    assert_eq!(
        parse_unitemized_failures(log),
        vec!["compile:carrick-embed", "crash:t"]
    );
    let base = receipt(vec![step("el1-embed", false, &["embed::a"])]);
    let mut next = receipt(vec![step("el1-embed", false, &["embed::a"])]);
    next.steps[0].unitemized_failures = vec!["crash:embed".into()];
    next.failures
        .push(format!("step 'probe-cases' {CLEANUP_UNKNOWN}"));
    let result = diff(&base, &next).unwrap();
    assert_eq!(
        result.new,
        vec![
            "cleanup-unknown:probe-cases",
            "not-run:el1-embed:binary killed before reporting:  (exit Some(101); crash:embed)",
            "step:el1-embed",
            "unitemized:el1-embed:crash:embed"
        ]
    );
}

#[test]
fn a_gate_only_rerun_uses_the_newest_receipt_attempt_not_after_it() {
    let sha = "b".repeat(40);
    let names: Vec<String> = [1, 2, 4]
        .iter()
        .map(|n| artifact_name(Lane::Kvm, &sha, *n))
        .chain([format!("receipt-hvf-{sha}-3"), "unrelated".into()])
        .collect();
    // Attempt 3 re-ran only the gate: attempt 2's receipt is the candidate.
    assert_eq!(
        pick_candidate(&names, Lane::Kvm, &sha, 3),
        Some(artifact_name(Lane::Kvm, &sha, 2))
    );
    assert_eq!(
        pick_candidate(&names, Lane::Kvm, &sha, 4),
        Some(artifact_name(Lane::Kvm, &sha, 4))
    );
    // Never a later attempt's receipt, never another lane's.
    assert_eq!(pick_candidate(&names, Lane::Kvm, &sha, 0), None);
    assert_eq!(pick_candidate(&names, Lane::Hvf, &sha, 2), None);
}

const MAIN_EL1_EXCERPT: &str = include_str!("fixtures/el1-embed-main-3eda28c32-excerpt.log");
const PR338_EL1_EXCERPT: &str = include_str!("fixtures/el1-embed-pr338-6d4e2f25e-excerpt.log");

fn legacy_single_line_failed_tests(log: &str) -> Vec<String> {
    log.lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("test ")?
                .strip_suffix(" ... FAILED")
                .map(str::to_owned)
        })
        .collect()
}

#[test]
fn nocapture_signed_logs_itemize_failures_and_crashes_from_real_excerpts() {
    // Under --nocapture, single-line `test X ... FAILED` never appears in either real excerpt.
    assert!(legacy_single_line_failed_tests(MAIN_EL1_EXCERPT).is_empty());
    assert!(legacy_single_line_failed_tests(PR338_EL1_EXCERPT).is_empty());

    let main_parsed = parse_test_log(MAIN_EL1_EXCERPT);
    assert_eq!(
        main_parsed.failed_tests,
        vec![
            "el1_gic::el1_gic_vtimer_reaches_el1_without_host_exits",
            "el1_host_copyout::el1_file_mmap_replaces_a_live_anonymous_grant",
            "el1_host_copyout::el1_host_buffers_follow_reused_mapping_in_two_live_processes",
            "el1_host_copyout::el1_host_copyout_into_and_out_of_untouched_reserved_memory",
            "el1_inotify::el1_inotify09_contract",
            "el1_kick_served_loop::el1_served_burst_surfaces_kicks_under_oversubscription",
        ]
    );
    assert!(main_parsed.unitemized_failures.is_empty());
    assert!(main_parsed.unfinished_binaries.is_empty());
    assert_eq!(
        main_parsed.finished_binaries,
        vec![
            "el1_gic",
            "el1_host_copyout",
            "el1_inotify",
            "el1_kick_served_loop",
            "entitlement_negative",
        ]
    );

    let pr338_parsed = parse_test_log(PR338_EL1_EXCERPT);
    assert_eq!(
        pr338_parsed.failed_tests,
        vec![
            "el1_host_copyout::el1_file_mmap_replaces_a_live_anonymous_grant",
            "el1_host_copyout::el1_host_buffers_follow_reused_mapping_in_two_live_processes",
            "el1_host_copyout::el1_host_copyout_into_and_out_of_untouched_reserved_memory",
            "el1_inotify::el1_inotify09_contract",
            "el1_inotify::el1_inotify_recall_on_dir_watch",
        ]
    );
    assert_eq!(
        pr338_parsed.unitemized_failures,
        vec!["crash:el1_kick_served_loop"]
    );
    assert_eq!(
        pr338_parsed.unfinished_binaries,
        vec!["el1_kick_served_loop"]
    );
    assert_eq!(
        pr338_parsed.finished_binaries,
        vec![
            "el1_gic",
            "el1_host_copyout",
            "el1_inotify",
            "entitlement_negative",
        ]
    );
    // Even when `test el1_gic_vtimer_reaches_el1_without_host_exits ...` was glued
    // after `mailbox=`, it is still recorded in `started_tests`.
    assert!(
        pr338_parsed
            .started_tests
            .contains(&"el1_gic::el1_gic_vtimer_reaches_el1_without_host_exits".to_string())
    );
}

#[test]
fn replay_pr338_excerpt_against_main_excerpt_yields_new_keys_for_failures_missing_and_abort() {
    let allowlist = vec![
        "el1_file_mmap_replaces_a_live_anonymous_grant".to_string(),
        "el1_gic_vtimer_reaches_el1_without_host_exits".to_string(),
        "el1_host_buffers_follow_reused_mapping_in_two_live_processes".to_string(),
        "el1_host_copyout_into_and_out_of_untouched_reserved_memory".to_string(),
        "el1_inotify09_contract".to_string(),
        "el1_served_burst_surfaces_kicks_under_oversubscription".to_string(),
    ];

    let (_, main_passed, main_err) = evaluate_el1_step(Some(1), MAIN_EL1_EXCERPT, &allowlist);
    assert!(
        main_passed,
        "main with all failures allowlisted and finished binaries should pass: {main_err:?}"
    );
    let mut main_step = step("el1-embed", main_passed, &[]);
    let mut main_failures = Vec::new();
    populate_step_from_log(&mut main_step, MAIN_EL1_EXCERPT, &mut main_failures);
    assert!(main_failures.is_empty());
    let base_receipt = receipt(vec![main_step]);

    let (_, pr338_passed, pr338_err) = evaluate_el1_step(Some(1), PR338_EL1_EXCERPT, &allowlist);
    assert!(
        !pr338_passed,
        "pr338 must fail on unexpected failure + crashed/unfinished binary"
    );
    assert!(pr338_err.is_some());
    let mut pr338_step = step("el1-embed", pr338_passed, &[]);
    let mut pr338_failures = Vec::new();
    populate_step_from_log(&mut pr338_step, PR338_EL1_EXCERPT, &mut pr338_failures);
    let cand_receipt = receipt(vec![pr338_step]);

    let result = diff(&base_receipt, &cand_receipt).unwrap();
    assert_eq!(
        result.new,
        vec![
            "missing:el1_kick_served_loop::el1_served_loop_surfaces_kicks",
            "not-run:el1-embed:binary killed before reporting: el1_kick_served_loop (exit Some(101); crash:el1_kick_served_loop)",
            "step:el1-embed",
            "test:el1-embed:el1_inotify::el1_inotify_recall_on_dir_watch",
            "unfinished:el1_kick_served_loop",
            "unitemized:el1-embed:crash:el1_kick_served_loop",
        ]
    );
    assert_eq!(
        result.fixed,
        vec![
            "test:el1-embed:el1_gic::el1_gic_vtimer_reaches_el1_without_host_exits",
            "test:el1-embed:el1_kick_served_loop::el1_served_burst_surfaces_kicks_under_oversubscription",
        ]
    );
}

#[test]
fn el1_step_fails_closed_when_binary_aborts_after_an_allowlisted_failure() {
    let log = "\
test-signed: running /w/target/release/deps/el1_a-1111111111111111 el1_ --nocapture
running 1 test
test el1_known_red ...
FAILED

failures:

failures:
    el1_known_red

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s

test-signed: FAIL /w/target/release/deps/el1_a-1111111111111111
test-signed: running /w/target/release/deps/el1_b-2222222222222222 el1_ --nocapture
running 1 test
test el1_aborts_mid_run ...
scripts/lib/test-signed-body.sh: line 431: 999 Abort trap: 6
test-signed: FAIL /w/target/release/deps/el1_b-2222222222222222
";
    let allowlist = vec!["el1_known_red".to_string()];
    let (cmp, passed, error) = evaluate_el1_step(Some(1), log, &allowlist);
    assert!(cmp.unexpected_failures.is_empty());
    assert!(
        !passed,
        "aborted binary must not pass behind an allowlisted failure"
    );
    let err = error.unwrap();
    assert!(err.contains("crash:el1_b"));
    assert!(err.contains("el1_b"));
}

#[test]
fn a_not_run_test_is_never_forgiven_behind_an_allowlisted_failure() {
    // #2355 review: a NOT-RUN row (a spent budget here) must fail the el1 step
    // even when the only FAILED test is allowlisted and every binary finished.
    let log = "\
test-signed: running /w/target/release/deps/el1_a-1111111111111111 el1_ (2 test(s), one process each)
test el1_known_red ... FAILED
test-signed: NOT-RUN /w/target/release/deps/el1_a-1111111111111111 el1_needs_registry (binary budget of 30s spent)
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
test-signed: finished /w/target/release/deps/el1_a-1111111111111111 (2 test(s))
";
    let allowlist = vec!["el1_known_red".to_string()];
    let (cmp, passed, error) = evaluate_el1_step(Some(1), log, &allowlist);
    assert!(cmp.unexpected_failures.is_empty(), "{cmp:?}");
    assert!(!passed, "a not-run test must fail the step");
    assert!(
        error
            .unwrap()
            .contains("el1 not-run tests: el1_a::el1_needs_registry")
    );
}

#[test]
fn a_developer_registry_not_run_is_a_started_failure_not_a_gap() {
    // #2355's merge group (2026-11-15): the gate read the registry NOT-RUN rows as an interrupted
    // candidate (`step el1-embed interrupted before 2 test(s) ran`, started 96 -> 94) and ejected it.
    // The row is a typed failure of a test that started: it stays in the population and fails the step.
    let log = "\
test-signed: running /w/target/release/deps/el1_a-1111111111111111 el1_ (2 test(s), one process each)
test el1_runs ... ok
test-signed: NOT-RUN /w/target/release/deps/el1_a-1111111111111111 el1_needs_registry (needs developer registry localhost:5050)
test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
test-signed: finished /w/target/release/deps/el1_a-1111111111111111 (2 test(s))
";
    let (cmp, passed, error) = evaluate_el1_step(Some(1), log, &[]);
    assert!(!passed, "a registry NOT-RUN still fails the step");
    assert!(
        cmp.unexpected_failures
            .iter()
            .any(|t| t.contains("el1_needs_registry")),
        "{cmp:?} {error:?}"
    );
    let parsed = carrick_xtask::accept::parse_test_log(log);
    assert!(
        parsed.not_run_tests.is_empty(),
        "{:?}",
        parsed.not_run_tests
    );
    assert!(
        parsed
            .started_tests
            .iter()
            .any(|t| t == "el1_a::el1_needs_registry")
    );
    assert!(
        parsed
            .failed_tests
            .iter()
            .any(|t| t == "el1_a::el1_needs_registry")
    );
}

#[test]
fn empty_itemization_with_test_result_failed_is_a_parse_error_that_fails_the_gate() {
    let log = "\
test-signed: running /w/target/release/deps/el1_broken-abcdef0123456789 el1_ --nocapture
running 1 test
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
test-signed: FAIL /w/target/release/deps/el1_broken-abcdef0123456789
";
    let parsed = parse_test_log(log);
    assert!(parsed.failed_tests.is_empty());
    assert!(
        parsed
            .unitemized_failures
            .contains(&"parse-error:el1_broken".to_string())
    );

    let (_, el1_passed, el1_err) = evaluate_el1_step(Some(1), log, &[]);
    assert!(!el1_passed);
    assert!(el1_err.unwrap().contains("empty itemization"));

    let mut s = step("el1-embed", true, &[]);
    let mut failures = Vec::new();
    populate_step_from_log(&mut s, log, &mut failures);
    assert!(!s.passed);
    assert_eq!(failures.len(), 2);
    assert!(failures.iter().any(|f| f.contains("empty itemization")));
    assert!(failures.iter().any(|f| f.contains("not-run")));

    let keys = failure_keys(&receipt(vec![s]));
    assert!(keys.contains("unitemized:el1-embed:parse-error:el1_broken"));
    assert!(keys.contains("step:el1-embed"));
}

#[test]
fn per_binary_deadline_expiry_is_recorded_as_unfinished_and_fails_gate() {
    let log = "\
test-signed: running /w/target/release/deps/el1_wedged-1111111111111111 el1_ --nocapture
running 1 test
test el1_forgot_watchdog ...
test-signed: capturing deadline diagnostics for /w/target/release/deps/el1_wedged-1111111111111111 (pid=4242, CARRICK_RUN_ID=embed-signed-99-b1)
test-signed: deadline host backtrace (pid=4242):
thread #1: tid = 0x01, el1_forgot_watchdog
test-signed: DEADLINE /w/target/release/deps/el1_wedged-1111111111111111 (600s, CARRICK_RUN_ID=embed-signed-99-b1)
test-signed: FAIL /w/target/release/deps/el1_wedged-1111111111111111
test-signed: running /w/target/release/deps/el1_after-2222222222222222 el1_ --nocapture
running 1 test
test el1_after_ok ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
";
    let parsed = parse_test_log(log);
    assert_eq!(parsed.unfinished_binaries, vec!["el1_wedged"]);
    assert_eq!(parsed.finished_binaries, vec!["el1_after"]);
    assert_eq!(
        parsed.unitemized_failures,
        [
            "crash:el1_wedged",
            "parse-error:el1_wedged:DEADLINE:/w/target/release/deps/el1_wedged-1111111111111111 (600s, CARRICK_RUN_ID=embed-signed-99-b1)",
        ]
    );
    assert_eq!(
        parsed.started_tests,
        vec!["el1_after::el1_after_ok", "el1_wedged::el1_forgot_watchdog",]
    );

    let (_, el1_passed, el1_err) = evaluate_el1_step(Some(1), log, &[]);
    assert!(!el1_passed, "deadline-killed binary must fail the el1 step");
    let err = el1_err.unwrap();
    assert!(err.contains("el1_wedged"), "error={err}");

    let mut s = step("el1-embed", false, &[]);
    let mut failures = Vec::new();
    populate_step_from_log(&mut s, log, &mut failures);
    assert_eq!(s.unfinished_binaries, vec!["el1_wedged"]);
    let keys = failure_keys(&receipt(vec![s]));
    assert!(keys.contains("unfinished:el1_wedged"));
    assert!(keys.contains("unitemized:el1-embed:crash:el1_wedged"));
    assert!(keys.contains("step:el1-embed"));
}

fn receipt_from_el1_log(passed: bool, log: &str) -> AcceptReceipt {
    let mut s = step("el1-embed", passed, &[]);
    let mut failures = Vec::new();
    populate_step_from_log(&mut s, log, &mut failures);
    receipt(vec![s])
}

#[test]
fn replay_pr389_all_failed_base_binary_crashing_is_not_run() {
    let base_log = "\
test-signed: running /w/target/release/deps/el1_host_copyout-983cd9ce6da5d7a1 el1_ --nocapture

running 3 tests
test el1_file_mmap_replaces_a_live_anonymous_grant ...
FAILED
test el1_host_buffers_follow_reused_mapping_in_two_live_processes ...
FAILED
test el1_host_copyout_into_and_out_of_untouched_reserved_memory ...
FAILED

failures:

failures:
    el1_file_mmap_replaces_a_live_anonymous_grant
    el1_host_buffers_follow_reused_mapping_in_two_live_processes
    el1_host_copyout_into_and_out_of_untouched_reserved_memory

test result: FAILED. 0 passed; 3 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.32s

test-signed: FAIL /w/target/release/deps/el1_host_copyout-983cd9ce6da5d7a1
";
    let cand_log = "\
test-signed: running /w/target/release/deps/el1_host_copyout-9e4a145bcc081d87 el1_ --nocapture

running 3 tests
test el1_file_mmap_replaces_a_live_anonymous_grant ...
scripts/lib/test-signed-body.sh: line 431: 35031 Abort trap: 6           env RUST_TEST_THREADS=1 \"$exe\" \"$@\"
test-signed: FAIL /w/target/release/deps/el1_host_copyout-9e4a145bcc081d87
";
    let base = receipt_from_el1_log(true, base_log);
    let cand = receipt_from_el1_log(false, cand_log);
    assert_eq!(cand.steps[0].started_tests.len(), 1);
    assert_eq!(cand.steps[0].unfinished_binaries, ["el1_host_copyout"]);
    assert_eq!(
        cand.steps[0].unitemized_failures,
        ["crash:el1_host_copyout"]
    );

    let result = diff(&base, &cand).unwrap();
    assert!(
        result
            .new
            .iter()
            .any(|key| key.starts_with("not-run:el1-embed:binary killed before reporting")),
        "a crash must fail even when every test failed in the baseline, got: {:?}",
        result.new
    );
    assert_eq!(
        result.fixed,
        vec![
            "test:el1-embed:el1_host_copyout::el1_file_mmap_replaces_a_live_anonymous_grant",
            "test:el1-embed:el1_host_copyout::el1_host_buffers_follow_reused_mapping_in_two_live_processes",
            "test:el1-embed:el1_host_copyout::el1_host_copyout_into_and_out_of_untouched_reserved_memory",
        ]
    );
}

#[test]
fn replay_base_passing_binary_with_candidate_missing_tests_yields_new_failures() {
    let base_log = "\
test-signed: running /w/target/release/deps/el1_gic-ee0e960234e427a0 el1_ --nocapture

running 2 tests
test el1_gic_el0_id_view_hides_the_gic ... ok
test el1_gic_vtimer_reaches_el1_without_host_exits ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.52s
";
    let cand_log = "\
test-signed: running /w/target/release/deps/el1_gic-ee0e960234e427a0 el1_ --nocapture

running 1 test
test el1_gic_el0_id_view_hides_the_gic ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
";
    let base = receipt_from_el1_log(true, base_log);
    let cand = receipt_from_el1_log(true, cand_log);
    let result = diff(&base, &cand).unwrap();
    assert_eq!(
        result.new,
        vec!["missing:el1_gic::el1_gic_vtimer_reaches_el1_without_host_exits"]
    );
}

#[test]
fn replay_partially_passing_base_binary_crashing_before_passing_test_yields_new_failures() {
    let base_log = "\
test-signed: running /w/target/release/deps/el1_kick_served_loop-a52172b471abd796 el1_ --nocapture

running 3 tests
test el1_served_burst_surfaces_kicks_under_oversubscription ...
FAILED
test el1_served_second_known_red ...
FAILED
test el1_served_loop_surfaces_kicks ...
ok

failures:

failures:
    el1_served_burst_surfaces_kicks_under_oversubscription
    el1_served_second_known_red

test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 9.35s

test-signed: FAIL /w/target/release/deps/el1_kick_served_loop-a52172b471abd796
";
    let cand_log = "\
test-signed: running /w/target/release/deps/el1_kick_served_loop-4bc14b20aecdb3a9 el1_ --nocapture

running 3 tests
test el1_served_burst_surfaces_kicks_under_oversubscription ...
scripts/lib/test-signed-body.sh: line 431: 34920 Abort trap: 6           env RUST_TEST_THREADS=1 \"$exe\" \"$@\"
test-signed: FAIL /w/target/release/deps/el1_kick_served_loop-4bc14b20aecdb3a9
";
    let base = receipt_from_el1_log(true, base_log);
    let cand = receipt_from_el1_log(false, cand_log);
    let result = diff(&base, &cand).unwrap();
    assert_eq!(
        result.new,
        vec![
            "missing:el1_kick_served_loop::el1_served_loop_surfaces_kicks",
            "not-run:el1-embed:binary killed before reporting: el1_kick_served_loop (exit Some(101); crash:el1_kick_served_loop)",
            "step:el1-embed",
            "unfinished:el1_kick_served_loop",
            "unitemized:el1-embed:crash:el1_kick_served_loop",
        ]
    );
}

fn write_test_tree(root: &Path, cpl0_source: &str, retired_toml: Option<&str>) {
    let test_file = root.join("crates/carrick-vmm-kvm/tests/cpl0_fork_e2e.rs");
    std::fs::create_dir_all(test_file.parent().unwrap()).unwrap();
    std::fs::write(&test_file, cpl0_source).unwrap();
    if let Some(toml_body) = retired_toml {
        let toml_path = root
            .join(RETIRED_TESTS_DIR)
            .join(retired_test_filename(OLD_WAIT4));
        std::fs::create_dir_all(toml_path.parent().unwrap()).unwrap();
        std::fs::write(&toml_path, toml_body).unwrap();
    }
}

fn cpl0_receipt(started: &[&str], failed: &[&str]) -> AcceptReceipt {
    let mut s = step("kvm-tests", failed.is_empty(), failed);
    s.started_tests = started.iter().map(|t| (*t).to_owned()).collect();
    s.finished_binaries = vec!["cpl0_fork_e2e".into()];
    receipt(vec![s])
}

const OLD_WAIT4: &str = "cpl0_fork_e2e::wait4_rejects_unwritable_rusage_without_writing_status";
const NEW_WAIT4: &str = "cpl0_fork_e2e::wait4_writes_status_before_unwritable_rusage_efault";
const PR583_RETIRED_TOML: &str = r#"test = "cpl0_fork_e2e::wait4_rejects_unwritable_rusage_without_writing_status"
replaced_by = "cpl0_fork_e2e::wait4_writes_status_before_unwritable_rusage_efault"
reason = "Linux reaps and writes status before -EFAULT on an unwritable rusage"
pr = 583
"#;

#[test]
fn declared_rename_passes_and_undeclared_disappearance_stays_new() {
    let dir = tempfile::tempdir().unwrap();
    let (base_tree, cand_tree) = (dir.path().join("base"), dir.path().join("cand"));
    write_test_tree(
        &base_tree,
        "#[test]\nfn wait4_rejects_unwritable_rusage_without_writing_status() {}\n#[test]\nfn undeclared_disappearance() {}\n",
        None,
    );
    write_test_tree(
        &cand_tree,
        "// Renamed from wait4_rejects_unwritable_rusage_without_writing_status\n#[test]\nfn wait4_writes_status_before_unwritable_rusage_efault() {}\n",
        Some(PR583_RETIRED_TOML),
    );
    assert!(
        tree_has_test(
            &base_tree,
            "cpl0_fork_e2e",
            "wait4_rejects_unwritable_rusage_without_writing_status"
        )
        .unwrap()
    );
    assert!(
        !tree_has_test(
            &cand_tree,
            "cpl0_fork_e2e",
            "wait4_rejects_unwritable_rusage_without_writing_status"
        )
        .unwrap()
    );

    let base_receipt = cpl0_receipt(&[OLD_WAIT4, "cpl0_fork_e2e::keep_passing"], &[]);
    let cand_receipt = cpl0_receipt(&[NEW_WAIT4, "cpl0_fork_e2e::keep_passing"], &[]);

    assert_eq!(
        diff(&base_receipt, &cand_receipt).unwrap().new,
        vec![format!("missing:{OLD_WAIT4}")]
    );
    let declared = diff_trees(&base_receipt, &cand_receipt, &base_tree, &cand_tree).unwrap();
    assert!(declared.new.is_empty(), "got: {:?}", declared.new);
    // #2818: the verified retirement is what lets a carried key resolve.
    assert_eq!(declared.retired, vec![OLD_WAIT4.to_owned()]);

    let base_with_extra = cpl0_receipt(
        &[
            OLD_WAIT4,
            "cpl0_fork_e2e::keep_passing",
            "cpl0_fork_e2e::undeclared_disappearance",
        ],
        &[],
    );
    let partial = diff_trees(&base_with_extra, &cand_receipt, &base_tree, &cand_tree).unwrap();
    assert_eq!(
        partial.new,
        vec!["missing:cpl0_fork_e2e::undeclared_disappearance"]
    );
}

#[test]
fn declared_retired_test_still_in_source_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (base_tree, cand_tree) = (dir.path().join("base"), dir.path().join("cand"));
    let both_fns = "#[test]\nfn wait4_rejects_unwritable_rusage_without_writing_status() {}\n#[test]\nfn wait4_writes_status_before_unwritable_rusage_efault() {}\n";
    write_test_tree(&base_tree, both_fns, None);
    write_test_tree(&cand_tree, both_fns, Some(PR583_RETIRED_TOML));

    let err = diff_trees(
        &cpl0_receipt(&[OLD_WAIT4], &[]),
        &cpl0_receipt(&[NEW_WAIT4], &[]),
        &base_tree,
        &cand_tree,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("still exists in candidate source"),
        "{err}"
    );
}

#[test]
fn declared_rename_across_a_crate_with_an_unrelated_item_macro() {
    let dir = tempfile::tempdir().unwrap();
    let (base, candidate) = (dir.path().join("base"), dir.path().join("candidate"));
    for tree in [&base, &candidate] {
        write_source(
            tree,
            "crates/carrick-vmm-kvm/src/lib.rs",
            "use std::thread_local; thread_local! { static CELL: u8 = 0; }",
        );
    }
    write_test_tree(
        &base,
        "#[test] fn wait4_rejects_unwritable_rusage_without_writing_status() {}",
        None,
    );
    let replacement = "#[test] fn wait4_writes_status_before_unwritable_rusage_efault() {}";
    let baseline = cpl0_receipt(&[OLD_WAIT4], &[]);
    let next = cpl0_receipt(&[NEW_WAIT4], &[]);

    write_test_tree(&candidate, replacement, None);
    let undeclared = diff_trees(&baseline, &next, &base, &candidate).unwrap();
    assert_eq!(undeclared.new, [format!("missing:{OLD_WAIT4}")]);

    write_test_tree(&candidate, replacement, Some(PR583_RETIRED_TOML));
    let declared = diff_trees(&baseline, &next, &base, &candidate).unwrap();
    assert!(declared.new.is_empty(), "{declared:?}");
    assert!(declared.warnings.is_empty(), "{declared:?}");

    let generated = diff_trees(
        &baseline,
        &cpl0_receipt(&[OLD_WAIT4, NEW_WAIT4], &[]),
        &base,
        &candidate,
    )
    .unwrap_err();
    assert!(
        generated
            .to_string()
            .contains("was observed in candidate receipt"),
        "{generated}"
    );

    let generated_test = concat!(
        "macro_rules! binding { ($name:ident) => { #[test] fn $name() {} }; } ",
        "binding!(wait4_rejects_unwritable_rusage_without_writing_status);",
    );
    write_test_tree(&base, generated_test, None);
    let declared = diff_trees(&baseline, &next, &base, &candidate).unwrap();
    assert!(declared.new.is_empty(), "{declared:?}");
    assert!(declared.warnings.is_empty(), "{declared:?}");

    write_source(
        &candidate,
        "crates/carrick-vmm-kvm/src/retained.rs",
        generated_test,
    );
    let other_target = diff_trees(&baseline, &next, &base, &candidate).unwrap();
    assert!(other_target.new.is_empty(), "{other_target:?}");

    write_test_tree(
        &candidate,
        &format!("{replacement}\n{generated_test}"),
        Some(PR583_RETIRED_TOML),
    );
    let retained = diff_trees(&baseline, &next, &base, &candidate).unwrap_err();
    assert!(
        retained
            .to_string()
            .contains("still exists in candidate source"),
        "{retained}"
    );
}

#[test]
fn replaced_by_that_never_started_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (base_tree, cand_tree) = (dir.path().join("base"), dir.path().join("cand"));
    write_test_tree(
        &base_tree,
        "#[test]\nfn wait4_rejects_unwritable_rusage_without_writing_status() {}\n",
        None,
    );
    write_test_tree(
        &cand_tree,
        "#[test]\nfn wait4_writes_status_before_unwritable_rusage_efault() {}\n",
        Some(PR583_RETIRED_TOML),
    );

    let err = diff_trees(
        &cpl0_receipt(&[OLD_WAIT4], &[]),
        &cpl0_receipt(&["cpl0_fork_e2e::unrelated_test"], &[]),
        &base_tree,
        &cand_tree,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("did not start in candidate receipt"),
        "{err}"
    );
}

#[test]
fn failing_test_cannot_be_retired() {
    let dir = tempfile::tempdir().unwrap();
    let (base_tree, cand_tree) = (dir.path().join("base"), dir.path().join("cand"));
    write_test_tree(
        &base_tree,
        "#[test]\nfn wait4_rejects_unwritable_rusage_without_writing_status() {}\n",
        None,
    );
    write_test_tree(
        &cand_tree,
        "#[test]\nfn wait4_writes_status_before_unwritable_rusage_efault() {}\n",
        Some(PR583_RETIRED_TOML),
    );

    for (base_r, cand_r) in [
        (
            cpl0_receipt(&[OLD_WAIT4], &[OLD_WAIT4]),
            cpl0_receipt(&[NEW_WAIT4], &[]),
        ),
        (
            cpl0_receipt(&[OLD_WAIT4], &[]),
            cpl0_receipt(&[OLD_WAIT4, NEW_WAIT4], &[OLD_WAIT4]),
        ),
    ] {
        let err = diff_trees(&base_r, &cand_r, &base_tree, &cand_tree).unwrap_err();
        assert!(err.to_string().contains("cannot be retired"), "{err}");
    }
}

#[test]
fn stale_declaration_is_inert_after_the_retirement_lands() {
    let dir = tempfile::tempdir().unwrap();
    let (base_tree, cand_tree) = (dir.path().join("base"), dir.path().join("cand"));
    write_test_tree(
        &base_tree,
        "#[test]\nfn wait4_writes_status_before_unwritable_rusage_efault() {}\n",
        None,
    );
    write_test_tree(
        &cand_tree,
        "#[test]\nfn wait4_writes_status_before_unwritable_rusage_efault() {}\n",
        Some(PR583_RETIRED_TOML),
    );

    let r = cpl0_receipt(&[NEW_WAIT4], &[]);
    let result = diff_trees(&r, &r, &base_tree, &cand_tree).unwrap();
    assert!(result.new.is_empty(), "{result:?}");

    let baseline_file = dir.path().join("baseline.json");
    let candidate_file = dir.path().join("candidate.json");
    std::fs::write(&baseline_file, serde_json::to_vec(&r).unwrap()).unwrap();
    std::fs::write(&candidate_file, serde_json::to_vec(&r).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["ci-receipt", "diff", "--baseline"])
        .arg(&baseline_file)
        .arg("--candidate")
        .arg(&candidate_file)
        .arg("--base-tree")
        .arg(&base_tree)
        .arg("--candidate-tree")
        .arg(&cand_tree)
        .arg("--fail-on-new")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let summary = String::from_utf8_lossy(&output.stdout);
    assert!(
        summary.contains("WARNING") && summary.contains(OLD_WAIT4),
        "{summary}"
    );
    let sample_path = Path::new(RETIRED_TESTS_DIR).join("empty.toml");
    let empty_err = parse_retired_test("", &sample_path).unwrap_err();
    assert!(
        empty_err.to_string().contains("missing field"),
        "{empty_err}"
    );
    let legacy_array_err = parse_retired_test("retired = []\n", &sample_path).unwrap_err();
    assert!(
        legacy_array_err.to_string().contains("unknown field"),
        "{legacy_array_err}"
    );
    assert!(load_retired_tests(&base_tree).unwrap().is_empty());
    assert!(
        diff_with_retired(&r, &r, &[], &base_tree, &cand_tree)
            .unwrap()
            .new
            .is_empty()
    );
}

fn retirement(test: &str, replacement: Option<&str>) -> carrick_xtask::ci_receipt::RetiredTest {
    carrick_xtask::ci_receipt::RetiredTest {
        test: test.into(),
        reason: "review regression fixture".into(),
        pr: 613,
        replaced_by: replacement.map(str::to_owned),
    }
}

fn write_source(root: &Path, path: &str, source: &str) {
    let file = root.join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, source).unwrap();
}

/// An el1-native receipt (host phase, `el1-native` profile) whose one step ran `started`.
fn el1_native_receipt(started: &[&str]) -> AcceptReceipt {
    let mut s = step("el1-native-tests", true, &[]);
    s.started_tests = started.iter().map(|t| (*t).to_owned()).collect();
    s.finished_binaries = vec!["carrick_el1_linux".into()];
    let mut r = receipt(vec![s]);
    r.phase = "host".into();
    r.profile = "el1-native".into();
    r
}

/// A carrick-el1-linux tree with one lib test and one integration target.
fn write_el1_linux_tree(root: &Path, lib_source: &str, integration_source: &str) {
    write_source(
        root,
        "crates/carrick-el1-linux/Cargo.toml",
        "[package]\nname = \"carrick-el1-linux\"\nversion = \"0.1.0\"\n",
    );
    write_source(root, "crates/carrick-el1-linux/src/lib.rs", lib_source);
    write_source(
        root,
        "crates/carrick-el1-linux/tests/x86_production_forward.rs",
        integration_source,
    );
}

#[test]
fn an_integration_target_retirement_is_not_checked_in_the_el1_native_receipt() {
    // #2273 (2026-11-14): the renamed test lives in carrick-el1-linux's
    // `tests/x86_production_forward.rs`, which the el1-native job never runs;
    // neither the base nor the candidate el1-native receipt has it.
    let dir = tempfile::tempdir().unwrap();
    let (base, cand) = (dir.path().join("base"), dir.path().join("cand"));
    write_el1_linux_tree(
        &base,
        "#[test] fn lib_ok() {}",
        "#[test] fn x86_child_exec_is_staged_then_counted_enosys() {}",
    );
    write_el1_linux_tree(
        &cand,
        "#[test] fn lib_ok() {}",
        "#[test] fn x86_child_exec_stages_its_payload_or_faults() {}",
    );
    let r = el1_native_receipt(&["carrick_el1_linux::lib_ok"]);
    let entry = retirement(
        "x86_production_forward::x86_child_exec_is_staged_then_counted_enosys",
        Some("x86_production_forward::x86_child_exec_stages_its_payload_or_faults"),
    );
    let result = diff_with_retired(&r, &r, &[entry], &base, &cand);
    assert!(result.is_ok(), "{result:?}");
    assert!(result.unwrap().new.is_empty());
}

#[test]
fn issue_3027_el1_native_skips_unobserved_host_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let (base, cand) = (dir.path().join("base"), dir.path().join("cand"));
    for tree in [&base, &cand] {
        write_el1_linux_tree(tree, "#[test] fn lib_ok() {}", "not Rust !");
    }
    let r = el1_native_receipt(&["carrick_el1_linux::lib_ok"]);
    let entry = retirement("x86_production_forward::old_host_test", None);
    let diff = diff_with_retired(&r, &r, std::slice::from_ref(&entry), &base, &cand).unwrap();
    assert!(diff.new.is_empty());
    assert!(diff.warnings.is_empty());

    let observed = el1_native_receipt(&["x86_production_forward::another_host_test"]);
    for (baseline, candidate) in [(&observed, &r), (&r, &observed)] {
        let error = diff_with_retired(
            baseline,
            candidate,
            std::slice::from_ref(&entry),
            &base,
            &cand,
        )
        .unwrap_err();
        assert!(error.to_string().contains("cannot parse"), "{error}");
    }
}

#[test]
fn issue_3027_retirement_finds_tests_in_followed_module_descendants() {
    let dir = path_module_fixture(SIBLING_PATH_MOD, "mod child;");
    for (path, source) in [
        ("child.rs", "mod nested;"),
        ("child/nested.rs", "#[test] fn nested_test() {}"),
    ] {
        write_source(dir.path(), &format!("crates/shared/src/{path}"), source);
    }
    let test = "mailbox_tests::child::nested::nested_test";
    assert!(tree_has_test(dir.path(), "example", test).unwrap());
    let inventory = example_inventory(dir.path());
    assert_eq!(inventory.unresolved, None, "{inventory:?}");
    assert!(
        inventory
            .tests
            .contains_key(&("example".into(), test.into()))
    );
}

#[test]
fn issue_3027_retirement_follows_the_image_build_scripts_modules() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(
        tree_has_test(
            &root,
            "el1_image_sysroot",
            "image_build::frame_budget::tests::native_backing_reply_keeps_imported_headroom",
        )
        .unwrap()
    );
}

#[test]
fn a_lib_test_retirement_still_needs_its_replacement_in_the_el1_native_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let (base, cand) = (dir.path().join("base"), dir.path().join("cand"));
    write_el1_linux_tree(&base, "#[test] fn old_lib() {}", "");
    write_el1_linux_tree(&cand, "#[test] fn new_lib() {}", "");
    let entry = retirement(
        "carrick_el1_linux::old_lib",
        Some("carrick_el1_linux::new_lib"),
    );
    let err = diff_with_retired(
        &el1_native_receipt(&["carrick_el1_linux::old_lib"]),
        &el1_native_receipt(&["carrick_el1_linux::unrelated"]),
        &[entry],
        &base,
        &cand,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("did not start in candidate receipt"),
        "{err}"
    );
}

#[test]
fn retirement_cannot_excuse_another_binary_with_a_matching_suffix() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(
        &base,
        "crates/example/tests/foo.rs",
        "mod bar { #[test] fn baz() {} }",
    );
    let result = diff_with_retired(
        &cpl0_receipt(&["foo::bar::baz", "bar::baz"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("foo::bar::baz", None)],
        &base,
        &cand,
    )
    .unwrap();
    assert_eq!(result.new, ["missing:bar::baz"]);
}

#[test]
fn replacement_must_start_in_its_declared_binary() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_test_tree(
        &base,
        "#[test] fn wait4_rejects_unwritable_rusage_without_writing_status() {}",
        None,
    );
    let result = diff_with_retired(
        &cpl0_receipt(&[OLD_WAIT4], &[]),
        &cpl0_receipt(&["bar::baz"], &[]),
        &[retirement(OLD_WAIT4, Some("foo::bar::baz"))],
        &base,
        &cand,
    );
    assert!(
        result.is_err(),
        "wrong binary satisfied replacement: {result:?}"
    );
}

#[test]
fn failures_in_another_binary_do_not_poison_a_retirement_or_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(
        &base,
        "crates/example/tests/foo.rs",
        "mod bar { #[test] fn baz() {} }",
    );
    for entry in [
        retirement("foo::bar::baz", None),
        retirement("foo::bar::baz", Some("foo::bar::qux")),
    ] {
        let result = diff_with_retired(
            &cpl0_receipt(&["foo::bar::baz"], &["bar::baz"]),
            &cpl0_receipt(&["foo::bar::qux"], &["bar::baz", "bar::qux"]),
            &[entry],
            &base,
            &cand,
        );
        assert!(
            result.is_ok(),
            "wrong binary poisoned declaration: {result:?}"
        );
    }
}

#[test]
fn retirement_identities_require_rust_identifier_segments() {
    for invalid in [
        "..::gone",
        ".::gone",
        "9bin::gone",
        "bin::mod::::gone",
        "bin::mod::9gone",
        "bin::mod::..",
        "bin::bad-name",
        "bin::white space",
        "bin::é",
    ] {
        for entry in [
            retirement(invalid, None),
            retirement("bin::gone", Some(invalid)),
        ] {
            let result = parse_retired_test(
                &format!(
                    "test = {:?}\nreason = {:?}\npr = 613\n{}",
                    entry.test,
                    entry.reason,
                    entry
                        .replaced_by
                        .map(|r| format!("replaced_by = {r:?}\n"))
                        .unwrap_or_default()
                ),
                &Path::new(RETIRED_TESTS_DIR).join("invalid.toml"),
            );
            assert!(
                result.is_err(),
                "accepted invalid identity {invalid}: {result:?}"
            );
        }
    }
}

#[test]
fn load_retired_tests_reads_directory_and_rejects_malformed_duplicate_stray_and_legacy() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Absent directory is empty.
    assert!(load_retired_tests(root).unwrap().is_empty());

    // Multiple files load in deterministic sorted order.
    let retired_dir = root.join(RETIRED_TESTS_DIR);
    std::fs::create_dir_all(&retired_dir).unwrap();
    std::fs::write(
        retired_dir.join(retired_test_filename("bin_b::mod_b::gone_b")),
        "test = \"bin_b::mod_b::gone_b\"\nreason = \"removed b\"\npr = 102\n",
    )
    .unwrap();
    std::fs::write(
        retired_dir.join(retired_test_filename("bin_a::gone_a")),
        "test = \"bin_a::gone_a\"\nreason = \"renamed a\"\nreplaced_by = \"bin_a::new_a\"\npr = 101\n",
    )
    .unwrap();
    let loaded = load_retired_tests(root).unwrap();
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].test, "bin_a::gone_a");
    assert_eq!(loaded[0].replaced_by.as_deref(), Some("bin_a::new_a"));
    assert_eq!(loaded[1].test, "bin_b::mod_b::gone_b");

    // Cross-file duplicate test declaration is rejected.
    let dup_file = retired_dir.join("dup.toml");
    std::fs::write(
        &dup_file,
        "test = \"bin_a::gone_a\"\nreason = \"duplicate\"\npr = 103\n",
    )
    .unwrap();
    let dup_err = load_retired_tests(root).unwrap_err();
    assert!(
        dup_err
            .to_string()
            .contains("duplicate retired test declaration"),
        "{dup_err}"
    );
    std::fs::remove_file(&dup_file).unwrap();

    // Malformed entry (bad syntax, missing field, legacy [[retired]], pr=0, empty reason) fails.
    for (label, bad_body) in [
        ("bad_syntax", "test = [unterminated"),
        ("missing_reason", "test = \"bin_c::gone\"\npr = 1\n"),
        (
            "legacy_array",
            "[[retired]]\ntest = \"bin_c::gone\"\nreason = \"old\"\npr = 1\n",
        ),
        (
            "zero_pr",
            "test = \"bin_c::gone\"\nreason = \"zero pr\"\npr = 0\n",
        ),
        (
            "empty_reason",
            "test = \"bin_c::gone\"\nreason = \"   \"\npr = 1\n",
        ),
        (
            "self_replace",
            "test = \"bin_c::gone\"\nreason = \"self\"\nreplaced_by = \"bin_c::gone\"\npr = 1\n",
        ),
    ] {
        let bad_file = retired_dir.join(format!("{label}.toml"));
        std::fs::write(&bad_file, bad_body).unwrap();
        let err =
            load_retired_tests(root).expect_err(&format!("must reject malformed entry ({label})"));
        assert!(
            err.to_string().contains(label),
            "error for {label} should name the bad file: {err}"
        );
        std::fs::remove_file(&bad_file).unwrap();
    }

    // Non-.toml stray file is rejected.
    let stray = retired_dir.join("notes.txt");
    std::fs::write(&stray, "stray").unwrap();
    let stray_err = load_retired_tests(root).unwrap_err();
    assert!(stray_err.to_string().contains("non-.toml"), "{stray_err}");
    std::fs::remove_file(&stray).unwrap();

    // Subdirectory inside .github/retired-tests is rejected.
    let sub = retired_dir.join("nested");
    std::fs::create_dir_all(&sub).unwrap();
    let sub_err = load_retired_tests(root).unwrap_err();
    assert!(sub_err.to_string().contains("subdirectory"), "{sub_err}");
    std::fs::remove_dir(&sub).unwrap();

    // Legacy .github/retired-tests.toml is rejected even alongside the directory.
    let legacy = root.join(LEGACY_RETIRED_TESTS_PATH);
    std::fs::write(
        &legacy,
        "[[retired]]\ntest = \"bin_z::old\"\nreason = \"old\"\npr = 1\n",
    )
    .unwrap();
    let legacy_err = load_retired_tests(root).unwrap_err();
    assert!(
        legacy_err.to_string().contains(LEGACY_RETIRED_TESTS_PATH)
            && legacy_err.to_string().contains(RETIRED_TESTS_DIR),
        "{legacy_err}"
    );
    std::fs::remove_file(&legacy).unwrap();

    // `.github/retired-tests` as a regular file instead of a directory is rejected.
    let file_tree = tempfile::tempdir().unwrap();
    let as_file = file_tree.path().join(RETIRED_TESTS_DIR);
    std::fs::create_dir_all(as_file.parent().unwrap()).unwrap();
    std::fs::write(&as_file, "not a dir").unwrap();
    let not_dir_err = load_retired_tests(file_tree.path()).unwrap_err();
    assert!(
        not_dir_err.to_string().contains("must be a directory"),
        "{not_dir_err}"
    );
}

#[cfg(unix)]
#[test]
fn load_retired_tests_skips_symlink_files_and_directories() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let outside_toml = outside.join("escaped.toml");
    std::fs::write(
        &outside_toml,
        "test = \"bin::escaped\"\nreason = \"outside\"\npr = 1\n",
    )
    .unwrap();

    // Symlinked entry file inside `.github/retired-tests/` is skipped.
    let tree_file = dir.path().join("tree-file");
    let retired_dir = tree_file.join(RETIRED_TESTS_DIR);
    std::fs::create_dir_all(&retired_dir).unwrap();
    symlink(&outside_toml, retired_dir.join("link.toml")).unwrap();
    assert!(load_retired_tests(&tree_file).unwrap().is_empty());

    // Symlinked `.github/retired-tests` directory is skipped.
    let tree_dir = dir.path().join("tree-dir");
    std::fs::create_dir_all(tree_dir.join(".github")).unwrap();
    symlink(&outside, tree_dir.join(RETIRED_TESTS_DIR)).unwrap();
    assert!(load_retired_tests(&tree_dir).unwrap().is_empty());
}

#[test]
fn repo_retired_tests_directory_loads_all_entries_cleanly() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(
        !repo_root.join(LEGACY_RETIRED_TESTS_PATH).exists(),
        "legacy {LEGACY_RETIRED_TESTS_PATH} must stay deleted"
    );
    let _entries = load_retired_tests(&repo_root).expect("repo .github/retired-tests/ must load");
}

#[test]
fn stale_declaration_neither_validates_candidate_nor_excuses_missing_tests() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_test_tree(&base, "", None);
    write_test_tree(
        &cand,
        "#[test] fn wait4_rejects_unwritable_rusage_without_writing_status() {}",
        Some(PR583_RETIRED_TOML),
    );
    let result = diff_trees(
        &cpl0_receipt(&[OLD_WAIT4], &[]),
        &cpl0_receipt(&[], &[OLD_WAIT4]),
        &base,
        &cand,
    )
    .unwrap();
    assert!(
        result.new.contains(&format!("missing:{OLD_WAIT4}")),
        "{result:?}"
    );
    assert!(
        result.new.contains(&format!("test:kvm-tests:{OLD_WAIT4}")),
        "{result:?}"
    );
}

fn candidate_scan_error(extra_path: &str, extra_source: &str, manifest: Option<&str>) -> String {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(&base, "crates/example/tests/foo.rs", "#[test] fn gone() {}");
    write_source(&cand, "crates/example/tests/foo.rs", "");
    write_source(&cand, extra_path, extra_source);
    if let Some(manifest) = manifest {
        write_source(&cand, "crates/example/Cargo.toml", manifest);
    }
    let result = diff_with_retired(
        &cpl0_receipt(&["foo::gone"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("foo::gone", None)],
        &base,
        &cand,
    );
    result
        .expect_err("source scan excused missing:foo::gone")
        .to_string()
}

fn assert_candidate_scan_refuses(extra_path: &str, extra_source: &str, manifest: Option<&str>) {
    let error = candidate_scan_error(extra_path, extra_source, manifest);
    assert!(
        error.contains("cannot resolve") || error.contains("cannot parse"),
        "{error}"
    );
}

// Covers macro-generated tests in the candidate target (name kept to avoid a retired-tests entry).
#[test]
fn retirement_refuses_macro_generated_tests_anywhere_in_candidate_crate() {
    let error = candidate_scan_error(
        "crates/example/tests/foo.rs",
        "macro_rules! binding { ($name:ident) => { #[test] #[ignore] fn $name() {} }; } binding!(gone);",
        None,
    );
    assert!(
        error.contains("still exists in candidate source"),
        "{error}"
    );
}

#[test]
fn retirement_macro_fallback_matches_whole_identifier_tokens_only() {
    let generator = "macro_rules! binding { ($name:ident) => { #[test] fn $name() {} }; }";
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(&base, "crates/example/src/lib.rs", generator);
    write_source(
        &base,
        "crates/example/tests/suite.rs",
        "#[test] fn foo() {}",
    );

    // Surviving `foo_on_kvm` must not block retiring `foo` even when the target
    // has an opaque item-macro generator (#3802).
    write_source(
        &cand,
        "crates/example/tests/suite.rs",
        &format!("{generator}\nbinding!(foo_on_kvm_macro);\n#[test] fn foo_on_kvm() {{}}"),
    );
    let accepted = diff_with_retired(
        &cpl0_receipt(&["suite::foo"], &[]),
        &cpl0_receipt(&["suite::foo_on_kvm"], &[]),
        &[retirement("suite::foo", Some("suite::foo_on_kvm"))],
        &base,
        &cand,
    )
    .expect("retired `foo` must not match surviving `foo_on_kvm`");
    assert!(accepted.new.is_empty(), "{accepted:?}");
    assert!(accepted.warnings.is_empty(), "{accepted:?}");
    assert_eq!(accepted.retired, vec!["suite::foo"]);
    assert!(!tree_has_test(&cand, "suite", "foo").unwrap());
    assert!(tree_has_test(&cand, "suite", "foo_on_kvm").unwrap());
    let macro_hits =
        tree_has_macro_tests(&cand, &[("suite", "foo"), ("suite", "foo_on_kvm")]).unwrap();
    assert!(!macro_hits.contains(&("suite".into(), "foo".into())));
    assert!(macro_hits.contains(&("suite".into(), "foo_on_kvm".into())));

    // Leading and trailing identifier characters ([A-Za-z0-9_]) must each
    // prevent a fallback match in both `tree_has_test` and `tree_has_macro_tests`.
    for non_exact in ["foo_on_kvm", "foo9", "fooa", "prefix_foo", "afoo", "x1foo"] {
        let non_exact_tree = dir.path().join(format!("non-exact-{non_exact}"));
        write_source(
            &non_exact_tree,
            "crates/example/tests/suite.rs",
            &format!("{generator} binding!({non_exact});"),
        );
        assert!(
            !tree_has_test(&non_exact_tree, "suite", "foo").unwrap(),
            "unexpected match against {non_exact}"
        );
        let hits = tree_has_macro_tests(&non_exact_tree, &[("suite", "foo")]).unwrap();
        assert!(
            hits.is_empty(),
            "tree_has_macro_tests matched {non_exact}: {hits:?}"
        );
    }

    // Positive case: a surviving exact `foo` (even after a rejected `foo_on_kvm`
    // prefix match) is still refused.
    let cand_exact = dir.path().join("cand-exact");
    write_source(
        &cand_exact,
        "crates/example/tests/suite.rs",
        &format!("{generator} binding!(foo_on_kvm); binding!(foo); #[test] fn foo_on_kvm() {{}}"),
    );
    let refused = diff_with_retired(
        &cpl0_receipt(&["suite::foo"], &[]),
        &cpl0_receipt(&["suite::foo_on_kvm"], &[]),
        &[retirement("suite::foo", Some("suite::foo_on_kvm"))],
        &base,
        &cand_exact,
    )
    .expect_err("surviving exact `foo` must still be refused");
    assert!(
        refused
            .to_string()
            .contains("still exists in candidate source"),
        "{refused}"
    );
    assert!(tree_has_test(&cand_exact, "suite", "foo").unwrap());
    let exact_hits =
        tree_has_macro_tests(&cand_exact, &[("suite", "foo"), ("suite", "foo_on_kvm")]).unwrap();
    assert!(exact_hits.contains(&("suite".into(), "foo".into())));
    assert!(exact_hits.contains(&("suite".into(), "foo_on_kvm".into())));
}

#[test]
fn retirement_accepts_item_macros_which_cannot_generate_tests() {
    // `global_asm!` emits assembly only; it can't define a Rust test. A crate
    // with a `global_asm!` item (carrick-el1-linux's entry stub) must still be
    // able to retire a renamed test (#1409).
    for item in [
        "core::arch::global_asm!(\".text\");",
        "std::arch::global_asm!(\".text\");",
        "std::thread_local! { static CELL: core::cell::Cell<u32> = const { core::cell::Cell::new(0) }; }",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let cand = dir.path().join("cand");
        write_source(&base, "crates/example/tests/foo.rs", "#[test] fn gone() {}");
        write_source(&cand, "crates/example/tests/foo.rs", "");
        write_source(&cand, "crates/example/src/lib.rs", item);
        let diff = diff_with_retired(
            &cpl0_receipt(&["foo::gone"], &[]),
            &cpl0_receipt(&[], &[]),
            &[retirement("foo::gone", None)],
            &base,
            &cand,
        )
        .unwrap_or_else(|error| panic!("{item}: {error}"));
        assert!(
            !format!("{diff:?}").contains("missing:foo::gone"),
            "{item}: retirement not applied: {diff:?}"
        );
    }
}

#[test]
fn retirement_refuses_path_modules_anywhere_in_candidate_crate() {
    // A `#[path]` target outside the crate root isn't among the scanned
    // files, so it could hide a same-named test: refuse.
    assert_candidate_scan_refuses(
        "crates/example/src/lib.rs",
        "#[path = \"../../outside/kept.rs\"] mod kept;",
        None,
    );
}

#[test]
fn retirement_still_refuses_other_item_macros_named_like_asm() {
    let error = candidate_scan_error(
        "crates/example/tests/foo.rs",
        "my_crate::global_asm_tests!(gone);",
        None,
    );
    assert!(
        error.contains("still exists in candidate source"),
        "{error}"
    );
}

#[test]
fn retirement_refuses_bare_item_macro_names_that_could_be_rebound() {
    let error = candidate_scan_error(
        "crates/example/tests/foo.rs",
        "use generators::binding as thread_local; thread_local!(gone);",
        None,
    );
    assert!(
        error.contains("still exists in candidate source"),
        "{error}"
    );
}

#[test]
fn retirement_refuses_path_modules_inside_inline_modules() {
    // rustc resolves this against `src/outer/`, not `src/`.
    assert_candidate_scan_refuses(
        "crates/example/src/lib.rs",
        "mod outer { #[path = \"../kept.rs\"] mod kept; }",
        None,
    );
}

#[test]
fn retirement_accepts_path_modules_that_stay_inside_the_crate() {
    // An in-crate `#[path]` target is one of the scanned files already, so it
    // hides nothing (carrick-el1-linux `tests/n2_creation_owner.rs`).
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(&base, "crates/example/tests/foo.rs", "#[test] fn gone() {}");
    write_source(
        &cand,
        "crates/example/tests/foo.rs",
        "#[path = \"support/policy.rs\"] mod policy;",
    );
    write_source(
        &cand,
        "crates/example/tests/support/policy.rs",
        "pub fn helper() {}",
    );
    let diff = diff_with_retired(
        &cpl0_receipt(&["foo::gone"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("foo::gone", None)],
        &base,
        &cand,
    )
    .unwrap_or_else(|error| panic!("in-crate #[path] refused: {error}"));
    assert!(
        !format!("{diff:?}").contains("missing:foo::gone"),
        "{diff:?}"
    );
}

#[test]
fn retirement_refuses_include_anywhere_in_candidate_crate() {
    assert_candidate_scan_refuses(
        "crates/example/src/lib.rs",
        "include!(\"../kept.rs\"); unrelated_generator!();",
        None,
    );
}

#[test]
fn retirement_refuses_unparseable_files_anywhere_in_candidate_crate() {
    // Balanced tokens parse as a TokenStream but not as a Rust file.
    assert_candidate_scan_refuses("crates/example/src/unrelated.rs", "fn broken(,) {}", None);
}

#[test]
fn retirement_refuses_explicit_test_paths_outside_tests() {
    for path in ["kept.rs", "tests/../kept.rs", "../elsewhere.rs"] {
        assert_candidate_scan_refuses(
            "crates/example/kept.rs",
            "#[test] #[ignore] fn gone() {}",
            Some(&format!(
                "[package]\nname = 'example'\n[[test]]\nname = 'foo'\npath = '{path}'\n"
            )),
        );
    }
}

#[test]
fn ordinary_functions_cannot_establish_base_test_presence() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(&base, "crates/example/tests/foo.rs", "fn gone() {}");
    let result = diff_with_retired(
        &cpl0_receipt(&["foo::gone"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("foo::gone", None)],
        &base,
        &cand,
    )
    .unwrap();
    assert_eq!(result.new, ["missing:foo::gone"]);
}

#[test]
fn retirement_scans_auto_and_explicit_binary_test_sources() {
    for (path, manifest, bin) in [
        ("src/bin/tool.rs", "[package]\nname = 'example'\n", "tool"),
        (
            "src/bin/tool/main.rs",
            "[package]\nname = 'example'\n",
            "tool",
        ),
        (
            "src/main.rs",
            "[package]\nname = 'carrick-cli'\n[[bin]]\nname = 'carrick'\npath = 'src/main.rs'\n",
            "carrick",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let cand = dir.path().join("cand");
        for root in [&base, &cand] {
            write_source(root, "crates/example/Cargo.toml", manifest);
            write_source(
                root,
                &format!("crates/example/{path}"),
                "#[tokio::test] #[ignore] async fn gone() {}",
            );
        }
        let qualified = format!("{bin}::gone");
        let result = diff_with_retired(
            &cpl0_receipt(&[&qualified], &[]),
            &cpl0_receipt(&[], &[]),
            &[retirement(&qualified, None)],
            &base,
            &cand,
        );
        let error = result
            .expect_err("retained binary test was retired")
            .to_string();
        assert!(
            error.contains("still exists in candidate source"),
            "{bin}: {error}"
        );
    }
}

#[test]
fn replacement_in_another_lane_does_not_need_to_start() {
    for lane_metadata in [
        "",
        "[package.metadata.carrick.test-lanes]\nfoo = { lane = 'manual', reason = 'hardware' }\n",
        "[package.metadata.carrick.test-lanes]\n'*' = { lane = 'kvm' }\n",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let cand = dir.path().join("cand");
        write_source(&base, "crates/example/tests/foo.rs", "#[test] fn gone() {}");
        write_source(
            &cand,
            "crates/example/tests/foo.rs",
            "#[test] fn replacement() {}",
        );
        write_source(
            &cand,
            "crates/example/Cargo.toml",
            &format!("[package]\nname = 'example'\n{lane_metadata}"),
        );
        let result = diff_with_retired(
            &cpl0_receipt(&[], &[]),
            &cpl0_receipt(&[], &[]),
            &[retirement("foo::gone", Some("foo::replacement"))],
            &base,
            &cand,
        );
        assert!(
            result.is_ok(),
            "off-lane replacement was required: {lane_metadata}: {result:?}"
        );
    }
}

#[test]
fn failures_from_another_lane_do_not_refuse_retirement() {
    for lane_metadata in [
        "",
        "[package.metadata.carrick.test-lanes]\nfoo = { lane = 'manual', reason = 'hardware' }\n",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let cand = dir.path().join("cand");
        write_source(&base, "crates/example/tests/foo.rs", "#[test] fn gone() {}");
        write_source(
            &base,
            "crates/example/Cargo.toml",
            &format!("[package]\nname = 'example'\n{lane_metadata}"),
        );
        let result = diff_with_retired(
            &cpl0_receipt(&[], &["foo::gone"]),
            &cpl0_receipt(&[], &[]),
            &[retirement("foo::gone", None)],
            &base,
            &cand,
        );
        assert!(
            result.is_ok(),
            "off-lane failure refused retirement: {result:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn source_scan_skips_symlink_files_and_directories() {
    use std::os::unix::fs::symlink;
    for link_dir in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tree");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        write_source(&outside, "foo.rs", "#[test] fn gone() {}");
        let tests = root.join("crates/example/tests");
        std::fs::create_dir_all(&tests).unwrap();
        if link_dir {
            symlink(&outside, tests.join("foo")).unwrap();
        } else {
            symlink(outside.join("foo.rs"), tests.join("foo.rs")).unwrap();
        }
        assert!(
            !tree_has_test(&root, "foo", "gone").unwrap(),
            "followed symlink (directory={link_dir})"
        );
    }
}

#[test]
fn retirement_refuses_opaque_item_macros_and_unscanned_target_paths() {
    let error = candidate_scan_error(
        "crates/example/tests/foo.rs",
        "use generators::binding; binding!(gone);",
        None,
    );
    assert!(
        error.contains("still exists in candidate source"),
        "{error}"
    );
    assert_candidate_scan_refuses(
        "crates/example/src/lib.rs",
        "#[cfg_attr(test, path = \"../kept.rs\")] mod kept; unrelated_generator!();",
        None,
    );
    for (section, path) in [
        ("test", "tests/kept"),
        ("bin", "../kept.rs"),
        ("lib", "../kept.rs"),
    ] {
        let header = if section == "lib" {
            "[lib]"
        } else if section == "bin" {
            "[[bin]]"
        } else {
            "[[test]]"
        };
        assert_candidate_scan_refuses(
            "crates/example/kept.rs",
            "#[test] #[ignore] fn gone() {}",
            Some(&format!(
                "[package]\nname = 'example'\n{header}\nname = 'foo'\npath = '{path}'\n"
            )),
        );
    }
}

mod ancestor_selection {
    use super::*;
    use carrick_xtask::ci_receipt::{MainCommit, ReceiptError, select_baseline};
    use std::collections::BTreeSet;

    struct History {
        dir: tempfile::TempDir,
        commits: Vec<String>,
    }
    impl History {
        fn new(count: usize) -> Self {
            let dir = tempfile::tempdir().unwrap();
            git(dir.path(), &["init", "-q"]);
            let commits = (0..count)
                .map(|n| {
                    git(
                        dir.path(),
                        &[
                            "commit",
                            "--allow-empty",
                            "-q",
                            "-m",
                            &format!("landed {n}"),
                        ],
                    );
                    git(dir.path(), &["rev-parse", "HEAD"])
                })
                .collect();
            Self { dir, commits }
        }
        fn select(
            &self,
            before: &str,
            receipted: &[usize],
        ) -> Result<carrick_xtask::ci_receipt::BaselineSelection, ReceiptError> {
            self.select_from_main(before, before, receipted)
        }
        fn select_from_main(
            &self,
            before: &str,
            main: &str,
            receipted: &[usize],
        ) -> Result<carrick_xtask::ci_receipt::BaselineSelection, ReceiptError> {
            let receipts: BTreeSet<_> = receipted
                .iter()
                .map(|n| self.commits[*n].as_str())
                .collect();
            select_baseline(
                self.dir.path(),
                Lane::Hvf,
                before,
                &MainCommit::trusted_push_before(main),
                self.commits.last().unwrap(),
                |_, sha| {
                    Ok(if receipts.contains(sha) {
                        Baseline::Found(1, format!("receipt-hvf-{sha}-1"))
                    } else {
                        Baseline::Missing
                    })
                },
            )
        }
    }
    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }
    /// #2818: a carrying gate's selector offers only judged bases. A newer
    /// receipt that no record judged (its gate was cancelled or errored, or
    /// its record names a receipt the run no longer publishes) is walked past and covered as a range, so a
    /// red, unjudged push can neither wedge the next gate nor become its
    /// baseline.
    #[test]
    fn serial_host_selection_walks_past_an_unjudged_receipt_and_covers_it_as_a_range() {
        use carrick_xtask::ci_receipt::{
            GateRecord, RecordOrigin, artifact_name, gate_record_name, judged_decision,
        };
        let h = History::new(6);
        let push = |sha: &str, names: &[&str]| {
            let mut run = listed(1, "completed", "push", "main");
            run["head_sha"] = sha.into();
            (run, artifacts(names))
        };
        let judged = &h.commits[1];
        let unjudged = &h.commits[3];
        let stale = &h.commits[4];
        let record_for = |sha: &str, receipt: &str| GateRecord {
            lane: Lane::Kvm,
            candidate: sha.to_owned(),
            receipt: receipt.to_owned(),
            origin: RecordOrigin::Gate,
            unresolved: Default::default(),
        };
        let selected = select_baseline(
            h.dir.path(),
            Lane::Kvm,
            stale,
            &MainCommit::trusted_push_before(stale),
            h.commits.last().unwrap(),
            |lane, sha| {
                let r1 = artifact_name(lane, sha, 1);
                let r2 = artifact_name(lane, sha, 2);
                let g1 = gate_record_name(lane, sha, 1);
                let runs = if sha == judged {
                    vec![push(sha, &[&r1, &g1])]
                } else if sha == unjudged {
                    // A receipt, and no record: the gate never finished.
                    vec![push(sha, &[&r1])]
                } else if sha == stale {
                    // A record whose judged receipt its run no longer
                    // publishes (#3234): only a tests re-run's is listed.
                    vec![push(sha, &[&r2, &g1])]
                } else {
                    vec![]
                };
                Ok(judged_decision(&runs, lane, sha, |_, _| Ok(record_for(sha, &r1)))?.baseline())
            },
        )
        .unwrap();
        assert_eq!(&selected.baseline_sha, judged);
        assert_eq!(selected.covered_as_range, h.commits[2..5]);
    }
    #[test]
    fn serial_host_multi_commit_push_uses_before_receipt_and_reports_only_unreceipted_members() {
        let h = History::new(7);
        let selected = h.select(&h.commits[3], &[0, 3, 4]).unwrap();
        assert_eq!(selected.baseline_sha, h.commits[3]);
        assert_eq!(selected.covered_as_range, vec![h.commits[5].clone()]);
        assert!(selected.markdown().contains(&h.commits[3]));
        assert!(selected.markdown().contains(&h.commits[5]));
        assert!(!selected.markdown().contains(&h.commits[4]));
        assert!(
            selected
                .notice()
                .contains("covered as a range, not individually")
        );
        assert!(selected.notice().contains(&h.commits[5]));
    }
    #[test]
    fn serial_host_coalesced_backlog_uses_nearest_receipted_first_parent() {
        let h = History::new(8);
        let selected = h.select(&h.commits[6], &[1, 3]).unwrap();
        assert_eq!(selected.baseline_sha, h.commits[3]);
        assert_eq!(selected.covered_as_range, h.commits[4..7]);
    }
    #[test]
    fn serial_host_zero_and_force_push_before_fail_before_receipt_lookup() {
        let h = History::new(4);
        git(h.dir.path(), &["checkout", "-q", &h.commits[0]]);
        git(
            h.dir.path(),
            &["commit", "--allow-empty", "-q", "-m", "old main tip"],
        );
        let old = git(h.dir.path(), &["rev-parse", "HEAD"]);
        for before in ["0".repeat(40), old, h.commits[3].clone()] {
            let result = select_baseline(
                h.dir.path(),
                Lane::Hvf,
                &before,
                &MainCommit::trusted_push_before(&before),
                &h.commits[3],
                |_, _| panic!("invalid history must not query receipts"),
            );
            assert!(
                matches!(result, Err(ReceiptError::InvalidPushHistory(_))),
                "{result:?}"
            );
        }
    }
    #[test]
    fn serial_host_fifty_ancestor_bound_is_distinct_from_no_baseline_at_root() {
        let h = History::new(53);
        assert_eq!(
            h.select(&h.commits[51], &[2]).unwrap().baseline_sha,
            h.commits[2]
        );
        let mut queried = Vec::new();
        let past = select_baseline(
            h.dir.path(),
            Lane::Hvf,
            &h.commits[51],
            &MainCommit::trusted_push_before(&h.commits[51]),
            &h.commits[52],
            |_, sha| {
                queried.push(sha.to_owned());
                Ok(if sha == h.commits[1] {
                    Baseline::Found(1, "receipt".into())
                } else {
                    Baseline::Missing
                })
            },
        );
        assert!(
            matches!(past, Err(ReceiptError::BaselineWalkLimit(_))),
            "{past:?}"
        );
        assert_eq!(queried.len(), 50);
        assert!(!queried.contains(&h.commits[1]));
        let short = History::new(4);
        let missing = short.select(&short.commits[2], &[]);
        assert!(
            matches!(missing, Err(ReceiptError::NoBaseline(_))),
            "{missing:?}"
        );
    }
    #[test]
    fn serial_host_group_ahead_with_more_than_50_commits_still_finds_mains_receipt() {
        // main commit 0 (receipted), 55 commits of the group ahead, 2 candidate commits.
        let h = History::new(58);
        let selected = h
            .select_from_main(&h.commits[55], &h.commits[0], &[0])
            .unwrap();
        assert_eq!(selected.baseline_sha, h.commits[0]);
        assert_eq!(selected.before_sha, h.commits[55]);
        assert_eq!(selected.covered_as_range, h.commits[1..57]);
    }
    #[test]
    fn serial_host_main_without_receipt_in_50_is_still_refused() {
        // 60 main commits (none receipted), 55 group commits, 1 candidate.
        let h = History::new(116);
        let err = h
            .select_from_main(&h.commits[114], &h.commits[59], &[])
            .unwrap_err();
        match err {
            ReceiptError::BaselineWalkLimit(msg) => assert!(msg.contains(&h.commits[59]), "{msg}"),
            other => panic!("{other:?}"),
        }
        let short = History::new(10);
        let err = short
            .select_from_main(&short.commits[7], &short.commits[3], &[])
            .unwrap_err();
        assert!(matches!(err, ReceiptError::NoBaseline(_)), "{err:?}");
    }
    #[test]
    fn main_commit_above_before_or_off_history_is_invalid_push_history() {
        let h = History::new(8);
        git(h.dir.path(), &["checkout", "-q", &h.commits[0]]);
        git(
            h.dir.path(),
            &["commit", "--allow-empty", "-q", "-m", "side"],
        );
        let side = git(h.dir.path(), &["rev-parse", "HEAD"]);
        for main in [h.commits[5].clone(), side] {
            let err = h.select_from_main(&h.commits[3], &main, &[0]).unwrap_err();
            assert!(
                matches!(err, ReceiptError::InvalidPushHistory(_)),
                "{err:?}"
            );
        }
    }
    fn invoke_selector(
        h: &History,
        lane: &str,
        before: &str,
        records: &[serde_json::Value],
    ) -> (std::process::Output, String, String) {
        invoke_selector_wait(h, lane, before, records, 90)
    }
    fn invoke_selector_wait(
        h: &History,
        lane: &str,
        before: &str,
        records: &[serde_json::Value],
        wait_minutes: u64,
    ) -> (std::process::Output, String, String) {
        let fixture = h.dir.path().join("api.json");
        std::fs::write(&fixture, serde_json::to_vec(records).unwrap()).unwrap();
        std::fs::write(fixture.with_extension("state"), "{}").unwrap();
        let bin = h.dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let gh = bin.join("gh");
        carrick_test_support::executable::write_executable(
            &gh,
            r#"#!/usr/bin/env python3
import json, os, pathlib, sys
fixture=pathlib.Path(os.environ['RECEIPT_API_FIXTURE'])
rows=json.loads(fixture.read_text())
statefile=fixture.with_suffix('.state')
state=json.loads(statefile.read_text()) if statefile.exists() else {}
def observed(row, index):
    sequence=row.get('observations')
    return dict(row, **sequence[min(index,len(sequence)-1)]) if sequence else row
endpoint=sys.argv[-1]
if '/runs?head_sha=' in endpoint:
    sha=endpoint.split('head_sha=')[1].split('&')[0]
    index=state.get(sha,0)
    state[sha]=index+1
    statefile.write_text(json.dumps(state))
    print(json.dumps({'workflow_runs':[observed(r,index) for r in rows if r['head_sha']==sha]}))
elif '/artifacts?' in endpoint:
    rid=int(endpoint.split('/runs/')[1].split('/')[0])
    row=next(r for r in rows if r['id']==rid)
    row=observed(row,max(0,state.get(row['head_sha'],1)-1))
    print(json.dumps({'artifacts':row['artifacts']}))
else:
    raise SystemExit('unexpected gh request')
"#,
        );
        let summary = h.dir.path().join("summary.md");
        let output_file = h.dir.path().join("outputs.txt");
        std::fs::write(&summary, "").unwrap();
        std::fs::write(&output_file, "").unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args([
                "ci-receipt",
                "select-baseline",
                "--lane",
                lane,
                "--before-sha",
                before,
                "--candidate-sha",
                h.commits.last().unwrap(),
            ])
            .args([
                "--wait-minutes",
                &wait_minutes.to_string(),
                "--poll-seconds",
                "0",
            ])
            .arg("--history-dir")
            .arg(h.dir.path())
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .env("RECEIPT_API_FIXTURE", &fixture)
            .env("GITHUB_STEP_SUMMARY", &summary)
            .env("GITHUB_OUTPUT", &output_file)
            .output()
            .unwrap();
        (
            output,
            std::fs::read_to_string(summary).unwrap(),
            std::fs::read_to_string(output_file).unwrap(),
        )
    }
    fn recorded(h: &History, index: usize) -> serde_json::Value {
        let mut r = run("push", "main", ".github/workflows/kernel-runtime.yml");
        r["id"] = (index + 1).into();
        r["head_sha"] = h.commits[index].clone().into();
        r["status"] = "completed".into();
        r["artifacts"] = serde_json::json!([
            {"name":format!("receipt-hvf-{}-1",h.commits[index]),"expired":false},
            {"name":format!("receipt-kvm-{}-1",h.commits[index]),"expired":false},
        ]);
        r
    }
    #[test]
    fn serial_host_selector_cli_reports_the_actual_baseline_and_covered_range_in_both_channels() {
        let h = History::new(7);
        let mut untrusted = recorded(&h, 4);
        untrusted["head_branch"] = "work/x".into();
        let records = [recorded(&h, 2), untrusted, recorded(&h, 5)];
        for lane in ["hvf", "kvm"] {
            let (out, summary, outputs) = invoke_selector(&h, lane, &h.commits[4], &records);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                outputs.contains(&format!("sha={}\nreuse=false", h.commits[2])),
                "{outputs}"
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("::notice title=Receipt baseline::"),
                "{stdout}"
            );
            for sha in [&h.commits[2], &h.commits[3], &h.commits[4]] {
                assert!(summary.contains(sha), "{summary}");
                assert!(stdout.contains(sha), "{stdout}");
            }
            assert!(
                !summary.contains(&h.commits[5]),
                "already receipted: {summary}"
            );
            assert!(summary.contains("covered as a range, not individually"));
        }
        let (out, _, outputs) = invoke_selector(&h, "hvf", &h.commits[2], &records);
        assert!(out.status.success());
        assert!(outputs.contains("reuse=true"), "{outputs}");
    }
    #[test]
    fn serial_host_selector_cli_labels_no_baseline_history_and_walk_limit_failures() {
        let small = History::new(4);
        let large = History::new(53);
        for (h, before, title) in [
            (&small, "0".repeat(40), "Invalid push history"),
            (&small, small.commits[2].clone(), "No baseline"),
            (&large, large.commits[51].clone(), "Baseline walk limit"),
        ] {
            let (out, summary, outputs) = invoke_selector(h, "hvf", &before, &[]);
            assert!(!out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains(&format!("::error title={title}::")),
                "{stdout}"
            );
            assert!(summary.contains(&format!("## {title}")), "{summary}");
            assert!(outputs.is_empty(), "{outputs}");
            assert!(!stdout.contains("NEW"), "{stdout}");
        }
    }
    fn pending_then(h: &History, index: usize, publish: bool) -> serde_json::Value {
        let mut row = recorded(h, index);
        let final_artifacts = if publish {
            row["artifacts"].clone()
        } else {
            serde_json::json!([])
        };
        row["observations"] = serde_json::json!([
            {"status":"in_progress","artifacts":[]},
            {"status":"completed","artifacts":final_artifacts}]);
        row
    }
    #[test]
    fn serial_host_pending_nearest_ancestor_is_awaited_and_used_when_it_publishes() {
        let h = History::new(5);
        let (out, summary, outputs) = invoke_selector(
            &h,
            "hvf",
            &h.commits[3],
            &[recorded(&h, 1), pending_then(&h, 3, true)],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            outputs.contains(&format!("sha={}\nreuse=true", h.commits[3])),
            "{outputs}"
        );
        assert!(
            !summary.contains(&format!("- `{}`", h.commits[3])),
            "{summary}"
        );
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(h.dir.path().join("api.state")).unwrap())
                .unwrap();
        assert_eq!(state[&h.commits[3]], 2);
        assert!(
            state.get(&h.commits[1]).is_none(),
            "do not skip the pending ancestor"
        );
    }
    #[test]
    fn serial_host_pending_ancestor_is_uncovered_only_after_finishing_without_receipt() {
        let h = History::new(5);
        let (out, summary, outputs) = invoke_selector(
            &h,
            "kvm",
            &h.commits[3],
            &[recorded(&h, 1), pending_then(&h, 3, false)],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(h.dir.path().join("api.state")).unwrap())
                .unwrap();
        assert_eq!(
            state[&h.commits[3]], 2,
            "must observe completion before declaring a gap"
        );
        assert!(outputs.contains(&format!("sha={}", h.commits[1])));
        assert!(summary.contains(&format!("- `{}`", h.commits[3])));
    }
    #[test]
    fn serial_host_pending_ancestor_timeout_fails_without_falling_back_or_claiming_coverage() {
        let h = History::new(5);
        let mut pending = recorded(&h, 3);
        pending["status"] = "in_progress".into();
        pending["artifacts"] = serde_json::json!([]);
        let (out, summary, outputs) =
            invoke_selector_wait(&h, "hvf", &h.commits[3], &[recorded(&h, 1), pending], 0);
        assert!(!out.status.success());
        assert!(summary.contains("## No baseline"), "{summary}");
        assert!(summary.contains(&h.commits[3]));
        assert!(!summary.contains("covered as a range"));
        assert!(outputs.is_empty());
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(h.dir.path().join("api.state")).unwrap())
                .unwrap();
        assert_eq!(state[&h.commits[3]], 1);
        assert!(state.get(&h.commits[1]).is_none());
    }

    #[test]
    fn serial_host_pr_and_merge_group_el1_native_gate_refuses_new_failure_against_receipted_main() {
        let ci_yaml = prelanding_workflow();
        let ci_docs = yaml_rust2::YamlLoader::load_from_str(&ci_yaml).unwrap();
        let gate_steps = ci_docs[0]["jobs"]["el1-native-gate"]["steps"]
            .as_vec()
            .unwrap();
        let ancestor_script = gate_steps
            .iter()
            .find(|s| s["id"].as_str() == Some("ancestor"))
            .and_then(|s| s["run"].as_str())
            .unwrap();

        let temp = tempfile::tempdir().unwrap();
        let origin = temp.path().join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "-q", "-b", "main"]);
        let mut main_commits = Vec::new();
        for n in 0..4 {
            std::fs::write(origin.join("main.txt"), format!("main {n}\n")).unwrap();
            git(&origin, &["add", "main.txt"]);
            git(&origin, &["commit", "-q", "-m", &format!("main {n}")]);
            main_commits.push(git(&origin, &["rev-parse", "HEAD"]));
        }

        // PR branched from main_commits[2] while refs/heads/main moved to main_commits[3].
        git(
            &origin,
            &["checkout", "-q", "-b", "work/pr-42", &main_commits[2]],
        );
        std::fs::write(origin.join("pr.txt"), "pr head\n").unwrap();
        git(&origin, &["add", "pr.txt"]);
        git(&origin, &["commit", "-q", "-m", "pr commit"]);
        let pr_head = git(&origin, &["rev-parse", "HEAD"]);
        git(
            &origin,
            &["checkout", "-q", "-B", "pr-merge", &main_commits[2]],
        );
        git(
            &origin,
            &[
                "merge",
                "--no-ff",
                "-q",
                "-m",
                "Merge pr into main",
                &pr_head,
            ],
        );
        let pr_merge_sha = git(&origin, &["rev-parse", "HEAD"]);
        git(
            &origin,
            &["update-ref", "refs/pull/42/merge", &pr_merge_sha],
        );

        // Stacked PR targeting work/pr-42 (lower layer based on main_commits[2]).
        git(&origin, &["checkout", "-q", "-b", "work/pr-43", &pr_head]);
        std::fs::write(origin.join("stack.txt"), "upper layer\n").unwrap();
        git(&origin, &["add", "stack.txt"]);
        git(&origin, &["commit", "-q", "-m", "stack upper"]);
        let stack_head = git(&origin, &["rev-parse", "HEAD"]);
        git(&origin, &["checkout", "-q", "-B", "stack-merge", &pr_head]);
        git(
            &origin,
            &[
                "merge",
                "--no-ff",
                "-q",
                "-m",
                "Merge stack upper into lower",
                &stack_head,
            ],
        );
        let stack_merge_sha = git(&origin, &["rev-parse", "HEAD"]);
        git(
            &origin,
            &["update-ref", "refs/pull/43/merge", &stack_merge_sha],
        );

        // Merge-group rebase queue batch of 3 commits on top of main_commits[3].
        git(
            &origin,
            &[
                "checkout",
                "-q",
                "-b",
                "gh-readonly-queue/main/pr-99",
                &main_commits[3],
            ],
        );
        let mut queue_commits = Vec::new();
        for n in 0..3 {
            std::fs::write(origin.join("queue.txt"), format!("queue {n}\n")).unwrap();
            git(&origin, &["add", "queue.txt"]);
            git(&origin, &["commit", "-q", "-m", &format!("queue {n}")]);
            queue_commits.push(git(&origin, &["rev-parse", "HEAD"]));
        }
        let queue_head = queue_commits.last().unwrap().clone();

        // Orphan commit sharing no ancestor with refs/heads/main (negative control).
        git(&origin, &["checkout", "--orphan", "unrelated"]);
        git(&origin, &["rm", "-rf", "-q", "."]);
        std::fs::write(origin.join("unrelated.txt"), "unrelated\n").unwrap();
        git(&origin, &["add", "unrelated.txt"]);
        git(&origin, &["commit", "-q", "-m", "unrelated root"]);
        let orphan_root = git(&origin, &["rev-parse", "HEAD"]);
        std::fs::write(origin.join("unrelated.txt"), "unrelated child\n").unwrap();
        git(&origin, &["add", "unrelated.txt"]);
        git(&origin, &["commit", "-q", "-m", "unrelated child"]);
        let orphan_child = git(&origin, &["rev-parse", "HEAD"]);

        git(&origin, &["checkout", "-q", "main"]);

        // Clone `selector` at refs/heads/main just as el1-native-gate does.
        let job_root = temp.path().join("job");
        std::fs::create_dir_all(&job_root).unwrap();
        git(
            &job_root,
            &[
                "clone",
                "-q",
                "--branch",
                "main",
                origin.to_str().unwrap(),
                "selector",
            ],
        );

        let run_ancestor_step = |candidate_sha: &str, candidate_ref: &str| {
            let runner_temp = tempfile::tempdir().unwrap();
            let out_file = runner_temp.path().join("github_output");
            let sum_file = runner_temp.path().join("github_summary");
            std::fs::write(&out_file, "").unwrap();
            std::fs::write(&sum_file, "").unwrap();
            let out = Command::new("bash")
                .arg("-c")
                .arg(ancestor_script)
                .current_dir(&job_root)
                .env("GITHUB_SHA", candidate_sha)
                .env("GITHUB_REF", candidate_ref)
                .env("RUNNER_TEMP", runner_temp.path())
                .env("GITHUB_OUTPUT", &out_file)
                .env("GITHUB_STEP_SUMMARY", &sum_file)
                .output()
                .unwrap();
            (
                out,
                std::fs::read_to_string(out_file).unwrap(),
                std::fs::read_to_string(sum_file).unwrap(),
            )
        };

        // Negative controls fail closed before any receipt lookup.
        let zero_sha = "0".repeat(40);
        for (bad_sha, bad_ref, expected_heading) in [
            (
                zero_sha.as_str(),
                "refs/pull/1/merge",
                "## Invalid candidate commit",
            ),
            (
                orphan_root.as_str(),
                "refs/heads/unrelated",
                "## Invalid candidate history",
            ),
            (
                orphan_child.as_str(),
                "refs/heads/unrelated",
                "## No main ancestor",
            ),
        ] {
            let (out, gh_out, summary) = run_ancestor_step(bad_sha, bad_ref);
            assert!(!out.status.success());
            assert!(gh_out.is_empty(), "{gh_out}");
            assert!(summary.contains(expected_heading), "{summary}");
            assert!(
                carrick_xtask::ci_receipt::resolve_main_ancestor(
                    &job_root.join("selector"),
                    "HEAD",
                    bad_sha
                )
                .is_err(),
                "resolve_main_ancestor must reject {bad_sha}"
            );
        }

        // PR merge commit resolves BEFORE_SHA = main_commits[2] even after main moved to [3].
        let (pr_out, pr_gh_out, _) = run_ancestor_step(&pr_merge_sha, "refs/pull/42/merge");
        assert!(
            pr_out.status.success(),
            "{}",
            String::from_utf8_lossy(&pr_out.stderr)
        );
        assert!(
            pr_gh_out.contains(&format!("selector_sha={}\n", main_commits[3])),
            "{pr_gh_out}"
        );
        assert!(
            pr_gh_out.contains(&format!("before_sha={}\n", main_commits[2])),
            "{pr_gh_out}"
        );

        // Stacked PR merge commit walks past lower layer to main_commits[2].
        let (stack_out, stack_gh_out, _) =
            run_ancestor_step(&stack_merge_sha, "refs/pull/43/merge");
        assert!(stack_out.status.success());
        assert!(
            stack_gh_out.contains(&format!("before_sha={}\n", main_commits[2])),
            "{stack_gh_out}"
        );

        // Merge-group queue head resolves BEFORE_SHA = main_commits[3].
        let (mg_out, mg_gh_out, _) =
            run_ancestor_step(&queue_head, "refs/heads/gh-readonly-queue/main/pr-99");
        assert!(mg_out.status.success());
        assert!(
            mg_gh_out.contains(&format!("before_sha={}\n", main_commits[3])),
            "{mg_gh_out}"
        );

        // First-class xtask `resolve_main_ancestor` agrees on every shape.
        for (candidate_sha, expected_before) in [
            (&pr_merge_sha, &main_commits[2]),
            (&stack_merge_sha, &main_commits[2]),
            (&queue_head, &main_commits[3]),
        ] {
            let resolved = carrick_xtask::ci_receipt::resolve_main_ancestor(
                &job_root.join("selector"),
                "HEAD",
                candidate_sha,
            )
            .unwrap();
            assert_eq!(&resolved.selector_sha, &main_commits[3]);
            assert_eq!(resolved.before_sha.as_str(), expected_before.as_str());
        }

        // Mock `gh` serving both `gh api` (select-baseline + gate) and `gh run download` (gate).
        // Only main_commits[1] has a trusted kernel-runtime.yml el1-native receipt; an untrusted
        // PR run at main_commits[2] must be ignored.
        let mut trusted = run("push", "main", ".github/workflows/kernel-runtime.yml");
        trusted["id"] = 101.into();
        trusted["head_sha"] = main_commits[1].clone().into();
        trusted["status"] = "completed".into();
        trusted["artifacts"] = serde_json::json!([
            {"name": format!("receipt-el1-native-{}-1", main_commits[1]), "expired": false}
        ]);
        let mut untrusted_pr = run("pull_request", "work/pr", ".github/workflows/ci.yml");
        untrusted_pr["id"] = 102.into();
        untrusted_pr["head_sha"] = main_commits[2].clone().into();
        untrusted_pr["status"] = "completed".into();
        untrusted_pr["artifacts"] = serde_json::json!([
            {"name": format!("receipt-el1-native-{}-1", main_commits[2]), "expired": false}
        ]);

        let mut base_receipt = receipt(vec![step(
            "el1-native-tests",
            false,
            &["carrick_el1_linux::existing_gap"],
        )]);
        base_receipt.head = main_commits[1].clone();
        base_receipt.phase = "host".into();
        base_receipt.profile = "el1-native".into();
        let base_receipt_path = temp.path().join("base-receipt.json");
        std::fs::write(
            &base_receipt_path,
            serde_json::to_vec(&base_receipt).unwrap(),
        )
        .unwrap();

        let api_fixture = temp.path().join("api.json");
        std::fs::write(
            &api_fixture,
            serde_json::to_vec(&[trusted, untrusted_pr]).unwrap(),
        )
        .unwrap();

        let bin = temp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let gh = bin.join("gh");
        carrick_test_support::executable::write_executable(
            &gh,
            r#"#!/usr/bin/env python3
import json, os, pathlib, shutil, sys
args = sys.argv[1:]
if args[:2] == ["run", "download"]:
    dest = pathlib.Path(args[args.index("--dir") + 1])
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(os.environ["BASE_RECEIPT_FILE"], dest / "receipt.json")
    raise SystemExit(0)
rows = json.loads(pathlib.Path(os.environ["RECEIPT_API_FIXTURE"]).read_text())
endpoint = args[-1]
if "/runs?head_sha=" in endpoint:
    sha = endpoint.split("head_sha=")[1].split("&")[0]
    print(json.dumps({"workflow_runs": [r for r in rows if r["head_sha"] == sha]}))
elif "/artifacts?" in endpoint:
    rid = int(endpoint.split("/runs/")[1].split("/")[0])
    row = next(r for r in rows if r["id"] == rid)
    print(json.dumps({"artifacts": row["artifacts"]}))
else:
    raise SystemExit(f"unexpected gh invocation: {args}")
"#,
        );
        let path_env = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

        // Select baseline via both `--before-sha` (workflow rollout compatibility)
        // and `--main-ref HEAD` (native xtask ancestor resolution).
        for (before_sha, candidate_sha, expected_covered) in [
            (
                &main_commits[2],
                &pr_merge_sha,
                vec![main_commits[2].clone()],
            ),
            (
                &main_commits[3],
                &queue_head,
                vec![
                    main_commits[2].clone(),
                    main_commits[3].clone(),
                    queue_commits[0].clone(),
                    queue_commits[1].clone(),
                ],
            ),
        ] {
            for mode in ["before-sha", "main-ref"] {
                let sel_out_file = temp.path().join("sel_out");
                let sel_sum_file = temp.path().join("sel_sum");
                std::fs::write(&sel_out_file, "").unwrap();
                std::fs::write(&sel_sum_file, "").unwrap();
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
                cmd.current_dir(job_root.join("selector")).args([
                    "ci-receipt",
                    "select-baseline",
                    "--lane",
                    "el1-native",
                ]);
                if mode == "before-sha" {
                    cmd.args(["--before-sha", before_sha]);
                } else {
                    cmd.args(["--main-ref", "HEAD"]);
                }
                let sel = cmd
                    .args([
                        "--candidate-sha",
                        candidate_sha,
                        "--wait-minutes",
                        "0",
                        "--poll-seconds",
                        "1",
                    ])
                    .env("PATH", &path_env)
                    .env("RECEIPT_API_FIXTURE", &api_fixture)
                    .env("GITHUB_OUTPUT", &sel_out_file)
                    .env("GITHUB_STEP_SUMMARY", &sel_sum_file)
                    .output()
                    .unwrap();
                assert!(
                    sel.status.success(),
                    "{mode}: {}",
                    String::from_utf8_lossy(&sel.stderr)
                );
                let sel_outputs = std::fs::read_to_string(&sel_out_file).unwrap();
                assert!(
                    sel_outputs.contains(&format!("sha={}\n", main_commits[1])),
                    "{mode}: {sel_outputs}"
                );
                if mode == "main-ref" {
                    assert!(
                        sel_outputs.contains(&format!("selector_sha={}\n", main_commits[3])),
                        "{sel_outputs}"
                    );
                    assert!(
                        sel_outputs.contains(&format!("before_sha={before_sha}\n")),
                        "{sel_outputs}"
                    );
                    assert!(sel_outputs.contains("reuse=false\n"), "{sel_outputs}");
                }
                let sel_summary = std::fs::read_to_string(&sel_sum_file).unwrap();
                for covered in &expected_covered {
                    assert!(sel_summary.contains(covered), "{mode}: {sel_summary}");
                }
            }
        }

        // Run `ci-receipt gate --lane el1-native`:
        // 1) Candidate with only pre-existing failure passes.
        // 2) Candidate adding a failing native-process test fails and names NEW.
        let run_gate = |failed_tests: &[&str]| {
            let cand_dir = tempfile::tempdir().unwrap();
            let artifact_dir = cand_dir
                .path()
                .join(format!("receipt-el1-native-{queue_head}-1"));
            std::fs::create_dir_all(&artifact_dir).unwrap();
            let mut cand = receipt(vec![step("el1-native-tests", false, failed_tests)]);
            cand.head = queue_head.clone();
            cand.phase = "host".into();
            cand.profile = "el1-native".into();
            std::fs::write(
                artifact_dir.join("receipt.json"),
                serde_json::to_vec(&cand).unwrap(),
            )
            .unwrap();
            let dl_dir = tempfile::tempdir().unwrap();
            Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
                .current_dir(job_root.join("selector"))
                .args([
                    "ci-receipt",
                    "gate",
                    "--lane",
                    "el1-native",
                    "--main-ref",
                    "HEAD",
                    "--candidate-dir",
                ])
                .arg(cand_dir.path())
                .args([
                    "--candidate-sha",
                    &queue_head,
                    "--run-attempt",
                    "1",
                    "--download-dir",
                ])
                .arg(dl_dir.path())
                .args(["--wait-minutes", "0"])
                .env("PATH", &path_env)
                .env("RECEIPT_API_FIXTURE", &api_fixture)
                .env("BASE_RECEIPT_FILE", &base_receipt_path)
                .output()
                .unwrap()
        };

        let clean_gate = run_gate(&["carrick_el1_linux::existing_gap"]);
        assert!(
            clean_gate.status.success(),
            "stdout={}\nstderr={}",
            String::from_utf8_lossy(&clean_gate.stdout),
            String::from_utf8_lossy(&clean_gate.stderr)
        );

        let regressed_gate = run_gate(&[
            "carrick_el1_linux::existing_gap",
            "carrick_el1_linux::new_failing_native_process_test",
        ]);
        assert!(!regressed_gate.status.success());
        let regressed_stdout = String::from_utf8_lossy(&regressed_gate.stdout);
        assert!(
            regressed_stdout.contains(&format!("selected baseline ancestor {}", main_commits[1])),
            "{regressed_stdout}"
        );
        assert!(
            regressed_stdout.contains(
                "test:el1-native-tests:carrick_el1_linux::new_failing_native_process_test"
            ),
            "{regressed_stdout}"
        );
    }
}

/// #1297: the el1-native lane's gate looks for exactly the artifact name
/// `kernel-runtime.yml`'s `el1-native-tests` uploads, and the CLI spelling
/// the workflow passes (`--lane el1-native`) parses to that lane.
#[test]
fn el1_native_lane_names_match_the_workflow_upload_and_cli() {
    use clap::ValueEnum as _;
    let sha = "c".repeat(40);
    assert_eq!(
        artifact_name(Lane::El1Native, &sha, 2),
        format!("receipt-el1-native-{sha}-2")
    );
    assert_eq!(Lane::from_str("el1-native", false), Ok(Lane::El1Native));
    let workflow = include_str!("../../../.github/workflows/kernel-runtime.yml");
    assert!(
        workflow.contains("name: receipt-el1-native-${{ github.sha }}-${{ github.run_attempt }}")
    );
    assert!(workflow.contains("pattern: receipt-el1-native-${{ github.sha }}-*"));
    assert_eq!(
        workflow.matches("--lane el1-native").count(),
        2,
        "select-baseline and gate"
    );
}

/// #1303: `ci.yml` runs `el1-native-tests` on `ubuntu-24.04-arm` and gates its
/// uploaded receipt in `el1-native-gate` against the receipted `main` ancestor
/// using trusted `main` / baseline code, feeding the verdict into `ci-ok`.
#[test]
fn ci_workflow_gates_el1_native_before_landing_with_trusted_baseline_code() {
    let ci = prelanding_workflow();
    let docs = yaml_rust2::YamlLoader::load_from_str(&ci).unwrap();
    let jobs = &docs[0]["jobs"];

    assert_eq!(
        jobs["changes"]["outputs"]["el1_native"].as_str(),
        Some("${{ steps.filter.outputs.el1_native }}")
    );

    let lane = &jobs["el1-native-tests"];
    assert_eq!(lane["runs-on"].as_str(), Some("ubuntu-24.04-arm"));
    let lane_if = lane["if"].as_str().unwrap();
    assert!(lane_if.contains("needs.changes.outputs.el1_native == 'true'"));
    assert!(lane_if.contains("github.event_name == 'merge_group'"));
    let lane_steps = lane["steps"].as_vec().unwrap();
    assert!(
        lane_steps
            .iter()
            .filter_map(|s| s["run"].as_str())
            .all(|r| !r.contains("ci-receipt gate")),
        "el1-native-tests must only produce and upload its receipt"
    );
    let accept_step = lane_steps
        .iter()
        .find(|s| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.contains("just accept --profile el1-native --receipt"))
        })
        .expect("el1-native-tests must run `just accept --profile el1-native`");
    assert!(
        accept_step["if"].is_badvalue(),
        "EL1 native-process receipt step must only run when toolchain/xtask setup succeeded"
    );
    assert!(
        lane_steps.iter().any(|s| {
            s["uses"].as_str() == Some("actions/upload-artifact@v4")
                && s["with"]["name"].as_str()
                    == Some("receipt-el1-native-${{ github.sha }}-${{ github.run_attempt }}")
        }),
        "el1-native-tests must upload per-SHA receipt artifact"
    );

    let gate = &jobs["el1-native-gate"];
    assert_eq!(gate["runs-on"].as_str(), Some("ubuntu-latest"));
    let gate_needs: Vec<_> = gate["needs"]
        .as_vec()
        .unwrap()
        .iter()
        .filter_map(|n| n.as_str())
        .collect();
    assert_eq!(gate_needs, vec!["changes", "el1-native-tests"]);
    assert!(
        gate["if"]
            .as_str()
            .unwrap()
            .contains("needs.el1-native-tests.result == 'success'")
    );
    assert!(gate["timeout-minutes"].as_i64().unwrap() >= 70);

    let gate_steps = gate["steps"].as_vec().unwrap();
    for checkout in gate_steps.iter().filter(|s| {
        s["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("actions/checkout@"))
    }) {
        let path = checkout["with"]["path"].as_str();
        let git_ref = checkout["with"]["ref"].as_str();
        assert!(
            matches!(
                (path, git_ref),
                (Some("selector"), Some("refs/heads/main"))
                    | (Some("baseline"), Some("${{ steps.baseline.outputs.sha }}"))
            ),
            "el1-native-gate must never check out candidate PR code: path={path:?} ref={git_ref:?}"
        );
        assert_eq!(
            checkout["with"]["persist-credentials"].as_bool(),
            Some(false)
        );
    }
    for build_step in gate_steps
        .iter()
        .filter(|s| s["run"].as_str().is_some_and(|r| r.contains("cargo build")))
    {
        assert!(matches!(
            build_step["working-directory"].as_str(),
            Some("selector" | "baseline")
        ));
    }

    let select = gate_steps
        .iter()
        .find(|s| s["id"].as_str() == Some("baseline"))
        .unwrap();
    assert_eq!(select["working-directory"].as_str(), Some("selector"));
    assert!(
        select["run"]
            .as_str()
            .unwrap()
            .contains("ci-receipt select-baseline --lane el1-native")
    );

    let download = gate_steps
        .iter()
        .find(|s| s["uses"].as_str() == Some("actions/download-artifact@v4"))
        .unwrap();
    assert_eq!(
        download["with"]["pattern"].as_str(),
        Some("receipt-el1-native-${{ github.sha }}-*")
    );

    let compare = gate_steps
        .iter()
        .find(|s| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.contains("ci-receipt gate --lane el1-native"))
        })
        .unwrap();
    assert_eq!(
        compare["working-directory"].as_str(),
        Some(
            "${{ steps.baseline.outputs.sha == steps.ancestor.outputs.selector_sha && 'selector' || 'baseline' }}"
        )
    );
    assert_eq!(
        compare["env"]["BASE_SHA"].as_str(),
        Some("${{ steps.baseline.outputs.sha }}")
    );

    let ci_ok_needs: Vec<_> = jobs["ci-ok"]["needs"]
        .as_vec()
        .unwrap()
        .iter()
        .filter_map(|n| n.as_str())
        .collect();
    assert!(ci_ok_needs.contains(&"el1-native-tests"));
    assert!(ci_ok_needs.contains(&"el1-native-gate"));
}

/// A broken execution population is never grandfathered by a red baseline.
#[test]
fn not_run_steps_fail_even_against_the_identical_baseline() {
    for (log, code, reason) in [
        (
            "error: could not compile `libpython-map` (lib) due to 1 previous error\n",
            Some(101),
            "build failure",
        ),
        (
            "Running tests/probes.rs (target/debug/deps/probes-0123456789abcdef)\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; 2 ignored\n",
            Some(0),
            "zero tests selected",
        ),
        (
            "Running tests/probes.rs (target/debug/deps/probes-0123456789abcdef)\nrunning 1 test\ntest witness ...",
            None,
            "binary killed before reporting",
        ),
    ] {
        let mut s = step("generic-probe-shards", code == Some(0), &[]);
        s.exit_code = code;
        populate_step_from_log(&mut s, log, &mut vec![]);
        let r = receipt(vec![s]);
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("receipt.json");
        let summary_path = fixture.path().join("summary.md");
        std::fs::write(&path, serde_json::to_vec(&r).unwrap()).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args(["ci-receipt", "diff", "--baseline"])
            .arg(&path)
            .arg("--candidate")
            .arg(&path)
            .arg("--fail-on-new")
            .env("GITHUB_STEP_SUMMARY", &summary_path)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "{reason}: gate accepted missing execution"
        );
        let summary = std::fs::read_to_string(summary_path).unwrap();
        assert!(
            summary.contains("generic-probe-shards") && summary.contains(reason),
            "{summary}"
        );
        let result = diff(&r, &r).unwrap();
        assert!(
            result
                .new
                .iter()
                .any(|key| key.contains("not-run:generic-probe-shards") && key.contains(reason)),
            "{reason}: {result:?}"
        );
    }
}

#[test]
fn required_manifest_lane_must_execute_a_test() {
    let tree = tempfile::tempdir().unwrap();
    let dir = tree.path().join("crates/guest");
    std::fs::create_dir_all(dir.join("tests")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = 'guest'\n[package.metadata.carrick.test-lanes]\n'*' = 'signed-hvf'\n",
    )
    .unwrap();
    std::fs::write(dir.join("tests/guest_probe.rs"), "#[test] fn live() {}\n").unwrap();
    let empty = receipt(vec![]);
    let result = diff_trees(&empty, &empty, tree.path(), tree.path()).unwrap();
    assert!(
        result
            .new
            .iter()
            .any(|key| key == "not-run:lane:signed-hvf:zero executed tests"),
        "{result:?}"
    );
    let mut s = step("generic-probe-shards", true, &[]);
    s.started_tests = vec!["guest_probe::live".into()];
    s.finished_binaries = vec!["guest_probe".into()];
    let live = receipt(vec![s]);
    assert!(
        diff_trees(&live, &live, tree.path(), tree.path())
            .unwrap()
            .new
            .is_empty()
    );
}

#[test]
fn skipped_required_steps_fail_but_profile_exclusions_do_not() {
    let mut executed = step("el1-embed", true, &[]);
    executed.started_tests = vec!["el1_suite::completed_test".into()];
    executed.finished_binaries = vec!["el1_suite".into()];
    let mut r = receipt(vec![executed]);
    r.skipped_steps = vec!["generic-probe-shards".into()];
    assert!(
        diff(&r, &r)
            .unwrap()
            .new
            .contains(&"not-run:generic-probe-shards:step skipped".into())
    );
    r.skipped_steps = vec!["ltp".into(), "conformance-probes-retained".into()];
    assert!(diff(&r, &r).unwrap().new.is_empty());
    r.profile = "full".into();
    assert_eq!(diff(&r, &r).unwrap().new.len(), 2);
}

#[test]
fn candidate_cannot_claim_passed_for_a_build_failure() {
    use carrick_xtask::accept::StepOutcome;
    let mut s = step("generic-probe-shards", true, &[]);
    populate_step_from_log(
        &mut s,
        "error: could not compile `libpython-map` (lib)\n",
        &mut vec![],
    );
    assert!(matches!(s.outcome, Some(StepOutcome::NotRun { .. })));
    let json = serde_json::to_value(&s).unwrap();
    assert_eq!(json["outcome"]["status"], "not-run");
    s.outcome = Some(StepOutcome::Passed);
    s.passed = true;
    assert!(matches!(s.execution_outcome(), StepOutcome::NotRun { .. }));
}

fn assert_cli_self_diff(r: &AcceptReceipt, success: bool, reason: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.json");
    std::fs::write(&path, serde_json::to_vec(r).unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["ci-receipt", "diff", "--baseline"])
        .arg(&path)
        .arg("--candidate")
        .arg(&path)
        .arg("--fail-on-new")
        .output()
        .unwrap();
    assert_eq!(
        out.status.success(),
        success,
        "{reason}: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !success {
        assert!(String::from_utf8_lossy(&out.stdout).contains(reason));
    }
}

#[test]
fn review_non_test_failures_remain_baseline_comparable() {
    for (name, log) in [
        ("clippy", "error: could not compile `example` (lib)\n"),
        ("fmt-check", "Diff in src/lib.rs\n"),
        ("lint-domains", "policy violation\n"),
    ] {
        let mut s = step(name, false, &[]);
        populate_step_from_log(&mut s, log, &mut vec![]);
        assert_cli_self_diff(&receipt(vec![s]), true, name);
    }
}

#[test]
fn review_passing_non_cargo_tests_execute() {
    for (name, log) in [
        ("inotify09-el1", "inotify09.c:100: TPASS: watch succeeded\n"),
        (
            "ltp",
            "{\"name\":\"ltp-read01\",\"carrick\":{\"result\":\"pass\",\"totals\":{\"passed\":1,\"failed\":0}}}\n",
        ),
    ] {
        let mut s = step(name, true, &[]);
        populate_step_from_log(&mut s, log, &mut vec![]);
        assert!(matches!(
            s.execution_outcome(),
            carrick_xtask::accept::StepOutcome::Passed
        ));
        assert_cli_self_diff(&receipt(vec![s]), true, name);
    }
}

#[test]
fn review_link_failure_has_build_reason() {
    let mut s = step("generic-probe-shards", false, &[]);
    populate_step_from_log(
        &mut s,
        "error: linking with `cc` failed: exit status: 1\n  = note: libpython-map\n",
        &mut vec![],
    );
    assert_cli_self_diff(&receipt(vec![s]), false, "build failure");
}

#[test]
fn review_lib_only_does_not_satisfy_signed_lane_in_all_phase() {
    let tree = tempfile::tempdir().unwrap();
    let dir = tree.path().join("crates/guest");
    std::fs::create_dir_all(dir.join("tests")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = 'guest'\n[package.metadata.carrick.test-lanes]\n'*' = 'signed-hvf'\n",
    )
    .unwrap();
    std::fs::write(dir.join("tests/probe.rs"), "#[test] fn live() {}\n").unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/lib.rs"), "#[test] fn live() {}\n").unwrap();
    let mut s = step("unit", true, &[]);
    s.started_tests = vec!["guest::live".into()];
    let mut r = receipt(vec![s]);
    r.phase = "all".into();
    let fixture = tree.path().join("receipt.json");
    std::fs::write(&fixture, serde_json::to_vec(&r).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["ci-receipt", "diff", "--baseline"])
        .arg(&fixture)
        .arg("--candidate")
        .arg(&fixture)
        .arg("--base-tree")
        .arg(tree.path())
        .arg("--candidate-tree")
        .arg(tree.path())
        .arg("--fail-on-new")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("not-run:lane:signed-hvf:zero executed tests")
    );
    r.phase = "signed".into();
    let result = diff_trees(&r, &r, tree.path(), tree.path()).unwrap();
    assert!(
        result
            .new
            .contains(&"not-run:lane:signed-hvf:zero executed tests".into()),
        "{result:?}"
    );
    std::fs::remove_file(dir.join("tests/probe.rs")).unwrap();
    let counts = carrick_xtask::ci_receipt::lane_census(
        &r,
        tree.path(),
        carrick_xtask::test_lanes::ForeignLanes::Reject,
    )
    .unwrap();
    assert_eq!(
        counts["signed-hvf"], 0,
        "a wildcard declaration with no integration targets still needs execution"
    );
}

#[test]
fn review_signed_build_diagnostics_reach_receipt() {
    // Exercise the signed runner's Cargo output mode with a real link failure.
    // This needs no VM, signing entitlement, network, or platform SDK.
    let script = include_str!("../../../scripts/lib/test-signed-body.sh");
    let build = script
        .lines()
        .find(|line| line.starts_with("cargo test --locked -p \"$pkg\""))
        .unwrap();
    let format = build
        .split_whitespace()
        .find(|arg| arg.starts_with("--message-format="))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname='libpython-map'\nversion='0.0.0'\nedition='2024'\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("Cargo.lock"),
        "version = 4\n[[package]]\nname = \"libpython-map\"\nversion = \"0.0.0\"\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("src/lib.rs"), "#[test] fn missing_link() { unsafe extern \"C\" { fn carrick_receipt_missing_symbol(); } unsafe { carrick_receipt_missing_symbol(); } }\n").unwrap();
    let mut command = carrick_xtask::command::offline_cargo();
    cargo_env::clean_cargo_env(&mut command);
    let output = command
        .current_dir(dir.path())
        .args(["test", "--offline", "--no-run", format])
        .env_remove("CARGO_TARGET_DIR")
        .env("CARGO_TERM_COLOR", "always")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("carrick_receipt_missing_symbol"), "{log}");
    let mut s = step("generic-probe-shards", false, &[]);
    populate_step_from_log(&mut s, &log, &mut vec![]);
    let r = receipt(vec![s]);
    assert_cli_self_diff(&r, false, "build failure");
    assert_cli_self_diff(&r, false, "libpython-map");
}

#[test]
fn review_killed_without_a_binary_name_explains_its_exit() {
    let mut s = step("probe-cases", false, &[]);
    s.exit_code = Some(137);
    populate_step_from_log(&mut s, "", &mut vec![]);
    assert_cli_self_diff(&receipt(vec![s]), false, "exit Some(137)");
}

#[test]
fn review_duplicate_binary_cannot_satisfy_two_lanes() {
    let tree = tempfile::tempdir().unwrap();
    for (package, lane) in [("first", "signed-hvf"), ("second", "host")] {
        let dir = tree.path().join("crates").join(package);
        std::fs::create_dir_all(dir.join("tests")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[package]\nname='{package}'\n[package.metadata.carrick.test-lanes]\n'*'='{lane}'\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("tests/shared.rs"), "#[test] fn live() {}\n").unwrap();
    }
    let mut s = step("unit", true, &[]);
    s.started_tests = vec!["shared::live".into()];
    let mut r = receipt(vec![s]);
    r.phase = "all".into();
    let counts = carrick_xtask::ci_receipt::lane_census(
        &r,
        tree.path(),
        carrick_xtask::test_lanes::ForeignLanes::Reject,
    )
    .unwrap();
    assert_eq!(counts["signed-hvf"], 0);
    assert_eq!(counts["host"], 0);
    r.steps[0].command = "cargo test -p first --test shared".into();
    let counts = carrick_xtask::ci_receipt::lane_census(
        &r,
        tree.path(),
        carrick_xtask::test_lanes::ForeignLanes::Reject,
    )
    .unwrap();
    assert_eq!(
        counts["signed-hvf"], 1,
        "an explicit package selection identifies the owner"
    );
    assert_eq!(counts["host"], 0);
}

#[test]
fn review_inotify_population_ignores_diagnostic_preamble() {
    let mut first = step("inotify09-el1", true, &[]);
    let mut second = first.clone();
    populate_step_from_log(
        &mut first,
        "inotify09.c:100: TPASS: watch succeeded\n",
        &mut vec![],
    );
    populate_step_from_log(
        &mut second,
        "additional diagnostic\ninotify09.c:100: TPASS: watch succeeded\n",
        &mut vec![],
    );
    assert!(
        diff(&receipt(vec![first]), &receipt(vec![second]))
            .unwrap()
            .new
            .is_empty()
    );
}

#[test]
fn review_partial_ltp_row_does_not_finish_a_killed_suite() {
    let mut s = step("ltp", true, &[]);
    populate_step_from_log(
        &mut s,
        "{\"name\":\"ltp-read01\",\"verdict\":\"timeout\",\"carrick\":{\"result\":\"truncated\",\"totals\":{\"passed\":1}}}\n",
        &mut vec![],
    );
    assert_cli_self_diff(&receipt(vec![s]), false, "binary killed before reporting");
}

#[test]
fn review_colored_cargo_population_keeps_binary_identity() {
    let mut s = step("test", true, &[]);
    populate_step_from_log(
        &mut s,
        "\x1b[1m\x1b[92m     Running\x1b[0m tests/probes.rs (target/debug/deps/probes-0123456789abcdef)\nrunning 1 test\ntest witness ... ok\ntest result: ok. 1 passed; 0 failed\n",
        &mut vec![],
    );
    assert_eq!(s.started_tests, ["probes::witness"]);
    assert_eq!(s.finished_binaries, ["probes"]);
    assert_cli_self_diff(&receipt(vec![s]), true, "colored population");
}

#[test]
fn retirement_scan_resolves_the_real_el1_linux_crate() {
    // Every carrick-el1-linux test must stay retirable: the crate's item
    // macros (global_asm!, thread_local!) must not be read as generators
    // (#1409, #1424). A new unresolved item macro in the crate fails here
    // instead of at a PR's receipt gate.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = carrick_xtask::ci_receipt::tree_has_test(
        &root,
        "carrick_el1_linux",
        "native_process_runtime::host_test_support::a_test_name_that_does_not_exist",
    )
    .expect("carrick-el1-linux sources must resolve for test retirement");
    assert!(!found);
}

#[test]
fn retirement_scan_resolves_the_real_vmm_kvm_crate() {
    // `carrick-vmm-kvm` holds nested fixture packages (`fixtures/x86-threads`,
    // its own Cargo.toml and item macros). They are separate packages, not
    // this crate's targets, so a `cpl0_initial_mm` retirement must still
    // resolve (#2153's declaration was refused on the fixture's macro).
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = carrick_xtask::ci_receipt::tree_has_test(
        &root,
        "cpl0_initial_mm",
        "a_test_name_that_does_not_exist",
    )
    .expect("carrick-vmm-kvm sources must resolve for test retirement");
    assert!(!found);
}

#[test]
fn retirement_scan_skips_nested_packages_inside_a_crate() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_test_tree(root, "#[test]\nfn kept() {}\n", None);
    let nested = root.join("crates/carrick-vmm-kvm/fixtures/nested");
    std::fs::create_dir_all(nested.join("src")).unwrap();
    std::fs::write(
        nested.join("Cargo.toml"),
        "[package]\nname = \"nested\"\nversion = \"0.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        nested.join("src/main.rs"),
        "macro_rules! gen { () => { #[test] fn kept() {} }; } gen!();\nfn main() {}\n",
    )
    .unwrap();
    assert!(
        carrick_xtask::ci_receipt::tree_has_test(root, "cpl0_fork_e2e", "kept")
            .expect("a nested package's macro must not refuse the outer crate's scan")
    );
}

#[test]
fn dummy_manifest_in_tests_cannot_excuse_a_retained_test() {
    // Review P0 on #2232: any Cargo.toml used to hide its directory, so a
    // dummy one under tests/ excused a test that still exists.
    let d = tempfile::tempdir().unwrap();
    let base = d.path().join("base");
    let cand = d.path().join("cand");
    for root in [&base, &cand] {
        write_test_tree(root, "#[test] fn kept() {}", None);
    }
    write_source(
        &cand,
        "crates/carrick-vmm-kvm/tests/Cargo.toml",
        "[package]\nname = \"dummy\"\nversion = \"0.0.0\"\n",
    );
    let result = diff_with_retired(
        &cpl0_receipt(&["cpl0_fork_e2e::kept"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("cpl0_fork_e2e::kept", None)],
        &base,
        &cand,
    );
    assert!(result.is_err(), "retained test was excused: {result:?}");
}

#[test]
fn explicit_target_into_a_nested_package_is_still_scanned() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    write_source(
        root,
        "crates/example/Cargo.toml",
        "[package]\nname = \"example\"\nversion = \"0.0.0\"\n[[bin]]\nname = \"probe\"\npath = \"fixture/main.rs\"\n",
    );
    write_source(
        root,
        "crates/example/fixture/Cargo.toml",
        "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\n",
    );
    write_source(
        root,
        "crates/example/fixture/main.rs",
        "fn main() {}\n#[test]\nfn kept() {}\n",
    );
    assert!(carrick_xtask::ci_receipt::tree_has_test(root, "probe", "kept").unwrap());
}

#[test]
fn module_dir_beside_an_explicit_target_is_still_scanned() {
    // `mod x;` in `fixture/main.rs` loads `fixture/x/`; a package manifest
    // there must not hide it.
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    write_source(
        root,
        "crates/example/Cargo.toml",
        "[package]\nname = \"example\"\nversion = \"0.0.0\"\n[[bin]]\nname = \"probe\"\npath = \"fixture/main.rs\"\n",
    );
    write_source(
        root,
        "crates/example/fixture/main.rs",
        "mod x;\nfn main() {}\n",
    );
    write_source(
        root,
        "crates/example/fixture/x/Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.0.0\"\n",
    );
    write_source(
        root,
        "crates/example/fixture/x/mod.rs",
        "#[test]\nfn kept() {}\n",
    );
    assert!(carrick_xtask::ci_receipt::tree_has_test(root, "probe", "x::kept").unwrap());
    assert!(!carrick_xtask::ci_receipt::tree_has_test(root, "probe", "kept").unwrap());
}

#[test]
fn dot_prefixed_targets_never_hide_a_nested_package() {
    // A `./` bin path is refused outright; a `./` bench path (not validated by
    // `check_target_paths`) is normalized, so its directory stays scanned.
    for (kind, name, source, expect_parse_error) in [
        (
            "bin",
            "probe",
            "fn main() {}\n#[test]\nfn kept() {}\n",
            false,
        ),
        ("bench", "probe", "fn broken(,) {}\n", true),
    ] {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        write_source(
            root,
            "crates/example/Cargo.toml",
            &format!(
                "[package]\nname = \"example\"\nversion = \"0.0.0\"\n[[{kind}]]\nname = \"{name}\"\npath = \"./fixture/main.rs\"\n"
            ),
        );
        write_source(
            root,
            "crates/example/fixture/Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\n",
        );
        write_source(root, "crates/example/fixture/main.rs", source);
        let found = carrick_xtask::ci_receipt::tree_has_test(root, "example", "kept");
        if expect_parse_error {
            let err = found.expect_err("bench: a ./ target hid its nested package");
            assert!(err.to_string().contains("cannot parse"), "{err}");
        } else {
            assert!(
                matches!(found, Ok(true) | Err(_)),
                "{kind}: a ./ target hid its nested package: {found:?}"
            );
        }
    }
}

#[test]
fn unparseable_nested_manifest_keeps_its_directory_scanned() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    write_test_tree(root, "", None);
    write_source(
        root,
        "crates/carrick-vmm-kvm/fixtures/odd/Cargo.toml",
        "not toml [",
    );
    write_source(
        root,
        "crates/carrick-vmm-kvm/fixtures/odd/main.rs",
        "fn broken(,) {}\n",
    );
    let err = tree_has_test(root, "cpl0_fork_e2e", "kept")
        .expect_err("an unparseable nested manifest must not hide its sources");
    assert!(err.to_string().contains("cannot parse"), "{err}");
}

#[test]
fn kvm_recipe_without_tests_fails_receipt_and_comparison() {
    for code in [101, 0] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join(".gitignore"), "/target/\n").unwrap();
        std::fs::write(
            root.join("justfile"),
            format!("test-kvm:\n    @exit {code}\n"),
        )
        .unwrap();
        std::fs::create_dir(root.join("crates")).unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["add", ".gitignore", "justfile"],
            vec![
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "fixture",
            ],
        ] {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(root)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let lease_dir = tempfile::tempdir().unwrap();
        let path = root.join("target/receipt.json");
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(root)
            .args(["accept", "--profile", "kvm", "--receipt"])
            .arg(&path)
            .env(
                "CARRICK_HOST_LEASE_PATH",
                lease_dir.path().join("host.lock"),
            )
            .env_remove("CARRICK_HOST_LEASE_FD")
            .env_remove("CARRICK_HOST_LEASE_MODE")
            .env_remove("CARRICK_HOST_LEASE_SOCKET")
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted exit {code}");
        let receipt: AcceptReceipt =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(receipt.overall, "FAIL");
        assert_eq!(receipt.phase, "host");
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            assert!(receipt.steps.is_empty());
            assert!(
                receipt
                    .failures
                    .iter()
                    .any(|reason| reason.contains("KVM requires Linux x86_64"))
            );
            assert!(failure_keys(&receipt).iter().any(|key| {
                key.starts_with("not-run:accept-refusal:")
                    && key.contains("KVM requires Linux x86_64")
            }));
        } else {
            let step = &receipt.steps[0];
            assert_eq!(step.exit_code, Some(code));
            assert!(step.started_tests.is_empty());
            assert!(!step.passed);
            assert!(matches!(
                step.outcome,
                Some(carrick_xtask::accept::StepOutcome::Failed { .. })
            ));
            let error = step.error.as_deref().unwrap();
            assert!(error.contains("no tests executed"), "{error}");
            assert!(error.contains(&format!("Some({code})")), "{error}");
            assert!(
                matches!(
                    step.execution_outcome(),
                    carrick_xtask::accept::StepOutcome::Failed { .. }
                ),
                "{step:?}"
            );
            assert!(
                receipt
                    .failures
                    .iter()
                    .any(|f| f.contains("no tests executed"))
            );
        }
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args(["ci-receipt", "diff", "--baseline"])
            .arg(&path)
            .arg("--candidate")
            .arg(&path)
            .arg("--fail-on-new")
            .output()
            .unwrap();
        assert!(!output.status.success(), "zero execution grandfathered");
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("not-run:accept-refusal:"),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }
}

#[test]
fn kvm_workflow_rejects_zero_execution_but_preserves_named_failures() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let workflow = ".github/workflows/kernel-runtime.yml";
    std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
    let source = include_str!("../../../.github/workflows/kernel-runtime.yml");
    std::fs::write(root.join(workflow), source).unwrap();
    // The dispatch App cannot publish workflow changes. Exercise the exact
    // owner handoff until it has been applied, then the checked-in workflow.
    if !source.contains("just xtask ci-receipt diff --baseline target/ci-receipts/receipt.json") {
        let patch = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../harvest.patch");
        let output = Command::new("git")
            .arg("apply")
            .arg(patch)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let source = std::fs::read_to_string(root.join(workflow)).unwrap();
    let docs = yaml_rust2::YamlLoader::load_from_str(&source).unwrap();
    let steps = docs[0]["jobs"]["kvm-tests-willow"]["steps"]
        .as_vec()
        .unwrap();
    let script = steps
        .iter()
        .filter_map(|s| s["run"].as_str())
        .find(|s| s.contains("xtask accept exited"))
        .unwrap();
    let bin = root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let just = bin.join("just");
    carrick_test_support::executable::write_executable(
        &just,
        "#!/bin/sh\nif [ \"$1\" = accept ]; then\n  cp \"$SOURCE_RECEIPT\" target/ci-receipts/receipt.json\n  exit 101\nfi\nif [ \"$1\" = xtask ]; then\n  shift\n  exec \"$XTASK\" \"$@\"\nfi\nexit 99\n",
    );
    let path = std::env::join_paths(
        std::iter::once(bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    for executed in [false, true] {
        let mut s = step("kvm-tests", false, &[]);
        s.command = "just test-kvm".into();
        if executed {
            s.started_tests = vec!["kvm::witness".into()];
            s.failed_tests = s.started_tests.clone();
            s.finished_binaries = vec!["kvm".into()];
        }
        let mut r = receipt(vec![s]);
        r.profile = "kvm".into();
        r.phase = "host".into();
        let input = root.join("source-receipt.json");
        std::fs::write(&input, serde_json::to_vec(&r).unwrap()).unwrap();
        let output = Command::new("bash")
            .arg("-c")
            .arg(script)
            .current_dir(root)
            .env("PATH", &path)
            .env("SOURCE_RECEIPT", &input)
            .env("XTASK", env!("CARGO_BIN_EXE_carrick-xtask"))
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            executed,
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(root.join("target/ci-receipts/receipt.json").is_file());
    }
}

#[test]
fn refused_profile_writes_failure_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/receipt.json");
    let summary_path = dir.path().join("summary.md");
    for profile in ["kvm", "linux-portable", "el1-native"] {
        let _ = std::fs::remove_file(&summary_path);
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args([
                "accept",
                "--profile",
                profile,
                "--phase",
                "signed",
                "--receipt",
            ])
            .arg(&path)
            .env("CARRICK_HOST_LEASE_PATH", dir.path().join("host.lock"))
            .env_remove("CARRICK_HOST_LEASE_FD")
            .env_remove("CARRICK_HOST_LEASE_MODE")
            .env_remove("CARRICK_HOST_LEASE_SOCKET")
            .output()
            .unwrap();
        assert!(!output.status.success());
        let receipt: AcceptReceipt =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(receipt.overall, "FAIL");
        assert_eq!(receipt.phase, "signed");
        assert_eq!(receipt.profile, profile);
        assert!(
            receipt
                .failures
                .iter()
                .any(|reason| reason.contains("supports the host phase only"))
        );
        let keys = failure_keys(&receipt);
        assert!(
            keys.iter().any(|key| {
                key.starts_with("not-run:accept-refusal:")
                    && key.contains("supports the host phase only")
            }),
            "{profile}: {keys:?}"
        );
        let diff_out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args(["ci-receipt", "diff", "--baseline"])
            .arg(&path)
            .arg("--candidate")
            .arg(&path)
            .arg("--fail-on-new")
            .env("GITHUB_STEP_SUMMARY", &summary_path)
            .output()
            .unwrap();
        assert!(
            !diff_out.status.success(),
            "{profile}: refusal receipt passed self-diff:\n{}\n{}",
            String::from_utf8_lossy(&diff_out.stdout),
            String::from_utf8_lossy(&diff_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&diff_out.stdout);
        assert!(
            stdout.contains("not-run:accept-refusal:")
                && stdout.contains("supports the host phase only"),
            "{profile}: {stdout}"
        );
        let summary = std::fs::read_to_string(&summary_path).unwrap();
        assert!(
            summary.contains("not-run:accept-refusal:"),
            "{profile}: {summary}"
        );
    }
}

#[test]
fn refused_profiles_normalize_phase_and_fail_baseline_diff() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(repo.join("README.md"), "fixture\n").unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["add", "README.md"],
        vec![
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-qm",
            "fixture",
        ],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
    }
    // Untracked input forces verify_clean_checkout refusal after profile_phase
    // normalizes the default `all` phase (or macOS refuses KVM directly).
    std::fs::write(repo.join("untracked.txt"), "dirty\n").unwrap();

    for (profile, phase) in [
        ("kvm", "host"),
        ("linux-portable", "host"),
        ("el1-native", "host"),
        ("no-docker", "all"),
        ("full", "all"),
    ] {
        for pre_supervisor_lease_refusal in [false, true] {
            let receipt_path = out_dir.join("receipt.json");
            let _ = std::fs::remove_file(&receipt_path);
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
            cmd.current_dir(&out_dir)
                .arg("--root")
                .arg(&repo)
                .args(["accept", "--profile", profile, "--receipt", "receipt.json"])
                .env("CARRICK_HOST_LEASE_PATH", dir.path().join("host.lock"))
                .env_remove("CARRICK_HOST_LEASE_MODE")
                .env_remove("CARRICK_HOST_LEASE_SOCKET");
            if pre_supervisor_lease_refusal {
                cmd.env("CARRICK_HOST_LEASE_FD", "1");
            } else {
                cmd.env_remove("CARRICK_HOST_LEASE_FD");
            }
            let output = cmd.output().unwrap();
            assert!(!output.status.success(), "{profile} unexpectedly succeeded");
            let candidate: AcceptReceipt = serde_json::from_slice(
                &std::fs::read(&receipt_path).unwrap_or_else(|err| {
                    panic!(
                        "{profile} (pre_supervisor={pre_supervisor_lease_refusal}) wrote no receipt: {err}\nstderr: {}",
                        String::from_utf8_lossy(&output.stderr)
                    )
                }),
            )
            .unwrap();
            assert_eq!(candidate.overall, "FAIL");
            assert_eq!(
                candidate.phase, phase,
                "{profile} refusal wrote unnormalized phase"
            );
            assert_eq!(candidate.profile, profile);
            assert!(
                failure_keys(&candidate)
                    .iter()
                    .any(|key| key.starts_with("not-run:accept-refusal:")),
                "{profile}: {:?}",
                failure_keys(&candidate)
            );

            let mut completed = step("completed", true, &[]);
            completed.started_tests = vec!["witness".into()];
            completed.finished_binaries = vec!["fixture".into()];
            let mut baseline = receipt(vec![completed]);
            baseline.phase = phase.into();
            baseline.profile = profile.into();
            baseline.overall = "PASS".into();
            let baseline_path = out_dir.join("baseline.json");
            std::fs::write(&baseline_path, serde_json::to_vec(&baseline).unwrap()).unwrap();

            for comparison_base in [&baseline_path, &receipt_path] {
                let vs_base = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
                    .args(["ci-receipt", "diff", "--baseline"])
                    .arg(comparison_base)
                    .arg("--candidate")
                    .arg(&receipt_path)
                    .arg("--fail-on-new")
                    .output()
                    .unwrap();
                assert!(
                    !vs_base.status.success(),
                    "{profile} refusal passed against host baseline"
                );
                let stderr = String::from_utf8_lossy(&vs_base.stderr);
                assert!(
                    !stderr.contains("not comparable"),
                    "{profile} phase mismatch against host baseline: {stderr}"
                );
                let stdout = String::from_utf8_lossy(&vs_base.stdout);
                assert!(
                    stdout.contains("not-run:accept-refusal:"),
                    "{profile}: {stdout}\n{stderr}"
                );
                assert!(stdout.contains("NEW"), "{profile}: {stdout}");
            }
        }
    }
}

#[test]
fn empty_step_and_zero_executed_lane_receipts_fail_without_candidate_tree() {
    let dir = tempfile::tempdir().unwrap();
    let cases: &[(&str, &str, &[&str])] = &[
        ("host", "linux-portable", &["host"]),
        ("host", "el1-native", &["host"]),
        ("host", "no-docker", &["host"]),
        ("signed", "no-docker", &["signed-hvf"]),
        ("all", "no-docker", &["host", "signed-hvf"]),
        ("signed", "full", &["signed-hvf", "signed-cli"]),
        ("all", "full", &["host", "signed-hvf", "signed-cli"]),
    ];

    for &(phase, profile, lanes) in cases {
        let mut empty = receipt(vec![]);
        empty.phase = phase.into();
        empty.profile = profile.into();
        empty.overall = "FAIL".into();
        // Scope exclusions are not evidence that any required lane ran.
        if profile == "no-docker" {
            empty.skipped_steps = carrick_xtask::accept::NO_DOCKER_EXCLUSIONS
                .iter()
                .map(|step| (*step).to_owned())
                .collect();
        }
        let empty_path = dir.path().join(format!("empty-{phase}-{profile}.json"));
        let summary_path = dir.path().join(format!("summary-{phase}-{profile}.md"));
        std::fs::write(&empty_path, serde_json::to_vec(&empty).unwrap()).unwrap();

        let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args(["ci-receipt", "diff", "--baseline"])
            .arg(&empty_path)
            .arg("--candidate")
            .arg(&empty_path)
            .arg("--fail-on-new")
            .env("GITHUB_STEP_SUMMARY", &summary_path)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "{phase}/{profile} empty-step receipt passed tree-less diff:\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let summary = std::fs::read_to_string(&summary_path).unwrap();
        for lane in lanes {
            let expected = format!("not-run:lane:{lane}:zero executed tests");
            assert!(
                stdout.contains(&format!("NEW   {expected}")),
                "{phase}/{profile} missing {expected} in stdout:\n{stdout}"
            );
            assert!(
                summary.contains(&expected),
                "{phase}/{profile} missing {expected} in summary:\n{summary}"
            );
        }

        let mut census_failed = receipt(vec![step("fmt-check", true, &[])]);
        census_failed.phase = phase.into();
        census_failed.profile = profile.into();
        if profile == "linux-portable" {
            census_failed.skipped_steps = vec![
                "host-authority live compiler profiles macos-*, freebsd-*, netbsd-*: require their respective hosts".into(),
            ];
        }
        census_failed.failures = lanes
            .iter()
            .map(|lane| format!("not-run: lane '{lane}': zero executed tests"))
            .collect();
        let keys = failure_keys(&census_failed);
        for lane in lanes {
            let expected = format!("not-run:lane:{lane}:zero executed tests");
            assert!(
                keys.contains(&expected),
                "{phase}/{profile} missing {expected} in failure_keys: {keys:?}"
            );
        }
        let census_path = dir.path().join(format!("census-{phase}-{profile}.json"));
        std::fs::write(&census_path, serde_json::to_vec(&census_failed).unwrap()).unwrap();
        let census_out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args(["ci-receipt", "diff", "--baseline"])
            .arg(&census_path)
            .arg("--candidate")
            .arg(&census_path)
            .arg("--fail-on-new")
            .output()
            .unwrap();
        assert!(
            !census_out.status.success(),
            "{phase}/{profile} zero-executed-lane receipt passed tree-less self-diff:\n{}",
            String::from_utf8_lossy(&census_out.stdout)
        );
        let census_stdout = String::from_utf8_lossy(&census_out.stdout);
        for lane in lanes {
            let expected = format!("not-run:lane:{lane}:zero executed tests");
            assert!(
                census_stdout.contains(&format!("NEW   {expected}")),
                "{phase}/{profile} missing {expected} in census stdout:\n{census_stdout}"
            );
        }
    }

    let mut multiline_refusal = receipt(vec![]);
    multiline_refusal.clean_tree = false;
    multiline_refusal.failures = vec![
        "accept refusal: gate failed: active load processes refused:\n  4242 yes\n  4243 stress-ng"
            .into(),
    ];
    let refusal_keys = failure_keys(&multiline_refusal);
    let refusal_key = refusal_keys
        .iter()
        .find(|key| key.starts_with("not-run:accept-refusal:"))
        .expect("missing accept-refusal key");
    assert!(
        !refusal_key.contains('\n'),
        "refusal key must stay single-line: {refusal_key:?}"
    );
    assert!(refusal_key.contains("4242 yes") && refusal_key.contains("4243 stress-ng"));
}

// Reduced from run 42427607136, el1-gate/7cd7369/el1-embed.log.
#[test]
fn spent_binary_budget_does_not_fail_tests_never_run() {
    let log = "test-signed: running /w/el1_sched-d12e72e26c1d1655 el1_ --nocapture\n\
test el1_thread_lifecycle_tgkill_right_after_clone ... FAILED\n\
test-signed: DEADLINE /w/el1_sched-d12e72e26c1d1655 el1_thread_lifecycle_tgkill_right_after_clone (9s, CARRICK_RUN_ID=accept-20261108-015521-el1-b3-t51)\n\
test el1_tlb_cross_vcpu_mm_edits_leave_no_stale_translation ... FAILED\n\
test-signed: NOT-RUN /w/el1_sched-d12e72e26c1d1655 el1_tlb_cross_vcpu_mm_edits_leave_no_stale_translation (binary budget of 600s spent)\n";
    let parsed = parse_test_log(log);
    assert!(!parsed.failed_tests.iter().any(|t| t.contains("el1_tlb_")));
    let keys = failure_keys(&receipt_from_el1_log(false, log));
    assert!(keys.contains(
        "not-run:el1-embed:el1_sched::el1_tlb_cross_vcpu_mm_edits_leave_no_stale_translation"
    ));
    assert!(keys.contains(
        "test:el1-embed:deadline:el1_sched::el1_thread_lifecycle_tgkill_right_after_clone"
    ));
}

#[test]
fn deadline_preserves_prior_failure_and_skips_do_not_fix_baseline_failures() {
    for synthetic in ["test later ... FAILED\n", ""] {
        let log = format!(
            "test-signed: running /w/suite-abcdef\ntest real_failure ... FAILED\ntest timed_out ... FAILED\ntest-signed: DEADLINE /w/suite-abcdef timed_out (9s)\n{synthetic}test-signed: NOT-RUN /w/suite-abcdef later (binary budget of 600s spent)\ntest result: FAILED.\n"
        );
        let candidate = receipt_from_el1_log(false, &log);
        assert_eq!(
            candidate.steps[0].failed_tests,
            ["deadline:suite::timed_out", "suite::real_failure"]
        );
        assert_eq!(candidate.steps[0].not_run_tests, ["suite::later"]);
        let base = receipt_from_el1_log(
            false,
            "test-signed: running /w/suite-abcdef\ntest later ... FAILED\ntest result: FAILED.\n",
        );
        let delta = diff(&base, &candidate).unwrap();
        assert!(
            !delta
                .new
                .iter()
                .chain(&delta.fixed)
                .any(|key| key.contains("later"))
        );
        let reverse = diff(&candidate, &base).unwrap();
        assert!(reverse.new.contains(&"test:el1-embed:suite::later".into()));
    }
}

#[test]
fn not_run_cannot_fix_a_baseline_deadline() {
    let base = receipt_from_el1_log(
        false,
        "test-signed: running /w/suite-abcdef\ntest earlier ... FAILED\ntest-signed: DEADLINE /w/suite-abcdef earlier (9s)\ntest x ... FAILED\ntest-signed: DEADLINE /w/suite-abcdef x (9s)\ntest result: FAILED.\n",
    );
    let candidate = receipt_from_el1_log(
        false,
        "test-signed: running /w/suite-abcdef\ntest earlier ... FAILED\ntest-signed: DEADLINE /w/suite-abcdef earlier (9s)\ntest-signed: NOT-RUN /w/suite-abcdef x (binary budget of 600s spent)\ntest result: FAILED.\n",
    );
    assert_eq!(
        base.steps[0].failed_tests,
        ["deadline:suite::earlier", "deadline:suite::x"]
    );
    assert_eq!(candidate.steps[0].failed_tests, ["deadline:suite::earlier"]);
    assert_eq!(candidate.steps[0].not_run_tests, ["suite::x"]);
    let key = "test:el1-embed:deadline:suite::x".to_string();
    let delta = diff(&base, &candidate).unwrap();
    assert!(!delta.fixed.contains(&key), "{delta:?}");
    assert!(!delta.new.contains(&key), "{delta:?}");
    // An executed deadline remains a new failure in the reverse comparison.
    assert!(diff(&candidate, &base).unwrap().new.contains(&key));
}

#[test]
fn not_run_cannot_fix_a_baseline_failure() {
    for deadline in [false, true] {
        let mut base_step = step("el1-embed", false, &["suite::x"]);
        let mut candidate_step = step("el1-embed", false, &[]);
        candidate_step.not_run_tests.push("suite::x".into());
        if deadline {
            for s in [&mut base_step, &mut candidate_step] {
                s.failed_tests.push("deadline:suite::timeout".into());
            }
        }
        let base = receipt(vec![base_step]);
        let candidate = receipt(vec![candidate_step]);
        let delta = diff(&base, &candidate).unwrap();
        assert!(!delta.fixed.contains(&"test:el1-embed:suite::x".into()));
        // The baseline failure is retained, rather than claimed fixed or new.
        assert!(!delta.new.contains(&"test:el1-embed:suite::x".into()));
        assert!(
            diff(&candidate, &base)
                .unwrap()
                .new
                .contains(&"test:el1-embed:suite::x".into())
        );
    }
}

#[test]
fn deadline_requires_a_start_in_its_own_binary() {
    for prefix in ["", "test-signed: running /w/other-abcdef\ntest x ... ok\n"] {
        let log = format!(
            "{prefix}test-signed: running /w/suite-abcdef\ntest-signed: DEADLINE /w/suite-abcdef x (9s)\n"
        );
        let parsed = parse_test_log(&log);
        assert!(parsed.failed_tests.is_empty());
        assert_eq!(parsed.unitemized_failures, ["parse-error:suite:DEADLINE:x"]);
    }
}

#[test]
fn prefix_collision_keeps_exact_failure_and_not_run_identities() {
    let parsed = parse_test_log(
        "test-signed: running /w/suite-abcdef\ntest X ... ok\ntest X_on_any_thread ... FAILED\ntest X_later ... FAILED\ntest-signed: NOT-RUN /w/suite-abcdef X_later (budget spent)\ntest result: FAILED.\n",
    );
    assert_eq!(parsed.failed_tests, ["suite::X_on_any_thread"]);
    assert_eq!(parsed.started_tests, ["suite::X", "suite::X_on_any_thread"]);
    assert_eq!(parsed.not_run_tests, ["suite::X_later"]);
}

#[test]
fn failed_result_with_only_not_run_itemization_fails_closed() {
    let parsed = parse_test_log(
        "test-signed: running /w/suite-abcdef\ntest x ... FAILED\ntest-signed: NOT-RUN /w/suite-abcdef x (budget spent)\ntest result: FAILED.\n",
    );
    assert!(parsed.failed_tests.is_empty());
    assert!(
        parsed
            .unitemized_failures
            .contains(&"parse-error:suite".into())
    );
}

#[test]
fn real_budget_artifact_population() {
    let log = include_str!("fixtures/el1-embed-budget-excerpt.log");
    let parsed = parse_test_log(log);
    let never_run: std::collections::BTreeSet<_> = log
        .lines()
        .filter_map(|line| line.strip_prefix("test-signed: NOT-RUN "))
        .map(|rest| format!("el1_sched::{}", rest.split_whitespace().nth(1).unwrap()))
        .collect();
    assert_eq!(
        never_run.len(),
        7,
        "artifact has seven NOT-RUN markers, not eight"
    );
    assert_eq!(
        parsed
            .not_run_tests
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        never_run
    );
    let deadline = "deadline:el1_sched::el1_thread_lifecycle_tgkill_right_after_clone";
    assert_eq!(
        parsed
            .failed_tests
            .iter()
            .filter(|t| t.starts_with("deadline:"))
            .collect::<Vec<_>>(),
        [deadline]
    );
    let mut expected = std::collections::BTreeSet::new();
    let mut binary = "";
    for line in log.lines() {
        if let Some(rest) = line.strip_prefix("test-signed: running ") {
            binary = rest
                .split_whitespace()
                .next()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .rsplit_once('-')
                .unwrap()
                .0;
        }
        if let Some(rest) = line.strip_prefix("test ")
            && let Some(name) = rest.strip_suffix(" ... FAILED")
        {
            let qualified = format!("{binary}::{name}");
            if !never_run.contains(&qualified) && !deadline.ends_with(&qualified) {
                expected.insert(qualified);
            }
        }
    }
    expected.insert(deadline.into());
    assert_eq!(expected.len(), 38);
    assert_eq!(
        parsed
            .failed_tests
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        expected
    );
}

fn include_fixture(lib: &str, included: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_source(
        dir.path(),
        "crates/example/Cargo.toml",
        "[package]\nname = 'example'\n",
    );
    write_source(dir.path(), "crates/example/src/lib.rs", lib);
    write_source(dir.path(), "crates/example/src/tests.rs", included);
    dir
}

#[test]
fn retirement_follows_in_crate_include_of_a_sibling_file() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(&base, "crates/example/tests/foo.rs", "#[test] fn gone() {}");
    write_source(&cand, "crates/example/tests/foo.rs", "");
    write_source(
        &cand,
        "crates/example/src/lib.rs",
        "#[cfg(test)] include!(\"tests.rs\");",
    );
    write_source(&cand, "crates/example/src/tests.rs", "#[test] fn kept() {}");
    let diff = diff_with_retired(
        &cpl0_receipt(&["foo::gone"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("foo::gone", None)],
        &base,
        &cand,
    )
    .unwrap_or_else(|error| panic!("{error}"));
    assert!(
        !format!("{diff:?}").contains("missing:foo::gone"),
        "retirement not applied: {diff:?}"
    );
}

#[test]
fn retirement_refuses_when_the_included_file_still_has_the_test() {
    let error = candidate_scan_error(
        "crates/example/src/lib.rs",
        "#[cfg(test)] include!(\"tests.rs\");",
        None,
    );
    // Without the sibling file the include can't resolve: still refused.
    assert!(error.contains("cannot resolve"), "{error}");
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(
        &base,
        "crates/example/src/lib.rs",
        "#[cfg(test)] include!(\"tests.rs\");",
    );
    write_source(&base, "crates/example/src/tests.rs", "#[test] fn gone() {}");
    write_source(
        &cand,
        "crates/example/src/lib.rs",
        "#[cfg(test)] include!(\"tests.rs\");",
    );
    write_source(&cand, "crates/example/src/tests.rs", "#[test] fn gone() {}");
    let error = diff_with_retired(
        &cpl0_receipt(&["example::gone"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("example::gone", None)],
        &base,
        &cand,
    )
    .expect_err("retired test still exists in the included file")
    .to_string();
    assert!(
        error.contains("still exists in candidate source"),
        "{error}"
    );
}

#[test]
fn retirement_refuses_non_literal_or_non_rs_includes() {
    for include in [
        "include!(concat!(\"te\", \"sts.rs\"));",
        "include!(\"data.txt\");",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let cand = dir.path().join("cand");
        write_source(&base, "crates/example/tests/foo.rs", "#[test] fn gone() {}");
        write_source(&cand, "crates/example/tests/foo.rs", "");
        write_source(&cand, "crates/example/src/lib.rs", include);
        write_source(&cand, "crates/example/src/tests.rs", "");
        write_source(&cand, "crates/example/src/data.txt", "");
        let error = diff_with_retired(
            &cpl0_receipt(&["foo::gone"], &[]),
            &cpl0_receipt(&[], &[]),
            &[retirement("foo::gone", None)],
            &base,
            &cand,
        )
        .expect_err(include)
        .to_string();
        assert!(error.contains("cannot resolve"), "{include}: {error}");
    }
}

#[test]
fn test_inventory_files_an_included_test_under_the_includers_module() {
    let dir = include_fixture(
        "mod native { #[cfg(test)] include!(\"tests.rs\"); }",
        "#[test] fn top() {} mod tests { #[test] fn nested() {} }",
    );
    let inventory = carrick_xtask::ci_receipt::tree_test_inventory(dir.path()).unwrap();
    let krate = inventory
        .iter()
        .find(|c| c.crate_name == "example")
        .unwrap();
    assert_eq!(krate.unresolved, None, "{krate:?}");
    let names: Vec<&str> = krate.tests.keys().map(|(_, t)| t.as_str()).collect();
    assert!(names.contains(&"native::top"), "{names:?}");
    assert!(names.contains(&"native::tests::nested"), "{names:?}");
}

#[test]
fn test_inventory_marks_an_included_file_with_modules_unresolved() {
    let dir = include_fixture("include!(\"tests.rs\");", "mod more;");
    let inventory = carrick_xtask::ci_receipt::tree_test_inventory(dir.path()).unwrap();
    let krate = inventory
        .iter()
        .find(|c| c.crate_name == "example")
        .unwrap();
    assert!(krate.unresolved.is_some(), "{krate:?}");
}

fn include_only_retirement(included: &str, chain: bool) {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    let lib = "mod nested { include!(\"sub/x_tests.rs\"); }";
    for root in [&base, &cand] {
        write_source(
            root,
            "crates/example/Cargo.toml",
            "[package]\nname = 'example'\n",
        );
        write_source(root, "crates/example/src/lib.rs", lib);
    }
    write_source(
        &base,
        "crates/example/src/sub/x_tests.rs",
        "#[test] fn gone() {}",
    );
    let leaf = if chain {
        write_source(
            &cand,
            "crates/example/src/sub/x_tests.rs",
            "core::include!(\"leaf/tests.rs\");",
        );
        "crates/example/src/sub/leaf/tests.rs"
    } else {
        "crates/example/src/sub/x_tests.rs"
    };
    write_source(&cand, leaf, &format!("#[test] fn {included}() {{}}"));
    let result = diff_with_retired(
        &cpl0_receipt(&["example::nested::gone"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("example::nested::gone", None)],
        &base,
        &cand,
    );
    if included == "gone" {
        let error = result
            .expect_err("included test is still present")
            .to_string();
        assert!(
            error.contains("still exists in candidate source"),
            "{error}"
        );
    } else {
        let diff = result.unwrap();
        assert!(diff.new.is_empty(), "{diff:?}");
    }

    let inventory = carrick_xtask::ci_receipt::tree_test_inventory(&cand).unwrap();
    let krate = &inventory[0];
    assert_eq!(krate.unresolved, None);
    assert!(
        krate
            .tests
            .contains_key(&("example".into(), format!("nested::{included}")))
    );
}

#[test]
fn retirement_accepts_removal_from_include_only_subdirectory() {
    for chain in [false, true] {
        include_only_retirement("kept", chain);
    }
}

#[test]
fn retirement_refuses_test_in_include_only_subdirectory() {
    for chain in [false, true] {
        include_only_retirement("gone", chain);
    }
}

#[test]
fn retirement_refuses_real_include_target_outside_crate() {
    let dir = include_fixture("std::include!(\"../../outside.rs\");", "");
    write_source(dir.path(), "crates/outside.rs", "#[test] fn gone() {}");
    let error = tree_has_test(dir.path(), "example", "gone").unwrap_err();
    assert!(
        error.to_string().contains("cannot resolve include! source"),
        "{error}"
    );
}

#[cfg(unix)]
#[test]
fn retirement_refuses_symlink_include_target() {
    for link_dir in [false, true] {
        let include = if link_dir {
            "include!(\"sub/tests.rs\");"
        } else {
            "include!(\"alias.rs\");"
        };
        let dir = include_fixture(include, "");
        let src = dir.path().join("crates/example/src");
        let (target, alias) = if link_dir {
            std::fs::create_dir(src.join("real")).unwrap();
            write_source(&src, "real/tests.rs", "");
            (src.join("real"), src.join("sub"))
        } else {
            (src.join("tests.rs"), src.join("alias.rs"))
        };
        std::os::unix::fs::symlink(target, alias).unwrap();
        let error = tree_has_test(dir.path(), "example", "gone").unwrap_err();
        assert!(
            error.to_string().contains("cannot resolve include! source"),
            "{error}"
        );
    }
}

/// `crates/example` builds `crates/shared/src/mailbox.rs` as a module of its
/// own through a sibling-crate `#[path]` (carrick-runtime's
/// `hvf_mailbox_tests`).
const SIBLING_PATH_MOD: &str =
    "#[cfg(test)] #[path = \"../../shared/src/mailbox.rs\"] mod mailbox_tests;";

fn path_module_fixture(lib: &str, target: &str) -> tempfile::TempDir {
    let dir = include_fixture(lib, "");
    write_source(
        dir.path(),
        "crates/shared/Cargo.toml",
        "[package]\nname = 'shared'\n",
    );
    write_source(dir.path(), "crates/shared/src/mailbox.rs", target);
    dir
}

#[test]
fn retirement_follows_a_sibling_crate_path_module() {
    // The followed file is scanned, so the retirement resolves instead of
    // refusing the whole crate (#2916's receipt gate).
    let dir = path_module_fixture(
        SIBLING_PATH_MOD,
        "pub fn helper() {} #[cfg(test)] mod tests { #[test] fn kept() {} }",
    );
    assert!(!tree_has_test(dir.path(), "example", "gone").unwrap());
    assert!(tree_has_test(dir.path(), "example", "mailbox_tests::tests::kept").unwrap());
    // The inventory files the followed file's tests under the declaring
    // module, not under the sibling crate.
    let krate = example_inventory(dir.path());
    assert_eq!(krate.unresolved, None, "{krate:?}");
    assert!(
        krate
            .tests
            .contains_key(&("example".into(), "mailbox_tests::tests::kept".into())),
        "{krate:?}"
    );
}

fn example_inventory(root: &Path) -> carrick_xtask::ci_receipt::CrateTestInventory {
    carrick_xtask::ci_receipt::tree_test_inventory(root)
        .unwrap()
        .into_iter()
        .find(|c| c.crate_name == "example")
        .unwrap()
}

#[test]
fn retirement_refuses_path_modules_into_the_repository_outside_sibling_crate_sources() {
    // Only a sibling workspace crate's own `src/` or `tests/` may be
    // followed: a file under `fixtures/`, a crate's other directories, or a
    // directory without a package manifest is refused even though it exists
    // inside the tree.
    for (declared, existing, manifest) in [
        ("../../../fixtures/mailbox.rs", "fixtures/mailbox.rs", None),
        (
            "../../shared/fixtures/mailbox.rs",
            "crates/shared/fixtures/mailbox.rs",
            Some("[package]\nname = 'shared'\n"),
        ),
        (
            "../../loose/src/mailbox.rs",
            "crates/loose/src/mailbox.rs",
            None,
        ),
        (
            "../../virtual/src/mailbox.rs",
            "crates/virtual/src/mailbox.rs",
            Some("[workspace]\n"),
        ),
    ] {
        let dir = include_fixture(&format!("#[path = \"{declared}\"] mod mailbox;"), "");
        write_source(dir.path(), existing, "#[test] fn gone() {}");
        if let Some(manifest) = manifest {
            let krate = Path::new(existing).iter().take(2).collect::<PathBuf>();
            write_source(
                dir.path(),
                &format!("{}/Cargo.toml", krate.display()),
                manifest,
            );
        }
        let error = tree_has_test(dir.path(), "example", "gone").unwrap_err();
        assert!(
            error.to_string().contains("cannot resolve #[path] module"),
            "{declared}: {error}"
        );
    }
}

#[test]
fn test_inventory_stops_a_path_module_cycle() {
    let dir = path_module_fixture(SIBLING_PATH_MOD, "#[path = \"leaf.rs\"] mod leaf;");
    write_source(
        dir.path(),
        "crates/shared/src/leaf.rs",
        "#[path = \"mailbox.rs\"] mod back; #[test] fn kept() {}",
    );
    let krate = example_inventory(dir.path());
    assert_eq!(krate.unresolved, None, "{krate:?}");
    assert!(
        krate
            .tests
            .contains_key(&("example".into(), "mailbox_tests::leaf::kept".into())),
        "{krate:?}"
    );
}

#[test]
fn test_inventory_bounds_a_path_module_chain_discovery_did_not() {
    // Every link is declared from lib.rs too, so discovery reaches each file
    // in one hop; the module walk through the chain is still bounded.
    let links = 10;
    let mut lib = String::new();
    for n in 0..links {
        lib.push_str(&format!(
            "#[path = \"../../shared/src/c{n}.rs\"] mod c{n};\n"
        ));
    }
    let dir = path_module_fixture(&lib, "");
    for n in 0..links {
        let next = if n + 1 < links {
            format!("#[path = \"c{}.rs\"] mod next;", n + 1)
        } else {
            String::new()
        };
        write_source(dir.path(), &format!("crates/shared/src/c{n}.rs"), &next);
    }
    let krate = example_inventory(dir.path());
    let reason = krate.unresolved.expect("an over-limit chain resolved");
    assert!(reason.contains("#[path] module depth limit"), "{reason}");
}

/// A chain of `links` sibling-crate `#[path]` files, each also declared
/// straight from lib.rs, so every file is one hop from the crate.
fn path_module_chain_fixture(links: usize) -> tempfile::TempDir {
    let mut lib = String::new();
    for n in 0..links {
        lib.push_str(&format!(
            "#[path = \"../../shared/src/c{n}.rs\"] mod c{n};\n"
        ));
    }
    let dir = path_module_fixture(&lib, "");
    for n in 0..links {
        let next = if n + 1 < links {
            format!("#[path = \"c{}.rs\"] mod next;", n + 1)
        } else {
            String::new()
        };
        write_source(dir.path(), &format!("crates/shared/src/c{n}.rs"), &next);
    }
    dir
}

#[test]
fn retirement_refuses_a_path_module_chain_past_the_limit_reached_by_a_shortcut() {
    // The shortcut from lib.rs gives every file depth 1, but the chain
    // c0 -> c1 -> ... -> c9 is still ten hops: the retirement must refuse.
    let dir = path_module_chain_fixture(10);
    let error = tree_has_test(dir.path(), "example", "gone").unwrap_err();
    assert!(
        error.to_string().contains("#[path] module depth limit"),
        "{error}"
    );
}

#[test]
fn retirement_follows_a_path_module_chain_within_the_limit() {
    let dir = path_module_chain_fixture(4);
    assert!(!tree_has_test(dir.path(), "example", "gone").unwrap());
}

#[test]
fn retirement_refuses_a_sibling_whose_package_is_not_a_named_table() {
    // `package = false`, or a `[package]` with no name, is no crate manifest.
    for manifest in [
        "package = false\n",
        "package = 'shared'\n",
        "[package]\nversion = '0.0.0'\n",
        "[package]\nname = false\n",
    ] {
        let dir = include_fixture("#[path = \"../../shared/src/mailbox.rs\"] mod mailbox;", "");
        write_source(dir.path(), "crates/shared/Cargo.toml", manifest);
        write_source(dir.path(), "crates/shared/src/mailbox.rs", "");
        let error = tree_has_test(dir.path(), "example", "gone").unwrap_err();
        assert!(
            error.to_string().contains("cannot resolve #[path] module"),
            "{manifest:?}: {error}"
        );
    }
}

#[test]
fn retirement_applies_across_a_sibling_crate_path_module() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(&base, "crates/example/tests/foo.rs", "#[test] fn gone() {}");
    write_source(&cand, "crates/example/tests/foo.rs", "");
    write_source(&cand, "crates/example/src/lib.rs", SIBLING_PATH_MOD);
    write_source(
        &cand,
        "crates/shared/Cargo.toml",
        "[package]\nname = 'shared'\n",
    );
    write_source(&cand, "crates/shared/src/mailbox.rs", "pub fn helper() {}");
    let diff = diff_with_retired(
        &cpl0_receipt(&["foo::gone"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("foo::gone", None)],
        &base,
        &cand,
    )
    .unwrap_or_else(|error| panic!("sibling-crate #[path] refused: {error}"));
    assert!(
        !format!("{diff:?}").contains("missing:foo::gone"),
        "{diff:?}"
    );
}

#[test]
fn retirement_refuses_when_the_path_module_target_still_has_the_test() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    let cand = dir.path().join("cand");
    write_source(
        &base,
        "crates/example/src/lib.rs",
        "#[cfg(test)] mod mailbox_tests { pub mod tests { #[test] fn gone() {} } }",
    );
    write_source(&cand, "crates/example/src/lib.rs", SIBLING_PATH_MOD);
    write_source(
        &cand,
        "crates/shared/Cargo.toml",
        "[package]\nname = 'shared'\n",
    );
    write_source(
        &cand,
        "crates/shared/src/mailbox.rs",
        "#[cfg(test)] mod tests { #[test] fn gone() {} }",
    );
    let error = diff_with_retired(
        &cpl0_receipt(&["example::mailbox_tests::tests::gone"], &[]),
        &cpl0_receipt(&[], &[]),
        &[retirement("example::mailbox_tests::tests::gone", None)],
        &base,
        &cand,
    )
    .expect_err("a test kept in the #[path] target was excused");
    assert!(
        error
            .to_string()
            .contains("still exists in candidate source"),
        "{error}"
    );
}

#[test]
fn retirement_refuses_a_path_module_target_outside_the_tree() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    write_source(
        &root,
        "crates/example/src/lib.rs",
        "#[path = \"../../../../outside.rs\"] mod outside;",
    );
    write_source(dir.path(), "outside.rs", "#[test] fn gone() {}");
    let error = tree_has_test(&root, "example", "gone").unwrap_err();
    assert!(
        error.to_string().contains("cannot resolve #[path] module"),
        "{error}"
    );
}

#[test]
fn retirement_refuses_a_path_module_target_that_declares_out_of_line_modules() {
    // An out-of-line declaration with no matching file still refuses retirement.
    let dir = path_module_fixture(SIBLING_PATH_MOD, "mod more;");
    let error = tree_has_test(dir.path(), "example", "gone").unwrap_err();
    assert!(error.to_string().contains("out-of-line modules"), "{error}");
}

#[test]
fn retirement_follows_nested_path_modules_and_refuses_unresolvable_ones() {
    let dir = path_module_fixture(SIBLING_PATH_MOD, "#[path = \"leaf.rs\"] mod leaf;");
    write_source(
        dir.path(),
        "crates/shared/src/leaf.rs",
        "#[test] fn gone() {}",
    );
    assert!(tree_has_test(dir.path(), "example", "mailbox_tests::leaf::gone").unwrap());
    assert!(!tree_has_test(dir.path(), "example", "gone").unwrap());

    let dir = path_module_fixture(SIBLING_PATH_MOD, "#[path = \"missing.rs\"] mod leaf;");
    let error = tree_has_test(dir.path(), "example", "gone").unwrap_err();
    assert!(
        error.to_string().contains("cannot resolve #[path] module"),
        "{error}"
    );
}

#[cfg(unix)]
#[test]
fn retirement_refuses_a_symlinked_path_module_target() {
    for link_dir in [false, true] {
        let dir = path_module_fixture(SIBLING_PATH_MOD, "");
        let shared = dir.path().join("crates/shared");
        std::fs::remove_file(shared.join("src/mailbox.rs")).unwrap();
        if link_dir {
            std::fs::rename(shared.join("src"), shared.join("real")).unwrap();
            write_source(&shared, "real/mailbox.rs", "");
            std::os::unix::fs::symlink(shared.join("real"), shared.join("src")).unwrap();
        } else {
            write_source(&shared, "src/real.rs", "");
            std::os::unix::fs::symlink(shared.join("src/real.rs"), shared.join("src/mailbox.rs"))
                .unwrap();
        }
        let error = tree_has_test(dir.path(), "example", "gone").unwrap_err();
        assert!(
            error.to_string().contains("cannot resolve #[path] module"),
            "{link_dir}: {error}"
        );
    }
}

#[test]
fn retirement_scan_resolves_the_real_runtime_crate() {
    // carrick-runtime builds HVF's syscall mailbox as `hvf_mailbox_tests`
    // through a sibling-crate `#[path]`: its tests must stay retirable.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = tree_has_test(&root, "carrick_runtime", "a_test_name_that_does_not_exist")
        .expect("carrick-runtime sources must resolve for test retirement");
    assert!(!found);
}

/// #2818 fixtures: a gate's record as the workflow uploads it, and one
/// trusted main push of `sha` with its artifact listing.
fn gate_record(
    sha: &str,
    receipt: &str,
    origin: carrick_xtask::ci_receipt::RecordOrigin,
    unresolved: &[(&str, &str)],
) -> carrick_xtask::ci_receipt::GateRecord {
    carrick_xtask::ci_receipt::GateRecord {
        lane: Lane::Kvm,
        candidate: sha.to_owned(),
        receipt: receipt.to_owned(),
        origin,
        unresolved: unresolved
            .iter()
            .map(|(key, base)| ((*key).to_owned(), (*base).to_owned()))
            .collect(),
    }
}
fn main_push(
    sha: &str,
    id: u64,
    status: &str,
    names: &[&str],
) -> (serde_json::Value, serde_json::Value) {
    let mut run = listed(id, status, "push", "main");
    run["head_sha"] = sha.into();
    (run, artifacts(names))
}

/// #2818 known answer: a red gate's NEW keys stay blocking on the next push,
/// whose newest receipted ancestor is that red receipt, until the base each
/// key was NEW against positively shows them fixed. Every key class carries
/// alike.
#[test]
fn a_red_gates_new_keys_stay_blocking_until_their_own_base_resolves_them() {
    use carrick_xtask::ci_receipt::{
        CarriedVerdict, GateRecord, RecordOrigin, carry_unresolved, gate_record_name,
    };
    use std::collections::BTreeMap;
    const KEEP: &str = "cpl0_fork_e2e::keep_passing";
    const BREAKS: &str = "cpl0_fork_e2e::breaks";
    const GONE: &str = "cpl0_fork_e2e::gone";
    let (m, a, b, c) = (
        "m".repeat(40),
        "a".repeat(40),
        "b".repeat(40),
        "c".repeat(40),
    );
    let receipts: BTreeMap<&str, AcceptReceipt> = [
        // Green main.
        (m.as_str(), cpl0_receipt(&[KEEP, BREAKS, GONE], &[])),
        // A breaks one test and loses another with no retirement.
        (a.as_str(), cpl0_receipt(&[KEEP, BREAKS], &[BREAKS])),
        // B is unrelated: both are still broken.
        (b.as_str(), cpl0_receipt(&[KEEP, BREAKS], &[BREAKS])),
        // C fixes the failure and restores the test.
        (c.as_str(), cpl0_receipt(&[KEEP, BREAKS, GONE], &[])),
    ]
    .into_iter()
    .collect();
    let gate = |base: &str, candidate: &str, prior: &GateRecord| {
        let fresh = diff(&receipts[base], &receipts[candidate]).unwrap();
        carry_unresolved(&fresh, base, &receipts[candidate], prior, &[], |carried| {
            diff(&receipts[carried], &receipts[candidate])
        })
    };
    let missing = format!("missing:{GONE}");
    let failure = format!("test:kvm-tests:{BREAKS}");
    let both = BTreeMap::from([(failure, m.clone()), (missing.clone(), m.clone())]);
    let receipt_of = |sha: &str| artifact_name(Lane::Kvm, sha, 1);

    // Gate A against main, which the owner seeded: two fresh keys, red.
    let seed = gate_record(&m, &receipt_of(&m), RecordOrigin::Seed, &[]);
    let at_a = gate(&m, &a, &seed);
    assert_eq!(at_a.fresh, both);
    assert!(at_a.blocks());
    let record_a = at_a.record(Lane::Kvm, &a, &receipt_of(&a));
    assert_eq!(record_a.unresolved, both);
    assert_eq!(
        (record_a.receipt.as_str(), record_a.origin),
        (receipt_of(&a).as_str(), RecordOrigin::Gate)
    );

    // Gate B's baseline is A's receipt, so its own comparison is clean: the
    // defect. The carried keys, re-checked against main, keep it red.
    assert!(
        diff(&receipts[a.as_str()], &receipts[b.as_str()])
            .unwrap()
            .new
            .is_empty()
    );
    let at_b = gate(&a, &b, &record_a);
    assert_eq!(
        at_b,
        CarriedVerdict {
            carried: both.clone(),
            ..CarriedVerdict::default()
        }
    );
    assert!(at_b.blocks());
    let record_b = at_b.record(Lane::Kvm, &b, &receipt_of(&b));
    assert_eq!(record_b.unresolved, both, "each key keeps its first base");

    // C fixes both: resolved against main, green, and nothing left to carry.
    let at_c = gate(&b, &c, &record_b);
    assert_eq!(at_c.resolved, both);
    assert!(!at_c.blocks());
    assert!(
        at_c.record(Lane::Kvm, &c, &receipt_of(&c))
            .unresolved
            .is_empty()
    );

    // The record round-trips as the artifact the next gate reads.
    let json = serde_json::to_string(&record_b).unwrap();
    assert!(json.contains("\"lane\":\"kvm\""), "{json}");
    assert!(json.contains("\"origin\":\"gate\""), "{json}");
    assert_eq!(serde_json::from_str::<GateRecord>(&json).unwrap(), record_b);
    assert_eq!(
        gate_record_name(Lane::Kvm, &b, 2),
        format!("gate-kvm-{b}-2")
    );
}

/// #2818: the record the workflow writes itself, for a push whose baseline
/// xtask predates carrying (and passed) or for an owner seed, parses as the
/// gate's own record type. The JSON is the workflow's template.
#[test]
fn the_workflow_written_records_parse_as_gate_records() {
    use carrick_xtask::ci_receipt::{GateRecord, RecordOrigin};
    let sha = "d".repeat(40);
    for (origin, word) in [
        (RecordOrigin::Predates, "predates"),
        (RecordOrigin::Seed, "seed"),
    ] {
        let receipt = artifact_name(Lane::El1Native, &sha, 3);
        let json = format!(
            "{{\"lane\":\"el1-native\",\"candidate\":\"{sha}\",\"receipt\":\"{receipt}\",\"origin\":\"{word}\",\"unresolved\":{{}}}}"
        );
        let record: GateRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(
            (
                record.lane,
                record.origin,
                record.receipt,
                record.unresolved.len()
            ),
            (Lane::El1Native, origin, receipt, 0)
        );
    }
}

/// #2818: a receipt is a baseline only once its own gate judged it. The
/// record must come from the receipt's run and name that exact receipt; a
/// run still going is Pending; a record for another commit or lane is a
/// broken invariant, never trusted.
#[test]
fn a_receipt_is_a_baseline_only_once_its_own_gate_judged_it() {
    use carrick_xtask::ci_receipt::{
        GateRecord, Judged, ReceiptError, RecordOrigin, gate_record_name, judged_decision,
    };
    let sha = "d".repeat(40);
    let first = artifact_name(Lane::Kvm, &sha, 1);
    let second = artifact_name(Lane::Kvm, &sha, 2);
    let record_1 = gate_record_name(Lane::Kvm, &sha, 1);
    let record_2 = gate_record_name(Lane::Kvm, &sha, 2);
    let judged = |receipt: &str| gate_record(&sha, receipt, RecordOrigin::Gate, &[]);
    let decide = |runs: &[(serde_json::Value, serde_json::Value)], record: GateRecord| {
        judged_decision(runs, Lane::Kvm, &sha, |_, _| Ok(record.clone()))
    };
    let never =
        |_: u64, _: &str| -> Result<GateRecord, ReceiptError> { panic!("no record to fetch") };

    // A receipt alone is not judged; its gate may still upload.
    let alone = |status| [main_push(&sha, 7, status, &[&first])];
    assert_eq!(
        judged_decision(&alone("in_progress"), Lane::Kvm, &sha, never).unwrap(),
        Judged::Pending
    );
    assert_eq!(
        judged_decision(&alone("completed"), Lane::Kvm, &sha, never).unwrap(),
        Judged::Missing
    );
    // The record that judged the newest receipt makes it a baseline.
    let found = decide(
        &[main_push(&sha, 7, "completed", &[&first, &record_1])],
        judged(&first),
    )
    .unwrap();
    assert_eq!(
        found,
        Judged::Found {
            run: 7,
            receipt: first.clone(),
            record: judged(&first),
        }
    );
    assert_eq!(found.baseline(), Baseline::Found(7, first.clone()));
    // A tests re-run published a newer receipt the old record never judged:
    // the base is the receipt the record judged, still published by its run
    // (#3234), never the newer unjudged one.
    let rerun = |status| [main_push(&sha, 7, status, &[&first, &second, &record_1])];
    for status in ["completed", "in_progress"] {
        assert_eq!(
            decide(&rerun(status), judged(&first)).unwrap(),
            Judged::Found {
                run: 7,
                receipt: first.clone(),
                record: judged(&first),
            }
        );
    }
    // A record naming a receipt its run does not publish judges nothing.
    assert_eq!(
        decide(
            &[main_push(&sha, 7, "completed", &[&first, &record_1])],
            judged(&second)
        )
        .unwrap(),
        Judged::Missing
    );
    assert_eq!(
        decide(
            &[main_push(&sha, 7, "in_progress", &[&first, &record_1])],
            judged(&second)
        )
        .unwrap(),
        Judged::Pending
    );
    // A gate-only re-run's newer record judges the same receipt.
    assert!(matches!(
        decide(
            &[main_push(
                &sha,
                7,
                "completed",
                &[&first, &record_1, &record_2]
            )],
            judged(&first)
        )
        .unwrap(),
        Judged::Found { .. }
    ));
    // A newer run with a receipt and no record never hides an older run's
    // judged receipt (#3234); the base is the older run's own receipt.
    assert_eq!(
        decide(
            &[
                main_push(&sha, 8, "completed", &[&first]),
                main_push(&sha, 7, "completed", &[&first, &record_1]),
            ],
            judged(&first)
        )
        .unwrap(),
        Judged::Found {
            run: 7,
            receipt: first.clone(),
            record: judged(&first),
        }
    );
    // An untrusted run's artifacts are never read.
    let mut pr = main_push(&sha, 9, "completed", &[&first, &record_1]);
    pr.0["event"] = "pull_request".into();
    assert_eq!(
        judged_decision(&[pr], Lane::Kvm, &sha, never).unwrap(),
        Judged::Missing
    );
    // A record for another commit or lane is refused.
    let other_commit = gate_record(&"f".repeat(40), &first, RecordOrigin::Gate, &[]);
    let other_lane = GateRecord {
        lane: Lane::El1Native,
        ..judged(&first)
    };
    for record in [other_commit, other_lane] {
        assert!(
            decide(
                &[main_push(&sha, 7, "completed", &[&first, &record_1])],
                record
            )
            .is_err()
        );
    }
}

/// #3234 re-audit P0 `seed-gate-records`: an owner dispatch of a main commit
/// publishes a newer receipt in a newer run. Unless that dispatch seeds on
/// purpose, it must not hide the push run's record: the base stays the
/// receipt the push's gate judged, with that record's carried keys. A
/// deliberate seed record is the owner's reset point and wins.
#[test]
fn a_newer_dispatch_receipt_never_hides_the_push_runs_judged_record() {
    use carrick_xtask::ci_receipt::{GateRecord, Judged, RecordOrigin, gate_record_name};
    let sha = "d".repeat(40);
    let base = "b".repeat(40);
    let key = "test:kvm-tests:cpl0_fork_e2e::carried";
    let receipt = artifact_name(Lane::Kvm, &sha, 1);
    let record_1 = gate_record_name(Lane::Kvm, &sha, 1);
    let carried = gate_record(&sha, &receipt, RecordOrigin::Gate, &[(key, &base)]);
    let seed = gate_record(&sha, &receipt, RecordOrigin::Seed, &[]);
    let push = main_push(&sha, 7, "completed", &[&receipt, &record_1]);
    let dispatch = |status: &str, names: &[&str]| {
        let mut run = listed(9, status, "workflow_dispatch", "main");
        run["head_sha"] = sha.as_str().into();
        (run, artifacts(names))
    };
    let decide = |runs: &[(serde_json::Value, serde_json::Value)]| {
        carrick_xtask::ci_receipt::judged_decision(runs, Lane::Kvm, &sha, |run, name| {
            assert_eq!(name, record_1);
            Ok::<GateRecord, carrick_xtask::ci_receipt::ReceiptError>(match run {
                7 => carried.clone(),
                9 => seed.clone(),
                other => panic!("no record in run {other}"),
            })
        })
        .unwrap()
    };
    let from_push = Judged::Found {
        run: 7,
        receipt: receipt.clone(),
        record: carried.clone(),
    };
    // A routine dispatch, finished or still going, publishes only a receipt:
    // the push run's judged receipt and its carried key stay the base.
    for status in ["completed", "in_progress"] {
        let found = decide(&[dispatch(status, &[&receipt]), push.clone()]);
        assert_eq!(found, from_push, "dispatch {status}");
        // The gate downloads the receipt its record judged, from its run.
        assert_eq!(found.baseline(), Baseline::Found(7, receipt.clone()));
    }
    // A deliberate seed is the owner's reset point.
    assert_eq!(
        decide(&[dispatch("completed", &[&receipt, &record_1]), push.clone()]),
        Judged::Found {
            run: 9,
            receipt: receipt.clone(),
            record: seed.clone(),
        }
    );
}

/// #2818: a key that vanished from its base's comparison resolves only on
/// positive evidence. A deleted, ignored, cfg-gated or NOT-RUN test also
/// vanishes, and must stay carried; a passing run or a verified retirement
/// resolves it.
#[test]
fn a_carried_key_resolves_only_on_positive_evidence() {
    use carrick_xtask::ci_receipt::{RecordOrigin, carry_unresolved, positively_resolved};
    const KEEP: &str = "cpl0_fork_e2e::keep_passing";
    const FLIPS: &str = "cpl0_fork_e2e::flips";
    let (m, red, cand) = ("m".repeat(40), "a".repeat(40), "c".repeat(40));
    let failure = format!("test:kvm-tests:{FLIPS}");
    let missing = format!("missing:{FLIPS}");
    let main = cpl0_receipt(&[KEEP, FLIPS], &[]);
    let prior = gate_record(
        &red,
        &artifact_name(Lane::Kvm, &red, 1),
        RecordOrigin::Gate,
        &[(&failure, &m), (&missing, &m)],
    );
    let carried_through = |candidate: &AcceptReceipt| {
        // This gate's own base is the red receipt, which also fails FLIPS.
        let fresh = diff(&cpl0_receipt(&[KEEP, FLIPS], &[FLIPS]), candidate).unwrap();
        carry_unresolved(&fresh, &red, candidate, &prior, &[], |base| {
            assert_eq!(base, m);
            diff(&main, candidate)
        })
    };

    // Deleted (or ignored, or cfg-gated): the test never started.
    let deleted = cpl0_receipt(&[KEEP], &[]);
    // NOT-RUN after the binary budget expired.
    let mut not_run = cpl0_receipt(&[KEEP], &[]);
    not_run.steps[0].not_run_tests = vec![FLIPS.into()];
    for candidate in [&deleted, &not_run] {
        let verdict = carried_through(candidate);
        assert!(verdict.resolved.is_empty(), "{verdict:?}");
        assert!(verdict.carried.contains_key(&failure), "{verdict:?}");
        assert!(verdict.blocks());
        assert!(
            verdict.notes.iter().any(|n| n.contains(&failure)),
            "{verdict:?}"
        );
    }
    // A test listed as started and also NOT-RUN never counts as passing.
    let mut both = cpl0_receipt(&[KEEP, FLIPS], &[]);
    both.steps[0].not_run_tests = vec![FLIPS.into()];
    assert!(!positively_resolved(&failure, &both, &[]));
    assert!(!positively_resolved(&missing, &both, &[]));
    // NOT-RUN also hides the `missing:` key from the comparison itself.
    assert!(carried_through(&not_run).carried.contains_key(&missing));
    // Started in a finished binary and passed: resolved.
    let passing = cpl0_receipt(&[KEEP, FLIPS], &[]);
    let verdict = carried_through(&passing);
    assert_eq!(verdict.resolved.len(), 2, "{verdict:?}");
    assert!(!verdict.blocks());
    // Started, but its binary never finished: no evidence.
    let mut unfinished = passing.clone();
    unfinished.steps[0].finished_binaries.clear();
    assert!(!positively_resolved(&failure, &unfinished, &[]));
    // A verified retirement is evidence; an unverified absence is not.
    assert!(positively_resolved(&failure, &deleted, &[FLIPS.into()]));
    assert!(positively_resolved(&missing, &deleted, &[FLIPS.into()]));
    assert!(!positively_resolved(&failure, &deleted, &[]));
    assert!(!positively_resolved(
        &format!("test:kvm-tests:deadline:{FLIPS}"),
        &not_run,
        &[]
    ));
    let _ = cand;
}

#[test]
fn an_unfinished_binary_requires_a_matching_finish() {
    use carrick_xtask::ci_receipt::positively_resolved;
    let mut candidate = cpl0_receipt(&[], &[]);
    let key = "unfinished:other_binary";
    assert!(
        !positively_resolved(key, &candidate, &[]),
        "an unrelated binary finish resolved the carried key"
    );
    candidate.steps[0]
        .finished_binaries
        .push("other_binary".into());
    assert!(positively_resolved(key, &candidate, &[]));
}

#[test]
fn only_known_receipt_properties_resolve_by_absence() {
    use carrick_xtask::ci_receipt::positively_resolved;
    let candidate = cpl0_receipt(&[], &[]);
    for key in [
        "step:kvm-tests",
        "unitemized:kvm-tests:abort",
        "probe:kvm-tests:fork",
        "leak:kvm-tests",
        "not-run:kvm-tests:step skipped",
        "cleanup-unknown:kvm-tests",
        "dirty-checkout",
        "binary-changed",
    ] {
        assert!(positively_resolved(key, &candidate, &[]), "{key}");
    }
    for key in [
        "test:kvm-tests",
        "test:kvm-tests:bin::absent",
        "future:unknown",
    ] {
        assert!(
            !positively_resolved(key, &candidate, &[]),
            "{key} must not resolve by absence"
        );
    }
}

/// #2818: acceptance applies before any re-check and before the base bound,
/// and a base that can't be re-checked, or too many bases, keep their keys
/// carried, red, and in the record rather than failing without one.
#[test]
fn accepted_failures_apply_first_and_an_unreadable_or_wide_prior_stays_carried() {
    use carrick_xtask::ci_receipt::{
        AcceptedFailure, MAX_CARRIED_BASES, ReceiptDiff, ReceiptError, RecordOrigin,
        carry_unresolved, parse_accepted_failures,
    };
    use std::collections::BTreeMap;
    let accepted = parse_accepted_failures(
        "[[accepted]]\nkey = \"kvm::carried\"\nissue = 2818\nreason = \"tracked\"\n\n[[accepted]]\nkey = \"kvm::inert\"\nissue = 2818\nreason = \"stale\"\n",
        Path::new(".github/accepted-failures.toml"),
    )
    .unwrap();
    assert_eq!(
        accepted[0],
        AcceptedFailure {
            key: "kvm::carried".into(),
            issue: 2818,
            reason: "tracked".into(),
        }
    );
    for bad in [
        "[[accepted]]\nkey = \"\"\nissue = 1\nreason = \"r\"\n",
        "[[accepted]]\nkey = \"k\"\nissue = 0\nreason = \"r\"\n",
        "[[accepted]]\nkey = \"k\"\nissue = 1\nreason = \"r\"\n[[accepted]]\nkey = \"k\"\nissue = 2\nreason = \"r\"\n",
        "[[accepted]]\nkey = \"k\"\nissue = 1\nreason = \"r\"\nextra = 1\n",
    ] {
        assert!(
            parse_accepted_failures(bad, Path::new("a.toml")).is_err(),
            "{bad}"
        );
    }
    let (base, gone) = ("0".repeat(40), "9".repeat(40));
    let candidate = cpl0_receipt(&[], &[]);
    let diff_of = |new: &[&str]| ReceiptDiff {
        new: new.iter().map(|k| (*k).to_owned()).collect(),
        fixed: vec![],
        warnings: vec![],
        retired: vec![],
    };
    let unreadable = |carried: &str| -> Result<ReceiptDiff, ReceiptError> {
        Err(ReceiptError::Baseline(format!(
            "{carried}'s receipt expired"
        )))
    };

    // The accepted key's base is unreadable: it is never re-checked.
    let record = gate_record(
        &"1".repeat(40),
        "receipt-kvm-x-1",
        RecordOrigin::Gate,
        &[("kvm::carried", &gone)],
    );
    let verdict = carry_unresolved(
        &diff_of(&["kvm::carried", "kvm::fresh"]),
        &base,
        &candidate,
        &record,
        &accepted,
        |_| panic!("an accepted key is never re-checked"),
    );
    assert_eq!(
        verdict.accepted,
        BTreeMap::from([("kvm::carried".to_owned(), gone.clone())])
    );
    assert!(verdict.carried.is_empty());
    assert_eq!(
        verdict.fresh,
        BTreeMap::from([
            ("kvm::carried".to_owned(), base.clone()),
            ("kvm::fresh".to_owned(), base.clone())
        ]),
        "an acceptance never hides a fresh NEW key"
    );
    assert_eq!(verdict.warnings.len(), 1);
    assert!(verdict.warnings[0].contains("kvm::inert"));

    // Unaccepted, the same unreadable base keeps its key carried and red.
    let verdict = carry_unresolved(&diff_of(&[]), &base, &candidate, &record, &[], unreadable);
    assert_eq!(
        verdict.carried,
        BTreeMap::from([("kvm::carried".to_owned(), gone.clone())])
    );
    assert!(
        verdict.notes.iter().any(|n| n.contains("expired")),
        "{verdict:?}"
    );
    assert_eq!(
        verdict.record(Lane::Kvm, "x", "r").unresolved.len(),
        1,
        "the record keeps the key"
    );

    // One base past the bound: the fixed keys drain across two gates.
    let wide: Vec<(String, String)> = (0..=MAX_CARRIED_BASES)
        .map(|n| (format!("step:t{n}"), format!("{n}").repeat(40)))
        .collect();
    let wide_pairs: Vec<(&str, &str)> =
        wide.iter().map(|(k, b)| (k.as_str(), b.as_str())).collect();
    let wide_record = gate_record(&"1".repeat(40), "r", RecordOrigin::Gate, &wide_pairs);
    let check = |prior| {
        carry_unresolved(&diff_of(&[]), &base, &candidate, prior, &[], |_| {
            Ok(diff_of(&[]))
        })
    };
    let verdict = check(&wide_record);
    assert_eq!(
        verdict.resolved.len(),
        MAX_CARRIED_BASES,
        "first gate resolves four bases"
    );
    assert_eq!(
        verdict.carried,
        BTreeMap::from([wide[MAX_CARRIED_BASES].clone()])
    );
    assert!(verdict.blocks());
    assert!(verdict.notes.iter().any(|n| n.contains("exceed the bound")));
    let next = check(&verdict.record(Lane::Kvm, "x", "r"));
    assert_eq!(next.resolved.len(), 1);
    assert!(next.record(Lane::Kvm, "y", "r").unresolved.is_empty());
    // Accepting one base's key brings it back within the bound.
    let accept_t0 = parse_accepted_failures(
        "[[accepted]]\nkey = \"step:t0\"\nissue = 2818\nreason = \"tracked\"\n",
        Path::new("a.toml"),
    )
    .unwrap();
    let mut rechecked = 0;
    let verdict = carry_unresolved(
        &diff_of(&[]),
        &base,
        &candidate,
        &wide_record,
        &accept_t0,
        |_| {
            rechecked += 1;
            Ok(diff_of(&[]))
        },
    );
    assert_eq!(rechecked, MAX_CARRIED_BASES);
    assert_eq!(verdict.accepted.len(), 1);
    assert!(
        verdict
            .notes
            .iter()
            .all(|n| !n.contains("exceed the bound"))
    );
}

/// #2818: the checked-in accepted-failures file parses.
#[test]
fn the_checked_in_accepted_failures_file_parses() {
    use carrick_xtask::ci_receipt::{ACCEPTED_FAILURES_PATH, parse_accepted_failures};
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let path = root.join(ACCEPTED_FAILURES_PATH);
    let raw = std::fs::read_to_string(&path).expect("the accepted-failures file exists");
    parse_accepted_failures(&raw, &path).expect("the accepted-failures file is valid");
}

/// #2818: a key NEW against this gate's base that an earlier gate already
/// carries is one carried key with its first base, never also fresh against
/// the newer base, so the record and the summary name the base it first
/// failed on.
#[test]
fn a_key_both_fresh_and_carried_is_carried_once_against_its_first_base() {
    use carrick_xtask::ci_receipt::{CarriedVerdict, ReceiptDiff, RecordOrigin, carry_unresolved};
    use std::collections::BTreeMap;
    let (first, base, candidate) = ("1".repeat(40), "2".repeat(40), "3".repeat(40));
    let key = "test:kvm-tests:x86_kvm_run::flips".to_owned();
    let new_with_key = || ReceiptDiff {
        new: vec![key.clone()],
        fixed: Vec::new(),
        warnings: Vec::new(),
        retired: Vec::new(),
    };
    let prior = gate_record(&base, "r", RecordOrigin::Gate, &[(&key, &first)]);
    let verdict = carry_unresolved(
        &new_with_key(),
        &base,
        &cpl0_receipt(&[], &[]),
        &prior,
        &[],
        |carried| {
            assert_eq!(carried, first);
            Ok(new_with_key())
        },
    );
    let once = BTreeMap::from([(key.clone(), first.clone())]);
    assert_eq!(
        verdict,
        CarriedVerdict {
            carried: once.clone(),
            ..CarriedVerdict::default()
        }
    );
    assert_eq!(verdict.record(Lane::Kvm, &candidate, "r").unresolved, once);
}

/// #3664: the receipt gate runs the receipted baseline's xtask against the
/// candidate's sources. A candidate that registers a new test lane in its own
/// `test_lanes.rs` and assigns a target to it must not be rejected because the
/// older, trusted baseline registry does not know that lane yet. Driven
/// through the exact `ci-receipt gate --lane el1-native --base-sha ...`
/// invocation of ci.yml's `el1-native-gate`, which archives both trees from
/// git. The existing required lane keeps its census: a candidate receipt that
/// starts zero host tests is still NEW.
mod foreign_lane_gate {
    use super::*;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    /// A lane name no shipped registry has: the candidate defines it.
    const NEW_LANE: &str = "soft-x86-fixture";

    #[test]
    fn el1_native_gate_accepts_a_lane_the_candidate_defines() {
        assert!(
            carrick_xtask::test_lanes::lane_of(NEW_LANE).is_none(),
            "fixture lane must be unknown to the gate's own registry"
        );
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("baseline");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        write(
            &repo,
            "crates/carrick-el1-linux/Cargo.toml",
            "[package]\nname = \"carrick-el1-linux\"\nversion = \"0.0.0\"\n",
        );
        write(
            &repo,
            "crates/carrick-el1-linux/src/lib.rs",
            "#[test]\nfn native() {}\n",
        );
        write(
            &repo,
            "crates/carrick-cli/Cargo.toml",
            "[package]\nname = \"carrick-cli\"\nversion = \"0.0.0\"\n\n\
             [package.metadata.carrick.test-lanes]\nx86_kvm_run = \"kvm\"\n",
        );
        write(&repo, "crates/carrick-cli/src/lib.rs", "pub fn f() {}\n");
        write(
            &repo,
            "crates/carrick-cli/tests/x86_kvm_run.rs",
            "#[test]\nfn kvm() {}\n",
        );
        git(&repo, &["add", "crates"]);
        git(&repo, &["commit", "-q", "-m", "base"]);
        let base_sha = git(&repo, &["rev-parse", "HEAD"]);

        // The candidate registers a lane (in its own xtask, not modelled here)
        // and maps a new test target to it, as #3604 does.
        write(
            &repo,
            "crates/carrick-cli/Cargo.toml",
            &format!(
                "[package]\nname = \"carrick-cli\"\nversion = \"0.0.0\"\n\n\
                 [package.metadata.carrick.test-lanes]\nx86_kvm_run = \"kvm\"\n\
                 x86_soft_run = \"{NEW_LANE}\"\n"
            ),
        );
        write(
            &repo,
            "crates/carrick-cli/tests/x86_soft_run.rs",
            "#[test]\nfn soft() {}\n",
        );
        git(&repo, &["add", "crates"]);
        git(&repo, &["commit", "-q", "-m", "candidate adds a lane"]);
        let candidate_sha = git(&repo, &["rev-parse", "HEAD"]);

        let mut trusted = run("push", "main", ".github/workflows/kernel-runtime.yml");
        trusted["id"] = 301.into();
        trusted["head_sha"] = base_sha.clone().into();
        trusted["status"] = "completed".into();
        trusted["artifacts"] = serde_json::json!([
            {"name": format!("receipt-el1-native-{base_sha}-1"), "expired": false}
        ]);
        let api_fixture = temp.path().join("api.json");
        std::fs::write(&api_fixture, serde_json::to_vec(&[trusted]).unwrap()).unwrap();

        let el1 = |head: &str, started: &[&str]| {
            let mut s = step("el1-native-tests", true, &[]);
            s.command = "cargo test -p carrick-el1-linux --lib".into();
            s.started_tests = started.iter().map(|t| (*t).to_owned()).collect();
            let mut r = receipt(vec![s]);
            r.head = head.to_owned();
            r.phase = "host".into();
            r.profile = "el1-native".into();
            r.overall = "PASS".into();
            r
        };
        let base_receipt_path = temp.path().join("base-receipt.json");
        std::fs::write(
            &base_receipt_path,
            serde_json::to_vec(&el1(&base_sha, &["carrick_el1_linux::native"])).unwrap(),
        )
        .unwrap();

        let bin = temp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        carrick_test_support::executable::write_executable(
            bin.join("gh"),
            r#"#!/usr/bin/env python3
import json, os, pathlib, shutil, sys
args = sys.argv[1:]
if args[:2] == ["run", "download"]:
    dest = pathlib.Path(args[args.index("--dir") + 1])
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(os.environ["BASE_RECEIPT_FILE"], dest / "receipt.json")
    raise SystemExit(0)
rows = json.loads(pathlib.Path(os.environ["RECEIPT_API_FIXTURE"]).read_text())
endpoint = args[-1]
if "/runs?head_sha=" in endpoint:
    sha = endpoint.split("head_sha=")[1].split("&")[0]
    print(json.dumps({"workflow_runs": [r for r in rows if r["head_sha"] == sha]}))
elif "/artifacts?" in endpoint:
    rid = int(endpoint.split("/runs/")[1].split("/")[0])
    row = next(r for r in rows if r["id"] == rid)
    print(json.dumps({"artifacts": row["artifacts"]}))
else:
    raise SystemExit(f"unexpected gh invocation: {args}")
"#,
        );
        let path_env = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

        let run_gate = |started: &[&str]| {
            let cand_dir = tempfile::tempdir().unwrap();
            let artifact = cand_dir
                .path()
                .join(format!("receipt-el1-native-{candidate_sha}-1"));
            std::fs::create_dir_all(&artifact).unwrap();
            std::fs::write(
                artifact.join("receipt.json"),
                serde_json::to_vec(&el1(&candidate_sha, started)).unwrap(),
            )
            .unwrap();
            let dl_dir = tempfile::tempdir().unwrap();
            Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
                .current_dir(&repo)
                .args(["ci-receipt", "gate", "--lane", "el1-native"])
                .args(["--base-sha", &base_sha, "--candidate-dir"])
                .arg(cand_dir.path())
                .args(["--candidate-sha", &candidate_sha, "--run-attempt", "1"])
                .arg("--download-dir")
                .arg(dl_dir.path())
                .args(["--wait-minutes", "0"])
                .env("PATH", &path_env)
                .env("RECEIPT_API_FIXTURE", &api_fixture)
                .env("BASE_RECEIPT_FILE", &base_receipt_path)
                .output()
                .unwrap()
        };

        let accepted = run_gate(&["carrick_el1_linux::native"]);
        let stdout = String::from_utf8_lossy(&accepted.stdout);
        let stderr = String::from_utf8_lossy(&accepted.stderr);
        assert!(
            accepted.status.success(),
            "a candidate-defined lane must not fail the gate\nstdout={stdout}\nstderr={stderr}"
        );
        assert!(
            stdout.contains(&format!("selected baseline ancestor {base_sha}")),
            "{stdout}"
        );
        assert!(stdout.contains("0 NEW"), "{stdout}");

        // The baseline-known required lane keeps its census.
        let empty = run_gate(&[]);
        let stdout = String::from_utf8_lossy(&empty.stdout);
        assert!(!empty.status.success(), "{stdout}");
        assert!(
            stdout.contains("NEW   not-run:lane:host:zero executed tests"),
            "{stdout}"
        );

        // A tree grading its own metadata (`accept`) still rejects a lane its
        // registry does not name: there it is a typo, not a candidate's lane.
        let own = carrick_xtask::ci_receipt::lane_census(
            &el1(&candidate_sha, &["carrick_el1_linux::native"]),
            &repo,
            carrick_xtask::test_lanes::ForeignLanes::Reject,
        )
        .unwrap_err()
        .to_string();
        assert!(
            own.contains(&format!("x86_soft_run uses unknown lane `{NEW_LANE}`")),
            "{own}"
        );
    }
}

#[test]
fn select_baseline_bootstrap_writes_record_exits_nonzero_and_refuses_dirty_or_main_ref() {
    use carrick_xtask::ci_receipt::{GATE_RECORD_FILE, GateRecord, RecordOrigin, artifact_name};
    let dir = tempfile::tempdir().unwrap();
    let git_cmd = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git_cmd(&["init", "-q", "-b", "main"]);
    git_cmd(&["config", "user.email", "t@example.invalid"]);
    git_cmd(&["config", "user.name", "Test"]);
    let mut commits = Vec::with_capacity(53);
    for i in 0..53 {
        git_cmd(&["commit", "--allow-empty", "-q", "-m", &format!("c{i}")]);
        commits.push(git_cmd(&["rev-parse", "HEAD"]));
    }
    let before = &commits[51];
    let candidate = commits.last().unwrap();
    let receipt_name = artifact_name(Lane::Kvm, candidate, 1);
    let mut trusted = run("push", "main", ".github/workflows/kernel-runtime.yml");
    trusted["id"] = 77.into();
    trusted["head_sha"] = candidate.as_str().into();
    trusted["status"] = "in_progress".into();
    trusted["artifacts"] = serde_json::json!([{ "name": receipt_name, "expired": false }]);
    let fixture = dir.path().join("api.json");
    std::fs::write(&fixture, serde_json::to_vec(&[trusted]).unwrap()).unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    carrick_test_support::executable::write_executable(
        bin.join("gh"),
        r#"#!/usr/bin/env python3
import json, os, pathlib, sys
rows = json.loads(pathlib.Path(os.environ['RECEIPT_API_FIXTURE']).read_text())
endpoint = sys.argv[-1]
if '/runs?head_sha=' in endpoint:
    sha = endpoint.split('head_sha=')[1].split('&')[0]
    print(json.dumps({'workflow_runs': [r for r in rows if r['head_sha'] == sha]}))
elif '/artifacts?' in endpoint:
    rid = int(endpoint.split('/runs/')[1].split('/')[0])
    row = next(r for r in rows if r['id'] == rid)
    print(json.dumps({'artifacts': row['artifacts']}))
else:
    raise SystemExit(f'unexpected gh request: {endpoint}')
"#,
    );
    let path_env = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

    let run_cli = |clean_tree: bool, run_id: &str| {
        let work = tempfile::tempdir().unwrap();
        let cand_dir = work.path().join("candidate");
        let rec_dir = work.path().join("gate-record");
        let artifact = cand_dir.join(&receipt_name);
        std::fs::create_dir_all(&artifact).unwrap();
        let mut r = cpl0_receipt(&["cpl0_fork_e2e::fails"], &["cpl0_fork_e2e::fails"]);
        r.head = candidate.clone();
        r.clean_tree = clean_tree;
        std::fs::write(
            artifact.join("receipt.json"),
            serde_json::to_vec(&r).unwrap(),
        )
        .unwrap();
        let summary = work.path().join("summary.md");
        let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .args(["ci-receipt", "select-baseline", "--lane", "kvm"])
            .args(["--before-sha", before, "--candidate-sha", candidate])
            .args(["--wait-minutes", "0", "--poll-seconds", "0"])
            .args(["--require-gate-record", "--run-attempt", "1"])
            .arg("--history-dir")
            .arg(dir.path())
            .arg("--candidate-dir")
            .arg(&cand_dir)
            .arg("--bootstrap-record-dir")
            .arg(&rec_dir)
            .env("PATH", &path_env)
            .env("RECEIPT_API_FIXTURE", &fixture)
            .env("GITHUB_STEP_SUMMARY", &summary)
            .env("GITHUB_RUN_ID", run_id)
            .output()
            .unwrap();
        let rec_path = rec_dir.join(GATE_RECORD_FILE);
        let record = rec_path.exists().then(|| {
            serde_json::from_slice::<GateRecord>(&std::fs::read(&rec_path).unwrap()).unwrap()
        });
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            std::fs::read_to_string(&summary).unwrap_or_default(),
            record,
        )
    };

    // Clean trusted push on a 50+ commit gap: exits nonzero, writes summary + bootstrap record.
    let (ok, stdout, summary, record) = run_cli(true, "77");
    assert!(!ok);
    assert!(
        stdout.contains("::error title=Baseline walk limit::"),
        "{stdout}"
    );
    assert!(
        summary.contains("population changes inside the gap cannot be checked")
            && summary.contains("50"),
        "{summary}"
    );
    let record = record.expect("bootstrap record written");
    assert_eq!(record.origin, RecordOrigin::Bootstrap);
    assert_eq!(record.candidate, *candidate);
    assert_eq!(record.receipt, receipt_name);
    assert_eq!(
        record
            .unresolved
            .get("test:kvm-tests:cpl0_fork_e2e::fails")
            .map(String::as_str),
        Some(candidate.as_str())
    );

    // Dirty checkout refuses to write a bootstrap record and still exits nonzero.
    let (ok, stdout, _, record) = run_cli(false, "77");
    assert!(!ok);
    assert!(stdout.contains("candidate checkout is dirty"), "{stdout}");
    assert!(record.is_none());

    // Wrong GITHUB_RUN_ID refuses to write a bootstrap record.
    let (ok, stdout, _, record) = run_cli(true, "88");
    assert!(!ok);
    assert!(stdout.contains("Bootstrap record refused"), "{stdout}");
    assert!(record.is_none());

    // PR / merge-group mode (--main-ref) cannot pass --bootstrap-record-dir.
    let pr = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args(["ci-receipt", "select-baseline", "--lane", "el1-native"])
        .args([
            "--main-ref",
            "refs/heads/main",
            "--candidate-sha",
            candidate,
        ])
        .args([
            "--bootstrap-record-dir",
            "/tmp/unused",
            "--candidate-dir",
            "/tmp/unused",
            "--run-attempt",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!pr.status.success());
}

mod retired_full_path_gate_tests {
    use super::*;

    const PR4143_RECORD_NAME: &str =
        "carrick_vmm_kvm--trap_engine--execve_tests--execve_into_clears_gprs.toml";
    fn pr4143_record_toml() -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../")
            .join(RETIRED_TESTS_DIR)
            .join(PR4143_RECORD_NAME);
        std::fs::read_to_string(&path).unwrap()
    }
    const PR4143_OLD: &str = "carrick_vmm_kvm::trap_engine::execve_tests::execve_into_clears_gprs";
    const PR4143_NEW: &str =
        "carrick_vmm_kvm::kvm_aarch64_engine::execve_tests::execve_into_clears_gprs";
    const KVM_MANIFEST: &str = "[package]\nname = \"carrick-vmm-kvm\"\nversion = \"0.0.0\"\n\n\
        [lib]\nname = \"carrick_vmm_kvm\"\npath = \"src/lib.rs\"\n\n\
        [package.metadata.carrick.test-lanes]\n\"*\" = \"kvm\"\n";
    const CPL0_INITIAL_MM_MACRO: &str = "\
macro_rules! reservation_shape_witness {
    ($name:ident) => {
        #[test]
        fn $name() {}
    };
}
reservation_shape_witness!(production_mprotect_commits_inside_a_gib_noreserve_reservation);
";

    fn git(root: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    fn kvm_receipt(head: &str, started: &[&str]) -> AcceptReceipt {
        let mut s = step("kvm-tests", true, &[]);
        s.command = "cargo test -p carrick-vmm-kvm --lib --test cpl0_initial_mm".into();
        let mut all_started: Vec<String> = started.iter().map(|t| (*t).to_owned()).collect();
        all_started.push(
            "cpl0_initial_mm::production_mprotect_commits_inside_a_gib_noreserve_reservation"
                .into(),
        );
        s.started_tests = all_started;
        s.finished_binaries = vec!["carrick_vmm_kvm".into(), "cpl0_initial_mm".into()];
        let mut r = receipt(vec![s]);
        r.head = head.to_owned();
        r.phase = "host".into();
        r.profile = "kvm".into();
        r.overall = "PASS".into();
        r
    }

    fn run_kvm_gate(cand_files: &[(&str, &str)], cand_started: &[&str]) -> std::process::Output {
        run_kvm_gate_with_base(&[PR4143_OLD], cand_files, cand_started)
    }

    fn run_kvm_gate_with_base(
        base_started: &[&str],
        cand_files: &[(&str, &str)],
        cand_started: &[&str],
    ) -> std::process::Output {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        write(&repo, "crates/carrick-vmm-kvm/Cargo.toml", KVM_MANIFEST);
        write(
            &repo,
            "crates/carrick-vmm-kvm/src/lib.rs",
            "#[cfg(target_arch = \"aarch64\")]\npub mod trap_engine;\n",
        );
        write(
            &repo,
            "crates/carrick-vmm-kvm/src/trap_engine.rs",
            "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n",
        );
        write(
            &repo,
            "crates/carrick-vmm-kvm/tests/cpl0_initial_mm.rs",
            CPL0_INITIAL_MM_MACRO,
        );
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "base"]);
        let base_sha = git(&repo, &["rev-parse", "HEAD"]);

        std::fs::remove_file(repo.join("crates/carrick-vmm-kvm/src/trap_engine.rs")).unwrap();
        write(
            &repo,
            &format!("{RETIRED_TESTS_DIR}/{PR4143_RECORD_NAME}"),
            &pr4143_record_toml(),
        );
        for (rel, body) in cand_files {
            write(&repo, rel, body);
        }
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-q", "-m", "candidate"]);
        let candidate_sha = git(&repo, &["rev-parse", "HEAD"]);

        let base_receipt_path = temp.path().join("base-receipt.json");
        std::fs::write(
            &base_receipt_path,
            serde_json::to_vec(&kvm_receipt(&base_sha, base_started)).unwrap(),
        )
        .unwrap();

        let cand_dir = temp.path().join("cand");
        let artifact = cand_dir.join(format!("receipt-kvm-{candidate_sha}-1"));
        std::fs::create_dir_all(&artifact).unwrap();
        std::fs::write(
            artifact.join("receipt.json"),
            serde_json::to_vec(&kvm_receipt(&candidate_sha, cand_started)).unwrap(),
        )
        .unwrap();

        let api_fixture = temp.path().join("api.json");
        std::fs::write(
            &api_fixture,
            serde_json::to_vec(&[serde_json::json!({
                "id": 4143,
                "event": "push",
                "head_branch": "main",
                "head_sha": base_sha,
                "path": ".github/workflows/kernel-runtime.yml",
                "status": "completed",
                "repository": {"full_name": "carrick-sh/carrick"},
                "head_repository": {"full_name": "carrick-sh/carrick"},
                "artifacts": [
                    {"name": format!("receipt-kvm-{base_sha}-1"), "expired": false}
                ]
            })])
            .unwrap(),
        )
        .unwrap();

        let bin = temp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        carrick_test_support::executable::write_executable(
            bin.join("gh"),
            r#"#!/usr/bin/env python3
import json, os, pathlib, shutil, sys
args = sys.argv[1:]
if args[:2] == ["run", "download"]:
    dest = pathlib.Path(args[args.index("--dir") + 1])
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(os.environ["BASE_RECEIPT_FILE"], dest / "receipt.json")
    raise SystemExit(0)
rows = json.loads(pathlib.Path(os.environ["RECEIPT_API_FIXTURE"]).read_text())
endpoint = args[-1]
if "/runs?head_sha=" in endpoint:
    sha = endpoint.split("head_sha=")[1].split("&")[0]
    print(json.dumps({"workflow_runs": [r for r in rows if r["head_sha"] == sha]}))
elif "/artifacts?" in endpoint:
    rid = int(endpoint.split("/runs/")[1].split("/")[0])
    row = next(r for r in rows if r["id"] == rid)
    print(json.dumps({"artifacts": row["artifacts"]}))
else:
    raise SystemExit(f"unexpected gh invocation: {args}")
"#,
        );
        let path_env = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        let dl_dir = temp.path().join("dl");

        Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .current_dir(&repo)
            .args(["ci-receipt", "gate", "--lane", "kvm"])
            .args(["--base-sha", &base_sha, "--candidate-dir"])
            .arg(&cand_dir)
            .args(["--candidate-sha", &candidate_sha, "--run-attempt", "1"])
            .arg("--download-dir")
            .arg(&dl_dir)
            .args(["--wait-minutes", "0"])
            .env("PATH", &path_env)
            .env("RECEIPT_API_FIXTURE", &api_fixture)
            .env("BASE_RECEIPT_FILE", &base_receipt_path)
            .output()
            .unwrap()
    }

    #[test]
    fn pr4143_moved_test_with_only_replaced_by_present_passes_ci_receipt_gate() {
        let out = run_kvm_gate(
            &[
                (
                    "crates/carrick-vmm-kvm/src/lib.rs",
                    "#[cfg(target_arch = \"aarch64\")]\npub mod kvm_aarch64_engine;\n",
                ),
                (
                    "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                    "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {\n        eprintln!(\"SKIP execve_into_clears_gprs: no /dev/kvm\");\n    }\n}\n",
                ),
            ],
            &[PR4143_NEW],
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "moved retired test must pass ci-receipt gate\nstdout={stdout}\nstderr={stderr}"
        );
        assert!(stdout.contains("0 NEW"), "stdout={stdout}");
    }

    #[test]
    fn pr4143_retired_test_still_present_at_full_path_is_caught_by_ci_receipt_gate() {
        let moved_engine = "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n";
        let cases: &[(&str, &[(&str, &str)])] = &[
            (
                "direct_still_present",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(target_arch = \"aarch64\")]\npub mod kvm_aarch64_engine;\n#[cfg(target_arch = \"aarch64\")]\npub mod trap_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/trap_engine.rs",
                        "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n",
                    ),
                ],
            ),
            (
                "macro_arg_at_root_prefix",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\nmacro_rules! make_execve {\n    ($n:ident) => { mod trap_engine { mod execve_tests { #[test] fn $n() {} } } };\n}\nmake_execve!(execve_into_clears_gprs);\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                ],
            ),
            (
                "macro_body_hardcoded_invoked_at_module_prefix",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\npub mod trap_engine;\nmacro_rules! make_execve {\n    () => { mod execve_tests { #[test] fn execve_into_clears_gprs() {} } };\n}\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/trap_engine.rs",
                        "crate::make_execve!();\n",
                    ),
                ],
            ),
            (
                "included_macro_at_module_prefix",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\npub mod trap_engine;\nmacro_rules! make_execve {\n    ($n:ident) => { mod execve_tests { #[test] fn $n() {} } };\n}\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/trap_engine.rs",
                        "include!(\"gen_execve.rs\");\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/gen_execve.rs",
                        "crate::make_execve!(execve_into_clears_gprs);\n",
                    ),
                ],
            ),
        ];
        for (name, files) in cases {
            let out = run_kvm_gate(files, &[PR4143_NEW]);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "{name}: retired test still present must fail\nstdout={stdout}\nstderr={stderr}"
            );
            assert!(
                stderr.contains("still exists in candidate source"),
                "{name}: expected still-exists error\nstdout={stdout}\nstderr={stderr}"
            );
        }
    }

    #[test]
    fn pr4143_macro_declared_module_is_refused_by_ci_receipt_gate() {
        type MacroModuleCase<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);
        let moved_engine = "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n";
        let ignored_trap = "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    #[ignore]\n    fn execve_into_clears_gprs() {}\n}\n";
        let cases: &[MacroModuleCase<'_>] = &[
            (
                "macro_rules_mod_ident_with_ignored_unreached_file",
                "module selection in macro input is unsupported",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\nmacro_rules! m { ($n:ident) => { mod $n; }; }\nm!(trap_engine);\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                    ("crates/carrick-vmm-kvm/src/trap_engine.rs", ignored_trap),
                ],
            ),
            (
                "cfg_if_mod_with_ignored_unreached_file",
                "module selection in macro input is unsupported",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\ncfg_if! { if #[cfg(all())] { mod trap_engine; } }\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                    ("crates/carrick-vmm-kvm/src/trap_engine.rs", ignored_trap),
                ],
            ),
            (
                "cfg_if_mod_without_unreached_file",
                "module selection in macro input is unsupported",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\ncfg_if! { if #[cfg(all())] { mod other; } }\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                ],
            ),
            (
                "macro_rules_mod_ident_without_unreached_file",
                "module selection in macro input is unsupported",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\nmacro_rules! m { ($n:ident) => { mod $n; }; }\nm!(other);\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                ],
            ),
            (
                "wrap_mod_item_at_prefix_without_unreached_file",
                "module selection in macro input is unsupported",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\nmacro_rules! wrap { ($item:item) => { mod trap_engine { $item } }; }\nwrap! { mod execve_tests; }\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                ],
            ),
            (
                "external_macro_with_ignored_unreached_file",
                "still exists in candidate source",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\nuse other_crate::m;\nm!(trap_engine);\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        moved_engine,
                    ),
                    ("crates/carrick-vmm-kvm/src/trap_engine.rs", ignored_trap),
                ],
            ),
        ];
        for (name, expected, files) in cases {
            let out = run_kvm_gate_with_base(&[PR4143_OLD], files, &[PR4143_NEW]);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "{name}: macro-declared module must refuse retirement\nstdout={stdout}\nstderr={stderr}"
            );
            assert!(
                stderr.contains(expected),
                "{name}: expected {expected:?}\nstdout={stdout}\nstderr={stderr}"
            );
        }
    }

    #[test]
    fn tree_has_test_respects_target_module_and_macro_prefix_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "crates/demo/Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n[[test]]\nname = \"my-target\"\npath = \"tests/my_target.rs\"\n",
        );
        write(
            root,
            "crates/demo/src/lib.rs",
            "mod a;\nmod b;\nmacro_rules! mk { ($n:ident) => { #[test] fn $n() {} }; }\n",
        );
        write(
            root,
            "crates/demo/src/a.rs",
            "mod inner {\n    crate::mk!(target_fn);\n}\n",
        );
        write(root, "crates/demo/src/b.rs", "#[test]\nfn target_fn() {}\n");
        write(root, "crates/demo/tests/foo.rs", "#[test]\nfn gone() {}\n");
        write(
            root,
            "crates/demo/tests/other.rs",
            "#[test]\nfn kept() {}\n",
        );
        write(
            root,
            "crates/demo/tests/my_target.rs",
            "#[test]\nfn hyphenated() {}\n",
        );

        assert!(tree_has_test(root, "demo", "a::inner::target_fn").unwrap());
        assert!(!tree_has_test(root, "demo", "c::inner::target_fn").unwrap());
        assert!(!tree_has_test(root, "demo", "a::target_fn").unwrap());
        assert!(!tree_has_test(root, "demo", "b::inner::target_fn").unwrap());
        assert!(tree_has_test(root, "demo", "b::target_fn").unwrap());
        assert!(!tree_has_test(root, "demo", "target_fn").unwrap());
        assert!(tree_has_test(root, "foo", "gone").unwrap());
        assert!(!tree_has_test(root, "other", "gone").unwrap());
        assert!(tree_has_test(root, "my_target", "hyphenated").unwrap());

        // An unlinked macro_rules! definition with no invocation generates no test.
        let idle = tempfile::tempdir().unwrap();
        write(
            idle.path(),
            "crates/demo/src/lib.rs",
            "macro_rules! unused { () => { #[test] fn gone() {} }; }\n",
        );
        assert!(!tree_has_test(idle.path(), "demo", "gone").unwrap());
        assert!(!tree_has_test(idle.path(), "demo", "sub::gone").unwrap());

        // An unresolved `mod` declaration inside the target refuses retirement.
        let missing_mod = tempfile::tempdir().unwrap();
        write(
            missing_mod.path(),
            "crates/demo/src/lib.rs",
            "mod missing;\n",
        );
        let err = tree_has_test(missing_mod.path(), "demo", "missing::gone").unwrap_err();
        assert!(err.to_string().contains("cannot resolve"), "{err}");
    }

    #[test]
    fn pr4143_cfg_excluded_replacement_is_not_expected_on_x86_kvm_gate() {
        let excluded_cases: &[(&str, &[(&str, &str)])] = &[
            (
                "module_decl_target_arch_aarch64",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#![cfg(target_os = \"linux\")]\n#[cfg(target_arch = \"aarch64\")]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n",
                    ),
                ],
            ),
            (
                "all_with_unknown_predicate_still_false_on_x86",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(all(target_arch = \"aarch64\", feature = \"extra\"))]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n",
                    ),
                ],
            ),
            (
                "any_only_other_archs",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(any(target_arch = \"aarch64\", target_arch = \"riscv64\"))]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n",
                    ),
                ],
            ),
            (
                "not_target_arch_x86_64",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(not(target_arch = \"x86_64\"))]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n",
                    ),
                ],
            ),
            (
                "target_os_macos",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        "#[cfg(target_os = \"macos\")]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n",
                    ),
                ],
            ),
            (
                "cfg_attr_aarch64_test",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        "mod execve_tests {\n    #[cfg_attr(target_arch = \"aarch64\", test)]\n    fn execve_into_clears_gprs() {}\n}\n",
                    ),
                ],
            ),
            (
                "cfg_aarch64_include",
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        "mod execve_tests {\n    #[cfg(target_arch = \"aarch64\")]\n    include!(\"execve_inc.rs\");\n}\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/execve_inc.rs",
                        "#[test]\nfn execve_into_clears_gprs() {}\n",
                    ),
                ],
            ),
        ];
        for (name, files) in excluded_cases {
            let out = run_kvm_gate_with_base(&[], files, &[]);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success(),
                "{name}: cfg-excluded replacement must not be required on x86 KVM\nstdout={stdout}\nstderr={stderr}"
            );
            assert!(stdout.contains("0 NEW"), "{name}: stdout={stdout}");
        }
    }

    #[test]
    fn replacement_must_still_start_when_cfg_allows_lane_unknown_absent_or_baseline_started() {
        type MustFailCase<'a> = (&'a str, &'a [&'a str], &'a [(&'a str, &'a str)]);
        let engine_body = "#[cfg(test)]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n";
        let must_fail_cases: &[MustFailCase<'_>] = &[
            (
                "no_cfg_guard",
                &[],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        engine_body,
                    ),
                ],
            ),
            (
                "any_including_x86_64",
                &[],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(any(target_arch = \"aarch64\", target_arch = \"x86_64\"))]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        engine_body,
                    ),
                ],
            ),
            (
                "any_with_unknown_predicate",
                &[],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(any(target_arch = \"aarch64\", feature = \"extra\"))]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        engine_body,
                    ),
                ],
            ),
            (
                "unknown_predicate_only",
                &[],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(feature = \"extra\")]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        engine_body,
                    ),
                ],
            ),
            (
                "not_unknown_predicate",
                &[],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(not(feature = \"extra\"))]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        engine_body,
                    ),
                ],
            ),
            (
                "all_x86_64_with_unknown_predicate",
                &[],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(all(target_arch = \"x86_64\", feature = \"extra\"))]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        engine_body,
                    ),
                ],
            ),
            (
                "cfg_if_x86_stub_replacement",
                &[],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        "#[cfg(target_arch = \"aarch64\")]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n\
                         #[cfg(target_arch = \"x86_64\")]\ncfg_if! { if #[cfg(all())] { mod x86_stub; } }\n",
                    ),
                ],
            ),
            (
                "second_x86_enabled_definition",
                &[],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(target_arch = \"aarch64\")]\npub mod kvm_aarch64_engine;\n\
                         #[cfg(target_arch = \"x86_64\")]\n#[path = \"x86_stub.rs\"]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        engine_body,
                    ),
                    ("crates/carrick-vmm-kvm/src/x86_stub.rs", engine_body),
                ],
            ),
            (
                "replacement_absent_in_candidate",
                &[],
                &[(
                    "crates/carrick-vmm-kvm/src/lib.rs",
                    "pub fn placeholder() {}\n",
                )],
            ),
            (
                "baseline_started_cannot_be_replaced_by_cfg_out",
                &[PR4143_OLD],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "#[cfg(target_arch = \"aarch64\")]\npub mod kvm_aarch64_engine;\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        engine_body,
                    ),
                ],
            ),
            (
                "x86_enabled_macro_site_at_prefix",
                &[],
                &[
                    (
                        "crates/carrick-vmm-kvm/src/lib.rs",
                        "pub mod kvm_aarch64_engine;\n\
                         macro_rules! mk { () => { mod execve_tests { #[test] fn execve_into_clears_gprs() {} } }; }\n",
                    ),
                    (
                        "crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs",
                        "#[cfg(target_arch = \"aarch64\")]\nmod execve_tests {\n    #[test]\n    fn execve_into_clears_gprs() {}\n}\n\
                         #[cfg(target_arch = \"x86_64\")]\ncrate::mk!();\n",
                    ),
                ],
            ),
        ];
        for (name, base_started, files) in must_fail_cases {
            let out = run_kvm_gate_with_base(base_started, files, &[]);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "{name}: replacement must still be required\nstdout={stdout}\nstderr={stderr}"
            );
            assert!(
                stderr.contains("did not start in candidate receipt"),
                "{name}: expected did-not-start error\nstdout={stdout}\nstderr={stderr}"
            );
        }

        // On an aarch64 lane (`el1-native`), `#[cfg(target_arch = "aarch64")]`
        // IS enabled, so the replacement must still start.
        let dir = tempfile::tempdir().unwrap();
        let (base, cand) = (dir.path().join("base"), dir.path().join("cand"));
        write(
            &base,
            "crates/carrick-el1-linux/Cargo.toml",
            "[package]\nname = \"carrick-el1-linux\"\nversion = \"0.0.0\"\n",
        );
        write(
            &base,
            "crates/carrick-el1-linux/src/lib.rs",
            "#[cfg(target_arch = \"aarch64\")]\nmod old;\n",
        );
        write(
            &base,
            "crates/carrick-el1-linux/src/old.rs",
            "#[test]\nfn f() {}\n",
        );
        write(
            &cand,
            "crates/carrick-el1-linux/Cargo.toml",
            "[package]\nname = \"carrick-el1-linux\"\nversion = \"0.0.0\"\n",
        );
        write(
            &cand,
            "crates/carrick-el1-linux/src/lib.rs",
            "#[cfg(target_arch = \"aarch64\")]\nmod new;\n",
        );
        write(
            &cand,
            "crates/carrick-el1-linux/src/new.rs",
            "#[test]\nfn f() {}\n",
        );
        let el1_receipt = |started: &[&str]| -> AcceptReceipt {
            serde_json::from_value(serde_json::json!({
                "schema_version": 1, "timestamp": "t", "head": "a".repeat(40),
                "clean_tree": true, "phase": "host", "profile": "el1-native",
                "overall": "PASS", "failures": [],
                "steps": [{
                    "name": "el1-native-tests", "command": "cargo test -p carrick-el1-linux --lib",
                    "exit_code": 0, "log_path": "el1.log", "duration_s": 1.0, "passed": true,
                    "started_tests": started, "finished_binaries": ["carrick_el1_linux"]
                }]
            }))
            .unwrap()
        };
        let entry = carrick_xtask::ci_receipt::RetiredTest {
            test: "carrick_el1_linux::old::f".into(),
            reason: "moved".into(),
            replaced_by: Some("carrick_el1_linux::new::f".into()),
            pr: 4260,
        };
        let err = diff_with_retired(&el1_receipt(&[]), &el1_receipt(&[]), &[entry], &base, &cand)
            .expect_err("target_arch=aarch64 replacement must start on el1-native");
        assert!(
            err.to_string()
                .contains("did not start in candidate receipt"),
            "{err}"
        );

        // An unreached file holding the replacement's distinct function name
        // (e.g. behind an external macro) must also block cfg exclusion.
        let dir = tempfile::tempdir().unwrap();
        let (base, cand) = (dir.path().join("base"), dir.path().join("cand"));
        write(&base, "crates/carrick-vmm-kvm/Cargo.toml", KVM_MANIFEST);
        write(&base, "crates/carrick-vmm-kvm/src/lib.rs", "mod old;\n");
        write(
            &base,
            "crates/carrick-vmm-kvm/src/old.rs",
            "#[test]\nfn old_fn() {}\n",
        );
        write(&cand, "crates/carrick-vmm-kvm/Cargo.toml", KVM_MANIFEST);
        write(
            &cand,
            "crates/carrick-vmm-kvm/src/lib.rs",
            "#[cfg(target_arch = \"aarch64\")]\nmod new;\n\
             #[cfg(target_arch = \"x86_64\")]\nother_crate::declare_mod!(x86_stub);\n",
        );
        write(
            &cand,
            "crates/carrick-vmm-kvm/src/new.rs",
            "#[test]\nfn new_fn() {}\n",
        );
        write(
            &cand,
            "crates/carrick-vmm-kvm/src/x86_stub.rs",
            "#[test]\nfn new_fn() {}\n",
        );
        let entry = carrick_xtask::ci_receipt::RetiredTest {
            test: "carrick_vmm_kvm::old::old_fn".into(),
            reason: "renamed".into(),
            replaced_by: Some("carrick_vmm_kvm::new::new_fn".into()),
            pr: 4260,
        };
        let r = kvm_receipt(&"a".repeat(40), &[]);
        let err = diff_with_retired(&r, &r, &[entry], &base, &cand)
            .expect_err("unreached file holding replacement fn must block cfg exclusion");
        assert!(
            err.to_string()
                .contains("did not start in candidate receipt"),
            "{err}"
        );
    }
}
