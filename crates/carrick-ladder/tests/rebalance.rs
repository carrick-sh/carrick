//! Tests for the CI timing & rebalance analysis tool (`src/rebalance.rs`).

use carrick_ladder::rebalance::{
    Suggestion, analyze, format_report, parse_github_jobs_json, parse_rfc3339_utc,
    parse_workflow_limits,
};
use std::time::Duration;

#[test]
fn parses_real_workflow_limits() {
    let yaml = include_str!("../../../.github/workflows/checks.yml");
    let limits = parse_workflow_limits(yaml);
    assert_eq!(
        limits.get("soft-arm64"),
        Some(&Duration::from_secs(15 * 60))
    );
    assert_eq!(limits.get("checks"), Some(&Duration::from_secs(15 * 60)));
    assert_eq!(
        limits.get("mistakes-build"),
        Some(&Duration::from_secs(15 * 60))
    );
    assert_eq!(limits.get("mistakes"), Some(&Duration::from_secs(30 * 60)));
}

#[test]
fn prints_source_summary_and_sorted_shares() {
    let yaml = "jobs:\n  soft-arm64:\n    timeout-minutes: 15\n  mistakes-build:\n    timeout-minutes: 15\n";
    let limits = parse_workflow_limits(yaml);
    let json = r#"{
      "jobs": [
        {"name": "soft-arm64 (14)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:05:00Z", "conclusion": "success"},
        {"name": "soft-arm64 (15)", "started_at": "2027-01-01T10:00:10Z", "completed_at": "2027-01-01T10:11:10Z", "conclusion": "success"},
        {"name": "mistakes-build", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:12:00Z", "conclusion": "success"},
        {"name": "documents", "started_at": null, "completed_at": null, "conclusion": "skipped"}
      ]
    }"#;
    let jobs = parse_github_jobs_json(json).expect("valid jobs json");
    let summary = analyze("run 42", "checks.yml", &jobs, &limits, 60);

    assert_eq!(summary.completed_jobs, 3);
    assert_eq!(summary.skipped_jobs, 1);
    assert_eq!(
        summary.total_machine_time,
        Duration::from_secs(300 + 660 + 720)
    );
    assert_eq!(
        summary.longest.as_ref().map(|j| j.name.as_str()),
        Some("mistakes-build")
    );
    assert_eq!(
        summary.wall_clock.as_ref().map(|(d, _, _)| *d),
        Some(Duration::from_secs(720))
    );
    assert!(summary.missing_times.is_empty());
    assert!(summary.missing_limits.is_empty());

    // Sorted descending by share of limit: 80.0% (720/900), 73.3% (660/900), 33.3% (300/900).
    let names: Vec<&str> = summary.shares.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        ["mistakes-build", "soft-arm64 (15)", "soft-arm64 (14)"]
    );

    let report = format_report(&summary, 60);
    assert!(report.contains("Source: run 42"), "{report}");
    assert!(
        report.contains("Longest job: mistakes-build (720s = 12.0m, 80.0% of 15m limit)"),
        "{report}"
    );
    assert!(
        report.contains("All machine minutes: 28.0 min (1680s across 3 completed jobs, 1 skipped)"),
        "{report}"
    );
    assert!(
        report.contains(
            "Wall clock (start to end): 720s (12.0m, 2027-01-01T10:00:00Z -> 2027-01-01T10:12:00Z)"
        ),
        "{report}"
    );
}

#[test]
fn reports_missing_times_and_limits_without_guessing() {
    let yaml = "jobs:\n  soft-arm64:\n    timeout-minutes: 15\n";
    let limits = parse_workflow_limits(yaml);
    let json = r#"{
      "jobs": [
        {"name": "soft-arm64 (1)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:04:00Z", "conclusion": "success"},
        {"name": "soft-arm64 (2)", "started_at": "2027-01-01T10:00:00Z", "completed_at": null, "conclusion": "in_progress"},
        {"name": "soft-arm64 (3)", "started_at": null, "completed_at": null, "conclusion": "queued"},
        {"name": "soft-arm64 (4)", "started_at": "2027-01-01T10:05:00Z", "completed_at": "2027-01-01T10:04:00Z", "conclusion": "success"},
        {"name": "mystery-job", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:01:00Z", "conclusion": "success"}
      ]
    }"#;
    let jobs = parse_github_jobs_json(json).expect("valid jobs json");
    let summary = analyze("stdin", "checks.yml", &jobs, &limits, 60);

    // Only soft-arm64 (1) (240s) and mystery-job (60s) have real durations.
    assert_eq!(summary.completed_jobs, 2);
    assert_eq!(summary.total_machine_time, Duration::from_secs(300));
    assert_eq!(summary.missing_times.len(), 3);
    assert_eq!(summary.missing_limits, ["mystery-job"]);

    let report = format_report(&summary, 60);
    assert!(report.contains("Missing times (not guessed):"), "{report}");
    assert!(
        report.contains("soft-arm64 (2): missing completed_at"),
        "{report}"
    );
    assert!(
        report.contains("soft-arm64 (3): missing started_at and completed_at"),
        "{report}"
    );
    assert!(report.contains("soft-arm64 (4): completed_at"), "{report}");
    assert!(
        report.contains("Missing workflow limits (not guessed):"),
        "{report}"
    );
    assert!(report.contains("mystery-job"), "{report}");
    assert!(
        report.contains("excluding 3 job(s) with missing times"),
        "{report}"
    );
}

#[test]
fn recommends_best_place_for_overloaded_jobs() {
    let yaml = "\
jobs:
  soft-arm64:
    timeout-minutes: 15
  checks:
    timeout-minutes: 15
  mistakes-build:
    timeout-minutes: 15
  mistakes:
    timeout-minutes: 30
";
    let limits = parse_workflow_limits(yaml);
    let json = r#"{
      "jobs": [
        {"name": "soft-arm64 (15)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:10:06Z", "conclusion": "success"},
        {"name": "soft-arm64 (14)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:04:40Z", "conclusion": "success"},
        {"name": "checks (ladder)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:12:22Z", "conclusion": "success"},
        {"name": "checks (pages)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:12:00Z", "conclusion": "success"},
        {"name": "mistakes-build", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:12:08Z", "conclusion": "success"},
        {"name": "mistakes (2/10)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:24:13Z", "conclusion": "success"},
        {"name": "mistakes (1/10)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:20:00Z", "conclusion": "success"}
      ]
    }"#;
    let jobs = parse_github_jobs_json(json).expect("valid jobs json");
    let summary = analyze("run 53148145324", "checks.yml", &jobs, &limits, 60);

    // 1. soft-arm64 (15) (606s) should recommend moving work to short sibling soft-arm64 (14) (280s) -> both ~443s.
    assert!(
        summary.suggestions.iter().any(|s| matches!(
            s,
            Suggestion::MoveToSibling { from, to, .. }
            if from == "soft-arm64 (15)" && to == "soft-arm64 (14)"
        )),
        "expected MoveToSibling for soft-arm64 (15) -> (14), got {:?}",
        summary.suggestions
    );
    // 2. checks (ladder) has no short sibling (<60%), so it recommends SplitInTwo.
    assert!(
        summary.suggestions.iter().any(|s| matches!(
            s,
            Suggestion::SplitInTwo { job, .. } if job == "checks (ladder)"
        )),
        "expected SplitInTwo for checks (ladder), got {:?}",
        summary.suggestions
    );
    // 3. mistakes-build (non-matrix) recommends SplitInTwo.
    assert!(
        summary.suggestions.iter().any(|s| matches!(
            s,
            Suggestion::SplitInTwo { job, .. } if job == "mistakes-build"
        )),
        "expected SplitInTwo for mistakes-build, got {:?}",
        summary.suggestions
    );
    // 4. mistakes (2/10) (1453s of 1800s) recommends increasing shards from 10 to 15.
    assert!(
        summary.suggestions.iter().any(|s| matches!(
            s,
            Suggestion::IncreaseShards { family, from_shards: 10, to_shards: 15, .. }
            if family == "mistakes"
        )),
        "expected IncreaseShards 10 -> 15 for mistakes, got {:?}",
        summary.suggestions
    );
}

#[test]
fn handles_paginated_github_json_and_timestamps() {
    assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_rfc3339_utc("2027-01-01T00:00:00.123456Z"),
        parse_rfc3339_utc("2027-01-01T00:00:00Z")
    );
    assert_eq!(parse_rfc3339_utc("2027-02-29T00:00:00Z"), None);
    assert_eq!(parse_rfc3339_utc("not-a-date"), None);

    let paginated = concat!(
        r#"{"jobs":[{"name":"a","started_at":"2027-01-01T00:00:00Z","completed_at":"2027-01-01T00:01:00Z","conclusion":"success"}]}"#,
        r#"{"jobs":[{"name":"b","started_at":"2027-01-01T00:00:00Z","completed_at":"2027-01-01T00:02:00Z","conclusion":"success"}]}"#,
    );
    let jobs = parse_github_jobs_json(paginated).expect("paginated json");
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].duration, Some(Duration::from_secs(60)));
    assert_eq!(jobs[1].duration, Some(Duration::from_secs(120)));
}

#[test]
fn cli_reads_file_and_prints_source_and_missing_times() {
    use carrick_ladder::folder::Folder;
    use std::{fs, process::Command};

    let dir = Folder::new("rebalance-cli").expect("temp folder");
    let wf = dir.join("checks.yml");
    let jobs = dir.join("jobs.json");
    fs::write(&wf, "jobs:\n  soft-arm64:\n    timeout-minutes: 15\n").expect("write workflow");
    fs::write(
        &jobs,
        r#"{"jobs":[
          {"name":"soft-arm64 (1)","started_at":"2027-01-01T10:00:00Z","completed_at":"2027-01-01T10:10:00Z","conclusion":"success"},
          {"name":"soft-arm64 (2)","started_at":"2027-01-01T10:00:00Z","completed_at":null,"conclusion":"in_progress"}
        ]}"#,
    )
    .expect("write jobs");

    let out = Command::new(env!("CARGO_BIN_EXE_rebalance"))
        .args(["--file"])
        .arg(&jobs)
        .args(["--workflow"])
        .arg(&wf)
        .output()
        .expect("run rebalance binary");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Source: file "), "{stdout}");
    assert!(stdout.contains("66.7%"), "{stdout}");
    assert!(stdout.contains("Missing times (not guessed):"), "{stdout}");
    assert!(
        stdout.contains("soft-arm64 (2): missing completed_at"),
        "{stdout}"
    );
}
