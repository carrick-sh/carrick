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

    let commented = "jobs:\n  one:\n    timeout-minutes: 15 # why\n";
    assert_eq!(
        parse_workflow_limits(commented).get("one"),
        Some(&Duration::from_secs(15 * 60))
    );
}

#[test]
fn prints_source_summary_and_sorted_shares() {
    let yaml = "\
jobs:
  soft-arm64:
    timeout-minutes: 15
  mistakes:
    timeout-minutes: 30
";
    let limits = parse_workflow_limits(yaml);
    // Listed out of chronological order so the latest completed_at (10:25:00Z) is NOT last,
    // and longest duration (mistakes 1/10 = 1400s, 77.8%) is distinct from highest share
    // (soft-arm64 (15) = 760s, 84.4%).
    let json = r#"{
      "jobs": [
        {"name": "mistakes (1/10)", "started_at": "2027-01-01T10:01:40Z", "completed_at": "2027-01-01T10:25:00Z", "conclusion": "success"},
        {"name": "soft-arm64 (15)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:12:40Z", "conclusion": "success"},
        {"name": "soft-arm64 (14)", "started_at": "2027-01-01T10:00:10Z", "completed_at": "2027-01-01T10:05:10Z", "conclusion": "success"},
        {"name": "documents", "started_at": null, "completed_at": null, "conclusion": "skipped"}
      ]
    }"#;
    let jobs = parse_github_jobs_json(json).expect("valid jobs json");
    let summary = analyze("run 42", "checks.yml", &jobs, &limits, 60);

    assert_eq!(summary.completed_jobs, 3);
    assert_eq!(summary.skipped_jobs, 1);
    assert_eq!(
        summary.total_machine_time,
        Duration::from_secs(1400 + 760 + 300)
    );
    // Longest by duration is mistakes (1/10) (1400s), not soft-arm64 (15) (highest share 84.4%).
    assert_eq!(
        summary
            .longest
            .as_ref()
            .map(|j| (j.name.as_str(), j.duration)),
        Some(("mistakes (1/10)", Duration::from_secs(1400)))
    );
    // Wall clock is 10:00:00Z -> 10:25:00Z = 1500s (from first-listed job, not last-listed).
    assert_eq!(
        summary.wall_clock,
        Some((
            Duration::from_secs(1500),
            "2027-01-01T10:00:00Z".to_owned(),
            "2027-01-01T10:25:00Z".to_owned()
        ))
    );
    assert!(summary.missing_times.is_empty());
    assert!(summary.missing_limits.is_empty());

    // Sorted descending by share of limit: 84.4% (760/900), 77.8% (1400/1800), 33.3% (300/900).
    let names: Vec<&str> = summary.shares.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        ["soft-arm64 (15)", "mistakes (1/10)", "soft-arm64 (14)"]
    );

    let report = format_report(&summary, 60);
    assert!(report.contains("Source: run 42"), "{report}");
    assert!(
        report.contains("Longest job: mistakes (1/10) (1400s = 23.3m, 77.8% of 30m limit)"),
        "{report}"
    );
    assert!(
        report.contains("All machine minutes: 41.0 min (2460s across 3 completed jobs, 1 skipped)"),
        "{report}"
    );
    assert!(
        report.contains(
            "Wall clock (start to end): 1500s (25.0m, 2027-01-01T10:00:00Z -> 2027-01-01T10:25:00Z)"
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
        {"name": "soft-arm64 (11)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:11:40Z", "conclusion": "success"},
        {"name": "soft-arm64 (15)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:10:06Z", "conclusion": "success"},
        {"name": "soft-arm64 (12)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:07:30Z", "conclusion": "success"},
        {"name": "soft-arm64 (14)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:04:40Z", "conclusion": "success"},
        {"name": "checks (exact)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:09:00Z", "conclusion": "success"},
        {"name": "checks (ladder)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:12:22Z", "conclusion": "success"},
        {"name": "mistakes-build", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:12:08Z", "conclusion": "success"},
        {"name": "mistakes (2/10)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:24:13Z", "conclusion": "success"},
        {"name": "mistakes (8/10)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:19:24Z", "conclusion": "success"}
      ]
    }"#;
    let jobs = parse_github_jobs_json(json).expect("valid jobs json");
    let summary = analyze("run 53148145324", "checks.yml", &jobs, &limits, 60);

    // 1. Two crowded soft-arm64 jobs (11: 700s, 15: 606s) with two shorter siblings (14: 280s, 12: 450s):
    //    - First, (11) (700s) moves half the difference (210s) to the shortest sibling (14) (280s) -> both 490s.
    //    - Next, (15) (606s) sees (12) is now shortest (450s vs (14)'s projected 490s); midpoint(606, 450) = 528s (< 540s),
    //      so (15) moves 78s to (12) (not overloading (14)!).
    assert_eq!(
        summary.suggestions,
        vec![
            Suggestion::SplitInTwo {
                job: "checks (ladder)".to_owned(),
                secs: 742,
                half_secs: 371,
                limit_secs: 900,
            },
            Suggestion::SplitInTwo {
                job: "mistakes-build".to_owned(),
                secs: 728,
                half_secs: 364,
                limit_secs: 900,
            },
            // Only ONE IncreaseShards entry even though both 2/10 (1453s) and 8/10 (1164s) are >= 60%.
            Suggestion::IncreaseShards {
                family: "mistakes".to_owned(),
                worst: "mistakes (2/10)".to_owned(),
                worst_secs: 1453,
                from_shards: 10,
                to_shards: 15,
                est_secs: 969,
                limit_secs: 1800,
            },
            Suggestion::MoveToSibling {
                from: "soft-arm64 (11)".to_owned(),
                from_secs: 700,
                to: "soft-arm64 (14)".to_owned(),
                to_secs: 280,
                move_secs: 210,
                resulting_secs: 490,
                limit_secs: 900,
            },
            Suggestion::MoveToSibling {
                from: "soft-arm64 (15)".to_owned(),
                from_secs: 606,
                to: "soft-arm64 (12)".to_owned(),
                to_secs: 450,
                move_secs: 78,
                resulting_secs: 528,
                limit_secs: 900,
            },
            // Exactly at 60% threshold (540s / 900s = 60.0%) must be included, not skipped.
            Suggestion::SplitInTwo {
                job: "checks (exact)".to_owned(),
                secs: 540,
                half_secs: 270,
                limit_secs: 900,
            },
        ]
    );
}

#[test]
fn does_not_overload_same_short_sibling_twice() {
    let yaml = "jobs:\n  soft-arm64:\n    timeout-minutes: 15\n";
    let limits = parse_workflow_limits(yaml);
    // Two crowded jobs (700s, 680s) and only ONE short sibling (300s).
    // Moving 200s from (1) to (3) leaves (3) at 500s; midpoint(680, 500) = 590s >= 540s,
    // so (2) must split in two instead of overloading (3).
    let json = r#"{
      "jobs": [
        {"name": "soft-arm64 (1)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:11:40Z", "conclusion": "success"},
        {"name": "soft-arm64 (2)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:11:20Z", "conclusion": "success"},
        {"name": "soft-arm64 (3)", "started_at": "2027-01-01T10:00:00Z", "completed_at": "2027-01-01T10:05:00Z", "conclusion": "success"}
      ]
    }"#;
    let jobs = parse_github_jobs_json(json).expect("valid jobs json");
    let summary = analyze("stdin", "checks.yml", &jobs, &limits, 60);
    assert_eq!(
        summary.suggestions,
        vec![
            Suggestion::MoveToSibling {
                from: "soft-arm64 (1)".to_owned(),
                from_secs: 700,
                to: "soft-arm64 (3)".to_owned(),
                to_secs: 300,
                move_secs: 200,
                resulting_secs: 500,
                limit_secs: 900,
            },
            Suggestion::SplitInTwo {
                job: "soft-arm64 (2)".to_owned(),
                secs: 680,
                half_secs: 340,
                limit_secs: 900,
            },
        ]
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
