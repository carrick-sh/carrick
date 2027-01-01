//! Prints each job's share of its `timeout-minutes` limit from a finished GitHub Actions run,
//! reports any missing times without guessing, and recommends where to move or split overloaded
//! jobs.
//!
//! Usage:
//!   rebalance <RUN_ID> [--workflow PATH] [--threshold PCT] [--repo OWNER/REPO]
//!   rebalance --file <PATH|-> [--workflow PATH] [--threshold PCT]

use carrick_ladder::rebalance::{
    analyze, format_report, parse_github_jobs_json, parse_workflow_limits,
};
use std::{
    env, fs,
    io::{self, Read as _},
    process::{Command, ExitCode},
};

fn usage() -> &'static str {
    "usage: rebalance <RUN_ID> [--workflow PATH] [--threshold PCT] [--repo OWNER/REPO]\n\
     \x20      rebalance --file <PATH|-> [--workflow PATH] [--threshold PCT]"
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut run_id: Option<String> = None;
    let mut file: Option<String> = None;
    let mut workflow = ".github/workflows/checks.yml".to_owned();
    let mut threshold: u32 = 60;
    let mut repo =
        env::var("GITHUB_REPOSITORY").unwrap_or_else(|_| "carrick-sh/carrick".to_owned());

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{}", usage());
                return ExitCode::SUCCESS;
            }
            "--file" => {
                let Some(path) = args.next() else {
                    eprintln!("rebalance: --file needs a path\n{}", usage());
                    return ExitCode::FAILURE;
                };
                file = Some(path);
            }
            "--workflow" => {
                let Some(path) = args.next() else {
                    eprintln!("rebalance: --workflow needs a path\n{}", usage());
                    return ExitCode::FAILURE;
                };
                workflow = path;
            }
            "--threshold" => {
                let Some(val) = args.next() else {
                    eprintln!("rebalance: --threshold needs a percentage\n{}", usage());
                    return ExitCode::FAILURE;
                };
                match val.parse::<u32>() {
                    Ok(pct) if (1..=100).contains(&pct) => threshold = pct,
                    _ => {
                        eprintln!("rebalance: invalid --threshold {val:?} (want 1..=100)");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--repo" => {
                let Some(val) = args.next() else {
                    eprintln!("rebalance: --repo needs OWNER/REPO\n{}", usage());
                    return ExitCode::FAILURE;
                };
                repo = val;
            }
            other if !other.starts_with('-') && run_id.is_none() => {
                run_id = Some(other.to_owned());
            }
            other => {
                eprintln!("rebalance: unexpected argument {other:?}\n{}", usage());
                return ExitCode::FAILURE;
            }
        }
    }

    let (source, json_text) = match (run_id, file) {
        (Some(_), Some(_)) | (None, None) => {
            eprintln!(
                "rebalance: give either <RUN_ID> or --file <PATH|->\n{}",
                usage()
            );
            return ExitCode::FAILURE;
        }
        (None, Some(path)) if path == "-" => {
            let mut buf = String::new();
            if let Err(why) = io::stdin().read_to_string(&mut buf) {
                eprintln!("rebalance: read stdin: {why}");
                return ExitCode::FAILURE;
            }
            ("stdin (GitHub Actions jobs JSON)".to_owned(), buf)
        }
        (None, Some(path)) => match fs::read_to_string(&path) {
            Ok(buf) => (format!("file {path}"), buf),
            Err(why) => {
                eprintln!("rebalance: read {path}: {why}");
                return ExitCode::FAILURE;
            }
        },
        (Some(id), None) => {
            let endpoint = format!("repos/{repo}/actions/runs/{id}/jobs?per_page=100");
            let out = Command::new("gh")
                .args(["api", "--paginate", &endpoint])
                .output();
            let out = match out {
                Ok(out) => out,
                Err(why) => {
                    eprintln!("rebalance: run gh api: {why}");
                    return ExitCode::FAILURE;
                }
            };
            if !out.status.success() {
                eprintln!(
                    "rebalance: gh api {endpoint} failed:\n{}",
                    String::from_utf8_lossy(&out.stderr)
                );
                return ExitCode::FAILURE;
            }
            (
                format!("GitHub Actions run {id} ({endpoint})"),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        }
    };

    let workflow_yaml = match fs::read_to_string(&workflow) {
        Ok(text) => text,
        Err(why) => {
            eprintln!("rebalance: read workflow {workflow}: {why}");
            return ExitCode::FAILURE;
        }
    };
    let limits = parse_workflow_limits(&workflow_yaml);
    let jobs = match parse_github_jobs_json(&json_text) {
        Ok(jobs) => jobs,
        Err(why) => {
            eprintln!("rebalance: {why}");
            return ExitCode::FAILURE;
        }
    };
    let summary = analyze(&source, &workflow, &jobs, &limits, threshold);
    print!("{}", format_report(&summary, threshold));
    ExitCode::SUCCESS
}
