//! `scripts/limits.sh` warns of a job that comes close to its limit. Nobody would notice if it stopped doing that.
#![cfg(unix)]
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const WORKFLOW: &str = "\
on:
  push:
jobs:
  miri:
    timeout-minutes: 30
    steps:
      - run: true
        timeout-minutes: 5
  miri-jobs:
    timeout-minutes: 10
  limits:
    needs: [miri, miri-jobs]
    timeout-minutes: 5
";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
/// The script, without what CI tells the job that runs this test.
fn limits(args: &[&Path]) -> Command {
    let mut sh = Command::new("sh");
    sh.arg(root().join("scripts/limits.sh")).args(args);
    sh.env_remove("GITHUB_JOB").env_remove("GITHUB_RUN_ID");
    sh.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    sh
}
/// What it says to these times, and whether all is well.
fn says(workflow: &Path, times: &str) -> (String, bool) {
    let mut sh = limits(&[Path::new("-"), workflow]).spawn().expect("sh");
    let mut input = sh.stdin.take().expect("a pipe");
    input.write_all(times.as_bytes()).expect("it reads all");
    drop(input);
    let out = sh.wait_with_output().expect("it ends");
    let said = String::from_utf8(out.stdout).expect("text");
    (said, out.status.success())
}
/// The same for a workflow that has these lines. Each test needs a name of its own for it.
fn says_of(name: &str, workflow: &str, times: &str) -> (String, bool) {
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::write(&file, workflow).expect("our own directory");
    says(&file, times)
}

#[test]
fn a_job_close_to_its_limit_is_named() {
    let to = |times: &str| says_of("limits-close.yml", WORKFLOW, times);
    // 70% of 30 minutes are 1260 seconds. The step's own limit doesn't count.
    let below = "21.0 of 30 minutes, 70%: miri\n";
    assert_eq!(to("1260 miri\n"), (below.to_owned(), true));
    let above = "21.0 of 30 minutes, 70%";
    let warning = "::warning title=Split this job::";
    assert_eq!(
        to("1261 miri\n"),
        (
            format!("{above}: miri\n{warning}miri has used {above}\n"),
            true
        )
    );
    // In a matrix each has the whole limit for itself.
    let (one, other) = ("10.0 of 10 minutes, 100%", "1.0 of 10 minutes, 10%");
    assert_eq!(
        to("600 miri-jobs (a_test another)\n60 miri-jobs (a_third)\n"),
        (
            format!(
                "{one}: miri-jobs (a_test another)\n{warning}miri-jobs (a_test another) has used {one}\n\
                 {other}: miri-jobs (a_third)\n"
            ),
            true
        )
    );
}

/// It is there to warn, so it makes no run red because GitHub is slow or gone.
#[test]
fn what_github_doesnt_say_is_no_error() {
    let (said, good) = says_of("limits-running.yml", WORKFLOW, "- miri\n60 miri-jobs (a)\n");
    let warning = "::warning::GitHub does not say when it was over: miri\n";
    assert!(good && said.starts_with(warning), "{said}");

    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/limits");
    let path = format!("{}:{}", stand_in.display(), env::var("PATH").expect("PATH"));
    let out = limits(&[Path::new("17")]).env("PATH", path).output();
    let out = out.expect("sh");
    let said = String::from_utf8(out.stdout).expect("text");
    let warning =
        "::warning::GitHub doesn't say how long the jobs of run 17 took, so nobody has looked\n";
    assert_eq!((said.as_str(), out.status.success()), (warning, true));
}

#[test]
fn what_the_workflow_lacks_is_an_error() {
    let to = |lacks: &str, instead: &str| {
        assert!(WORKFLOW.contains(lacks), "{lacks:?}");
        let workflow = WORKFLOW.replacen(lacks, instead, 1);
        says_of("limits-lacks.yml", &workflow, "60 miri\n")
    };
    let minute = "3%: miri\n";
    for (lacks, instead, error) in [
        (
            "[miri, miri-jobs]",
            "[miri-jobs]",
            "limits does not wait for miri",
        ),
        (
            "[miri, miri-jobs]",
            "[miri]",
            "limits does not wait for miri-jobs",
        ),
        ("    timeout-minutes: 10\n", "", "miri-jobs has no limit"),
    ] {
        let (said, good) = to(lacks, instead);
        assert!(!good, "{instead:?} passes: {said}");
        assert!(said.contains("1.0 of 30 minutes"), "{said}");
        assert_eq!(
            said.split_once(minute).expect("a line for miri").1,
            format!("::error::{error}\n")
        );
    }
}

#[test]
fn a_run_of_something_else_is_an_error() {
    let to = |times: &str| says_of("limits-other.yml", WORKFLOW, times);
    let unknown = "::error::documents (one) is no job of this workflow\n";
    assert_eq!(to("60 documents (one)\n"), (unknown.to_owned(), false));
    let none = "::error::there is no job to look at\n";
    assert_eq!(to(""), (none.to_owned(), false));
}

/// Before CI finds out: each job has a limit, and `limits` waits for every other one.
#[test]
fn our_own_workflow_lacks_nothing() {
    let ours = root().join(".github/workflows/checks.yml");
    let (said, good) = says(&ours, "60 checks\n");
    assert!(good, "{said}");
    assert!(said.contains(": checks\n"), "{said}");
}
