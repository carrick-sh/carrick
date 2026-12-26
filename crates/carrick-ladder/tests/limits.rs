//! `scripts/limits.sh` warns of a job that comes close to its limit. Nobody would notice if it stopped doing that. And
//! `scripts/checks.sh` keeps one of them short.
#![cfg(unix)]
use carrick_ladder::part::not_in_one;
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
    sh.env_remove("GITHUB_JOB")
        .env_remove("GITHUB_RUN_ID")
        .env_remove("RESULTS");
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
    let text = fs::read_to_string(ours).expect("our workflow");
    let line = "RESULTS: ${{ toJSON(needs) }}";
    assert!(text.contains(line), "`limits` in checks.yml lacks `{line}`")
}

/// What GitHub tells the job `limits` of the others, as `toJSON(needs)` writes it.
fn results(of: [(&str, &str); 3]) -> String {
    let each = of.map(|(job, result)| {
        format!(
            "  \"{job}\": {{\n    \"result\": \"{result}\",\n    \"outputs\": {{\n      \"code\": \"true\"\n    }}\n  }}"
        )
    });
    format!("{{\n{}\n}}", each.join(",\n"))
}
/// A workflow that starts the job `documents` only if there is no code.
fn with_results(results: &str) -> (String, bool) {
    let documents = "  documents:\n    if: needs.what.outputs.code == 'false'\n    timeout-minutes: 5\n  limits:";
    let workflow = WORKFLOW.replacen("  limits:", documents, 1);
    let workflow = workflow.replacen("[miri,", "[documents, miri,", 1);
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join("limits-results.yml");
    fs::write(&file, workflow).expect("our own directory");
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/limits");
    let path = format!("{}:{}", stand_in.display(), env::var("PATH").expect("PATH"));
    // GitHub has a bad day, and that hides nothing.
    let mut sh = limits(&[Path::new("17"), &file]);
    let sh = sh.env("PATH", path).env("GITHUB_JOB", "limits");
    let out = sh.env("RESULTS", results).output().expect("sh");
    let said = String::from_utf8(out.stdout).expect("text");
    (said, out.status.success())
}

/// A part that somebody stopped, or that never began, says nothing about the code. Without this, only whoever looks at each line of a
/// run would notice.
#[test]
fn a_job_that_didnt_end_well_is_an_error() {
    let well = [
        ("documents", "skipped"),
        ("miri", "success"),
        ("miri-jobs", "success"),
    ];
    let (said, good) = with_results(&results(well));
    assert!(good && !said.contains("::error::"), "all is well: {said}");
    for result in ["failure", "cancelled", "skipped", "whatever comes next"] {
        let [documents, _, jobs] = well;
        let (said, good) = with_results(&results([documents, ("miri", result), jobs]));
        let error = format!("::error::miri did not pass: {result}\n");
        assert!(!good && said.contains(&error), "{result} passes: {said}");
        assert_eq!(said.matches("::error::").count(), 1, "{said}")
    }
    let [_, miri, jobs] = well;
    let (said, good) = with_results(&results([("documents", "failure"), miri, jobs]));
    assert!(
        !good && said.contains("::error::documents did not pass: failure\n"),
        "{said}"
    );
    // Nobody says it, or in another way than we know.
    let (said, good) = with_results("");
    let unknown = "::error::nobody says how miri ended\n";
    assert!(!good && said.contains(unknown), "{said}");
    let (said, good) = with_results(&results(well).replace('\n', " "));
    assert!(!good && said.contains(unknown), "{said}")
}

/// Here it has no machine, and says what it asks cargo for, one word on each line.
fn asked_by(part: &str) -> Option<Vec<String>> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/limits");
    let path = env::var("PATH").expect("where programs are");
    let mut sh = Command::new("sh");
    sh.arg(root().join("scripts/checks.sh")).arg(part);
    sh.env("PATH", format!("{}:{path}", folder.display()));
    let out = sh.output().expect("sh");
    let asked = String::from_utf8(out.stdout).expect("text");
    let asked = asked.lines().map(str::to_owned).collect();
    out.status.success().then_some(asked)
}
/// What stands behind each of these flags.
fn behind(asked: &[String], flag: &str) -> Vec<String> {
    let pairs = asked.windows(2).filter(|pair| pair[0] == flag);
    pairs.map(|pair| pair[1].clone()).collect()
}
/// CI runs the job `checks` on several machines. Each file of the ladder's tests has to be in one of its parts, also one that comes
/// tomorrow, and so has each crate. And the workflow has to start every part.
#[test]
fn every_test_is_in_one_part() {
    let [long, rest, kernel, others] = ["long", "rest", "kernel", "others"]
        .map(|part| asked_by(part).unwrap_or_else(|| panic!("{part} fails")));
    assert!(asked_by("all").is_none(), "it has no such part");

    let ours = fs::read_dir(root().join("crates/carrick-ladder/tests")).expect("our tests");
    let ours = ours.map(|file| file.expect("a file").path());
    let ours = ours.filter(|file| file.extension().is_some_and(|is| is == "rs"));
    let name = |file: PathBuf| file.file_stem().expect("a name").to_string_lossy().into();
    let ours: Vec<String> = ours.map(name).collect();
    let files = [&long, &rest].map(|asked| behind(asked, "--test"));
    assert_eq!(not_in_one(&ours, &files), [""; 0]);
    assert!(!files[0].is_empty(), "{long:?}");
    // What `--all-targets` has beside the files, and the examples in the documentation.
    for more in ["--lib", "--bins", "--examples", "--benches", "--doc"] {
        assert!(rest.iter().any(|it| it == more), "{more}: {rest:?}");
    }

    // Whatever the last part leaves out is in another one, or in the job `sync`.
    let mut elsewhere = behind(&kernel, "-p");
    elsewhere.extend(["carrick-ladder".to_owned(), "carrick-sync".to_owned()]);
    assert_eq!(
        not_in_one(&behind(&others, "--exclude"), &[elsewhere]),
        [""; 0]
    );
    for part in [&kernel, &others] {
        assert!(part.iter().any(|it| it == "--all-targets"), "{part:?}");
    }

    let made_up = ["one", "two", "three"].map(str::to_owned);
    let parts = [
        vec!["one".to_owned(), "two".to_owned()],
        vec!["two".to_owned()],
    ];
    let wrong = ["two: in 2 parts", "three: in 0 parts"];
    assert_eq!(not_in_one(&made_up, &parts), wrong);

    let checks = fs::read_to_string(root().join(".github/workflows/checks.yml"));
    let checks = checks.expect("our workflow");
    if checks.contains("scripts/checks.sh ${{ matrix.part }}") {
        let all = "part: [long, rest, kernel, others]";
        assert!(checks.contains(all), "one part has no machine");
    }
}
