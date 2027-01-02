//! `scripts/limits.sh` warns of a job that comes close to its limit. Nobody would notice if it stopped doing that. And
//! `scripts/checks.sh` keeps one of them short, in parts.
#![cfg(unix)]
use carrick_ladder::part::{checks_not_started, halves_joined, nobody_compiles, not_in_one};
use std::{
    collections::BTreeMap,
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
    // 60% of 30 minutes are 1080 seconds. The step's own limit doesn't count.
    let below = "18.0 of 30 minutes, 60%: miri\n";
    assert_eq!(to("1080 miri\n"), (below.to_owned(), true));
    let above = "18.0 of 30 minutes, 60%";
    let warning = "::warning title=Close to their limits::Split these jobs: ";
    assert_eq!(
        to("1081 miri\n"),
        (format!("{above}: miri\n{warning}miri ({above})\n"), true)
    );
    // In a matrix each has the whole limit for itself. And one line names them all, because GitHub shows only a few warnings.
    let (one, other) = ("10.0 of 10 minutes, 100%", "1.0 of 10 minutes, 10%");
    assert_eq!(
        to("600 miri-jobs (a_test another)\n60 miri-jobs (a_third)\n1081 miri\n"),
        (
            format!(
                "{one}: miri-jobs (a_test another)\n{other}: miri-jobs (a_third)\n{above}: miri\n\
                 {warning}miri-jobs (a_test another) ({one}); miri ({above})\n"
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

/// The same with a job that only the full set has, in a run that says this of itself.
fn with_tier(outputs: &str, results: &str) -> (String, bool) {
    let ours =
        "  ships:\n    if: needs.what.outputs.full == 'true'\n    timeout-minutes: 5\n  limits:";
    let workflow = WORKFLOW.replacen("  limits:", ours, 1);
    let workflow = workflow.replacen("[miri,", "[what, ships, miri,", 1);
    let what = "jobs:\n  what:\n    timeout-minutes: 5\n";
    let workflow = workflow.replacen("jobs:\n", what, 1);
    let name = format!(
        "limits-tier-{}.yml",
        outputs.replace([' ', '"', ':', ',', '\n'], "")
    );
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::write(&file, workflow).expect("our own directory");
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/limits");
    let path = format!("{}:{}", stand_in.display(), env::var("PATH").expect("PATH"));
    let mut sh = limits(&[Path::new("17"), &file]);
    let sh = sh.env("PATH", path).env("GITHUB_JOB", "limits");
    let what = format!(
        "{{\n  \"what\": {{\n    \"result\": \"success\",\n    \"outputs\": {{\n{outputs}\n    }}\n  }},\n"
    );
    let results = results.replacen("{\n", &what, 1);
    let out = sh.env("RESULTS", results).output().expect("sh");
    let said = String::from_utf8(out.stdout).expect("text");
    (said, out.status.success())
}
/// A quick run leaves jobs out, and says so in its last line. In a full run a job that is left out has checked nothing, and all the other
/// lines are green.
///
/// No mistake: the script does it, and nothing can be planted there.
#[test]
fn only_a_quick_run_leaves_jobs_out() {
    let ends = |ships| {
        results([
            ("ships", ships),
            ("miri", "success"),
            ("miri-jobs", "success"),
        ])
    };
    let of = |full: &str, later: &str| {
        format!(
            "      \"code\": \"true\",\n      \"full\": \"{full}\",\n      \"later\": \"{later}\""
        )
    };
    let last = |said: &str| said.lines().last().unwrap_or_default().to_owned();
    let skipped = "::error::ships did not pass: skipped\n";

    let (said, good) = with_tier(&of("false", "false"), &ends("skipped"));
    assert!(good && !said.contains("::error::"), "{said}");
    let quick = "This was a QUICK run, and not the full set: nobody ran ships.";
    assert!(last(&said).contains(quick), "{said}");
    let mistakes = "Most planted mistakes were left out too";
    assert!(last(&said).contains(mistakes), "{said}");
    assert!(!said.contains("before it joins a batch"), "{said}");

    let (said, good) = with_tier(&of("false", "true"), &ends("skipped"));
    assert!(good && last(&said).contains(quick), "{said}");
    let then = "needs the full set before it joins a batch";
    assert!(last(&said).contains(then), "{said}");

    let (said, good) = with_tier(&of("true", "false"), &ends("skipped"));
    assert!(!good && said.contains(skipped), "it passes: {said}");
    assert!(!said.contains("QUICK"), "{said}");
    let (said, good) = with_tier(&of("true", "false"), &ends("success"));
    assert!(
        good && last(&said).starts_with("This was the full set for this branch."),
        "{said}"
    );

    // A quick run excuses only what it left out.
    for result in ["failure", "cancelled"] {
        let (said, good) = with_tier(&of("false", "false"), &ends(result));
        let error = format!("::error::ships did not pass: {result}\n");
        assert!(!good && said.contains(&error), "{result} passes: {said}");
    }
    let lost = ends("skipped").replace(
        "\"miri\": {\n    \"result\": \"success\"",
        "\"miri\": {\n    \"result\": \"skipped\"",
    );
    let (said, good) = with_tier(&of("false", "false"), &lost);
    assert!(
        !good && said.contains("::error::miri did not pass: skipped\n"),
        "{said}"
    );

    // Nobody says which of the two it was, or in a word that we don't know. Another job's word doesn't count either.
    for outputs in ["      \"code\": \"true\"", &of("", ""), &of("no", "false")] {
        let (said, good) = with_tier(outputs, &ends("skipped"));
        let error = "::error::nobody says whether this was the full set\n";
        assert!(
            !good && said.contains(error) && said.contains(skipped),
            "{outputs}: {said}"
        );
    }
}

/// A batch-only job (such as `official-images`) may be skipped on non-batch runs, and must succeed
/// on `batch/` runs.
#[test]
fn only_a_batch_runs_batch_jobs() {
    let ours = "  official-images:\n    if: needs.what.outputs.batch == 'true'\n    timeout-minutes: 30\n  limits:";
    let workflow = WORKFLOW.replacen("  limits:", ours, 1);
    let workflow = workflow.replacen("[miri,", "[what, official-images, miri,", 1);
    let what = "jobs:\n  what:\n    timeout-minutes: 5\n";
    let workflow = workflow.replacen("jobs:\n", what, 1);
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join("limits-batch.yml");
    fs::write(&file, workflow).expect("our own directory");
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/limits");
    let path = format!("{}:{}", stand_in.display(), env::var("PATH").expect("PATH"));

    let run = |outputs: &str, official: &str| {
        let res = results([
            ("official-images", official),
            ("miri", "success"),
            ("miri-jobs", "success"),
        ]);
        let what = format!(
            "{{\n  \"what\": {{\n    \"result\": \"success\",\n    \"outputs\": {{\n{outputs}\n    }}\n  }},\n"
        );
        let res = res.replacen("{\n", &what, 1);
        let mut sh = limits(&[Path::new("17"), &file]);
        let out = sh
            .env("PATH", &path)
            .env("GITHUB_JOB", "limits")
            .env("RESULTS", res)
            .output()
            .expect("sh");
        (
            String::from_utf8(out.stdout).expect("text"),
            out.status.success(),
        )
    };

    // Non-batch: skipped is allowed.
    let (said, good) = run("      \"batch\": \"false\"", "skipped");
    assert!(good && !said.contains("::error::"), "{said}");

    // Batch: success passes; skipped/failure/cancelled are errors.
    let (said, good) = run("      \"batch\": \"true\"", "success");
    assert!(good && !said.contains("::error::"), "{said}");
    for bad in ["skipped", "failure", "cancelled"] {
        let (said, good) = run("      \"batch\": \"true\"", bad);
        let error = format!("::error::official-images did not pass: {bad}\n");
        assert!(!good && said.contains(&error), "{bad}: {said}");
    }

    // Missing or invalid `batch` output is refused.
    for outputs in ["      \"code\": \"true\"", "      \"batch\": \"maybe\""] {
        let (said, good) = run(outputs, "skipped");
        assert!(
            !good && said.contains("::error::nobody says whether this was a batch\n"),
            "{outputs}: {said}"
        );
    }
}

/// `scripts/checks.sh` in this folder. Here `cargo` runs nothing, and says what it was asked for.
fn checks(folder: &Path, part: &str) -> Command {
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/limits");
    let path = env::var("PATH").expect("where programs are");
    let mut sh = Command::new("sh");
    sh.arg(folder.join("scripts/checks.sh")).arg(part);
    sh.env("PATH", format!("{}:{path}", stand_in.display()));
    sh.env_remove("RUSTC_BOOTSTRAP");
    sh
}
/// Each call of cargo with its words, and whether the script was content. The first word is the variable that the documentation needs.
fn calls(mut script: Command) -> (Vec<Vec<String>>, bool) {
    let out = script.output().expect("sh");
    let said = String::from_utf8(out.stdout).expect("text");
    let mut calls: Vec<Vec<String>> = Vec::new();
    for line in said.lines() {
        match calls.last_mut() {
            _ if line == "cargo" => calls.push(Vec::new()),
            Some(call) => call.push(line.to_owned()),
            None => panic!("cargo comes first: {said}"),
        }
    }
    (calls, out.status.success())
}
/// The names of the parts. The script itself says which there are, and so CI starts them.
fn names(folder: &Path) -> Vec<String> {
    let out = checks(folder, "parts").output().expect("sh");
    let said = String::from_utf8(out.stdout).expect("text");
    assert_eq!(said.lines().count(), 1, "CI wants one line: {said}");
    serde_json::from_str(&said).expect("a list for CI")
}
/// What each part asks cargo for, one call per `Vec<String>`.
fn all_parts(folder: &Path) -> Vec<Vec<String>> {
    names(folder)
        .into_iter()
        .flat_map(|name| {
            let (calls, good) = calls(checks(folder, &name));
            assert!(good && !calls.is_empty(), "{name} fails");
            calls
        })
        .collect()
}
/// What stands behind each of these flags.
fn behind(asked: &[String], flag: &str) -> Vec<String> {
    let pairs = asked.windows(2).filter(|pair| pair[0] == flag);
    pairs.map(|pair| pair[1].clone()).collect()
}
/// What cargo knows of our packages.
fn packages() -> Vec<serde_json::Value> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cargo = Command::new(cargo);
    cargo.args(["metadata", "--format-version=1", "--no-deps", "--offline"]);
    let out = cargo.current_dir(root()).output().expect("cargo");
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "cargo metadata fails: {why}");
    let mut all: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
    serde_json::from_value(all["packages"].take()).expect("packages")
}
/// A package's programs. Each is a library, a build script, or a file of tests.
fn programs_of(package: &serde_json::Value) -> &Vec<serde_json::Value> {
    package["targets"].as_array().expect("its programs")
}
fn is_of_tests(program: &serde_json::Value) -> bool {
    let kinds = program["kind"].as_array().expect("its kinds");
    kinds.iter().any(|kind| kind == "test")
}
/// The ladder's test programs. Only cargo knows them all: they are in `NAME.rs`, in `NAME/main.rs`, or wherever the manifest says.
fn programs_of_tests() -> Vec<String> {
    let all = packages();
    let ladder = all.iter().find(|it| it["name"] == "carrick-ladder");
    let tests = programs_of(ladder.expect("the ladder")).iter();
    let names = tests.filter(|it| is_of_tests(it));
    let names = names.map(|it| it["name"].as_str().expect("a name").to_owned());
    names.collect()
}
/// All files below here with such a name, and what is in them. Their names begin at the root, with `/` between two folders.
fn files_that_end(with: &str) -> BTreeMap<String, String> {
    let mut all = BTreeMap::new();
    let mut folders = vec![root()];
    while let Some(folder) = folders.pop() {
        for it in fs::read_dir(&folder).expect("our folder") {
            let path = it.expect("a file").path();
            let name = path.file_name().and_then(|name| name.to_str());
            // Git's own, and what cargo builds: that is no source.
            let is_ours = name.is_some_and(|name| !name.starts_with('.') && name != "target");
            if path.is_dir() && !path.is_symlink() {
                if is_ours {
                    folders.push(path)
                }
            } else if name.is_some_and(|name| name.ends_with(with)) {
                let text = fs::read_to_string(&path).expect("text");
                all.insert(from_the_root(&path), text);
            }
        }
    }
    all
}
fn from_the_root(path: &Path) -> String {
    let root = root().canonicalize().expect("our root");
    let path = path.canonicalize().expect("a file of ours");
    let path = path.strip_prefix(root).expect("a file of ours");
    path.to_str().expect("UTF-8").to_owned()
}
/// `cargo test` runs what cargo knows, and says nothing about the rest. So a file can look like tests, and nobody ever runs them.
///
/// No mistake: `a_file_of_tests_that_nobody_compiles_is_noticed` has it, with files of its own.
#[test]
fn no_file_of_tests_is_lost() {
    let all = packages();
    let place = |it: &serde_json::Value, key: &str| {
        from_the_root(Path::new(it[key].as_str().expect("a path")))
    };
    let programs = all.iter().flat_map(programs_of);
    let programs: Vec<_> = programs.map(|it| place(it, "src_path")).collect();
    let lost = nobody_compiles(&files_that_end(".rs"), &programs);
    // `bare.rs` and `habits.rs` read these two themselves, because they are full of what our own files mustn't have.
    let read = ["bare", "habits"].map(|by| format!("crates/carrick-ladder/tests/{by}/examples.rs"));
    assert_eq!(
        lost, read,
        "nobody compiles these, and that's right only for two"
    );

    // Cargo leaves these out, and only somebody who reads the manifest knows it.
    let tests = all.iter().flat_map(programs_of);
    let tests = tests.filter(|it| is_of_tests(it));
    let left_out = tests.filter(|it| it["test"] == false || !it["required-features"].is_null());
    let left_out: Vec<_> = left_out.map(|it| place(it, "src_path")).collect();
    assert_eq!(left_out, [""; 0], "cargo runs these only if asked");

    // The programs that a guest runs are built by themselves, and the ladder runs them.
    let guests = "crates/carrick-ladder/programs/std/Cargo.toml";
    let known: Vec<_> = all.iter().map(|it| place(it, "manifest_path")).collect();
    let manifests = files_that_end("Cargo.toml").into_keys();
    let nobodys = manifests.filter(|it| !known.contains(it) && it != "Cargo.toml" && it != guests);
    assert_eq!(
        Vec::from_iter(nobodys),
        [""; 0],
        "crates outside of the workspace"
    );
}
/// A crate whose tests take too long for one machine is in two parts. They have to be exact halves, or tests are lost.
#[test]
fn two_halves_are_one_part() {
    let part = |words: &str| words.split(' ').map(str::to_owned).collect::<Vec<_>>();
    let join = |parts: &[&str]| halves_joined(parts.iter().map(|words| part(words)).collect());
    let whole = join(&["-p b", "-p a -- --skip ::one::", "-p a -- ::one::"]);
    assert_eq!(whole, Ok(vec![part("-p b"), part("-p a")]));
    let lost = join(&["-p a -- --skip ::one::"]);
    assert!(lost.is_err(), "the tests with a word are lost");
    // A half may be in halves itself, whichever of the three comes first.
    let mut three = [
        "-p a -- --skip ::one:: --skip ::two::",
        "-p a -- --skip ::one:: ::two::",
        "-p a -- ::one::",
    ];
    for _ in 0..3 {
        assert_eq!(join(&three), Ok(vec![part("-p a")]), "{three:?}");
        three.rotate_left(1)
    }
    for gone in three {
        let two: Vec<_> = three.into_iter().filter(|one| *one != gone).collect();
        assert!(join(&two).is_err(), "nobody has {gone}")
    }
    assert!(
        join(&["-p a ::one::"]).is_err(),
        "a bare word before -- must be refused"
    );
    for lost in [
        &["-p a -- ::one::"][..],
        &["-p a -- --skip ::one::", "-p a -- ::two::"],
        &["-p a -- --skip ::one::", "-p b -- ::one::"],
        &["-p a --lib -- --skip ::one::", "-p a -- ::one::"],
        &[
            "-p a -- --skip ::one::",
            "-p a -- ::one::",
            "-p a -- ::one::",
        ],
        &["-p a -- --skip ::one:: --skip ::two::", "-p a -- ::one::"],
        // Cargo runs whatever has one of several words.
        &[
            "-p a -- ::one:: ::two::",
            "-p a -- --skip ::one:: --skip ::two::",
        ],
        &["-p a -- --skip"],
        &["-p a --"],
        &["-p a -- --ignored"],
        &["-p a --all-targets sched"],
        &["-p a --all-targets --no-run"],
        &["-p a --features=x"],
        &["-p"],
        &["-p a --test foo bar"],
        &["--workspace --exclude foo bar"],
        &["RUSTC_BOOTSTRAP= test -p a --all-targets test"],
        &[
            "-p a --all-targets sched -- --skip ::one::",
            "-p a -- ::one::",
        ],
    ] {
        assert!(join(lost).is_err(), "{lost:?}")
    }
    assert_eq!(
        join(&[
            "RUSTC_BOOTSTRAP= test --locked --no-fail-fast -p a --all-targets -- --skip ::one::",
            "RUSTC_BOOTSTRAP= test --locked --no-fail-fast -p a --all-targets -- ::one::"
        ]),
        Ok(vec![part(
            "RUSTC_BOOTSTRAP= test --locked --no-fail-fast -p a --all-targets"
        )]),
    );
}
/// CI runs the job `checks` on several machines. Each file of the ladder's tests has to be in exactly one of its parts, and so has each
/// crate, and each kind of test that isn't in a file of its own.
#[test]
fn every_test_is_in_one_part() {
    let (_, good) = calls(checks(&root(), "all"));
    assert!(!good, "it has no such part");
    let is_ladders = |asked: &Vec<String>| behind(asked, "-p") == ["carrick-ladder"];
    let all = halves_joined(all_parts(&root())).expect("each half has its other one");
    let (ladder, crates): (Vec<_>, Vec<_>) = all.into_iter().partition(is_ladders);

    let files: Vec<_> = ladder.iter().map(|asked| behind(asked, "--test")).collect();
    let ours = programs_of_tests();
    assert!(!ours.is_empty(), "cargo knows none");
    assert_eq!(not_in_one(&ours, &files), [""; 0]);
    // What `--all-targets` has beside the files.
    let kinds = ["--lib", "--bins", "--examples", "--benches"].map(str::to_owned);
    assert_eq!(not_in_one(&kinds, &ladder), [""; 0]);
    let (docs, targets): (Vec<_>, Vec<_>) = crates
        .into_iter()
        .partition(|asked| asked.iter().any(|it| it == "--doc"));
    assert_eq!(not_in_one(&["--doc".to_owned()], &docs), [""; 0]);

    let ours = fs::read_dir(root().join("crates")).expect("our crates");
    let ours = ours.map(|it| it.expect("a crate").file_name());
    let ours: Vec<String> = ours
        .map(|name| name.into_string().expect("UTF-8"))
        .collect();
    let mut places: Vec<Vec<String>> = targets
        .iter()
        .map(|asked| {
            assert!(asked.iter().any(|it| it == "--all-targets"), "{asked:?}");
            if !asked.iter().any(|it| it == "--workspace") {
                return behind(asked, "-p");
            }
            let not_here = behind(asked, "--exclude");
            let is_here = |name: &&String| !not_here.contains(name);
            ours.iter().filter(is_here).cloned().collect()
        })
        .collect();
    // The files are the ladder's, and the job `sync` has the other one.
    places.push(vec!["carrick-ladder".to_owned(), "carrick-sync".to_owned()]);
    assert_eq!(not_in_one(&ours, &places), [""; 0]);

    let made_up = ["one", "two", "three"].map(str::to_owned);
    let parts = [
        vec!["one".to_owned(), "two".to_owned()],
        vec!["two".to_owned()],
    ];
    let wrong = ["two: in 2 parts", "three: in 0 parts"];
    assert_eq!(not_in_one(&made_up, &parts), wrong);
}

/// A folder with our script, and with files of tests that have these names.
fn with_files(folder: &str, files: &[String]) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(folder);
    if folder.exists() {
        fs::remove_dir_all(&folder).expect("our own directory");
    }
    let tests = folder.join("crates/carrick-ladder/tests");
    for file in files {
        let file = tests.join(file);
        fs::create_dir_all(file.parent().expect("a folder")).expect("our own directory");
        fs::write(file, "").expect("our own directory");
    }
    fs::create_dir_all(folder.join("scripts")).expect("our own directory");
    let script = "scripts/checks.sh";
    fs::copy(root().join(script), folder.join(script)).expect("the script");
    folder
}
/// Whoever writes a new file of tests need not know that there are parts.
///
/// No mistake: the parts are in the script, and nothing can be planted there.
#[test]
fn a_new_file_of_tests_is_in_a_part_by_itself() {
    let mut names = programs_of_tests();
    let mut files: Vec<_> = names.iter().map(|name| format!("{name}.rs")).collect();
    // The folder of a module has no `main.rs`, and is no file of tests.
    files.extend(["new.rs", "in_a_folder/main.rs", "module/mod.rs"].map(str::to_owned));
    names.extend(["new", "in_a_folder"].map(str::to_owned));
    let parts = all_parts(&with_files("limits-new-file", &files));
    let asked: Vec<_> = parts.iter().map(|asked| behind(asked, "--test")).collect();
    assert_eq!(not_in_one(&names, &asked), [""; 0]);
    assert_eq!(asked.concat().len(), names.len(), "and nothing else");
}
/// Somebody renames a file that the script names. If a part had only such names, cargo would run all of the ladder there.
///
/// No mistake: the parts are in the script, and nothing can be planted there.
#[test]
fn a_part_doesnt_name_a_file_that_is_gone() {
    let names = programs_of_tests().into_iter();
    let files: Vec<_> = names
        .filter(|name| name != "native")
        .map(|name| format!("{name}.rs"))
        .collect();
    let out = checks(&with_files("limits-gone-file", &files), "native").output();
    let out = out.expect("sh");
    let said = String::from_utf8(out.stderr).expect("text");
    assert!(!out.status.success() && out.stdout.is_empty(), "{said}");
    assert!(said.contains("\"native\""), "{said}")
}
/// If a word that splits the kernel's tests leaves a part without any, `scripts/checks.sh` says so and exits non-zero.
///
/// No mistake: the check is in the script, and nothing can be planted there.
#[test]
fn a_split_word_that_no_test_has_is_red() {
    for (env_var, want) in [
        ("NO_ONE", "no test has only the word \"model::memory::\""),
        ("NO_TURNS", "no test has only the word \"model::pieces::\""),
        ("NO_OTHER", "no test has none of them"),
    ] {
        for part in [
            "kernel",
            "waits",
            "pages",
            "turns",
            "operations",
            "long-operations",
            "ends-of-operations",
            "models",
            "long-models",
        ] {
            let mut sh = checks(&root(), part);
            sh.env(env_var, "yes");
            let out = sh.output().expect("sh");
            let said = String::from_utf8(out.stderr).expect("text");
            assert!(!out.status.success(), "{part} passed with {env_var}");
            assert!(
                said.contains(want),
                "{part} ({env_var}) did not explain why it failed: {said}"
            );
        }
    }
}
/// The same for the word that splits the tests of the guests' crates.
///
/// No mistake: the check is in the script, and nothing can be planted there.
#[test]
fn guests_without_models_are_red() {
    for part in ["guests", "guest-models"] {
        let mut sh = checks(&root(), part);
        let out = sh.env("NO_ONE", "yes").output().expect("sh");
        let said = String::from_utf8(out.stderr).expect("text");
        assert!(!out.status.success(), "{part} passed without a model");
        assert!(said.contains("no test has that word"), "{part}: {said}")
    }
}
/// A red test hides no other one, and the part is red all the same. And a `compile_fail` test sees which error it gets.
///
/// No mistake: the script does it, and nothing can be planted there.
#[test]
fn a_part_goes_on_after_a_red_test() {
    for name in names(&root()) {
        let (well, good) = calls(checks(&root(), &name));
        assert!(good, "{name} fails");
        let mut red = checks(&root(), &name);
        red.env("CARGO_IS_RED", "yes");
        assert_eq!(calls(red), (well.clone(), false), "{name}, once it's red");
        for call in &well {
            let has = |word: &str| call.iter().any(|it| it == word);
            assert!(has("--no-fail-fast"), "{name}: {call:?}");
            if has("--doc") {
                assert!(has("RUSTC_BOOTSTRAP=1"), "{name}: {call:?}")
            }
        }
    }
}

/// The script knows the parts, and the workflow only asks it.
///
/// No mistake: `a_workflow_that_forgets_the_checks_is_noticed` has it, with a workflow of its own.
#[test]
fn ci_starts_every_part_of_the_checks() {
    let ours = fs::read_to_string(root().join(".github/workflows/checks.yml"));
    let ours = ours.expect("our workflow");
    assert_eq!(checks_not_started(&ours), [""; 0], "checks.yml lacks these");
    let sync = "- run: cargo test --locked -p carrick-sync --all-targets";
    assert!(ours.contains(sync), "the parts leave carrick-sync out");
}

/// Runs `scripts/test-times.sh` without CI environment variables.
fn test_times(args: &[&str]) -> Command {
    let mut sh = Command::new("sh");
    sh.arg(root().join("scripts/test-times.sh")).args(args);
    sh.env_remove("GITHUB_RUN_ID")
        .env_remove("GITHUB_REPOSITORY");
    sh
}

/// Checks that in a workflow's `limits` job, `scripts/test-times.sh` runs AFTER `scripts/limits.sh`
/// with `!cancelled()`, `continue-on-error: true`, and `timeout-minutes:` so it can neither run before
/// nor alter `limits`'s verdict (even if `gh` hangs).
fn check_test_times_step(workflow: &str) -> Result<(), String> {
    let mut in_limits = false;
    let mut saw_limits_sh = false;
    let mut saw_test_times = false;
    let mut step_if_not_cancelled = false;
    let mut step_continue_on_error = false;
    let mut step_timeout = false;
    for line in workflow.lines() {
        if line == "  limits:" {
            in_limits = true;
            continue;
        }
        if in_limits && line.starts_with("  ") && !line.starts_with("   ") && line.ends_with(':') {
            break;
        }
        if !in_limits {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("- ") {
            step_if_not_cancelled = false;
            step_continue_on_error = false;
            step_timeout = false;
        }
        let rest = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if rest.starts_with("if:") && rest.contains("!cancelled()") {
            step_if_not_cancelled = true;
        } else if rest == "continue-on-error: true" {
            step_continue_on_error = true;
        } else if rest.starts_with("timeout-minutes:") {
            step_timeout = true;
        } else if rest.starts_with("run:") {
            if rest.contains("scripts/limits.sh") {
                saw_limits_sh = true;
            }
            if rest.contains("scripts/test-times.sh") {
                if !saw_limits_sh {
                    return Err("scripts/test-times.sh must run after scripts/limits.sh".into());
                }
                if !step_if_not_cancelled {
                    return Err("scripts/test-times.sh must have `!cancelled()`".into());
                }
                if !step_continue_on_error {
                    return Err("scripts/test-times.sh must have `continue-on-error: true`".into());
                }
                if !step_timeout {
                    return Err("scripts/test-times.sh must have `timeout-minutes:`".into());
                }
                saw_test_times = true;
            }
        }
    }
    if !saw_test_times {
        return Err("limits job does not run scripts/test-times.sh".into());
    }
    Ok(())
}

/// Per-test timing report: top 20 with job share, slower-than-main (>= 2x and +5s), same machine kind only,
/// `not compared` for missing jobs/tests/machines, near-limit gathering, and always exits 0.
///
/// No mistake: the report is a script (`scripts/test-times.sh`), and nothing can be planted there.
#[test]
fn test_times_reports_top_20_slower_than_main_and_near_limits() {
    let base_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-times-base");
    let cur_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-times-cur");
    let _ = fs::remove_dir_all(&base_dir);
    let _ = fs::remove_dir_all(&cur_dir);
    fs::create_dir_all(&base_dir).expect("base dir");
    fs::create_dir_all(&cur_dir).expect("cur dir");

    // Baseline has `checks (ladder)` on x86-64 and `moved-job` on x86-64.
    let base_jobs = r#"{
      "jobs": [
        {"id": 10, "name": "checks (ladder)", "conclusion": "success",
         "started_at": "2026-12-29T10:00:00Z", "completed_at": "2026-12-29T10:02:00Z",
         "labels": ["ubuntu-24.04"]},
        {"id": 11, "name": "moved-job", "conclusion": "success",
         "started_at": "2026-12-29T10:00:00Z", "completed_at": "2026-12-29T10:02:00Z",
         "labels": ["ubuntu-24.04"]}
      ]
    }"#;
    fs::write(base_dir.join("jobs.json"), base_jobs).expect("base jobs");
    let mut base_log_10 =
        String::from("     Running tests/foo.rs (target/debug/deps/foo-0123456789abcdef)\n");
    base_log_10.push_str("test slow_regression ... ok <4.000s>\n");
    base_log_10.push_str("test small_noise ... ok <0.100s>\n");
    base_log_10.push_str("test mild_slower ... ok <20.000s>\n");
    for i in 1..=22 {
        base_log_10.push_str(&format!("test bulk_{i:02} ... ok <1.000s>\n"));
    }
    fs::write(base_dir.join("10.log"), base_log_10).expect("base 10.log");
    fs::write(
        base_dir.join("11.log"),
        "     Running tests/bar.rs (target/debug/deps/bar-0123456789abcdef)\n\
         test cross_arch ... ok <2.000s>\n",
    )
    .expect("base 11.log");

    // Current run:
    // - `checks (ladder)` (ubuntu-24.04, 100s): regression (4s -> 15s), small noise (0.1s -> 0.5s),
    //   mild slower (20s -> 35s = 1.75x), new_test (not in baseline), 22 bulk tests, and a Close-to-limit warning.
    // - `moved-job` (ubuntu-24.04-arm, different machine!): 2s -> 20s must NOT be compared!
    // - `brand-new-job` (ubuntu-24.04, not in baseline): must say `not compared`.
    // - `lint (normal)`: skipped by SKIP_JOB_BASES.
    let cur_jobs = r#"{
      "jobs": [
        {"id": 20, "name": "checks (ladder)", "conclusion": "success",
         "started_at": "2026-12-29T11:00:00Z", "completed_at": "2026-12-29T11:01:40Z",
         "labels": ["ubuntu-24.04"]},
        {"id": 21, "name": "moved-job", "conclusion": "success",
         "started_at": "2026-12-29T11:00:00Z", "completed_at": "2026-12-29T11:01:40Z",
         "labels": ["ubuntu-24.04-arm"]},
        {"id": 22, "name": "brand-new-job", "conclusion": "success",
         "started_at": "2026-12-29T11:00:00Z", "completed_at": "2026-12-29T11:00:50Z",
         "labels": ["ubuntu-24.04"]},
        {"id": 23, "name": "lint (normal)", "conclusion": "success",
         "started_at": "2026-12-29T11:00:00Z", "completed_at": "2026-12-29T11:05:00Z",
         "labels": ["ubuntu-24.04"]}
      ]
    }"#;
    fs::write(cur_dir.join("jobs.json"), cur_jobs).expect("cur jobs");
    let mut cur_log_20 = String::from(
        "2026-12-29T11:00:01.1234567Z \x1b[1;32m     Running\x1b[0m tests/foo.rs (target/debug/deps/foo-fedcba9876543210)\n\
         2026-12-29T11:00:16.0000000Z test slow_regression ... \x1b[32mok\x1b[0m <15.000s>\n\
         2026-12-29T11:00:17.0000000Z test small_noise ... ok <0.500s>\n\
         2026-12-29T11:00:52.0000000Z test mild_slower ... ok <35.000s>\n\
         2026-12-29T11:00:55.0000000Z test brand_new_test ... FAILED <3.000s>\n\
         2026-12-29T11:00:56.0000000Z ##[warning]mild_slower took 35.0 s, and its limit is 50 s\n\
         2026-12-29T11:00:57.0000000Z ##[warning]Split these jobs: checks (ladder)\n",
    );
    for i in 1..=22 {
        cur_log_20.push_str(&format!(
            "test bulk_{i:02} ... ok <{:.3}s>\n",
            1.0 + (i as f64) * 0.01
        ));
    }
    fs::write(cur_dir.join("20.log"), cur_log_20).expect("cur 20.log");
    fs::write(
        cur_dir.join("21.log"),
        "     Running tests/bar.rs (target/debug/deps/bar-fedcba9876543210)\n\
         test cross_arch ... ok <20.000s>\n",
    )
    .expect("cur 21.log");
    fs::write(
        cur_dir.join("22.log"),
        "     Running tests/baz.rs (target/debug/deps/baz-fedcba9876543210)\n\
         test only_in_new_job ... ok <12.000s>\n",
    )
    .expect("cur 22.log");

    let out = test_times(&[
        "--from-dir",
        cur_dir.to_str().expect("utf8"),
        "--baseline-dir",
        base_dir.to_str().expect("utf8"),
    ])
    .output()
    .expect("sh");
    let said = String::from_utf8(out.stdout).expect("text");
    assert!(
        out.status.success(),
        "test-times.sh must never be red: {said}"
    );

    // Top 20 includes mild_slower with 35.0% of checks (ladder) 100s, and stops at 20.
    assert!(
        said.contains("35.00s (35.0% of checks (ladder) 100s) [foo] mild_slower"),
        "{said}"
    );
    assert!(said.contains(" 20. "), "{said}");
    assert!(!said.contains(" 21. "), "must cap at top 20: {said}");

    // Only slow_regression is flagged as slower than on main; small_noise, mild_slower, and cross_arch are not.
    assert!(
        said.contains("::warning title=Slower than on main::+11.0s (3.8x, 4.0s -> 15.0s, job share 3.3% -> 15.0%) in checks (ladder) [foo] slow_regression"),
        "{said}"
    );
    assert!(
        !said.contains("Slower than on main::") || !said.contains("small_noise"),
        "sub-5s noise must not warn: {said}"
    );
    assert!(
        !said
            .lines()
            .any(|l| l.starts_with("::warning title=Slower than on main::")
                && l.contains("mild_slower")),
        "1.75x must not warn: {said}"
    );
    assert!(
        !said
            .lines()
            .any(|l| l.starts_with("::warning title=Slower than on main::")
                && l.contains("cross_arch")),
        "different machine kind must never be compared: {said}"
    );
    assert!(
        said.contains("not compared (different machine kind): moved-job"),
        "{said}"
    );
    assert!(
        said.contains("not compared (jobs not in baseline): brand-new-job"),
        "{said}"
    );
    assert!(
        said.contains("not compared (test not in baseline)"),
        "{said}"
    );

    // Near-limit warning gathered from real GitHub `##[warning]` log format (unrelated warnings ignored).
    assert!(
        said.contains("::warning title=Test close to its limit::[checks (ladder)] mild_slower took 35.0 s, and its limit is 50 s"),
        "{said}"
    );
    assert!(
        !said.contains("Split these jobs"),
        "non-limit ##[warning] must not be reported as a test near its limit: {said}"
    );
}

/// A uniformly slower runner under the same label does not trigger false per-test regression warnings.
///
/// No mistake: the normalization is in `scripts/test-times.sh`, and nothing can be planted there.
#[test]
fn test_times_normalizes_uniform_runner_slowdown() {
    let base_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-times-norm-base");
    let cur_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-times-norm-cur");
    let _ = fs::remove_dir_all(&base_dir);
    let _ = fs::remove_dir_all(&cur_dir);
    fs::create_dir_all(&base_dir).expect("base dir");
    fs::create_dir_all(&cur_dir).expect("cur dir");

    let jobs = r#"{"jobs": [{"id": 1, "name": "checks (kernel)", "conclusion": "success",
        "started_at": "2026-12-29T10:00:00Z", "completed_at": "2026-12-29T10:05:00Z",
        "labels": ["ubuntu-24.04"]}]}"#;
    fs::write(base_dir.join("jobs.json"), jobs).expect("base jobs");
    fs::write(cur_dir.join("jobs.json"), jobs).expect("cur jobs");

    // Every test in the job is 2.0x slower (e.g. a slower runner under ubuntu-24.04).
    let mut base_log = String::new();
    let mut cur_log = String::new();
    for i in 1..=5 {
        base_log.push_str(&format!("test t_{i} ... ok <10.000s>\n"));
        cur_log.push_str(&format!("test t_{i} ... ok <20.000s>\n"));
    }
    fs::write(base_dir.join("1.log"), base_log).expect("base log");
    fs::write(cur_dir.join("1.log"), cur_log).expect("cur log");

    let out = test_times(&[
        "--from-dir",
        cur_dir.to_str().expect("utf8"),
        "--baseline-dir",
        base_dir.to_str().expect("utf8"),
    ])
    .output()
    .expect("sh");
    let said = String::from_utf8(out.stdout).expect("text");
    assert!(out.status.success(), "{said}");
    assert!(
        !said.contains("::warning title=Slower than on main::"),
        "uniform 2x runner slowdown must not warn: {said}"
    );
}

/// At most 10 `::warning::` lines are emitted per run; the rest are reported as a count.
///
/// No mistake: the cap is in `scripts/test-times.sh`, and nothing can be planted there.
#[test]
fn test_times_caps_warnings_at_ten() {
    let base_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-times-cap-base");
    let cur_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("test-times-cap-cur");
    let _ = fs::remove_dir_all(&base_dir);
    let _ = fs::remove_dir_all(&cur_dir);
    fs::create_dir_all(&base_dir).expect("base dir");
    fs::create_dir_all(&cur_dir).expect("cur dir");

    let jobs = r#"{"jobs": [{"id": 1, "name": "checks (ladder)", "conclusion": "success",
        "started_at": "2026-12-29T10:00:00Z", "completed_at": "2026-12-29T10:05:00Z",
        "labels": ["ubuntu-24.04"]}]}"#;
    fs::write(base_dir.join("jobs.json"), jobs).expect("base jobs");
    fs::write(cur_dir.join("jobs.json"), jobs).expect("cur jobs");

    let mut base_log = String::new();
    let mut cur_log = String::new();
    for i in 1..=5 {
        base_log.push_str(&format!("test steady_{i:02} ... ok <50.000s>\n"));
        cur_log.push_str(&format!("test steady_{i:02} ... ok <50.000s>\n"));
    }
    for i in 1..=12 {
        base_log.push_str(&format!("test reg_{i:02} ... ok <2.000s>\n"));
        cur_log.push_str(&format!("test reg_{i:02} ... ok <10.000s>\n"));
    }
    for i in 1..=3 {
        cur_log.push_str(&format!(
            "2026-12-29T10:04:00.0000000Z ##[warning]lim_{i} took 80.0 s, and its limit is 120 s\n"
        ));
    }
    fs::write(base_dir.join("1.log"), base_log).expect("base log");
    fs::write(cur_dir.join("1.log"), cur_log).expect("cur log");

    let out = test_times(&[
        "--from-dir",
        cur_dir.to_str().expect("utf8"),
        "--baseline-dir",
        base_dir.to_str().expect("utf8"),
    ])
    .output()
    .expect("sh");
    let said = String::from_utf8(out.stdout).expect("text");
    assert!(out.status.success(), "{said}");
    let warn_count = said
        .lines()
        .filter(|line| line.starts_with("::warning "))
        .count();
    assert_eq!(warn_count, 10, "must emit at most 10 warnings:\n{said}");
    assert!(
        said.contains("6 more warning(s) omitted; see full report above"),
        "{said}"
    );
}

/// GitHub being unavailable or `GITHUB_RUN_ID` missing warns and exits 0 (never red).
///
/// No mistake: the script handles it, and nothing can be planted there.
#[test]
fn test_times_never_fails_when_github_is_down() {
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/limits");
    let path = format!("{}:{}", stand_in.display(), env::var("PATH").expect("PATH"));
    let out = test_times(&["17"]).env("PATH", &path).output().expect("sh");
    let said = String::from_utf8(out.stdout).expect("text");
    assert!(out.status.success(), "must exit 0 when gh fails: {said}");
    assert!(said.contains("::warning title=Test times::"), "{said}");

    let out_no_id = test_times(&[]).env("PATH", &path).output().expect("sh");
    let said_no_id = String::from_utf8(out_no_id.stdout).expect("text");
    assert!(
        out_no_id.status.success(),
        "must exit 0 with no run id: {said_no_id}"
    );
    assert!(said_no_id.contains("No run id given"), "{said_no_id}");
}

/// The timing report runs in `limits` after `scripts/limits.sh` and cannot change `limits`'s verdict.
///
/// No mistake: the step placement is in the workflow and `scripts/test-times.sh` is a script.
#[test]
fn test_times_runs_after_limits_verdict_and_cannot_change_it() {
    let valid = "\
jobs:
  limits:
    steps:
      - run: scripts/limits.sh
      - if: ${{ !cancelled() }}
        continue-on-error: true
        timeout-minutes: 2
        run: scripts/test-times.sh
";
    assert_eq!(check_test_times_step(valid), Ok(()));

    let before = "\
jobs:
  limits:
    steps:
      - if: ${{ !cancelled() }}
        continue-on-error: true
        timeout-minutes: 2
        run: scripts/test-times.sh
      - run: scripts/limits.sh
";
    assert!(
        check_test_times_step(before).is_err(),
        "before limits.sh must fail"
    );

    let no_continue = "\
jobs:
  limits:
    steps:
      - run: scripts/limits.sh
      - if: ${{ !cancelled() }}
        timeout-minutes: 2
        run: scripts/test-times.sh
";
    assert!(
        check_test_times_step(no_continue).is_err(),
        "missing continue-on-error must fail"
    );

    let no_timeout = "\
jobs:
  limits:
    steps:
      - run: scripts/limits.sh
      - if: ${{ !cancelled() }}
        continue-on-error: true
        run: scripts/test-times.sh
";
    assert!(
        check_test_times_step(no_timeout).is_err(),
        "missing timeout-minutes must fail"
    );

    let ours = fs::read_to_string(root().join(".github/workflows/checks.yml")).expect("workflow");
    if ours.contains("scripts/test-times.sh") {
        assert_eq!(check_test_times_step(&ours), Ok(()));
    }

    // Running `test-times.sh` after a failing `limits.sh` still exits 0 without altering `limits.sh`'s verdict.
    let (_, limits_ok) = says_of("limits-verdict.yml", WORKFLOW, "60 documents (one)\n");
    assert!(!limits_ok, "limits.sh must be red on unknown job");
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/limits");
    let path = format!("{}:{}", stand_in.display(), env::var("PATH").expect("PATH"));
    let report = test_times(&["17"]).env("PATH", path).output().expect("sh");
    assert!(
        report.status.success(),
        "test-times.sh must exit 0 after red limits.sh"
    );
}

/// `scripts/run-test.sh` asks libtest for per-test durations when `CARRICK_REPORT_TIME=1`.
///
/// No mistake: `scripts/run-test.sh` is a shell script, and nothing can be planted there.
#[test]
fn run_test_reports_time_when_asked() {
    let runner = root().join("scripts/run-test.sh");
    let us = env::current_exe().expect("this test binary");
    let out = Command::new(&runner)
        .arg(&us)
        .args(["--exact", "a_job_close_to_its_limit_is_named"])
        .env("CARRICK_REPORT_TIME", "1")
        .output()
        .expect("run-test.sh");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains("test a_job_close_to_its_limit_is_named ... ok <") && said.contains("s>"),
        "expected <...s> timing in output: {said}"
    );

    let off = Command::new(&runner)
        .arg(&us)
        .args(["--exact", "a_job_close_to_its_limit_is_named"])
        .env("CARRICK_REPORT_TIME", "0")
        .env("GITHUB_ACTIONS", "true")
        .output()
        .expect("run-test.sh");
    let said_off = String::from_utf8_lossy(&off.stdout);
    assert!(off.status.success(), "{said_off}");
    assert!(
        !said_off.contains("ok <"),
        "CARRICK_REPORT_TIME=0 must suppress --report-time: {said_off}"
    );
}
