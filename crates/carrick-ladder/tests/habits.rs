//! A lint that is misspelled, or left out of a list, finds nothing, and that looks the same as a
//! clean tree. So `habits/examples.rs` has an example of every habit in `DESIGN.md` 3.1, and it is
//! linted here with every set of flags in `scripts/lint.sh`. And a crate that is left out of the
//! script has no findings either, so there is a table of who is linted where.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    sync::LazyLock,
};

/// Who is linted, their letter in [`WORDS`], and which examples nobody finds there. `SLICES.md` 1.0c
/// says why.
#[rustfmt::skip]
const ROWS: [(&str, char, &[&[&str]]); 8] = [
    ("tests", 'T', &[TESTS_MAY, MAY_STOP, GUEST_ONLY, KERNEL_ONLY, DOOR_ONLY, LIBRARY_ONLY]),
    ("the host", 'H', &[MAY_STOP, GUEST_ONLY, KERNEL_ONLY, DOOR_ONLY, LIBRARY_ONLY]),
    ("what an embedder builds", 'E', &[MAY_STOP, GUEST_ONLY, KERNEL_ONLY, LIBRARY_ONLY]),
    ("the library itself", 'B', &[GUEST_ONLY, KERNEL_ONLY]),
    ("the guest", 'G', &[KERNEL_ONLY, DOOR_ONLY, LIBRARY_ONLY]),
    ("a CPU leaf", 'L', &[&["indexing_slicing"], KERNEL_ONLY, DOOR_ONLY, LIBRARY_ONLY]),
    ("whoever has locks for its state", 'K', &[DOOR_ONLY, LIBRARY_ONLY]),
    ("whoever takes a program's numbers", 'N', &[LIBRARY_ONLY]),
];
const TESTS_MAY: &[&str] = &[
    "unwrap_used",
    "let_underscore_must_use",
    "mem_forget",
    "indexing_slicing",
    "cast_possible_truncation",
    "cast_possible_wrap",
    "cast_sign_loss",
    "fn_params_excessive_bools",
];
/// The guest has its own way to stop, and the library none.
const MAY_STOP: &[&str] = &["panic", "expect_used"];
const GUEST_ONLY: &[&str] = &[
    "unreachable",
    "unimplemented",
    "disallowed_macros",
    "large_stack_frames",
];
const KERNEL_ONLY: &[&str] = &["disallowed_types"];
const DOOR_ONLY: &[&str] = &["arithmetic_side_effects"];
const LIBRARY_ONLY: &[&str] = &["exit", "print_stdout", "print_stderr"];

/// What a crate can say in its `Cargo.toml`, as `linted = [..]` under `[package.metadata.carrick]`, and as whom
/// it is then linted for each of [`TARGETS`]. All are linted as tests, and a crate that is nothing else says
/// that. `t` has the rules for tests, but its tests aren't linted there. `*` takes along what the crate depends
/// on, with the features that it asks for.
const WORDS: &str = "
tests        T  T  T  -   -
guest-tests  -  -  -  t*  t*
host         H  -  -  -   -
embedder     E  E  -  -   -
library      B  B  -  -   -
guest        -  -  -  G   G
kernel       -  -  -  K   K
leaf         -  -  -  L   L
personality  -  -  -  N   N
";
const TARGETS: [&str; 5] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-none",
    "aarch64-unknown-none-softfloat",
];

/// Lines, and what was found there.
type Findings = BTreeSet<(usize, String)>;

fn root() -> PathBuf {
    // Read now, not at build time: a shared target directory may hold another checkout's test.
    let here = std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`");
    Path::new(&here).join("../..").canonicalize().unwrap()
}
fn examples() -> PathBuf {
    root().join("crates/carrick-ladder/tests/habits/examples.rs")
}

/// Runs `scripts/lint.sh` with the `cargo` that is beside the examples. It only writes down what it was
/// asked for, and fails at call number `fail_at`.
fn script(fail_at: usize) -> (ExitStatus, Vec<String>) {
    script_with(None, fail_at)
}
fn script_with(mode: Option<&str>, fail_at: usize) -> (ExitStatus, Vec<String>) {
    let tag = mode.unwrap_or("default");
    let lines = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("lint-lines-{tag}-{fail_at}"));
    fs::write(&lines, "").unwrap();
    let path = std::env::var("PATH").unwrap();
    let mut cmd = Command::new("sh");
    cmd.arg(root().join("scripts/lint.sh"));
    if let Some(mode) = mode {
        cmd.arg(mode);
    }
    let done = cmd
        .env(
            "PATH",
            format!("{}:{path}", examples().parent().unwrap().display()),
        )
        .env("CARGO_LINES", &lines)
        .env("RUSTFLAGS", "")
        .env_remove("RUSTDOCFLAGS")
        .env("FAIL_AT", fail_at.to_string())
        .status()
        .unwrap();
    let lines = fs::read_to_string(&lines).unwrap();
    (done, lines.lines().map(str::to_owned).collect())
}

/// What the script asks for beside `clippy`: how large the kernel's frames and pooled objects are, and all documentation, with no warning in it.
const BESIDE: [&str; 5] = [
    " run --locked -p carrick-frames --bin large-frames -- with-mistakes",
    " run --locked -p carrick-frames --bin object-sizes -- with-mistakes",
    " run --locked -p carrick-frames --bin large-frames",
    " run --locked -p carrick-frames --bin object-sizes",
    " docs -D warnings doc --locked --workspace --no-deps",
];
/// Everything that the script asks `clippy` for: as the tree is, and with the planted mistakes.
static CALLS: LazyLock<[Vec<String>; 2]> = LazyLock::new(|| {
    let (done, mut lines) = script(0);
    assert!(done.success(), "{done}");
    let beside = lines.split_off(lines.len() - BESIDE.len());
    assert_eq!(beside, BESIDE, "the last lines aren't for clippy");
    let (planted, ordinary): (Vec<_>, Vec<_>) = lines
        .into_iter()
        .partition(|line| line.starts_with("--cfg carrick_planted "));
    [ordinary, planted]
});

/// Every line of the script: what is linted, and as whom.
static LINES: LazyLock<Vec<(String, char)>> = LazyLock::new(|| {
    let mut known = BTreeMap::new();
    let line = |line: &String| {
        let (what, flags) = line.split_once(" -- ").expect("flags for clippy");
        let who = known.entry(flags.to_owned()).or_insert_with(|| who(flags));
        (what.to_owned(), *who)
    };
    CALLS[0].iter().map(line).collect()
});

/// Lints the examples with these flags, as a crate in a workspace that has our `Cargo.toml` and our
/// `clippy.toml`. Returns what was found at each level.
fn lint(flags: &str) -> BTreeMap<String, Findings> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("habits");
    let krate = dir.join("crates/examples");
    fs::create_dir_all(&krate).unwrap();
    for file in ["clippy.toml", "rust-toolchain.toml"] {
        fs::copy(root().join(file), dir.join(file)).unwrap();
    }
    // Cargo wants every member to be there, and here is only this one.
    let ours = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let alone = ours.replace(r#", "third_party/*"]"#, "]");
    fs::write(dir.join("Cargo.toml"), alone).unwrap();
    let manifest = format!(
        "[package]\nname = 'examples'\nversion = '0.0.0'\nedition.workspace = true\n\
         [lints]\nworkspace = true\n[lib]\npath = '{}'\n",
        examples().display()
    );
    fs::write(krate.join("Cargo.toml"), manifest).unwrap();
    let out = Command::new(env!("CARGO"))
        .args(["clippy", "--offline", "--tests", "--message-format=json"])
        .arg("--target-dir")
        .arg(dir.join("target"))
        .arg("--")
        .args(flags.split_whitespace())
        .current_dir(&dir)
        .output()
        .unwrap();
    let mut found = BTreeMap::<String, Findings>::new();
    for line in String::from_utf8(out.stdout).unwrap().lines() {
        let said: serde_json::Value = serde_json::from_str(line).unwrap();
        let said = &said["message"];
        // The compiler ends with how many there were, and that has no code.
        let Some(lint) = said["code"]["code"].as_str() else {
            continue;
        };
        let spans = said["spans"].as_array().unwrap();
        let at = spans.iter().find(|s| s["is_primary"] == true).unwrap();
        let line = at["line_start"].as_u64().unwrap() as usize;
        let lint = lint.strip_prefix("clippy::").unwrap_or(lint);
        let level = said["level"].as_str().unwrap();
        let level = found.entry(level.to_owned()).or_default();
        level.insert((line, lint.to_owned()));
    }
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(!found.is_empty(), "clippy didn't get as far as this: {why}");
    found
}

/// Every example that is marked, except those of the lints in `not`.
fn marked(not: &[&[&str]], by_hand: bool) -> Findings {
    let text = fs::read_to_string(examples()).unwrap();
    let marks = text.lines().zip(1..).filter_map(|(line, n)| {
        let (_, mark) = line.split_once("//~ ")?;
        let lint = match mark.strip_suffix(" by hand") {
            Some(lint) => by_hand.then_some(lint)?,
            None => mark,
        };
        (!not.concat().contains(&lint)).then(|| (n, lint.to_owned()))
    });
    marks.collect()
}

/// Whose flags these are. They must find exactly what that row of [`ROWS`] should have.
fn who(flags: &str) -> char {
    let mut found = lint(flags);
    let errors = found.remove("error").unwrap_or_default();
    assert!(found.is_empty(), "no error with {flags}: {found:#?}");
    let expected = ROWS.map(|(who, letter, not)| (who, letter, marked(not, false)));
    let differs = |expected: &Findings| errors.symmetric_difference(expected).count();
    let (who, letter, closest) = expected.iter().min_by_key(|e| differs(&e.2)).unwrap();
    let missed: Vec<_> = closest.difference(&errors).collect();
    let too_many: Vec<_> = errors.difference(closest).collect();
    assert!(
        differs(closest) == 0,
        "{flags}\nis nearly what {who} should have, but it misses {missed:?}\n\
         and shouldn't find {too_many:?}"
    );
    *letter
}

#[test]
fn every_habit_is_caught() {
    for (who, letter, _) in ROWS {
        let used = LINES.iter().any(|line| line.1 == letter);
        assert!(used, "nobody is linted as {who}");
    }
    // `cargo clippy` without any flags also shows what nobody has written yet.
    let by_hand: Findings = lint("").into_values().flatten().collect();
    let not = [MAY_STOP, GUEST_ONLY, KERNEL_ONLY, DOOR_ONLY, LIBRARY_ONLY];
    assert_eq!(by_hand, marked(&not, true));
}

/// Without its `cfg` nobody would lint a planted mistake, and that looks clean too.
#[test]
fn the_planted_build_is_linted_too() {
    let what = |line: &String| line.split_once("clippy").expect("only clippy").1.to_owned();
    let [ordinary, planted] = CALLS
        .each_ref()
        .map(|calls| calls.iter().map(what).collect::<Vec<_>>());
    assert!(!ordinary.is_empty());
    assert_eq!(planted, ordinary);
}

/// How this line of the script lints a crate for a target, if it does.
fn linted((what, who): &(String, char), krate: &str, target: &str) -> Option<String> {
    let words: Vec<_> = what.split(' ').collect();
    let has = |option| words.contains(&option);
    let names = |option, name| words.windows(2).any(|w| w == [option, name]);
    let all = has("--workspace");
    let listed = names("-p", krate) || all && !names("--exclude", krate);
    (listed && names("--target", target)).then(|| {
        let without_tests = *who == 'T' && !has("--all-targets");
        let who = if without_tests { 't' } else { *who };
        let alone = all || has("--no-deps");
        format!("{who}{}", if alone { "" } else { "*" })
    })
}

/// What each crate says, as Cargo reads it. The script only looks for a line of text.
fn says() -> BTreeMap<String, Vec<String>> {
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--offline", "--format-version=1"])
        .current_dir(root())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let all: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let crates = all["packages"].as_array().unwrap().iter().map(|krate| {
        let words = krate["metadata"]["carrick"]["linted"].as_array();
        let words = words.into_iter().flatten().map(text).collect();
        (text(&krate["name"]), words)
    });
    crates.collect()
}
fn text(value: &serde_json::Value) -> String {
    value.as_str().unwrap().to_owned()
}

/// A crate that is left out of a line gets none of its lints, and looks clean.
#[test]
fn every_crate_is_linted_as_it_says() {
    let rows = WORDS.trim().lines().map(|row| {
        let mut row = row.split_whitespace();
        (row.next().unwrap(), row.collect::<Vec<_>>())
    });
    let words: BTreeMap<_, _> = rows.collect();
    for (krate, says) in says() {
        assert!(!says.is_empty(), "{krate} doesn't say as whom it is linted");
        for (n, target) in TARGETS.iter().enumerate() {
            let as_it_says = says
                .iter()
                .map(String::as_str)
                .chain(["tests"])
                .map(|word| {
                    let row = words.get(word);
                    row.unwrap_or_else(|| panic!("{krate} says {word:?}, and nobody is linted so"))
                        [n]
                });
            let wanted: BTreeSet<_> = as_it_says.filter(|who| *who != "-").collect();
            let lines = LINES.iter().filter_map(|line| linted(line, &krate, target));
            let is: BTreeSet<_> = lines.collect();
            assert!(
                is.iter().eq(&wanted),
                "{krate} says {says:?}, so for {target} it should be linted as {wanted:?}, and is as {is:?}"
            );
        }
    }
}

/// A finding that doesn't stop the script is one that nobody sees.
#[test]
fn every_line_can_fail() {
    for n in 1..=CALLS.iter().map(Vec::len).sum::<usize>() + BESIDE.len() {
        let (done, lines) = script(n);
        let what = &lines[n - 1];
        assert!(!done.success(), "the script passes when this fails: {what}");
    }
}

/// Whoever uses a library sees only its names. So each crate that says it is one wants a text for every public name, and the
/// script stops at one without.
#[test]
fn a_library_explains_its_names() {
    let says = says();
    let all = says
        .iter()
        .filter(|(_, says)| says.iter().any(|w| w == "library"));
    let all: Vec<_> = all.map(|(krate, _)| krate).collect();
    assert!(!all.is_empty(), "nobody says that it is a library");
    for krate in all {
        let top = root().join("crates").join(krate).join("src/lib.rs");
        let text = fs::read_to_string(&top).unwrap();
        let wants = text.lines().any(|line| line == "#![deny(missing_docs)]");
        assert!(wants, "{} needs `#![deny(missing_docs)]`", top.display());
    }
}

/// What is wrong with the `lint` job in `checks.yml`: both halves must run `scripts/lint.sh` unconditionally,
/// and the only step `if:` in the job must be `matrix.mode == 'normal'` on the three normal-only guest checks (#5435 P2).
fn lint_job_lacks(job: &str) -> Vec<String> {
    let mut lacks = Vec::new();
    if !job.contains("\n        mode: [normal, planted]\n") {
        lacks.push("lint job lacks `mode: [normal, planted]`".to_owned());
    }
    let Some((_, steps_text)) = job.split_once("\n    steps:\n") else {
        lacks.push("lint job lacks `steps:`".to_owned());
        return lacks;
    };
    let mut steps: Vec<Vec<&str>> = Vec::new();
    for raw in steps_text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- ") {
            steps.push(vec![rest]);
        } else if let Some(last) = steps.last_mut() {
            last.push(line);
        }
    }
    let lint_step = steps
        .iter()
        .find(|step| step.contains(&"run: scripts/lint.sh ${{ matrix.mode }}"));
    match lint_step {
        None => lacks.push("lint job lacks `scripts/lint.sh ${{ matrix.mode }}`".to_owned()),
        Some(step) => {
            if step
                .iter()
                .any(|line| line.starts_with("if:") || line.starts_with("continue-on-error:"))
            {
                lacks.push(
                    "`scripts/lint.sh` must have no `if:` or `continue-on-error:`".to_owned(),
                );
            }
        }
    }
    for step in &steps {
        for line in step {
            if let Some(cond) = line.strip_prefix("if:")
                && cond.trim() != "matrix.mode == 'normal'"
            {
                lacks.push(format!("unexpected `if:` in lint job: `{line}`"));
            }
        }
    }
    for required in [
        "run: cargo check --locked --target x86_64-unknown-none $GUEST_CRATES -p carrick-cpu-x86",
        "run: cargo check --locked --target aarch64-unknown-none-softfloat $GUEST_CRATES -p carrick-cpu-arm64",
        "run: cargo build --locked --release --target aarch64-unknown-none-softfloat -p carrick-bare",
    ] {
        let ok = steps
            .iter()
            .any(|step| step.contains(&required) && step.contains(&"if: matrix.mode == 'normal'"));
        if !ok {
            lacks.push(format!(
                "lint job lacks `{required}` under `if: matrix.mode == 'normal'`"
            ));
        }
    }
    lacks
}

/// Both halves of `lint.sh` must stay in CI, and together they must ask everything that `both` asks.
#[test]
fn both_halves_of_lint_run_in_ci_and_match_both() {
    let checks = include_str!("../../../.github/workflows/checks.yml");
    let (_, job) = checks.split_once("\n  lint:\n").expect("the job `lint`");
    let job = job.split("\n\n").next().expect("its lines");
    assert_eq!(lint_job_lacks(job), [""; 0]);
    // Every wrong `if:` from #5435's review must be noticed.
    let typo_bare = job.replacen(
        "- if: matrix.mode == 'normal'\n        run: cargo build --locked --release --target aarch64-unknown-none-softfloat -p carrick-bare",
        "- if: matrix.mode == 'norma'\n        run: cargo build --locked --release --target aarch64-unknown-none-softfloat -p carrick-bare",
        1,
    );
    assert_ne!(typo_bare, job);
    assert!(!lint_job_lacks(&typo_bare).is_empty(), "typo on bare build");
    let wrong_guest = job.replacen(
        "- if: matrix.mode == 'normal'\n        run: cargo check --locked --target x86_64-unknown-none $GUEST_CRATES -p carrick-cpu-x86",
        "- if: matrix.mode == 'both'\n        run: cargo check --locked --target x86_64-unknown-none $GUEST_CRATES -p carrick-cpu-x86",
        1,
    );
    assert_ne!(wrong_guest, job);
    assert!(
        !lint_job_lacks(&wrong_guest).is_empty(),
        "wrong if on guest check"
    );
    let guarded_lint = job.replacen(
        "- run: scripts/lint.sh ${{ matrix.mode }}",
        "- if: matrix.mode == 'normal'\n        run: scripts/lint.sh ${{ matrix.mode }}",
        1,
    );
    assert_ne!(guarded_lint, job);
    assert!(!lint_job_lacks(&guarded_lint).is_empty(), "if on lint.sh");

    let (normal_ok, normal) = script_with(Some("normal"), 0);
    assert!(normal_ok.success(), "{normal_ok}");
    let (planted_ok, planted) = script_with(Some("planted"), 0);
    assert!(planted_ok.success(), "{planted_ok}");
    let (both_ok, mut both) = script_with(Some("both"), 0);
    assert!(both_ok.success(), "{both_ok}");
    let (bogus_ok, bogus) = script_with(Some("bogus"), 0);
    assert!(
        !bogus_ok.success(),
        "an unknown mode must fail scripts/lint.sh"
    );
    assert!(
        bogus.is_empty(),
        "an unknown mode must run no cargo commands: {bogus:?}"
    );
    let mut combined = [normal, planted].concat();
    combined.sort();
    both.sort();
    assert_eq!(
        combined, both,
        "`normal` + `planted` must ask the exact same commands as `both`"
    );
}

/// A crate that doesn't ask for the workspace's lints gets none of them, and looks clean. What others
/// wrote, in `third_party`, has a list of its own in its `Cargo.toml`.
#[test]
fn every_crate_takes_the_lints() {
    for krate in fs::read_dir(root().join("crates")).unwrap() {
        let krate = krate.unwrap().path();
        // The Finder of a Mac leaves a `.DS_Store` in each folder that somebody looks into.
        if !krate.is_dir() {
            continue;
        }
        let manifest = krate.join("Cargo.toml");
        let text = fs::read_to_string(&manifest).unwrap();
        let takes = text.contains("\n[lints]\nworkspace = true\n");
        assert!(takes, "{}", manifest.display());
    }
}
