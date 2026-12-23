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

/// Who is linted, their letter in [`WHERE`], and which examples nobody finds there. `SLICES.md` 1.0c
/// says why.
const ROWS: [(&str, char, &[&[&str]]); 6] = [
    ("tests", 'T', &[TESTS_MAY, GUEST_ONLY, DOOR_ONLY]),
    ("the host", 'H', &[GUEST_ONLY, DOOR_ONLY]),
    ("what an embedder builds", 'E', &[GUEST_ONLY, KERNEL_ONLY]),
    ("the guest", 'G', &[DOOR_ONLY]),
    ("a CPU leaf", 'L', &[&["indexing_slicing"], DOOR_ONLY]),
    ("whoever takes a program's numbers", 'N', &[]),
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
const GUEST_ONLY: &[&str] = &[
    "panic",
    "expect_used",
    "unreachable",
    "unimplemented",
    "disallowed_macros",
    "large_stack_frames",
];
const KERNEL_ONLY: &[&str] = &["disallowed_types"];
const DOOR_ONLY: &[&str] = &["arithmetic_side_effects", KERNEL_ONLY[0]];

/// Where each crate is linted, and as whom. The columns are [`TARGETS`]. `t` has the rules for tests,
/// but its tests aren't linted there. `*` takes along what the crate depends on, with the features that
/// it asks for.
const WHERE: &str = "
carrick-arch       TH  T   T   G   G
carrick-bare       T   T   T   t*  t*
carrick-cpu-arm64  T   T   T   -   L
carrick-cpu-model  THE T   T   -   -
carrick-cpu-x86    T   T   T   L   -
carrick-elf        THE T   T   G   G
carrick-hvf        TH  TE  T   -   -
carrick-kernel     TH  T   T   G   G
carrick-kvm        THE T   T   -   -
carrick-ladder     T   T   T   -   -
carrick-linux-abi  TH  T   T   N   N
carrick-machine    THE TE  T   -   -
carrick-mem        TH  T   T   G   G
carrick-model      T   T   T   -   -
carrick-sync       TH  T   T   G   G
carrick-wire       TH  T   T   G   G
loom               T   T   T   -   -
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
    let lines = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("lint-lines-{fail_at}"));
    fs::write(&lines, "").unwrap();
    let path = std::env::var("PATH").unwrap();
    let done = Command::new("sh")
        .arg(root().join("scripts/lint.sh"))
        .env(
            "PATH",
            format!("{}:{path}", examples().parent().unwrap().display()),
        )
        .env("CARGO_LINES", &lines)
        .env("RUSTFLAGS", "")
        .env("FAIL_AT", fail_at.to_string())
        .status()
        .unwrap();
    let lines = fs::read_to_string(&lines).unwrap();
    (done, lines.lines().map(str::to_owned).collect())
}

/// Everything that the script asks for: as the tree is, and with the planted mistakes.
static CALLS: LazyLock<[Vec<String>; 2]> = LazyLock::new(|| {
    let (done, lines) = script(0);
    assert!(done.success(), "{done}");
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
    assert_eq!(by_hand, marked(&[GUEST_ONLY, DOOR_ONLY], true));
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

/// A crate that is left out of a line gets none of its lints, and looks clean.
#[test]
fn every_crate_is_linted_where_its_code_is() {
    let mut crates: Vec<_> = ["crates", "third_party"]
        .iter()
        .flat_map(|dir| fs::read_dir(root().join(dir)).unwrap())
        .map(|krate| krate.unwrap().file_name().into_string().unwrap())
        .collect();
    crates.sort();
    let mut found = String::new();
    for krate in &crates {
        found += &format!("\n{krate:18}");
        for target in TARGETS {
            let whom: String = LINES
                .iter()
                .filter_map(|l| linted(l, krate, target))
                .collect();
            let whom = if whom.is_empty() { "-" } else { &whom };
            found += &format!(" {whom:3}");
        }
        found.truncate(found.trim_end().len());
    }
    found += "\n";
    assert!(
        found == WHERE,
        "`WHERE` differs from what `scripts/lint.sh` does:\n{found}"
    );
}

/// A finding that doesn't stop the script is one that nobody sees.
#[test]
fn every_line_can_fail() {
    for n in 1..=CALLS.iter().map(Vec::len).sum() {
        let (done, lines) = script(n);
        let what = &lines[n - 1];
        assert!(!done.success(), "the script passes when this fails: {what}");
    }
}

/// A crate that doesn't ask for the workspace's lints gets none of them, and looks clean. What others
/// wrote, in `third_party`, has a list of its own in its `Cargo.toml`.
#[test]
fn every_crate_takes_the_lints() {
    for krate in fs::read_dir(root().join("crates")).unwrap() {
        let manifest = krate.unwrap().path().join("Cargo.toml");
        let text = fs::read_to_string(&manifest).unwrap();
        let takes = text.contains("\n[lints]\nworkspace = true\n");
        assert!(takes, "{}", manifest.display());
    }
}
