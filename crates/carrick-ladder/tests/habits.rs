//! A lint that is misspelled, or left out of a list, finds nothing, and that looks the same as a
//! clean tree. So `habits/examples.rs` has an example of every habit in `DESIGN.md` 3.1, and it is
//! linted here with every set of flags in `scripts/lint.sh`.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

/// Who is linted, and which examples nobody finds there. `SLICES.md` 1.0c says why.
const ROWS: [(&str, &[&[&str]]); 5] = [
    ("tests", &[TESTS_MAY, GUEST_ONLY, DOOR_ONLY]),
    ("the host", &[GUEST_ONLY, DOOR_ONLY]),
    ("the guest", &[DOOR_ONLY]),
    ("a CPU leaf", &[&["indexing_slicing"], DOOR_ONLY]),
    ("whoever takes a program's numbers", &[]),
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
const GUEST_ONLY: &[&str] = &["large_stack_frames"];
const DOOR_ONLY: &[&str] = &["arithmetic_side_effects", "disallowed_types"];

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

/// What `scripts/lint.sh` would run. A `cargo` that only writes down its `RUSTFLAGS` and its arguments
/// runs instead. Each test has a directory of its own for that.
fn script(own: &str) -> Vec<String> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(own);
    fs::create_dir_all(&dir).unwrap();
    let (cargo, lines) = (dir.join("cargo"), dir.join("lines"));
    fs::write(
        &cargo,
        "#!/bin/sh\necho \"$RUSTFLAGS $*\" >>\"$CARGO_LINES\"\n",
    )
    .unwrap();
    fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(&lines, "").unwrap();
    let path = std::env::var("PATH").unwrap();
    let done = Command::new("sh")
        .arg(root().join("scripts/lint.sh"))
        .env("PATH", format!("{}:{path}", dir.display()))
        .env("CARGO_LINES", &lines)
        .env("RUSTFLAGS", "")
        .status()
        .unwrap();
    assert!(done.success(), "{done}");
    let lines = fs::read_to_string(&lines).unwrap();
    lines.lines().map(str::to_owned).collect()
}

/// Lints the examples with these flags, as a crate in a workspace that has our `Cargo.toml` and our
/// `clippy.toml`. Returns what was found at each level.
fn lint(flags: &str) -> BTreeMap<String, Findings> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("habits");
    let krate = dir.join("crates/examples");
    fs::create_dir_all(&krate).unwrap();
    for file in ["Cargo.toml", "clippy.toml", "rust-toolchain.toml"] {
        fs::copy(root().join(file), dir.join(file)).unwrap();
    }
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

#[test]
fn every_habit_is_caught() {
    let lines = script("habits-written-down");
    let flags = lines.iter().map(|line| {
        let (_, flags) = line.split_once(" -- ").expect("flags for clippy");
        flags
    });
    let mut unused: Vec<_> = ROWS.iter().map(|row| row.0).collect();
    for flags in flags.collect::<BTreeSet<_>>() {
        let mut found = lint(flags);
        let errors = found.remove("error").unwrap_or_default();
        assert!(found.is_empty(), "no error with {flags}: {found:#?}");
        let expected = ROWS.map(|(who, not)| (who, marked(not, false)));
        let differs = |expected: &Findings| errors.symmetric_difference(expected).count();
        let (who, closest) = expected.iter().min_by_key(|e| differs(&e.1)).unwrap();
        let missed: Vec<_> = closest.difference(&errors).collect();
        let too_many: Vec<_> = errors.difference(closest).collect();
        assert!(
            differs(closest) == 0,
            "{flags}\nis nearly what {who} should have, but it misses {missed:?}\n\
             and shouldn't find {too_many:?}"
        );
        unused.retain(|row| row != who);
    }
    assert!(unused.is_empty(), "nobody is linted as {unused:?}");
    // `cargo clippy` without any flags also shows what nobody has written yet.
    let by_hand: Findings = lint("").into_values().flatten().collect();
    assert_eq!(by_hand, marked(&[GUEST_ONLY, DOOR_ONLY], true));
}

/// Without its `cfg` nobody would lint a planted mistake, and that looks clean too.
#[test]
fn the_planted_build_is_linted_too() {
    let lines = script("planted-written-down");
    let planted: Vec<_> = lines
        .iter()
        .filter_map(|line| line.strip_prefix("--cfg carrick_planted "))
        .collect();
    for what in [
        "--workspace",
        "--target x86_64-unknown-none",
        "--target aarch64-unknown-none-softfloat",
    ] {
        let linted = planted.iter().any(|line| line.contains(what));
        assert!(linted, "nobody lints the planted build with {what}");
    }
}

/// A crate that doesn't ask for the workspace's lints gets none of them, and looks clean.
#[test]
fn every_crate_takes_the_lints() {
    for krate in fs::read_dir(root().join("crates")).unwrap() {
        let manifest = krate.unwrap().path().join("Cargo.toml");
        let text = fs::read_to_string(&manifest).unwrap();
        let takes = text.contains("\n[lints]\nworkspace = true\n");
        assert!(takes, "{}", manifest.display());
    }
}
