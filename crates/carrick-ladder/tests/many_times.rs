//! `scripts/many-times.sh`: how it counts, and that nothing looks green that isn't. `tests/many_times/` has a stand-in for Cargo, so no
//! machine starts here.
#![cfg(not(target_os = "none"))]

use carrick_ladder::folder::Folder;
use std::{env, fs, path::Path, process::Command};

/// What comes of so many rounds of these cases: whether all is well, what the script says, and which rounds there were.
fn ran(rounds: &str, seconds: &str, cases: &[&str]) -> (bool, String, String) {
    let ladder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = env::var("PATH").expect("PATH");
    let room = Folder::new("many-times").expect("a folder");
    let ran = Command::new("bash")
        .arg(ladder.join("../../scripts/many-times.sh"))
        .args(cases)
        .env(
            "PATH",
            format!("{}:{path}", ladder.join("tests/many_times").display()),
        )
        .env("ROOM", &*room)
        .env("TMPDIR", &*room)
        .env("CARRICK_ROUNDS", rounds)
        .env("CARRICK_SECONDS", seconds)
        .env("CARRICK_BUSY", "1")
        .output()
        .expect("bash");
    let said = String::from_utf8([ran.stdout, ran.stderr].concat()).expect("text");
    let did = fs::read_to_string(room.join("rounds")).unwrap_or_default();
    (ran.status.success(), said, did)
}

#[test]
fn each_case_runs_so_often() {
    // As a workflow says it, which has only one word.
    let (is_well, said, did) = ran("3", "1200", &["fine second fine"]);
    assert!(!is_well, "{said}");
    assert_eq!(did.lines().filter(|one| *one == "second").count(), 3);
    let (is_well, said, did) = ran("3", "1200", &["fine"]);
    assert!(is_well, "{said}");
    assert_eq!(did, "fine\nfine\nfine\n");
    let line = "\nfine: 0 of 3 rounds were red, beside 1 busy processes\n";
    assert!(said.ends_with(line), "{said}");
}
#[test]
fn one_red_round_is_red_and_the_others_still_run() {
    let (is_well, said, did) = ran("4", "1200", &["second", "fine"]);
    assert!(!is_well, "{said}");
    assert_eq!(did, "second\nfine\n".repeat(4));
    for line in [
        "second, round 2:\nsecond: not as on Linux\n",
        "\nsecond: 1 of 4 rounds were red, beside 1 busy processes\n",
        "\nfine: 0 of 4 rounds were red, beside 1 busy processes\n",
    ] {
        assert!(said.contains(line), "{line:?} isn't in {said}")
    }
}
/// A program from the manuals belongs to another test than one that runs already (#5768). A red first round counts there too, and the search
/// for its test is no round.
#[test]
fn each_case_runs_in_its_own_test() {
    let (is_well, said, did) = ran("3", "1200", &["child", "manual", "fine"]);
    assert!(!is_well, "{said}");
    assert_eq!(did, "child\nmanual\nfine\n".repeat(3));
    for line in [
        "\nchild: 0 of 3 rounds were red, beside 1 busy processes\n",
        "manual, round 2:\nmanual: not as on Linux\n",
        "\nmanual: 1 of 3 rounds were red, beside 1 busy processes\n",
        "\nfine: 0 of 3 rounds were red, beside 1 busy processes\n",
    ] {
        assert!(said.contains(line), "{line:?} isn't in {said}")
    }
}
#[test]
fn a_run_that_tries_nothing_is_red() {
    for (rounds, seconds, cases, why) in [
        (
            "3",
            "1200",
            &["nothing"][..],
            "RED: no test ran for nothing",
        ),
        ("2", "1200", &["nobody"], "nobody: 2 of 2 rounds were red"),
        (
            "1",
            "1200",
            &["nobody"],
            "none of these tests has this case",
        ),
        (
            "3",
            "0",
            &["fine"],
            "fine: 0 of 0 rounds were red, beside 1 busy processes. NOT ALL: 3 were",
        ),
        // It has no time for a second round, and on a very slow machine not even for the first.
        (
            "2",
            "2",
            &["slow"],
            ". NOT ALL: 2 were asked for, and 2 seconds were over",
        ),
        ("3", "1200", &[], "which programs?"),
        // As GitHub gives it if somebody types only blanks.
        ("3", "1200", &["  "], "which programs?"),
        ("3", "1200", &["$(id)"], "this is no name of a program"),
        ("many", "1200", &["fine"], "this is no number: many"),
        ("0", "1200", &["fine"], "fine: 0 of 0 rounds were red"),
    ] {
        let (is_well, said, _) = ran(rounds, seconds, cases);
        assert!(!is_well && said.contains(why), "{why}: {said}")
    }
}
