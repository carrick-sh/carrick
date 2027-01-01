//! `scripts/stumble.sh`: runs named cases alone in the planted `stumble` build, reports places
//! tried and missed, fails when a case fails, and stops when free disk space drops below 20 GiB.
//! `tests/stumble_script/` has stand-ins for `cargo` and `df`, so no machine starts here.
#![cfg(not(target_os = "none"))]

use carrick_ladder::folder::Folder;
#[cfg(carrick_planted)]
use carrick_ladder::mistakes;
use carrick_wire::wrong;
use std::{env, fs, path::Path, process::Command};

/// Runs `scripts/stumble.sh` with stand-ins for `cargo` and `df`.
fn ran(
    avail_kib: Option<&str>,
    min_free_gb: Option<&str>,
    drop_after_first: bool,
    cases: &[&str],
) -> (bool, String, String) {
    let ladder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = env::var("PATH").expect("PATH");
    let room = Folder::new("stumble-script").expect("a folder");
    if let Some(avail) = avail_kib {
        fs::write(room.join("avail_kib"), avail).expect("write avail_kib");
    }
    if drop_after_first {
        fs::write(room.join("drop_after_first"), "1").expect("write drop_after_first");
    }
    let mut cmd = Command::new("bash");
    cmd.arg(ladder.join("../../scripts/stumble.sh"))
        .args(cases)
        .env(
            "PATH",
            format!("{}:{path}", ladder.join("tests/stumble_script").display()),
        )
        .env("ROOM", &*room)
        .env("TMPDIR", &*room)
        .env("CARGO_TARGET_DIR", room.join("planted"));
    if let Some(min) = min_free_gb {
        cmd.env("CARRICK_MIN_FREE_GB", min);
    } else if wrong!(AStumbleWithoutRoomGoesOn) {
        cmd.env("CARRICK_MIN_FREE_GB", "0");
    } else {
        cmd.env_remove("CARRICK_MIN_FREE_GB");
    }
    let out = cmd.output().expect("bash");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("text");
    let calls = fs::read_to_string(room.join("calls")).unwrap_or_default();
    (out.status.success(), said, calls)
}

#[test]
fn each_case_runs_alone_and_reports_places() {
    let (ok, said, calls) = ran(None, None, false, &["good other"]);
    assert!(ok, "{said}");
    assert_eq!(calls, "build\ngood\nother\n");
    for line in [
        "=== good (OK) ===",
        "good on 1 CPUs: 10 places of 5 kinds",
        "left out: 1 of 10 places of good",
        "good: OK — 36 runs tried, 1 never reached",
        "other: OK — 10 runs tried, 0 never reached",
    ] {
        assert!(said.contains(line), "{line:?} isn't in:\n{said}");
    }
}

#[test]
fn a_failing_case_is_red_and_the_others_still_run() {
    let (ok, said, calls) = ran(None, None, false, &["broken", "good"]);
    assert!(!ok, "{said}");
    assert_eq!(calls, "build\nbroken\ngood\n");
    for line in [
        "=== broken (RED) ===",
        "broken at Futex: it still ran after 120s",
        "broken: RED — 10 runs tried, 0 never reached",
        "good: OK — 36 runs tried, 1 never reached",
    ] {
        assert!(said.contains(line), "{line:?} isn't in:\n{said}");
    }
}

#[test]
fn a_run_that_tries_nothing_or_bad_input_is_red() {
    for (min, cases, why) in [
        (None, &["nothing"][..], "RED: no test ran for nothing"),
        (None, &["nobody"], "this test has no such case"),
        (None, &[], "which programs?"),
        (None, &["   "], "which programs?"),
        (None, &["$(id)"], "this is no name of a program"),
        (Some("many"), &["good"], "this is no number: many"),
    ] {
        let (ok, said, _) = ran(None, min, false, cases);
        assert!(!ok && said.contains(why), "{why}: {said}");
    }
}

#[test]
fn low_disk_space_stops_the_run() {
    // 19 GiB free (< 20 GiB default): stops before building.
    let (ok, said, calls) = ran(Some("19922944"), None, false, &["good"]);
    assert!(
        !ok && said.contains("need at least 20 GiB") && calls.is_empty(),
        "must stop below 20 GiB free before building: ok={ok}, calls={calls:?}, said:\n{said}"
    );

    // Exactly 20 GiB free: allowed.
    let (ok, said, calls) = ran(Some("20971520"), None, false, &["good"]);
    assert!(ok && calls == "build\ngood\n", "{said}");

    // Drops below 20 GiB after the first case: stops before the second case.
    let (ok, said, calls) = ran(Some("20971520"), None, true, &["good", "other"]);
    assert!(
        !ok && said.contains("need at least 20 GiB") && calls == "build\ngood\n",
        "must stop below 20 GiB free before next case: ok={ok}, calls={calls:?}, said:\n{said}"
    );

    // Unreadable `df`: fails rather than guessing.
    let (ok, said, calls) = ran(Some("fail"), None, false, &["good"]);
    assert!(
        !ok && said.contains("could not read free disk space") && calls.is_empty(),
        "{said}"
    );
}
