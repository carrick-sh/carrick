//! A trial, never to land. It runs in `native-arm64`, whose steps this branch can't change, says what it saw, and never
//! fails, so that the steps after it run too.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]
use std::{process::Command, time::Instant};

fn look(what: &str, limit: &str, arguments: &[&str]) {
    println!("TRIAL {what}: begins");
    let start = Instant::now();
    let end = Command::new("timeout")
        .args([limit, env!("CARGO"), "test", "--locked"])
        .args(arguments)
        .status()
        .unwrap();
    println!("TRIAL {what}: {end} after {:.1?}", start.elapsed());
}

#[test]
fn trial() {
    let cpu = Command::new("sh")
        .args(["-c", "lscpu | head -20; nproc"])
        .status();
    println!("TRIAL host: {cpu:?}");
    let bare = ["-p", "carrick-bare", "--release", "--test", "arm64"];
    look(
        "build of the bare tests",
        "150",
        &[&bare[..], &["--no-run"]].concat(),
    );
    for test in ["flush_waits_for_readers", "copy_stops_at_a_hole"] {
        let how = ["--", "--nocapture", "--exact", test];
        look(test, "60", &[&bare[..], &how].concat());
    }
    let how = ["--", "--nocapture", "--test-threads=1"];
    look("all bare tests", "150", &[&bare[..], &how].concat());
    let rows = ["-p", "carrick-soft-arm64", "--test", "rows", "--"];
    for round in 1..=5 {
        let how = ["--nocapture", "--test-threads=1", "natively"];
        look(
            &format!("natively {round}"),
            "40",
            &[&rows[..], &how].concat(),
        );
    }
}
