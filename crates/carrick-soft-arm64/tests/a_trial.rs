//! A trial, never to land. It runs in `native-arm64`, whose steps this branch can't change, says what it saw, and never
//! fails, so that the steps after it run too.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]
use std::{process::Command, time::Instant};

fn look(what: &str, limit: &str, arguments: &[&str]) {
    println!("TRIAL {what}: begins");
    let start = Instant::now();
    let end = Command::new("timeout")
        .args([limit, env!("CARGO"), "test", "--locked", "--release"])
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
    let all = [
        "-p",
        "carrick",
        "-p",
        "carrick-ladder",
        "-p",
        "carrick-bare",
    ];
    look("build", "200", &[&all[..], &["--no-run"]].concat());
    look(
        "bare",
        "60",
        &[
            "-p",
            "carrick-bare",
            "--test",
            "arm64",
            "--",
            "--nocapture",
            "--test-threads=1",
        ],
    );
    for (file, limit) in [
        ("ladder", "240"),
        ("linux", "60"),
        ("line", "60"),
        ("kernel", "40"),
        ("kernel_programs", "40"),
        ("kernel_family", "40"),
        ("kernel_threads", "40"),
        ("kernel_idle_check", "40"),
        ("memory", "40"),
        ("space", "40"),
        ("shared", "40"),
        ("load", "40"),
        ("code", "40"),
    ] {
        let how = [
            "-p",
            "carrick-ladder",
            "--test",
            file,
            "--",
            "--nocapture",
            "--test-threads=1",
        ];
        look(file, limit, &how);
    }
    look(
        "carrick",
        "40",
        &["-p", "carrick", "--", "--nocapture", "--test-threads=1"],
    );
}
