//! A trial, never to land. It runs in `native-arm64`, whose steps this branch can't change, says what it saw, and never
//! fails, so that the steps after it run too.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]
use std::{
    process::Command,
    time::{Duration, Instant},
};

/// GitHub stops the job after ten minutes.
const ALL: Duration = Duration::from_secs(400);

fn build(package: &str, file: &str) -> Option<String> {
    let start = Instant::now();
    let end = Command::new(env!("CARGO"))
        .env("CARGO_TERM_COLOR", "never")
        .args([
            "test",
            "--locked",
            "--release",
            "--no-run",
            "-p",
            package,
            "--test",
            file,
        ])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&end.stderr);
    let exe = said.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Executable")?
            .split(['(', ')'])
            .nth(1)
    });
    if exe.is_none() {
        println!("TRIAL {file}: no build: {said}");
    }
    println!("TRIAL {file}: built in {:.1?}", start.elapsed());
    exe.map(|exe| {
        let root = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        root.join(exe).to_string_lossy().into_owned()
    })
}

/// Where the time of a system call goes.
fn profile(built: &[(&str, &str, Option<String>)]) {
    let sh = |line: &str| {
        let end = Command::new("sh").args(["-c", line]).output().unwrap();
        let said = String::from_utf8_lossy(&end.stdout).into_owned();
        let bad = String::from_utf8_lossy(&end.stderr).into_owned();
        let bad: Vec<_> = bad.lines().rev().take(8).collect();
        println!("$ {line}\n{said}{}", bad.join("\n"));
    };
    sh("sudo apt-get install -y -q linux-tools-common linux-tools-$(uname -r) 2>&1 | tail -2");
    sh("sudo sysctl kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0");
    let Some(exe) = built
        .iter()
        .find(|b| b.1 == "ladder")
        .and_then(|b| b.2.as_ref())
    else {
        return;
    };
    let home = concat!(env!("CARGO_MANIFEST_DIR"), "/../carrick-ladder");
    for test in [
        "a_call_that_does_nothing_costs_nothing",
        "a_token_between_two_cpus",
    ] {
        sh(&format!(
            "cd {home} && perf record -e cpu-clock -F 499 -o /tmp/p.data -- timeout 15 {exe} --exact {test} 2>&1 | tail -3; \
             perf report -i /tmp/p.data --no-children --stdio --percent-limit 0.6 -F overhead,sym 2>/dev/null | grep -v '^$' | head -70"
        ));
    }
}

#[test]
fn trial() {
    let begin = Instant::now();
    let _ = Command::new("sh")
        .args(["-c", "lscpu | head -20; nproc"])
        .status();
    let files = [
        ("carrick-ladder", "ladder"),
        ("carrick-ladder", "linux_too"),
        ("carrick-ladder", "line"),
        ("carrick-bare", "arm64"),
        ("carrick-ladder", "kernel"),
        ("carrick-ladder", "kernel_programs"),
        ("carrick-ladder", "kernel_family"),
        ("carrick-ladder", "kernel_threads"),
        ("carrick-ladder", "kernel_idle_check"),
        ("carrick-ladder", "memory"),
        ("carrick-ladder", "space"),
        ("carrick-ladder", "shared"),
        ("carrick-ladder", "load"),
        ("carrick-ladder", "code"),
        ("carrick", "machine"),
        ("carrick-soft-arm64", "adapter"),
    ];
    let built: Vec<_> = files
        .iter()
        .map(|&(package, file)| (package, file, build(package, file)))
        .collect();
    profile(&built);
    for cpus in ["0-3"] {
        for (package, file, exe) in &built {
            let Some(exe) = exe else { continue };
            let home = format!("{}/../{package}", env!("CARGO_MANIFEST_DIR"));
            let list = Command::new(exe)
                .arg("--list")
                .current_dir(&home)
                .output()
                .unwrap();
            let list = String::from_utf8_lossy(&list.stdout).into_owned();
            let (mut good, mut bad, mut sum) = (0, 0, Duration::ZERO);
            for test in list.lines().filter_map(|line| line.strip_suffix(": test")) {
                if begin.elapsed() > ALL {
                    println!("TRIAL cpus {cpus} {file} {test}: no time left");
                    continue;
                }
                let start = Instant::now();
                let end = Command::new("timeout")
                    .args([
                        "25",
                        "taskset",
                        "-c",
                        cpus,
                        exe,
                        "--exact",
                        test,
                        "--nocapture",
                    ])
                    .current_dir(&home)
                    .output()
                    .unwrap();
                let took = start.elapsed();
                sum += took;
                let ok = end.status.success();
                println!(
                    "TRIAL cpus {cpus} {file} {test}: {} {took:.1?}",
                    if ok { "ok" } else { "RED" }
                );
                if ok {
                    good += 1;
                } else {
                    bad += 1;
                    let all = [end.stdout, end.stderr].concat();
                    let all = String::from_utf8_lossy(&all).into_owned();
                    let lines: Vec<_> = all
                        .lines()
                        .filter(|line| !line.is_empty())
                        .take(25)
                        .collect();
                    println!("{}\n{}", end.status, lines.join("\n"));
                }
            }
            println!("TRIAL SUM cpus {cpus} {file}: {good} ok, {bad} red, {sum:.1?}");
        }
    }
}
