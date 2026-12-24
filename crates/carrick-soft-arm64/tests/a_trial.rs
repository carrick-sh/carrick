//! A trial, never to land. It runs in `native-arm64`, whose steps this branch can't change, says what it saw, and never
//! fails, so that the steps after it run too.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]
use std::{
    process::Command,
    time::{Duration, Instant},
};

/// GitHub stops the job after ten minutes.
const ALL: Duration = Duration::from_secs(400);

/// Known to be slow, so they come last.
const SLOW: [&str; 7] = [
    "a_call_that_does_nothing_costs_nothing",
    "a_token_between_two_cpus",
    "a_token_beside_hello",
    "the_toy_beside_hello",
    "every_listed_program_ran",
    "every_listed_program_ran_without_features",
    "a_storm_on_more_cpus_than_the_host_has",
];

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
    sh("sudo apt-get install -y -q gdb linux-tools-common linux-tools-$(uname -r) 2>&1 | tail -2");
    sh("sudo sysctl kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0");
    let home = concat!(env!("CARGO_MANIFEST_DIR"), "/../carrick-ladder");
    for (file, test) in [
        ("ladder", "a_token_between_two_cpus"),
        ("shared", "a_fork_gives_back_every_frame"),
        ("space", "a_right_goes_everywhere"),
    ] {
        let Some(exe) = built.iter().find(|b| b.1 == file).and_then(|b| b.2.as_ref()) else {
            continue;
        };
        sh(&format!(
            "cd {home} && perf record -e cpu-clock -F 499 -o /tmp/p.data -- timeout 7 {exe} --exact {test} 2>&1 | tail -3; \
             perf report -i /tmp/p.data --no-children --stdio -F overhead,dso 2>/dev/null | grep -v '^$' | grep -v '^#' | head -5; perf report -i /tmp/p.data --no-children --stdio --percent-limit 0.6 -F overhead,sym 2>/dev/null | grep -v '^$' | head -70"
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
        ("carrick-soft-arm64", "adapter"),
        ("carrick-ladder", "children"),
        ("carrick-ladder", "load"),
        ("carrick-ladder", "code"),
        ("carrick", "machine"),
        ("carrick-ladder", "kernel_family"),
        ("carrick-ladder", "linux_too"),
        ("carrick-ladder", "kernel"),
        ("carrick-ladder", "kernel_idle_check"),
        ("carrick-ladder", "line"),
        ("carrick-ladder", "memory"),
        ("carrick-bare", "arm64"),
        ("carrick-ladder", "kernel_programs"),
        ("carrick-ladder", "kernel_threads"),
        ("carrick-ladder", "ladder"),
        ("carrick-ladder", "space"),
        ("carrick-ladder", "shared"),
    ];
    let built: Vec<_> = files
        .iter()
        .map(|&(package, file)| (package, file, build(package, file)))
        .collect();
    profile(&built);
    let cpus = "0-3";
    let mut slow = Vec::new();
    let one = |home: &str, exe: &str, file: &str, test: &str, limit: u64| {
        let start = Instant::now();
        let log = std::fs::File::create(format!("/tmp/said-{test}")).unwrap();
        let mut child = Command::new("taskset")
            .args(["-c", cpus, exe, "--exact", test, "--nocapture"])
            .current_dir(home)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let limit = Duration::from_secs(limit);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > limit {
                // Slow or stuck? Two looks at each thread, and what each has used meanwhile.
                for _ in 0..2 {
                    let look = format!(
                        "for t in /proc/{0}/task/*; do echo $(cat $t/comm; cut -d' ' -f3,14,15 $t/stat); done; \
                         sudo gdb -p {0} -batch -ex 'thread apply all bt 9' 2>/dev/null | grep -E '^(Thread|#)' | cut -c1-170 | head -90",
                        child.id()
                    );
                    let end = Command::new("sh").args(["-c", &look]).output().unwrap();
                    println!("LOOK {test}\n{}", String::from_utf8_lossy(&end.stdout));
                    std::thread::sleep(Duration::from_secs(1));
                }
                child.kill().unwrap();
                break child.wait().unwrap();
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let (took, ok) = (start.elapsed(), status.success());
        println!("TRIAL {file} {test}: {} {took:.1?}", if ok { "ok" } else { "RED" });
        if !ok {
            let all = std::fs::read(format!("/tmp/said-{test}")).unwrap();
            let all = String::from_utf8_lossy(&all).into_owned();
            let lines: Vec<_> = all.lines().filter(|line| !line.is_empty()).take(25).collect();
            println!("{status}\n{}", lines.join("\n"));
        }
        (ok, took)
    };
    // Two at once, as a job on this machine could do it: each has two CPUs or so.
    let mut all = std::collections::VecDeque::new();
    for (package, file, exe) in &built {
        let Some(exe) = exe else { continue };
        let home = format!("{}/../{package}", env!("CARGO_MANIFEST_DIR"));
        let list = Command::new(exe).arg("--list").current_dir(&home).output().unwrap();
        let list = String::from_utf8_lossy(&list.stdout).into_owned();
        for test in list.lines().filter_map(|line| line.strip_suffix(": test")) {
            let next = (home.clone(), exe.clone(), *file, test.to_owned());
            if SLOW.contains(&test) { slow.push(next) } else { all.push_back(next) }
        }
    }
    all.extend(slow.drain(..));
    let started = begin.elapsed();
    let (all, sums) = (std::sync::Mutex::new(all), std::sync::Mutex::new(std::collections::BTreeMap::new()));
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| loop {
                let Some((home, exe, file, test)) = all.lock().unwrap().pop_front() else { break };
                let mut sum = (0, 0, Duration::ZERO, 0);
                if begin.elapsed() > ALL {
                    sum.3 = 1;
                } else {
                    let (ok, took) = one(&home, &exe, file, &test, 20);
                    sum = (u32::from(ok), u32::from(!ok), took, 0);
                }
                let mut sums = sums.lock().unwrap();
                let all: &mut (u32, u32, Duration, u32) = sums.entry(file).or_default();
                *all = (all.0 + sum.0, all.1 + sum.1, all.2 + sum.2, all.3 + sum.3);
            });
        }
    });
    for (file, (ok, red, took, out)) in &*sums.lock().unwrap() {
        println!("TRIAL SUM {file}: {ok} ok, {red} red, {took:.1?}, {out} left out");
    }
    for line in std::fs::read_to_string("/tmp/together").unwrap_or_default().lines() {
        println!("TRIAL {line}");
    }
    println!("TRIAL took from {started:.1?} to {:.1?}", begin.elapsed());
}
