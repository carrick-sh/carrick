//! Runs the tests with a machine that pass on our own arm64 CPU, one file after the other, also after a red one.
//! `soft_arm64.rs` says which. GitHub's Arm machines call it, each with the number of its part. Without one it runs all.
use carrick_ladder::soft_arm64::{LIBRARIES, NOT_YET, RUN, TestFile};
use std::{
    env,
    io::{BufRead, BufReader},
    process::{Command, ExitCode, Stdio},
    time::Instant,
};

fn main() -> ExitCode {
    if cfg!(not(all(target_os = "linux", target_arch = "aarch64"))) {
        eprintln!("this runs only on arm64 Linux, or the tests would have another CPU");
        return ExitCode::FAILURE;
    }
    let parts = match env::args().nth(1).map(|part| part.parse()) {
        None => 1..=RUN.len(),
        Some(Ok(part)) if (1..=RUN.len()).contains(&part) => part..=part,
        Some(_) => {
            eprintln!("which part, from 1 to {}?", RUN.len());
            return ExitCode::FAILURE;
        }
    };
    let mut good = true;
    let mut lines = Vec::new();
    let files = RUN[parts.start() - 1..*parts.end()].concat().into_iter();
    let files = files.map(|TestFile { package, name }| (package, ["--test", name].to_vec(), name));
    let libraries = LIBRARIES.map(|package| (package, ["--lib"].to_vec(), "itself"));
    let libraries = libraries.into_iter().filter(|_| parts.contains(&1));
    for (package, which, name) in files.chain(libraries) {
        let start = Instant::now();
        let end = passes(package, &which);
        let said = match &end {
            Ok(tests) => format!("{tests} passed"),
            Err(why) => format!("RED: {why}"),
        };
        good &= end.is_ok();
        lines.push(format!("{package} {name}: {said}, {:.1?}", start.elapsed()));
    }
    println!("\nWith building:\n{}", lines.join("\n"));
    println!("\nNot here yet:");
    for (TestFile { package, name }, why) in NOT_YET {
        println!("{package} {name}: {why}");
    }
    if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// How many tests have passed. A file that has none for this CPU would be green too, and would say nothing.
fn passes(package: &str, which: &[&str]) -> Result<u32, String> {
    let mut cargo = Command::new("cargo");
    cargo.args(["test", "--locked", "-p", package]).args(which);
    let mut child =
        (cargo.stdout(Stdio::piped()).spawn()).map_err(|why| format!("cargo: {why}"))?;
    let mut passed = 0;
    for line in BufReader::new(child.stdout.take().expect("a pipe")).lines() {
        let line = line.map_err(|why| format!("its output: {why}"))?;
        println!("{line}");
        let sum = line.strip_prefix("test result: ok. ");
        let sum = sum.and_then(|rest| rest.split_once(" passed"));
        passed += sum.map_or(0, |(count, _)| count.parse().expect("a number"));
    }
    let end = child.wait().map_err(|why| format!("cargo: {why}"))?;
    match (end.success(), passed) {
        (false, _) => Err(end.to_string()),
        (true, 0) => Err("it has no tests for this CPU".to_owned()),
        (true, passed) => Ok(passed),
    }
}
