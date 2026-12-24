//! Runs the tests with a machine that pass on our own arm64 CPU, one file after the other, also after a red one.
//! `soft_arm64.rs` says which. GitHub's Arm machines call it, each with the number of its part. Without one it runs all.
use carrick_ladder::soft_arm64::{NOT_YET, Part, RUN, TestFile, chosen};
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
    let part = env::args().nth(1);
    let Some(parts) = chosen(part.as_deref()) else {
        eprintln!("which part, from 1 to {}?", RUN.len());
        return ExitCode::FAILURE;
    };
    let mut good = true;
    let mut lines = Vec::new();
    let each = parts.iter().flat_map(|Part { files, libraries }| {
        let files = files.iter();
        let files = files.map(|&TestFile { package, name }| (package, vec!["--test", name], name));
        files.chain((libraries.iter()).map(|&package| (package, vec!["--lib"], "itself")))
    });
    for (package, which, name) in each {
        let start = Instant::now();
        let end = passes(package, &which);
        let said = match &end {
            Ok(tests) => format!("{tests} passed"),
            Err(why) => format!("RED: {why}"),
        };
        good &= end.is_ok();
        lines.push(format!("{package} {name}: {said}, {:.1?}", start.elapsed()));
    }
    if lines.is_empty() {
        good = false;
        lines.push("RED: this part has nothing to do".to_owned());
    }
    for (TestFile { package, name }, why) in NOT_YET {
        lines.push(format!("{package} {name}: not yet, {why}"));
    }
    println!("\nWith building:\n{}", lines.join("\n"));
    if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// How many tests have passed. A file that has none for this CPU would be green too, and would say nothing. So would a test
/// that is ignored.
fn passes(package: &str, which: &[&str]) -> Result<u32, String> {
    let mut cargo = Command::new("cargo");
    cargo.args(["test", "--locked", "-p", package]).args(which);
    let mut child =
        (cargo.stdout(Stdio::piped()).spawn()).map_err(|why| format!("cargo: {why}"))?;
    let (mut passed, mut ignored) = (0, 0);
    for line in BufReader::new(child.stdout.take().expect("a pipe")).lines() {
        let line = line.map_err(|why| format!("its output: {why}"))?;
        println!("{line}");
        // `12 passed; 0 failed; 1 ignored; ...`
        for sum in
            (line.strip_prefix("test result: ok. ").into_iter()).flat_map(|all| all.split("; "))
        {
            let number = |what| Some(sum.strip_suffix(what)?.parse::<u32>().expect("a number"));
            passed += number(" passed").unwrap_or(0);
            ignored += number(" ignored").unwrap_or(0);
        }
    }
    let end = child.wait().map_err(|why| format!("cargo: {why}"))?;
    match (end.success(), passed) {
        (false, _) => Err(end.to_string()),
        (true, _) if ignored > 0 => Err(format!("it ignores {ignored} tests")),
        (true, 0) => Err("it has no tests for this CPU".to_owned()),
        (true, passed) => Ok(passed),
    }
}
