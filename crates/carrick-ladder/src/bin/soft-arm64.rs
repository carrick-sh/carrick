//! Runs the tests with a machine that pass on our own arm64 CPU, one file after the other, also after a red one.
//! `soft_arm64.rs` says which. GitHub's Arm machines call it, each with the number of its part. Without one it runs all.
use carrick_ladder::{
    soft_arm64::{NOT_YET, Part, RUN, Said, TestFile, chosen, ignored, left_out},
    sources::{Program, Test, tests_in},
};
use std::{
    env,
    io::{BufRead, BufReader},
    path::Path,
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
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tests = tests_in(&root).expect("our own tests");
    let mut good = true;
    let mut lines = Vec::new();
    let each = parts.iter().flat_map(|part| {
        let Part {
            files,
            long,
            libraries,
        } = part;
        let files = files.iter().map(|&file| {
            let mut which = vec!["--test", file.name, "--", "--exact"];
            for test in left_out(file) {
                which.extend(["--skip", test])
            }
            (file.package, which, Some(file), None)
        });
        let long = long.iter().map(|&(file, test)| {
            let which = vec!["--test", file.name, "--", "--exact", test];
            (file.package, which, Some(file), Some(test))
        });
        let libraries = libraries.iter();
        let libraries = libraries.map(|&package| (package, vec!["--lib"], None, None));
        files.chain(long).chain(libraries)
    });
    for (package, which, file, only) in each {
        let start = Instant::now();
        let end = match (only, passes(package, &which, file, only, &tests)) {
            // Nobody has this name any more.
            (Some(test), Ok(tests)) if tests != 1 => Err(format!("{tests} tests are {test}")),
            (_, end) => end,
        };
        let name = file.map_or("itself", |file| file.name);
        let name = only.map_or(name.to_owned(), |test| format!("{name} {test}"));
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

/// How many tests have passed. `file` is where they are, unless they are the library's own, and `only` the one that shall run.
fn passes(
    package: &str,
    which: &[&str],
    file: Option<TestFile>,
    only: Option<&str>,
    tests: &[Test],
) -> Result<u32, String> {
    let of = file.map_or(Program::Library, |file| Program::Tests(file.name.into()));
    let mut may = ignored(tests, package, &of)?;
    // It says nothing of those that nobody has asked for.
    may.retain(|&test| match only {
        Some(only) => test == only,
        None => !file.is_some_and(|file| left_out(file).contains(&test)),
    });
    let mut cargo = Command::new("cargo");
    cargo.args(["test", "--locked", "-p", package]).args(which);
    let mut child =
        (cargo.stdout(Stdio::piped()).spawn()).map_err(|why| format!("cargo: {why}"))?;
    let mut said = Said::default();
    for line in BufReader::new(child.stdout.take().expect("a pipe")).lines() {
        let line = line.map_err(|why| format!("its output: {why}"))?;
        println!("{line}");
        said.read(&line)
    }
    let end = child.wait().map_err(|why| format!("cargo: {why}"))?;
    if !end.success() {
        return Err(end.to_string());
    }
    said.passed(&may)
}
