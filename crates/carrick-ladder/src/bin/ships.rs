//! Runs the tests on this host's CPUs with the kernel that ships, one program after the other, also after a red one. `ships.rs` says
//! which can't pass there and why. It then tries each of those too, or an old reason would stay for ever.
use carrick_bare::KERNEL;
use carrick_ladder::{
    ships::{NEEDS_CHECKS, NeedsChecks, Part, programs},
    sources::{Program, only_with, tests_in},
};
use std::{
    env,
    io::{BufRead, BufReader},
    path::Path,
    process::{Command, ExitCode, Stdio},
    time::Instant,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let part = match args.as_slice() {
        [] => None,
        [one] => match Part::parse(one) {
            Ok(part) => Some(part),
            Err(why) => {
                eprintln!("ships: {why}");
                return ExitCode::FAILURE;
            }
        },
        _ => {
            eprintln!("ships: expected at most one argument (`nth/of`), got {args:?}");
            return ExitCode::FAILURE;
        }
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tests = tests_in(&root).expect("our own tests");
    let mut good = true;
    let mut lines = Vec::new();
    let mut note = |name: &str, since: Instant, end: Result<String, String>| {
        good &= end.is_ok();
        let said = end.unwrap_or_else(|why| format!("RED: {why}"));
        lines.push(format!("{name}: {said}, {:.1?}", since.elapsed()));
    };
    for (idx, (package, of)) in programs(&root)
        .expect("our own files")
        .into_iter()
        .enumerate()
    {
        if part.is_some_and(|p| !p.takes(idx)) {
            continue;
        }
        let (which, name) = match of {
            Program::Tests(name) => (format!("--test={name}"), name),
            Program::Library | Program::Binary => ("--lib".to_owned(), "itself".to_owned()),
        };
        let mut what = vec![which.as_str(), "--", "--exact"];
        for NeedsChecks { test, .. } in NEEDS_CHECKS {
            if let Some((its, path)) = test.split_once(' ')
                && its == package
            {
                what.extend(["--skip", path])
            }
        }
        let since = Instant::now();
        let (passed, said) = cargo_test(&package, &what);
        let sum = said.lines().find(|line| line.starts_with("test result: "));
        let end = match sum {
            Some(sum) if passed => Ok(sum.to_owned()),
            sum => Err(sum.unwrap_or("it didn't come to its end").to_owned()),
        };
        note(&format!("{package} {name}"), since, end)
    }
    for (idx, needs) in NEEDS_CHECKS.iter().enumerate() {
        if part.is_some_and(|p| !p.takes(idx)) {
            continue;
        }
        let NeedsChecks { test, why, .. } = needs;
        let (package, path) = test.split_once(' ').expect("`package test::path`");
        let which = only_with(&tests, test);
        let mut what: Vec<_> = which.iter().map(String::as_str).collect();
        what.extend(["--", "--exact", path]);
        let since = Instant::now();
        let (passed, said) = cargo_test(package, &what);
        let end = needs.still_does(passed, &said);
        note(test, since, end.map(|()| format!("left out, {why}")))
    }
    match part {
        Some(p) => println!(
            "\nWith the kernel that ships (part {}/{}):\n{}",
            p.nth,
            p.of,
            lines.join("\n")
        ),
        None => println!("\nWith the kernel that ships:\n{}", lines.join("\n")),
    }
    if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Whether all has passed, and what it said.
fn cargo_test(package: &str, what: &[&str]) -> (bool, String) {
    let mut cargo = Command::new("cargo");
    cargo.args(["test", "--locked", "-p", package]).args(what);
    cargo.env(KERNEL, "ships").stdout(Stdio::piped());
    let mut child = cargo.spawn().expect("cargo");
    let mut said = String::new();
    for line in BufReader::new(child.stdout.take().expect("a pipe")).lines() {
        let line = line.expect("text");
        println!("{line}");
        said += &line;
        said.push('\n')
    }
    (child.wait().expect("its end").success(), said)
}
