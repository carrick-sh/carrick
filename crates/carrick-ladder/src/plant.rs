//! Plants the mistakes that our crates list, one at a time, and sees whether their tests notice.
//!
//! If a test doesn't, then it can't fail, or the hook has gone. Either way it's an error, and so is
//! whatever else keeps a mistake from being tried. A test that fails for a reason of its own has noticed
//! nothing, so each says which words to look for.
use carrick_wire::{Planted, Witness};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{Read, pipe},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc::channel,
    thread,
    time::{Duration, Instant},
};

/// How a test ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    Passed,
    Failed,
    /// This many tests ran, and not one.
    NotOne(u32),
    /// It didn't build, or its whole process died.
    NoVerdict,
    /// It was still running after this long, and has been killed.
    NeverEnded(Duration),
}
impl fmt::Display for How {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            How::Passed => f.write_str("passes"),
            How::Failed => f.write_str("fails"),
            How::NotOne(0) => f.write_str("isn't there, or is ignored"),
            How::NotOne(n) => write!(f, "is {n} tests"),
            How::NoVerdict => f.write_str("ends without a verdict"),
            How::NeverEnded(limit) => write!(f, "is still running after {limit:?}"),
        }
    }
}
/// One run of a test, and all that it printed.
#[derive(Clone, Debug)]
pub struct Ran {
    pub how: How,
    pub said: String,
    /// Wall-clock time of this run.
    pub took: Duration,
}

/// Time spent inside test binaries, summed from their `test result: ...; finished in Xs` lines.
pub fn test_time(said: &str) -> Duration {
    said.lines()
        .filter(|line| line.starts_with("test result: "))
        .filter_map(|line| line.rsplit_once("finished in "))
        .filter_map(|(_, rest)| rest.trim().strip_suffix('s')?.parse::<f64>().ok())
        .filter(|secs| secs.is_finite() && *secs >= 0.0)
        .map(Duration::from_secs_f64)
        .sum()
}

/// Whether `cargo` compiled anything during this run.
pub fn compiled(said: &str) -> bool {
    said.lines()
        .any(|line| line.trim_start().starts_with("Compiling "))
}

/// Time Cargo reported on its `Finished ... target(s) in Xs` line, if any.
pub fn cargo_finished(said: &str) -> Option<Duration> {
    said.lines()
        .filter(|line| line.trim_start().starts_with("Finished "))
        .filter_map(|line| line.rsplit_once("target(s) in "))
        .filter_map(|(_, rest)| parse_cargo_duration(rest.trim()))
        .next_back()
}

fn parse_cargo_duration(s: &str) -> Option<Duration> {
    if let Some((mins, rest)) = s.split_once("m ") {
        let m: f64 = mins.parse().ok()?;
        let secs: f64 = rest.strip_suffix('s')?.parse().ok()?;
        let total = m * 60.0 + secs;
        (total.is_finite() && total >= 0.0).then(|| Duration::from_secs_f64(total))
    } else {
        let secs: f64 = s.strip_suffix('s')?.parse().ok()?;
        (secs.is_finite() && secs >= 0.0).then(|| Duration::from_secs_f64(secs))
    }
}

struct RawRun {
    ended: bool,
    succeeded: bool,
    said: String,
    took: Duration,
}

fn watch_raw(mut command: Command, limit: Duration) -> RawRun {
    let started = Instant::now();
    let (mut from, to) = pipe().expect("a pipe");
    let too = to.try_clone().expect("its other end again");
    command.stdin(Stdio::null()).stdout(to).stderr(too);
    let mut child = command
        .process_group(0)
        .spawn()
        .unwrap_or_else(|why| panic!("start {command:?}: {why}"));
    // It would keep the pipe open.
    drop(command);
    let (tell, news) = channel();
    let reader = thread::spawn(move || {
        let mut said = Vec::new();
        let read = from.read_to_end(&mut said);
        // If it took too long, nobody listens any more.
        let _ = tell.send(());
        read.expect("read what it says");
        String::from_utf8_lossy(&said).into_owned()
    });
    let ended = news.recv_timeout(limit).is_ok();
    if !ended {
        let group = i32::try_from(child.id()).expect("a process number");
        // SAFETY: only sends a signal. Nobody has waited for the child, so the number is still its own.
        let killed = unsafe { libc::killpg(group, libc::SIGKILL) } == 0;
        let gone = matches!(child.try_wait(), Ok(Some(_)));
        assert!(killed || gone, "can't kill process group {group}");
    }
    let status = child.wait().expect("our own child");
    let said = reader.join().expect("a reader that doesn't panic");
    let took = started.elapsed();
    RawRun {
        ended,
        succeeded: status.success(),
        said,
        took,
    }
}

/// Runs what runs a single test, and kills it with all that it has started if it takes too long.
///
/// # Panics
/// If it can't be started or killed.
pub fn watch(command: Command, limit: Duration) -> Ran {
    let raw = watch_raw(command, limit);
    let how = if raw.ended {
        verdict(&raw.said, raw.succeeded)
    } else {
        How::NeverEnded(limit)
    };
    Ran {
        how,
        said: raw.said,
        took: raw.took,
    }
}

/// One built test executable and the tests it contains.
#[derive(Clone, Debug)]
pub struct TestBinary {
    pub package: String,
    pub target: String,
    pub exe: PathBuf,
    pub manifest_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub tests: BTreeSet<String>,
}

/// Timing for building, signing, and indexing the test binaries before any mistake runs.
#[derive(Clone, Copy, Debug, Default)]
pub struct PrepTiming {
    pub build: Duration,
    pub sign: Duration,
    pub list: Duration,
    pub binaries: usize,
    pub tests: usize,
}

/// Parses `cargo metadata --no-deps --format-version=1` JSON into `package_id -> package_name`.
pub fn parse_package_ids(metadata_json: &str) -> Result<BTreeMap<String, String>, String> {
    let value: Value = serde_json::from_str(metadata_json)
        .map_err(|why| format!("parse cargo metadata JSON: {why}"))?;
    let packages = value
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| "cargo metadata JSON has no `packages` array".to_owned())?;
    let mut ids = BTreeMap::new();
    for pkg in packages {
        let id = pkg
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "cargo metadata package has no `id`".to_owned())?;
        let name = pkg
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "cargo metadata package has no `name`".to_owned())?;
        ids.insert(id.to_owned(), name.to_owned());
    }
    Ok(ids)
}

/// Parses `cargo test --no-run --message-format=json` output into built test binaries (with empty `tests`).
pub fn parse_artifacts(
    messages_json: &str,
    package_ids: &BTreeMap<String, String>,
) -> Result<Vec<TestBinary>, String> {
    let mut binaries = Vec::new();
    for line in messages_json.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(line)
            .map_err(|why| format!("parse cargo message JSON: {why}\n{line}"))?;
        if msg.get("reason").and_then(Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        if msg
            .get("profile")
            .and_then(|p| p.get("test"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            continue;
        }
        let Some(exe) = msg.get("executable").and_then(Value::as_str) else {
            continue;
        };
        let package_id = msg
            .get("package_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "compiler-artifact has no `package_id`".to_owned())?;
        let package = package_ids
            .get(package_id)
            .ok_or_else(|| format!("unknown package_id {package_id:?}"))?;
        let target = msg
            .get("target")
            .and_then(|t| t.get("name"))
            .and_then(Value::as_str)
            .ok_or_else(|| "compiler-artifact has no `target.name`".to_owned())?;
        let manifest_path = msg
            .get("manifest_path")
            .and_then(Value::as_str)
            .ok_or_else(|| "compiler-artifact has no `manifest_path`".to_owned())?;
        let manifest_path = PathBuf::from(manifest_path);
        let manifest_dir = manifest_path
            .parent()
            .ok_or_else(|| format!("manifest path has no parent: {}", manifest_path.display()))?
            .to_path_buf();
        binaries.push(TestBinary {
            package: package.clone(),
            target: target.to_owned(),
            exe: PathBuf::from(exe),
            manifest_dir,
            manifest_path,
            tests: BTreeSet::new(),
        });
    }
    Ok(binaries)
}

/// Parses libtest's `--list --format terse` output into test paths.
pub fn parse_test_list(said: &str) -> BTreeSet<String> {
    said.lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .map(str::to_owned)
        .collect()
}

/// Lists the tests compiled into `exe`.
pub fn list_tests(exe: &Path, limit: Duration) -> Result<BTreeSet<String>, String> {
    let mut cmd = Command::new(exe);
    cmd.args(["--list", "--format", "terse"]);
    let raw = watch_raw(cmd, limit);
    if !raw.ended {
        return Err(format!(
            "listing tests in {} timed out after {limit:?}",
            exe.display()
        ));
    }
    if !raw.succeeded {
        return Err(format!(
            "listing tests in {} failed:\n{}",
            exe.display(),
            raw.said
        ));
    }
    Ok(parse_test_list(&raw.said))
}

/// Signs one built test executable before it is executed (used once per binary on macOS).
pub type Signer<'a> = &'a dyn Fn(&Path) -> Result<(), String>;

/// Builds all test binaries for `packages` in one Cargo invocation, signs each once if `sign` is given,
/// and lists the tests in each binary.
pub fn build_tests(
    root: &Path,
    packages: &BTreeSet<&str>,
    cargo: &str,
    list_limit: Duration,
    sign: Option<Signer<'_>>,
) -> Result<(Vec<TestBinary>, PrepTiming), String> {
    let meta_out = Command::new(cargo)
        .args(["metadata", "--no-deps", "--offline", "--format-version=1"])
        .current_dir(root)
        .output()
        .map_err(|why| format!("run cargo metadata: {why}"))?;
    if !meta_out.status.success() {
        return Err(format!(
            "cargo metadata failed:\n{}",
            String::from_utf8_lossy(&meta_out.stderr)
        ));
    }
    let meta_json = String::from_utf8(meta_out.stdout)
        .map_err(|why| format!("cargo metadata stdout is not UTF-8: {why}"))?;
    let package_ids = parse_package_ids(&meta_json)?;

    let build_started = Instant::now();
    let mut cmd = Command::new(cargo);
    cmd.args([
        "test",
        "--locked",
        "--no-fail-fast",
        "--tests",
        "--no-run",
        "--message-format=json",
    ])
    .current_dir(root)
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    for pkg in packages {
        cmd.args(["-p", pkg]);
    }
    let build_out = cmd
        .output()
        .map_err(|why| format!("run cargo test --no-run: {why}"))?;
    let build = build_started.elapsed();
    if !build_out.status.success() {
        return Err(format!(
            "cargo test --no-run failed with {}",
            build_out.status
        ));
    }
    let messages_json = String::from_utf8(build_out.stdout)
        .map_err(|why| format!("cargo test --no-run stdout is not UTF-8: {why}"))?;
    let mut binaries = parse_artifacts(&messages_json, &package_ids)?;

    let mut sign_took = Duration::ZERO;
    if let Some(sign_one) = sign {
        let sign_started = Instant::now();
        let mut seen = BTreeSet::new();
        for bin in &binaries {
            if seen.insert(bin.exe.clone()) {
                sign_one(&bin.exe)?;
            }
        }
        sign_took = sign_started.elapsed();
    }

    let list_started = Instant::now();
    let mut tests = 0usize;
    for bin in &mut binaries {
        bin.tests = list_tests(&bin.exe, list_limit)?;
        tests += bin.tests.len();
    }
    let list = list_started.elapsed();

    let timing = PrepTiming {
        build,
        sign: sign_took,
        list,
        binaries: binaries.len(),
        tests,
    };
    Ok((binaries, timing))
}

/// Runs a single witness directly against its built test binary (or binaries, if more than one matches).
pub fn run_built(
    binaries: &[TestBinary],
    test: &str,
    plant: Option<&str>,
    cargo: &str,
    extra_args: &[&str],
    limit: Duration,
) -> Ran {
    let Some((package, path)) = test.split_once(' ') else {
        panic!("expected `package test::path`, got {test:?}");
    };
    let matches: Vec<&TestBinary> = binaries
        .iter()
        .filter(|bin| bin.package == package && bin.tests.contains(path))
        .collect();
    if matches.is_empty() {
        return Ran {
            how: How::NotOne(0),
            said: format!("no test `{path}` in package `{package}`\n"),
            took: Duration::ZERO,
        };
    }
    let run_one = |bin: &TestBinary| {
        let mut cmd = Command::new(&bin.exe);
        cmd.args(extra_args)
            .args(["--exact", path])
            .current_dir(&bin.manifest_dir)
            .env("CARGO", cargo)
            .env("CARGO_MANIFEST_DIR", &bin.manifest_dir)
            .env("CARGO_MANIFEST_PATH", &bin.manifest_path);
        match plant {
            Some(name) => cmd.env("CARRICK_PLANTED", name),
            None => cmd.env_remove("CARRICK_PLANTED"),
        };
        watch(cmd, limit)
    };
    if let [only] = matches.as_slice() {
        return run_one(only);
    }
    let mut said = String::new();
    let mut took = Duration::ZERO;
    let mut all_passed = true;
    let mut never_ended = None;
    for bin in matches {
        let ran = run_one(bin);
        took += ran.took;
        said.push_str(&ran.said);
        if let How::NeverEnded(d) = ran.how {
            never_ended.get_or_insert(d);
        }
        if ran.how != How::Passed {
            all_passed = false;
        }
    }
    let how = never_ended.map_or_else(|| verdict(&said, all_passed), How::NeverEnded);
    Ran { how, said, took }
}
/// From the line in which each test program sums up. A package has several, and all but one find no test
/// of that name.
fn verdict(said: &str, well: bool) -> How {
    let count = |what: &str| -> u32 {
        let sums = said
            .lines()
            .filter(|line| line.starts_with("test result: "));
        let parts = sums.flat_map(|line| line.split([';', '.']));
        parts
            .filter_map(|part| part.trim().strip_suffix(what)?.parse::<u32>().ok())
            .sum()
    };
    match (count(" passed"), count(" failed"), well) {
        (1, 0, true) => How::Passed,
        (0, 1, false) => How::Failed,
        (0, 0, false) => How::NoVerdict,
        (passed, failed, _) if passed + failed != 1 => How::NotOne(passed + failed),
        // The test and the process don't agree.
        _ => How::NoVerdict,
    }
}

/// Timing for one mistake across the runs executed specifically for it (excluding reused healthy runs).
#[derive(Clone, Copy, Debug, Default)]
pub struct Took {
    pub name: &'static str,
    pub wall: Duration,
    pub healthy: Duration,
    pub planted: Duration,
    pub test: Duration,
    pub build: Duration,
    pub cargo_warm: Duration,
    pub compiled: bool,
    pub runs: u32,
}
impl Took {
    pub fn outside_test(self) -> Duration {
        self.wall.saturating_sub(self.test)
    }
    fn add_run(&mut self, ran: &Ran, is_healthy: bool) {
        let test = test_time(&ran.said);
        let outside = ran.took.saturating_sub(test);
        self.runs += 1;
        self.wall += ran.took;
        self.test += test;
        if compiled(&ran.said) {
            self.compiled = true;
            self.build += cargo_finished(&ran.said).unwrap_or(outside);
        } else {
            self.cargo_warm += cargo_finished(&ran.said).unwrap_or(Duration::ZERO);
        }
        if is_healthy {
            self.healthy += ran.took;
        } else {
            self.planted += ran.took;
        }
    }
}

/// What came of it.
#[derive(Debug, Default)]
pub struct Report {
    /// The mistakes that all of their tests noticed.
    pub noticed: Vec<&'static str>,
    /// Those that show only on another CPU.
    pub left_out: Vec<&'static str>,
    pub errors: Vec<String>,
    /// Per-mistake timing for every mistake that ran on this CPU.
    pub took: Vec<Took>,
}

/// Tries every mistake that can show on `cpu`. Its tests must pass with nothing planted, and with it they
/// must fail and say so.
/// `run` gets a test, as `package test::path`, and the name of what to plant.
pub fn check(all: &[Planted], cpu: &str, run: &dyn Fn(&str, Option<&str>) -> Ran) -> Report {
    let mut report = Report::default();
    let mut numbers = BTreeMap::new();
    for mistake in all {
        if let Some(other) = numbers.insert(mistake.number(), mistake.name) {
            let both = format!("{} and {other} have the same number", mistake.name);
            report.errors.push(both);
        }
    }
    let mut healthy = BTreeMap::new();
    for mistake in all {
        let name = mistake.name;
        if mistake.only_on.is_some_and(|only| only != cpu) {
            println!("left out  {name}");
            report.left_out.push(name);
            continue;
        }
        let mut errors = Vec::new();
        let mut words = Vec::new();
        let mut took = Took {
            name,
            ..Took::default()
        };
        for witness in mistake.tests {
            match notices(witness, name, &mut healthy, &mut took, run) {
                Ok(line) => words.push(line),
                Err(why) => errors.push(format!("{name}: {why}")),
            }
        }
        let tag = if took.compiled { " [built]" } else { "" };
        let summary = format!(
            "({:.2}s: healthy {:.2}s, planted {:.2}s, test {:.2}s, outside {:.2}s, cargo {:.2}s, build {:.2}s){tag}",
            took.wall.as_secs_f64(),
            took.healthy.as_secs_f64(),
            took.planted.as_secs_f64(),
            took.test.as_secs_f64(),
            took.outside_test().as_secs_f64(),
            took.cargo_warm.as_secs_f64(),
            took.build.as_secs_f64(),
        );
        if errors.is_empty() {
            println!("noticed   {name}  {summary}\n    {}", words.join("\n    "));
            report.noticed.push(name);
        } else {
            println!("ERROR     {name}  {summary}");
            report.errors.append(&mut errors);
        }
        report.took.push(took);
    }
    report
}

/// The line in which the test says that it has noticed the mistake `name`, or what is wrong instead.
fn notices(
    &Witness { test, says }: &Witness,
    name: &str,
    healthy: &mut BTreeMap<&'static str, Ran>,
    took: &mut Took,
    run: &dyn Fn(&str, Option<&str>) -> Ran,
) -> Result<String, String> {
    let line = |ran: &Ran| {
        let line = ran.said.lines().find(|line| line.contains(says));
        line.map(|line| line.trim().to_owned())
    };
    let wrong = |what: String, ran: &Ran| {
        let said: String = ran.said.lines().map(|l| format!("    {l}\n")).collect();
        Err(format!("{what}\n{said}"))
    };
    let before = healthy.entry(test).or_insert_with(|| {
        let ran = run(test, None);
        took.add_run(&ran, true);
        ran
    });
    if before.how != How::Passed {
        let what = format!("with nothing planted, `{test}` {}", before.how);
        return wrong(what, before);
    }
    if line(before).is_some() {
        let what = format!("with nothing planted, `{test}` says {says:?} too");
        return wrong(what, before);
    }
    let with = run(test, Some(name));
    took.add_run(&with, false);
    if with.how != How::Failed {
        let what = format!("with it planted, `{test}` {}", with.how);
        return wrong(what, &with);
    }
    line(&with).map_or_else(
        || {
            let what = format!("with it planted, `{test}` fails, but doesn't say {says:?}");
            wrong(what, &with)
        },
        Ok,
    )
}

/// The crates that have a list which isn't among `all`, so that nobody would try their mistakes.
pub fn forgotten(have_a_list: &BTreeSet<String>, all: &[Planted]) -> Vec<String> {
    let known: BTreeSet<_> = all.iter().filter_map(|m| m.name.split_once("::")).collect();
    let is_known = |krate: &str| known.iter().any(|(of, _)| *of == krate.replace('-', "_"));
    have_a_list
        .iter()
        .filter(|krate| !is_known(krate))
        .map(|krate| format!("nobody tries the mistakes of {krate}"))
        .collect()
}
