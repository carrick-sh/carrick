//! Plants the mistakes that our crates list, one at a time, and sees whether their tests notice.
//!
//! If a test doesn't, then it can't fail, or the hook has gone. Either way it's an error, and so is
//! whatever else keeps a mistake from being tried. A test that fails for a reason of its own has noticed
//! nothing, so each says which words to look for.
use carrick_wire::{Planted, Witness};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    io::{Read, Write, pipe},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Condvar, Mutex, mpsc::channel},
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

impl Ran {
    /// What it means under Miri, which ends the whole process where it finds undefined behaviour.
    #[must_use]
    pub fn under_miri(mut self) -> Ran {
        if self.how == How::NoVerdict && self.said.contains("error: Undefined Behavior: ") {
            self.how = How::Failed
        }
        self
    }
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
    /// Whether this binary links a real hypervisor backend (`carrick-kvm` / `kvm-ioctls` / `carrick-hvf` / `hv_vm_create`).
    pub uses_vm: bool,
}

/// Whether `nm` symbol output indicates that a binary links a real hypervisor backend.
pub fn symbol_links_vm(nm_output: &str) -> bool {
    nm_output.lines().any(|line| {
        let Some(sym) = line.split_whitespace().next_back() else {
            return false;
        };
        matches!(sym, "hv_vm_create" | "_hv_vm_create")
            || sym.contains("11carrick_kvm")
            || sym.contains("10kvm_ioctls")
            || sym.contains("11carrick_hvf")
    })
}

/// Runs `nm` on `exe` and reports whether it links a real hypervisor backend.
pub fn uses_vm(exe: &Path) -> Result<bool, String> {
    let out = Command::new("nm")
        .arg(exe)
        .output()
        .map_err(|why| format!("run nm on {}: {why}", exe.display()))?;
    if !out.status.success() {
        return Err(format!(
            "nm {} failed with {}:\n{}",
            exe.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(symbol_links_vm(&stdout))
}

/// Timing for building, signing, and indexing the test binaries before any mistake runs.
#[derive(Clone, Copy, Debug, Default)]
pub struct PrepTiming {
    pub build: Duration,
    pub sign: Duration,
    pub list: Duration,
    pub binaries: usize,
    pub vm_binaries: usize,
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
            uses_vm: false,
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
    let mut vm_binaries = 0usize;
    for bin in &mut binaries {
        bin.tests = list_tests(&bin.exe, list_limit)?;
        bin.uses_vm = uses_vm(&bin.exe)?;
        if bin.uses_vm {
            vm_binaries += 1;
        }
        tests += bin.tests.len();
    }
    let list = list_started.elapsed();

    let timing = PrepTiming {
        build,
        sign: sign_took,
        list,
        binaries: binaries.len(),
        vm_binaries,
        tests,
    };
    Ok((binaries, timing))
}

/// Returns whether running `test` (`package test::path`) would execute any binary that links a hypervisor.
pub fn test_uses_vm(binaries: &[TestBinary], test: &str) -> bool {
    let Some((package, path)) = test.split_once(' ') else {
        return false;
    };
    binaries
        .iter()
        .any(|bin| bin.package == package && bin.tests.contains(path) && bin.uses_vm)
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

/// Wall time spent in each phase of [`check_scheduled`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PhaseTiming {
    pub non_vm_parallel: Duration,
    pub vm_serial: Duration,
    pub vm_waits: Duration,
    pub non_vm_runs: usize,
    pub vm_serial_runs: usize,
    pub vm_wait_runs: usize,
}

/// What came of it.
#[derive(Debug, Default)]
pub struct Report {
    /// The mistakes that all of their tests noticed.
    pub noticed: Vec<&'static str>,
    /// Those that show only on another CPU, or under Miri, and where that is.
    pub left_out: Vec<(&'static str, &'static str)>,
    pub errors: Vec<String>,
    /// Per-mistake timing for every mistake that ran on this CPU.
    pub took: Vec<Took>,
    /// Wall time for each execution phase.
    pub phases: PhaseTiming,
}
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (noticed, left_out) = (self.noticed.len(), self.left_out.len());
        write!(f, "{noticed} mistakes noticed, {left_out} left out")?;
        let mut only = BTreeMap::new();
        for (_, on) in &self.left_out {
            *only.entry(on).or_insert(0) += 1
        }
        for (on, n) in only {
            write!(f, ", {n} of them only for {on}")?
        }
        write!(f, ", {} errors", self.errors.len())
    }
}

/// How [`check_scheduled`] partitions runs across non-VM parallel workers, the serial VM lane,
/// and the concurrent batch of known waiting VM mistakes.
pub struct Schedule<'a> {
    pub cpu: &'a str,
    pub workers: usize,
    pub is_vm: &'a (dyn Fn(&'static str) -> bool + Sync),
    /// Returns `Some(busy_cores)` if a mistake's planted run is known to wait until a limit
    /// and may wait beside other such mistakes within the core budget.
    pub wait_cores: &'a (dyn Fn(&'static str) -> Option<usize> + Sync),
}

struct MistakeState {
    name: &'static str,
    tests: &'static [Witness],
    outcomes: Vec<Option<Result<String, String>>>,
    took: Took,
    printed: bool,
}
impl MistakeState {
    fn maybe_print(&mut self) {
        if self.printed || self.outcomes.iter().any(Option::is_none) {
            return;
        }
        self.printed = true;
        let mut errors = Vec::new();
        let mut words = Vec::new();
        for outcome in self.outcomes.iter().flatten() {
            match outcome {
                Ok(line) => words.push(line.as_str()),
                Err(why) => errors.push(why),
            }
        }
        let summary = format_took(&self.took);
        if errors.is_empty() {
            println!(
                "noticed   {}  {summary}\n    {}",
                self.name,
                words.join("\n    ")
            );
        } else {
            println!("ERROR     {}  {summary}", self.name);
        }
        let _ = std::io::stdout().flush();
    }
}

fn format_took(took: &Took) -> String {
    let tag = if took.compiled { " [built]" } else { "" };
    format!(
        "({:.2}s: healthy {:.2}s, planted {:.2}s, test {:.2}s, outside {:.2}s, cargo {:.2}s, build {:.2}s){tag}",
        took.wall.as_secs_f64(),
        took.healthy.as_secs_f64(),
        took.planted.as_secs_f64(),
        took.test.as_secs_f64(),
        took.outside_test().as_secs_f64(),
        took.cargo_warm.as_secs_f64(),
        took.build.as_secs_f64(),
    )
}

fn judge_healthy(witness: &Witness, before: &Ran) -> Option<Result<String, String>> {
    let wrong = |what: String| {
        let said: String = before.said.lines().map(|l| format!("    {l}\n")).collect();
        Err(format!("{what}\n{said}"))
    };
    if before.how != How::Passed {
        let what = format!("with nothing planted, `{}` {}", witness.test, before.how);
        return Some(wrong(what));
    }
    if before.said.lines().any(|line| line.contains(witness.says)) {
        let what = format!(
            "with nothing planted, `{}` says {:?} too",
            witness.test, witness.says
        );
        return Some(wrong(what));
    }
    None
}

fn judge_planted(witness: &Witness, with: &Ran) -> Result<String, String> {
    let wrong = |what: String| {
        let said: String = with.said.lines().map(|l| format!("    {l}\n")).collect();
        Err(format!("{what}\n{said}"))
    };
    if with.how != How::Failed {
        let what = format!("with it planted, `{}` {}", witness.test, with.how);
        return wrong(what);
    }
    match with.said.lines().find(|line| line.contains(witness.says)) {
        Some(line) => Ok(line.trim().to_owned()),
        None => {
            let what = format!(
                "with it planted, `{}` fails, but doesn't say {:?}",
                witness.test, witness.says
            );
            wrong(what)
        }
    }
}

/// Tries every mistake that can show on `cpu`, serially.
/// `run` gets a test, as `package test::path`, and the name of what to plant.
pub fn check(
    all: &[Planted],
    cpu: &str,
    run: &(dyn Fn(&str, Option<&str>) -> Ran + Sync),
) -> Report {
    check_scheduled(
        all,
        &Schedule {
            cpu,
            workers: 1,
            is_vm: &|_| true,
            wait_cores: &|_| None,
        },
        run,
    )
}

#[derive(Clone, Copy)]
enum NonVmJob {
    Healthy(&'static str),
    Planted { m: usize, w: usize },
}

#[derive(Clone, Copy)]
struct WaitJob {
    m: usize,
    w: usize,
    cores: usize,
}

/// Tries every mistake that can show on `schedule.cpu`:
/// 1. Non-VM witnesses run in parallel across `schedule.workers` threads.
/// 2. Healthy VM witnesses and non-waiting planted VM witnesses run strictly one at a time.
/// 3. Planted VM witnesses listed by `schedule.wait_cores` wait together within the core budget.
pub fn check_scheduled(
    all: &[Planted],
    schedule: &Schedule<'_>,
    run: &(dyn Fn(&str, Option<&str>) -> Ran + Sync),
) -> Report {
    let mut report = Report::default();
    if all.is_empty() {
        report.errors.push("there is nothing to plant".into())
    }
    let mut numbers = BTreeMap::new();
    for mistake in all {
        if let Some(other) = numbers.insert(mistake.number(), mistake.name) {
            let both = format!("{} and {other} have the same number", mistake.name);
            report.errors.push(both);
        }
    }

    let mut states: Vec<MistakeState> = Vec::new();
    let mut healthy_owner: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut users_of_test: BTreeMap<&'static str, Vec<(usize, usize)>> = BTreeMap::new();
    let mut non_vm_tests: Vec<&'static str> = Vec::new();
    let mut vm_tests: Vec<&'static str> = Vec::new();

    for mistake in all {
        let name = mistake.name;
        if let Some(only) = mistake.only_on.filter(|only| *only != schedule.cpu) {
            println!("left out  {name}, only for {only}");
            report.left_out.push((name, only));
            continue;
        }
        let m = states.len();
        states.push(MistakeState {
            name,
            tests: mistake.tests,
            outcomes: vec![None; mistake.tests.len()],
            took: Took {
                name,
                ..Took::default()
            },
            printed: false,
        });
        for (w, witness) in mistake.tests.iter().enumerate() {
            users_of_test.entry(witness.test).or_default().push((m, w));
            if let std::collections::btree_map::Entry::Vacant(slot) =
                healthy_owner.entry(witness.test)
            {
                slot.insert(m);
                if (schedule.is_vm)(witness.test) {
                    vm_tests.push(witness.test);
                } else {
                    non_vm_tests.push(witness.test);
                }
            }
        }
    }

    let states = Mutex::new(states);
    let mut non_vm_runs = 0usize;
    let phase1_started = Instant::now();
    if !non_vm_tests.is_empty() {
        let workers = schedule.workers.max(1);
        struct NonVmQueue {
            queue: VecDeque<NonVmJob>,
            in_flight: usize,
            runs: usize,
        }
        let initial: VecDeque<NonVmJob> = non_vm_tests.into_iter().map(NonVmJob::Healthy).collect();
        let queue = Mutex::new(NonVmQueue {
            queue: initial,
            in_flight: 0,
            runs: 0,
        });
        let wake = Condvar::new();
        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        let job = {
                            let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if let Some(job) = q.queue.pop_front() {
                                    q.in_flight += 1;
                                    q.runs += 1;
                                    break job;
                                }
                                if q.in_flight == 0 {
                                    return;
                                }
                                q = wake.wait(q).unwrap_or_else(|e| e.into_inner());
                            }
                        };
                        match job {
                            NonVmJob::Healthy(test) => {
                                let ran = run(test, None);
                                let mut follow_up = Vec::new();
                                {
                                    let mut st = states.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(&owner) = healthy_owner.get(test)
                                        && let Some(state) = st.get_mut(owner)
                                    {
                                        state.took.add_run(&ran, true);
                                    }
                                    if let Some(users) = users_of_test.get(test) {
                                        for &(m, w) in users {
                                            if let Some(state) = st.get_mut(m)
                                                && let Some(witness) = state.tests.get(w)
                                            {
                                                if let Some(err) = judge_healthy(witness, &ran) {
                                                    if let Some(slot) = state.outcomes.get_mut(w) {
                                                        *slot = Some(err);
                                                    }
                                                    state.maybe_print();
                                                } else {
                                                    follow_up.push(NonVmJob::Planted { m, w });
                                                }
                                            }
                                        }
                                    }
                                }
                                let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                                q.in_flight -= 1;
                                for next in follow_up {
                                    q.queue.push_back(next);
                                }
                                wake.notify_all();
                            }
                            NonVmJob::Planted { m, w } => {
                                let (name, test) = {
                                    let st = states.lock().unwrap_or_else(|e| e.into_inner());
                                    let Some(state) = st.get(m) else {
                                        continue;
                                    };
                                    let Some(witness) = state.tests.get(w) else {
                                        continue;
                                    };
                                    (state.name, witness.test)
                                };
                                let ran = run(test, Some(name));
                                {
                                    let mut st = states.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(state) = st.get_mut(m)
                                        && let Some(witness) = state.tests.get(w)
                                    {
                                        state.took.add_run(&ran, false);
                                        if let Some(slot) = state.outcomes.get_mut(w) {
                                            *slot = Some(judge_planted(witness, &ran));
                                        }
                                        state.maybe_print();
                                    }
                                }
                                let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                                q.in_flight -= 1;
                                wake.notify_all();
                            }
                        }
                    }
                });
            }
        });
        non_vm_runs = queue.lock().unwrap_or_else(|e| e.into_inner()).runs;
    }
    report.phases.non_vm_parallel = phase1_started.elapsed();
    report.phases.non_vm_runs = non_vm_runs;

    let mut vm_serial_runs = 0usize;
    let mut wait_jobs: Vec<WaitJob> = Vec::new();
    let phase2_started = Instant::now();
    for test in vm_tests {
        let ran = run(test, None);
        vm_serial_runs += 1;
        let mut immediate = Vec::new();
        {
            let mut st = states.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&owner) = healthy_owner.get(test)
                && let Some(state) = st.get_mut(owner)
            {
                state.took.add_run(&ran, true);
            }
            if let Some(users) = users_of_test.get(test) {
                for &(m, w) in users {
                    if let Some(state) = st.get_mut(m)
                        && let Some(witness) = state.tests.get(w)
                    {
                        if let Some(err) = judge_healthy(witness, &ran) {
                            if let Some(slot) = state.outcomes.get_mut(w) {
                                *slot = Some(err);
                            }
                            state.maybe_print();
                        } else if let Some(cores) = (schedule.wait_cores)(state.name) {
                            wait_jobs.push(WaitJob { m, w, cores });
                        } else {
                            immediate.push((m, w, state.name));
                        }
                    }
                }
            }
        }
        for (m, w, name) in immediate {
            let ran = run(test, Some(name));
            vm_serial_runs += 1;
            let mut st = states.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(state) = st.get_mut(m)
                && let Some(witness) = state.tests.get(w)
            {
                state.took.add_run(&ran, false);
                if let Some(slot) = state.outcomes.get_mut(w) {
                    *slot = Some(judge_planted(witness, &ran));
                }
                state.maybe_print();
            }
        }
    }
    report.phases.vm_serial = phase2_started.elapsed();
    report.phases.vm_serial_runs = vm_serial_runs;

    let vm_wait_runs = wait_jobs.len();
    let phase3_started = Instant::now();
    if !wait_jobs.is_empty() {
        wait_jobs.sort_by_key(|job| job.cores);
        let cores_budget = schedule.workers.saturating_sub(1).max(1);
        struct WaitPool {
            pending: Vec<WaitJob>,
            used_cores: usize,
        }
        let pool = Mutex::new(WaitPool {
            pending: wait_jobs,
            used_cores: 0,
        });
        let wake = Condvar::new();
        thread::scope(|scope| {
            loop {
                let job = {
                    let mut p = pool.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        if p.pending.is_empty() {
                            break None;
                        }
                        let pos = p.pending.iter().position(|j| {
                            p.used_cores == 0 || p.used_cores + j.cores <= cores_budget
                        });
                        if let Some(idx) = pos {
                            let job = p.pending.remove(idx);
                            p.used_cores += job.cores;
                            break Some(job);
                        }
                        p = wake.wait(p).unwrap_or_else(|e| e.into_inner());
                    }
                };
                let Some(job) = job else {
                    break;
                };
                let (name, test) = {
                    let st = states.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(state) = st.get(job.m) else {
                        continue;
                    };
                    let Some(witness) = state.tests.get(job.w) else {
                        continue;
                    };
                    (state.name, witness.test)
                };
                let states = &states;
                let pool = &pool;
                let wake = &wake;
                scope.spawn(move || {
                    let ran = run(test, Some(name));
                    {
                        let mut st = states.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(state) = st.get_mut(job.m)
                            && let Some(witness) = state.tests.get(job.w)
                        {
                            state.took.add_run(&ran, false);
                            if let Some(slot) = state.outcomes.get_mut(job.w) {
                                *slot = Some(judge_planted(witness, &ran));
                            }
                            state.maybe_print();
                        }
                    }
                    let mut p = pool.lock().unwrap_or_else(|e| e.into_inner());
                    p.used_cores -= job.cores;
                    wake.notify_all();
                });
            }
        });
    }
    report.phases.vm_waits = phase3_started.elapsed();
    report.phases.vm_wait_runs = vm_wait_runs;

    let mut states = states.into_inner().unwrap_or_else(|e| e.into_inner());
    for state in &mut states {
        state.maybe_print();
        let mut had_error = false;
        for outcome in &state.outcomes {
            match outcome {
                Some(Ok(_)) => {}
                Some(Err(why)) => {
                    had_error = true;
                    report.errors.push(format!("{}: {why}", state.name));
                }
                None => {
                    had_error = true;
                    report.errors.push(format!(
                        "{}: internal error: witness did not run",
                        state.name
                    ));
                }
            }
        }
        if !had_error {
            report.noticed.push(state.name);
        }
        report.took.push(state.took);
    }
    report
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

/// What shows only under Miri needs a step of its own in `steps`, which is `checks.yml`. Without one, everybody
/// leaves it out, and nobody notices.
pub fn left_to_nobody(all: &[Planted], steps: &str) -> Option<String> {
    const STEP: &str = "run: scripts/mistakes.sh miri";
    let needs_it = all.iter().any(|mistake| mistake.only_on == Some("miri"));
    let mut steps = steps
        .lines()
        .map(|line| line.trim().trim_start_matches("- "));
    (needs_it && !steps.any(|step| step == STEP))
        .then(|| format!("checks.yml has no step `{STEP}`, so nobody tries what shows only there"))
}
