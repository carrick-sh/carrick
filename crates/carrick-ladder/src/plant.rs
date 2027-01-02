//! Plants the mistakes that our crates list, one in each run, and sees whether their tests notice.
//!
//! If a test doesn't, then it can't fail, or the hook has gone. Either way it's an error, and so is
//! whatever else keeps a mistake from being tried. A test that fails for a reason of its own has noticed
//! nothing, so each says which words to look for.
use crate::{
    named::{ALONE, CASE},
    part::{Part, parts_of},
    under_miri,
};
use carrick_bare::{CLOSE, close_to_its_limit};
use carrick_wire::{Beside, Planted, Witness, wrong};
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    io::{Read, Write, pipe},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc::channel,
    },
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
    /// What it means under Miri, which ends the whole process where it finds undefined behaviour
    /// or where a fake CPU stops on a panic (calling `process::exit(101)` before libtest prints a verdict).
    #[must_use]
    pub fn under_miri(mut self) -> Ran {
        if self.how == How::NoVerdict
            && (self.said.contains("error: Undefined Behavior: ")
                || self.said.contains("panicked at "))
        {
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

/// What to read of all that a command says.
enum Reads {
    All,
    /// Its errors go where ours go, and its progress with them.
    Output,
}

fn watch_raw(mut command: Command, read: Reads, limit: Duration) -> RawRun {
    let started = Instant::now();
    let (mut from, to) = pipe().expect("a pipe");
    if let Reads::All = read {
        command.stderr(to.try_clone().expect("its other end again"));
    }
    command.stdin(Stdio::null()).stdout(to);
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
    let raw = watch_raw(command, Reads::All, limit);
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

/// The warnings about one run: those that the test has given itself, and one more if the run has come [close to its
/// limit](close_to_its_limit).
pub fn who_is_close(name: &str, ran: &Ran, limit: Duration) -> Vec<String> {
    let passed_on = |line: &&str| line.starts_with(CLOSE) && !wrong!(NobodyHearsTheTest);
    let its_own = ran.said.lines().filter(passed_on).map(Into::into);
    its_own
        .chain(close_to_its_limit(name, ran.took, limit))
        .collect()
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

/// Whether `nm` symbol output indicates that a binary links a real hypervisor backend. `None` if there are no
/// symbols: then nobody can tell.
pub fn symbol_links_vm(nm_output: &str) -> Option<bool> {
    let mut symbols = nm_output
        .lines()
        .filter_map(|line| line.split_whitespace().next_back())
        .peekable();
    symbols.peek()?;
    if wrong!(AMachineHasNoName) {
        return Some(false);
    }
    Some(symbols.any(|sym| {
        matches!(sym, "hv_vm_create" | "_hv_vm_create")
            || sym.contains("11carrick_kvm")
            || sym.contains("10kvm_ioctls")
            || sym.contains("11carrick_hvf")
            // Its machine is in a program that the test builds. It says so with this name of a test.
            || sym.contains("another_program_has_our_machine")
    }))
}

/// Runs `nm` on `exe` and reports whether it links a real hypervisor backend. A program without symbols is an
/// error, or its machines would run beside each other, and nobody would know.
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
    symbol_links_vm(&stdout).ok_or_else(|| {
        format!(
            "nm finds no symbols in {}, so nobody knows whether it runs a machine",
            exe.display()
        )
    })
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
    let raw = watch_raw(cmd, Reads::All, limit);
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

/// What Cargo prints for a program to read. Its errors go to ours.
fn ask_cargo(command: Command, what: &str, limit: Duration) -> Result<String, String> {
    let raw = watch_raw(command, Reads::Output, limit);
    if !raw.ended {
        return Err(format!("{what} is still running after {limit:?}"));
    }
    if !raw.succeeded {
        return Err(format!("{what} failed"));
    }
    Ok(raw.said)
}

/// The kernel's tests are optimised everywhere but here. `scripts/mistakes.sh` says why, and says the same to cargo.
const UNOPTIMISED: &str = "--config=profile.dev.package.carrick-kernel.opt-level=0";
/// Builds all test binaries for `packages` in one Cargo invocation, signs each once if `sign` is given,
/// and lists the tests in each binary. Neither may take longer than its limit: `build_limit` is for all packages
/// together, `list_limit` for each binary.
///
/// # Panics
/// If a program can't be started.
pub fn build_tests(
    root: &Path,
    packages: &BTreeSet<&str>,
    cargo: &str,
    build_limit: Duration,
    list_limit: Duration,
    sign: Option<Signer<'_>>,
) -> Result<(Vec<TestBinary>, PrepTiming), String> {
    let mut cmd = Command::new(cargo);
    cmd.args(["metadata", "--no-deps", "--offline", "--format-version=1"])
        .current_dir(root);
    let package_ids = parse_package_ids(&ask_cargo(cmd, "cargo metadata", build_limit)?)?;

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
    .arg(UNOPTIMISED)
    .current_dir(root);
    for pkg in packages {
        cmd.args(["-p", pkg]);
    }
    let messages_json = ask_cargo(cmd, "cargo test --no-run", build_limit)?;
    let build = build_started.elapsed();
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

/// What a test hears from the runner, in variables.
#[derive(Clone, Copy, Debug, Default)]
pub struct Told<'a> {
    /// The mistake to plant.
    pub plant: Option<&'a str>,
    /// Only this one of its cases runs.
    pub case: Option<&'a str>,
    /// How many jobs Cargo may start, if the test asks it for a build.
    pub jobs: Option<usize>,
}
/// On how many cores this test builds, as the lists say with `only_builds`. Without that word nobody holds it to any number.
pub fn build_jobs(all: &[Planted], test: &str) -> Option<usize> {
    let its = |mistake: &&Planted| mistake.tests.iter().any(|by| by.test == test);
    let builds = |mistake: &Planted| match mistake.beside {
        Some(Beside::Builds { cores }) => Some(cores),
        Some(Beside::Waits { .. }) | None => None,
    };
    all.iter().filter(its).filter_map(builds).max()
}

/// Runs a single witness directly against its built test binary (or binaries, if more than one matches). If it comes close to its limit, it says so at once.
pub fn run_built(
    binaries: &[TestBinary],
    test: &str,
    told: Told<'_>,
    cargo: &str,
    extra_args: &[&str],
    limit: Duration,
) -> Ran {
    let Told { plant, case, jobs } = told;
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
        match case {
            Some(name) => cmd.env(CASE, name),
            None => cmd.env_remove(CASE),
        };
        if let Some(jobs) = jobs.filter(|_| !wrong!(ABuildTakesEveryCpu)) {
            cmd.env("CARGO_BUILD_JOBS", jobs.to_string());
        }
        match case.filter(|_| plant.is_none() && !wrong!(NobodyMeansACaseAlone)) {
            Some(_) => cmd.env(ALONE, "yes"),
            None => cmd.env_remove(ALONE),
        };
        let ran = watch(cmd, limit);
        let with = plant.map_or_else(String::new, |name| format!(" with {name} planted"));
        for line in who_is_close(&format!("{test}{with}"), &ran, limit) {
            println!("{line}")
        }
        ran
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

/// Wall time spent in each phase of [`check_scheduled`], and how many runs there were.
#[derive(Clone, Copy, Debug, Default)]
pub struct PhaseTiming {
    /// All tests with nothing planted. The others are the mistakes.
    pub healthy: Duration,
    pub non_vm_parallel: Duration,
    pub vm_serial: Duration,
    pub vm_waits: Duration,
    pub healthy_runs: usize,
    pub non_vm_runs: usize,
    pub vm_serial_runs: usize,
    pub vm_waits_runs: usize,
}

/// A planted run that takes this long does nothing but wait, or nearly. So whoever takes longer alone may
/// belong beside the others that wait, and whoever ends sooner there doesn't.
pub const WAITS: Duration = Duration::from_secs(10);

/// What came of it.
#[derive(Debug, Default)]
pub struct Report {
    /// The mistakes that all of their tests noticed.
    pub noticed: Vec<&'static str>,
    /// Those that show only on another CPU, or under Miri, and where that is.
    pub left_out: Vec<(&'static str, &'static str)>,
    pub errors: Vec<String>,
    /// How many nobody tried, because a test didn't pass with nothing planted. `errors` has why.
    pub not_tried: usize,
    /// Mistakes that kept everybody else waiting for longer than [`WAITS`], and how long. That's no error, but
    /// it mustn't go unnoticed.
    pub slow_alone: Vec<(&'static str, Duration)>,
    /// Those with [`Beside::Waits`] that ended sooner than that.
    pub hardly_waited: Vec<(&'static str, Duration)>,
    /// Per-mistake timing for every mistake that ran on this CPU.
    pub took: Vec<Took>,
    /// Wall time for each execution phase.
    pub phases: PhaseTiming,
    /// How many cases of new programs ran alone here, and in all parts of the run together.
    pub new_cases: (usize, usize),
}
impl Report {
    /// The last line of a run that has tried only so many of them. Whoever looks for a whole run mustn't take it for one.
    pub fn of_a_part(&self, only: &str, tried: usize, whole: usize) -> String {
        let (ours, of_all) = self.new_cases;
        let new = match of_all {
            0 => String::new(),
            _ if wrong!(NobodyCountsTheNewCases) => String::new(),
            _ if ours == of_all => {
                format!(" It has also tried all {of_all} cases of new programs alone.")
            }
            _ => format!(
                " It has also tried {ours} of {of_all} cases of new programs alone, and the other parts have the rest."
            ),
        };
        format!(
            "NOT A WHOLE RUN, only the {only}: {tried} of {whole} mistakes. {} noticed, {} left out for another CPU, {} wrong. The other {} belong to \
             others, and a landing tries them.{new}",
            self.noticed.len(),
            self.left_out.len(),
            self.errors.len(),
            whole - tried,
        )
    }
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

/// How many tests with a machine run at once, each in a process of its own. Those that only wait have `workers` instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Machines(pub usize);
impl Machines {
    pub const ONE: Machines = Machines(1);
    /// Three on a Mac, where each process may have a machine. On an M4 with 10 cores, a whole run's phases took 1,335, 1,218 and 1,217 s
    /// with three, and 2,044 s with one. The mistakes in tests with a machine took 357 s of that instead of 731 s. Only one mistake was ever
    /// missed, once, and its test has no machine.
    ///
    /// One anywhere else, because nobody has measured KVM.
    ///
    /// All of these runs were before [`UNDISTURBED`] was there. Those tests have nobody beside them, on a Mac too.
    ///
    /// Nothing here looks at how many cores or how much memory the Mac has. Some of these machines have 1 GiB, and some have 8 CPUs, so a
    /// Mac with fewer cores or little memory needs a measurement of its own.
    pub fn on(os: &str) -> Machines {
        if os == "macos" || wrong!(ThreeMachinesAnywhere) {
            Machines(3)
        } else {
            Machines::ONE
        }
    }
}

/// Why a test with a machine wants the whole host to itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Because {
    /// It needs CPUs that run at the same moment. If the host gives it one after the other, too few of them meet, and it says so or its
    /// mistake doesn't show.
    CpusHaveToMeet,
    /// It has a short time limit of its own, and says the same words if the host is slow as if somebody has made its mistake.
    SlowLooksWrong,
}
/// A test that never runs beside another one with a machine, also where [`Machines`] says that several may run at once.
#[derive(Clone, Copy, Debug)]
pub struct Undisturbed {
    pub test: &'static str,
    pub because: Because,
}
const fn undisturbed(test: &'static str, because: Because) -> Undisturbed {
    Undisturbed { test, because }
}
/// All of them. A test that waits for as long as it takes, or sees to it that two meet, isn't here, and nor is one whose limit is only there
/// for a machine that hangs.
///
/// This is about the mistakes that need a machine and do more than wait. One that says `only_waits` waits beside others all the same.
pub const UNDISTURBED: &[Undisturbed] = &[
    // A copy has to be in the middle of a page as it goes, and only the CPU knows when that is.
    undisturbed(
        "carrick-bare flush_waits_for_readers",
        Because::CpusHaveToMeet,
    ),
    // "they met too seldom". If the host stops the one that stands in line, somebody else gets the lock.
    undisturbed(
        "carrick-ladder a_token_between_two_cpus",
        Because::CpusHaveToMeet,
    ),
    // Each round that comes too late gives the next one more time, and after a few of them it's the mistake's words.
    undisturbed(
        "carrick-ladder an_earlier_time_moves_the_alarm",
        Because::SlowLooksWrong,
    ),
    // Both CPUs have to be asleep at one moment in more than half of its rounds.
    undisturbed(
        "carrick-ladder nobody_leaves_idle_during_the_check",
        Because::CpusHaveToMeet,
    ),
    // "they never met": a kill, and a program's own exit.
    undisturbed(
        "carrick-ladder the_first_to_end_a_process_wins",
        Because::CpusHaveToMeet,
    ),
    // `TwoLeaveAtOnce` shows only if one parent comes in between while the other one leaves.
    undisturbed(
        "carrick-ladder two_parents_end_at_the_same_moment",
        Because::CpusHaveToMeet,
    ),
    // "they never met in between": one goes to sleep, and the other one hands it the token.
    undisturbed(
        "carrick-ladder two_threads_pass_a_token",
        Because::CpusHaveToMeet,
    ),
    // An unmap has to cut a copy short, and only the CPU knows how far that one is.
    undisturbed(
        "carrick-ladder unmap_beside_a_copy",
        Because::CpusHaveToMeet,
    ),
    // Of its nine machines the last one has the longest, and that is 256 ms until one CPU computes and the other one sleeps.
    undisturbed(
        "carrick-ladder whoever_gives_up_hears_how_it_stood",
        Because::SlowLooksWrong,
    ),
    // It has to hear within a second that the machine has stopped.
    undisturbed(
        "carrick-ladder whoever_waits_hears_that_the_machine_has_stopped",
        Because::SlowLooksWrong,
    ),
    // "have slept". Threads that come one after the other find the mutex free, and nobody sleeps.
    undisturbed(
        "carrick-ladder threads_sleep_until_a_mutex_is_free",
        Because::CpusHaveToMeet,
    ),
    // It gives the sleeper about 3 s, and then it says the mistake's words.
    undisturbed(
        "carrick-ladder a_wall_sleeper_wakes_when_the_host_moves_the_clock",
        Because::SlowLooksWrong,
    ),
];
fn is_undisturbed(test: &str) -> bool {
    UNDISTURBED.iter().any(|one| one.test == test) && !wrong!(AnybodyHasNeighbours)
}
/// Those of `list` that no mistake names any more. A renamed one would run beside others, and nobody would notice.
pub fn undisturbed_no_more(all: &[Planted], list: &[Undisturbed]) -> Vec<String> {
    let named: BTreeSet<_> = all.iter().flat_map(|it| it.tests).map(|w| w.test).collect();
    list.iter()
        .filter(|one| !named.contains(one.test))
        .map(|one| {
            format!(
                "`UNDISTURBED` has {:?}, and no mistake names that test",
                one.test
            )
        })
        .collect()
}

/// How [`check_scheduled`] shares the host between the tests without a machine, those with one, and those that only wait or build.
pub struct Schedule<'a> {
    pub cpu: &'a str,
    pub workers: usize,
    pub machines: Machines,
    /// Whether this is a machine of GitHub's: `directly::is_possible`.
    pub on_github: bool,
    pub is_vm: &'a (dyn Fn(&'static str) -> bool + Sync),
}

struct MistakeState {
    name: &'static str,
    tests: &'static [Witness],
    outcomes: Vec<Option<Result<String, String>>>,
    took: Took,
}
impl MistakeState {
    /// What one of its tests has said. After the last one, everybody hears of it.
    fn settle(&mut self, witness: usize, outcome: Result<String, String>) {
        self.outcomes[witness] = Some(outcome);
        if self.outcomes.iter().any(Option::is_none) {
            return;
        }
        let summary = format_took(&self.took);
        if errors_of(self.name, &self.outcomes).is_empty() {
            let words: Vec<&str> = self
                .outcomes
                .iter()
                .flatten()
                .flatten()
                .map(|w| w.as_str())
                .collect();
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

/// What is wrong with a mistake, from what each of its tests has said. Without an error, all of them noticed it.
/// A test that nobody ran has noticed nothing.
pub fn errors_of(name: &str, outcomes: &[Option<Result<String, String>>]) -> Vec<String> {
    outcomes
        .iter()
        .filter_map(|outcome| match outcome {
            Some(Ok(_)) => None,
            Some(Err(why)) => Some(format!("{name}: {why}")),
            None => Some(format!("{name}: internal error: witness did not run")),
        })
        .collect()
}

/// What is wrong with tests that don't pass with nothing planted: each once, though a hundred mistakes may name it.
fn broken(states: &[MistakeState]) -> Vec<String> {
    let mut all: Vec<(&str, &str, usize)> = Vec::new();
    for state in states {
        for why in state.outcomes.iter().flatten() {
            let Err(why) = why else { continue };
            match all.iter_mut().find(|(known, ..)| known == why) {
                Some((_, _, others)) => *others += 1,
                None => all.push((why, state.name, 0)),
            }
        }
    }
    let line = |(why, name, others): (&str, &str, usize)| match others {
        0 => format!("{name}: {why}"),
        more => format!("{name}, and {more} more: {why}"),
    };
    all.into_iter().map(line).collect()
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

fn judge_healthy(witness: &Witness, before: &Ran) -> Result<(), String> {
    let wrong = |what: String| {
        let said: String = before.said.lines().map(|l| format!("    {l}\n")).collect();
        Err(format!("{what}\n{said}"))
    };
    if before.how != How::Passed {
        let what = format!("with nothing planted, `{}` {}", witness.test, before.how);
        return wrong(what);
    }
    if before.said.lines().any(|line| line.contains(witness.says)) {
        let what = format!(
            "with nothing planted, `{}` says {:?} too",
            witness.test, witness.says
        );
        return wrong(what);
    }
    Ok(())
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
            machines: Machines::ONE,
            on_github: crate::directly::is_possible(),
            is_vm: &|_| true,
        },
        run,
    )
}

/// One mistake with one of its tests, and how many cores that keeps busy.
#[derive(Clone, Copy)]
struct Try {
    mistake: usize,
    witness: usize,
    needs: Needs,
}
/// What one run takes from those beside it.
#[derive(Clone, Copy, Default)]
struct Needs {
    cores: usize,
    /// Most builds share a folder, and Cargo lets only one of them in. Whoever waits for that does so inside its own limit. So there is
    /// never more than one at a time.
    builds: bool,
}
/// The tests of a phase, in the order of the list, each with the mistakes that it must notice there.
type Lane = Vec<(&'static str, Vec<Try>)>;
fn add_to(lane: &mut Lane, test: &'static str, one: Try) {
    match lane.iter_mut().find(|(known, _)| *known == test) {
        Some((_, users)) => users.push(one),
        None => lane.push((test, vec![one])),
    }
}

/// Whoever had it may have panicked. Then the runner ends too, but not before all others have come to their end.
fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What has come of all mistakes so far.
struct Board<'a> {
    states: Mutex<Vec<MistakeState>>,
    run: &'a (dyn Fn(&str, Option<&str>) -> Ran + Sync),
    /// A test doesn't pass with nothing planted. So nobody starts another run.
    stopped: AtomicBool,
}
impl Board<'_> {
    /// Runs each test of a lane with nothing planted, unless one has failed before. Returns who may go on, and how many ran.
    fn all_healthy(&self, lane: Lane, cores: usize) -> (Vec<Try>, usize) {
        let needs = |(_, users): &(&str, Vec<Try>)| {
            let cores = users.iter().map(|one| one.needs.cores).max();
            Needs {
                cores: cores.unwrap_or(0),
                builds: users.iter().any(|one| one.needs.builds),
            }
        };
        let ran = side_by_side(lane, cores, needs, |(test, users)| {
            let goes = !self.stopped.load(Relaxed) || wrong!(ABrokenTestStopsNobody);
            goes.then(|| self.healthy(test, &users))
        });
        let ran: Vec<_> = ran.into_iter().flatten().collect();
        let runs = ran.len();
        let mut go_on: Vec<_> = ran.into_iter().flatten().collect();
        go_on.sort_by_key(|one| (one.needs.cores, one.mistake, one.witness));
        (go_on, runs)
    }
    /// Plants each of these. Returns whose they are, and how long each took.
    fn all_planted(&self, all: Vec<Try>, cores: usize) -> Vec<(&'static str, Duration)> {
        side_by_side(all, cores, |one| one.needs, |one| self.planted(one))
    }
    /// Runs `test` with nothing planted. Returns those of its `users` that may go on.
    fn healthy(&self, test: &str, users: &[Try]) -> Vec<Try> {
        let ran = (self.run)(test, None);
        let mut states = lock(&self.states);
        // Its time counts once.
        if let Some(first) = users.first() {
            states[first.mistake].took.add_run(&ran, true)
        }
        let mut go_on = Vec::new();
        for one in users {
            let state = &mut states[one.mistake];
            match judge_healthy(&state.tests[one.witness], &ran) {
                Ok(()) => go_on.push(*one),
                Err(why) => {
                    self.stopped.store(true, Relaxed);
                    state.settle(one.witness, Err(why))
                }
            }
        }
        go_on
    }
    /// Runs the test with the mistake planted. Returns whose it is, and how long that took.
    fn planted(&self, one: Try) -> (&'static str, Duration) {
        let (name, witness) = {
            let state = &lock(&self.states)[one.mistake];
            (state.name, &state.tests[one.witness])
        };
        let ran = (self.run)(witness.test, Some(name));
        let state = &mut lock(&self.states)[one.mistake];
        state.took.add_run(&ran, false);
        state.settle(one.witness, judge_planted(witness, &ran));
        (name, ran.took)
    }
}

/// What still has to run, and what does.
struct Jobs<J> {
    waiting: VecDeque<J>,
    running: usize,
    cores: usize,
    building: bool,
    /// One has panicked, so nobody starts another.
    broken: bool,
}
/// The place of one that runs. It gives that back however it ends, or everybody would wait for it for ever.
struct Place<'a, J> {
    jobs: &'a Mutex<Jobs<J>>,
    news: &'a Condvar,
    needs: Needs,
}
impl<J> Drop for Place<'_, J> {
    fn drop(&mut self) {
        let mut jobs = lock(self.jobs);
        jobs.running -= 1;
        jobs.cores -= self.needs.cores;
        jobs.building &= !self.needs.builds;
        jobs.broken |= thread::panicking();
        self.news.notify_all();
    }
}

/// Runs `all` side by side: always the next one for which there are cores enough. One that needs more than all of `cores` runs once
/// nobody else needs any, and one that needs none runs at once. Only one of those that build runs at a time. The first of them starts before
/// everybody else, or the last ones would be left over at the end. Returns what each gave, in the order in which they ended.
///
/// # Panics
/// If one of them does. Those that run beside it come to their end first, and nobody starts another.
fn side_by_side<J: Send, R: Send>(
    all: impl IntoIterator<Item = J>,
    cores: usize,
    needs: impl Fn(&J) -> Needs,
    run: impl Fn(J) -> R + Sync,
) -> Vec<R> {
    let mut waiting: Vec<_> = all.into_iter().collect();
    if !wrong!(BuildsGoLast) {
        waiting.sort_by_key(|job| !needs(job).builds)
    }
    let jobs = Mutex::new(Jobs {
        waiting: waiting.into(),
        running: 0,
        cores: 0,
        building: false,
        broken: false,
    });
    let (news, run) = (Condvar::new(), &run);
    let gave = Mutex::new(Vec::new());
    thread::scope(|scope| {
        loop {
            let (job, place) = {
                let mut now = lock(&jobs);
                loop {
                    if now.broken {
                        return;
                    }
                    let fits = |job: &J| {
                        let its = needs(job);
                        let alone = !its.builds || !now.building || wrong!(BuildsMeet);
                        alone
                            && (its.cores == 0 || now.cores == 0 || now.cores + its.cores <= cores)
                    };
                    let next = now.waiting.iter().position(fits);
                    if let Some(job) = next.and_then(|n| now.waiting.remove(n)) {
                        let needs = needs(&job);
                        now.running += 1;
                        now.cores += needs.cores;
                        now.building |= needs.builds;
                        let (jobs, news) = (&jobs, &news);
                        break (job, Place { jobs, news, needs });
                    }
                    if now.running == 0 {
                        return;
                    }
                    now = news.wait(now).unwrap_or_else(PoisonError::into_inner);
                }
            };
            let gave = &gave;
            scope.spawn(move || {
                let _place = place;
                let its = run(job);
                lock(gave).push(its)
            });
        }
    });
    gave.into_inner().unwrap_or_else(PoisonError::into_inner)
}

/// Tries every mistake that can show on `schedule.cpu`. First each test runs with nothing planted, and it must pass. If one doesn't,
/// that is the end: whatever is wrong with it would be wrong with its mistakes too, and somebody waits for this answer. Then the
/// mistakes are planted, each beside as many others as its test had when it passed:
/// 1. Tests without a machine run side by side, on `schedule.workers` cores.
/// 2. Tests with a machine run `schedule.machines` at a time, and those in [`UNDISTURBED`] with nobody beside them.
/// 3. Mistakes with [`Beside::Waits`] only wait for a limit. They do so beside each other, on all cores
///    but one. Those with [`Beside::Builds`] only build, and do it there too, one at a time. If the program of such a
///    test could start a machine, that is an error, and it runs with nobody beside it.
///
/// # Panics
/// If `run` does.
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
    let mut only_build = BTreeSet::new();
    let (mut without, mut alone, mut waiting) = (Lane::new(), Lane::new(), Lane::new());
    for mistake in all {
        let name = mistake.name;
        if let Some(only) = mistake.only_on.filter(|only| *only != schedule.cpu) {
            println!("left out  {name}, only for {only}");
            report.left_out.push((name, only));
            continue;
        }
        let mut outcomes = vec![None; mistake.tests.len()];
        let mut ran_any = false;
        for (witness, Witness { test, only_on, .. }) in mistake.tests.iter().enumerate() {
            let runs_here = match *only_on {
                None => true,
                Some("linux") => cfg!(target_os = "linux"),
                Some("github") => schedule.on_github || wrong!(AnywhereIsGithub),
                Some(only) => only == schedule.cpu,
            };
            if !runs_here {
                outcomes[witness] = Some(Ok(String::new()));
                continue;
            }
            ran_any = true;
            let has_machine = (schedule.is_vm)(test);
            let (lane, cores) = match (has_machine, mistake.beside) {
                (false, None) => (&mut without, 1),
                (true, None) if is_undisturbed(test) => (&mut alone, schedule.machines.0),
                (true, None) => (&mut alone, 1),
                (true, Some(Beside::Waits { cores })) => (&mut waiting, cores),
                (false, Some(Beside::Builds { cores })) => {
                    only_build.insert(name);
                    (&mut waiting, cores)
                }
                (true, Some(Beside::Builds { cores })) if wrong!(ABuildMayHaveAMachine) => {
                    (&mut waiting, cores)
                }
                (true, Some(Beside::Builds { .. })) => {
                    let what = "should only build, and its program can start a machine";
                    report.errors.push(format!("{name}: `{test}` {what}"));
                    (&mut alone, schedule.machines.0)
                }
                (false, Some(Beside::Waits { .. })) => {
                    let what = "should wait beside other machines, and has none";
                    report.errors.push(format!("{name}: `{test}` {what}"));
                    (&mut without, 1)
                }
            };
            // One with a machine is an error, and has nobody beside it anyway.
            let builds = !has_machine && matches!(mistake.beside, Some(Beside::Builds { .. }));
            let mistake = states.len();
            let one = Try {
                mistake,
                witness,
                needs: Needs { cores, builds },
            };
            add_to(lane, test, one);
        }
        if !mistake.tests.is_empty() && !ran_any && !wrong!(AllSkippedCountsAsNoticed) {
            let only = mistake
                .tests
                .first()
                .and_then(|w| w.only_on)
                .unwrap_or("other");
            println!("left out  {name}, only for {only}");
            report.left_out.push((name, only));
            continue;
        }
        states.push(MistakeState {
            name,
            tests: mistake.tests,
            outcomes,
            took: Took {
                name,
                ..Took::default()
            },
        });
    }
    let board = Board {
        states: Mutex::new(states),
        run,
        stopped: AtomicBool::new(false),
    };
    // One core stays free for whoever has to look at a clock.
    let waiters = schedule.workers.saturating_sub(1).max(1);
    let machines = if wrong!(OneMachineTooMany) {
        schedule.machines.0 + 1
    } else {
        schedule.machines.0
    };
    let phases = &mut report.phases;

    let started = Instant::now();
    let (without, first) = board.all_healthy(without, schedule.workers.max(1));
    let (alone, second) = board.all_healthy(alone, machines);
    let (waiting, third) = board.all_healthy(waiting, waiters);
    phases.healthy = started.elapsed();
    phases.healthy_runs = first + second + third;

    if board.stopped.load(Relaxed) {
        let states = board.states.into_inner();
        let states = states.unwrap_or_else(PoisonError::into_inner);
        report.not_tried = states.len();
        report.errors.append(&mut broken(&states));
        return report;
    }

    let started = Instant::now();
    phases.non_vm_runs = board.all_planted(without, schedule.workers.max(1)).len();
    phases.non_vm_parallel = started.elapsed();

    let started = Instant::now();
    let took = board.all_planted(alone, machines);
    phases.vm_serial = started.elapsed();
    phases.vm_serial_runs = took.len();
    let slow = took.into_iter().filter(|(_, took)| *took > WAITS);
    report.slow_alone = slow.collect();

    let started = Instant::now();
    let waited = board.all_planted(waiting, waiters);
    phases.vm_waits = started.elapsed();
    phases.vm_waits_runs = waited.len();
    // One of its tests may see it at once. It's here for the one that has to wait.
    let mut longest = BTreeMap::new();
    for (name, took) in waited {
        let known = longest.entry(name).or_insert(took);
        *known = took.max(*known)
    }
    report.hardly_waited = longest
        .into_iter()
        .filter(|(name, took)| *took < WAITS && !only_build.contains(name))
        .collect();

    let states = board.states.into_inner();
    for state in states.unwrap_or_else(PoisonError::into_inner) {
        let mut errors = errors_of(state.name, &state.outcomes);
        if errors.is_empty() {
            report.noticed.push(state.name)
        }
        report.errors.append(&mut errors);
        report.took.push(state.took);
    }
    report
}

/// Runs these tests with nothing planted, one after the other, and returns what is wrong. Their mistakes are left out, and nobody
/// else runs them.
pub fn check_healthy(
    tests: &[&'static str],
    run: &(dyn Fn(&str, Option<&str>) -> Ran + Sync),
) -> Vec<String> {
    let mut wrong = Vec::new();
    for test in tests {
        let ran = run(test, None);
        println!("healthy   {test}  ({:.2}s)", ran.took.as_secs_f64());
        if ran.how != How::Passed {
            let said: String = ran
                .said
                .lines()
                .map(|line| format!("    {line}\n"))
                .collect();
            wrong.push(format!(
                "with nothing planted, `{test}` {}\n{said}",
                ran.how
            ))
        }
    }
    wrong
}

/// What all our crates list.
#[cfg(carrick_planted)]
pub fn every_mistake() -> Vec<Planted> {
    [
        carrick::mistakes::MISTAKES,
        carrick_bare::mistakes::MISTAKES,
        carrick_cpu_arm64::mistakes::MISTAKES,
        carrick_cpu_model::mistakes::MISTAKES,
        carrick_cpu_x86::mistakes::MISTAKES,
        carrick_d::mistakes::MISTAKES,
        carrick_files::mistakes::MISTAKES,
        carrick_frames::mistakes::MISTAKES,
        carrick_guest_linux::mistakes::MISTAKES,
        carrick_hvf::mistakes::MISTAKES,
        carrick_kernel::mistakes::MISTAKES,
        carrick_kvm::mistakes::MISTAKES,
        crate::mistakes::MISTAKES,
        carrick_linux::mistakes::MISTAKES,
        carrick_linux_abi::mistakes::MISTAKES,
        carrick_inspect::mistakes::MISTAKES,
        carrick_look::mistakes::MISTAKES,
        carrick_machine::mistakes::MISTAKES,
        carrick_mem::mistakes::MISTAKES,
        carrick_net::mistakes::MISTAKES,
        carrick_oci::mistakes::MISTAKES,
        carrick_pack::mistakes::MISTAKES,
        carrick_soft::mistakes::MISTAKES,
        carrick_soft_arm64::mistakes::MISTAKES,
        carrick_soft_x86::mistakes::MISTAKES,
        carrick_sync::mistakes::MISTAKES,
        carrick_toy::mistakes::MISTAKES,
        carrick_wire::mistakes::MISTAKES,
        loom::mistakes::MISTAKES,
    ]
    .concat()
    .concat()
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

/// What the mistakes with this first test take together, on one of GitHub's machines.
pub struct Slow {
    pub first: &'static str,
    pub takes: Duration,
}
const fn slow(first: &'static str, secs: u64) -> Slow {
    Slow {
        first,
        takes: Duration::from_secs(secs),
    }
}
/// The tests that may take longer than all others, and how many times as long. Each says what it took: AGENTS.md wants a warning at 60% of
/// the limit, so a test belongs here once it comes near that and can't be made shorter.
pub const LONGER: &[(&str, u32)] = &[
    // It takes all of its 93,024 orders. On GitHub's machines that was 201 s, 241 s, and once not done after 300 s. On ours it's 228 s.
    (
        "carrick-guest-linux names::ships::a_name_beside_a_fork_elsewhere",
        2,
    ),
];
/// Those of `longer` that no mistake names any more.
pub fn long_no_more(all: &[Planted], longer: &[(&str, u32)]) -> Vec<String> {
    let is_named =
        |test: &str| (all.iter()).any(|it| it.tests.iter().any(|named| named.test == test));
    let gone = longer.iter().filter(|(test, _)| !is_named(test));
    gone.map(|(test, _)| format!("`LONGER` has {test:?}, and no mistake names that test"))
        .collect()
}
/// How long this test may take, if all others may take `usual`.
pub fn limit_of(test: &str, usual: Duration) -> Duration {
    let its = LONGER.iter().find(|(name, _)| *name == test);
    its.filter(|_| !wrong!(NobodyMayTakeLonger))
        .map_or(usual, |(_, times)| usual * *times)
}
/// The ones that take a quarter of a minute or more: what two runs took on average (#4994). A part that gets two of the first few
/// ends last. The runner says how long they take now. An old number only makes the parts less even.
pub const SLOW: &[Slow] = &[
    slow("carrick-ladder two_parents_end_at_the_same_moment", 70),
    slow("carrick-ladder somebody_elses_crate", 66),
    slow("carrick-ladder programs_from_the_manuals", 58),
    slow("carrick-ladder memory_may_run_out_anywhere", 49),
    slow("carrick-sync model::threads::many::wake_one", 48),
    slow(
        "carrick-ladder every_form_of_every_program::as_process_1",
        47,
    ),
    slow("carrick-ladder every_form_of_every_program::as_a_child", 44),
    slow("carrick-ladder programs_that_only_need_children", 42),
    slow("carrick-ladder every_listed_program_ran", 40),
    slow(
        "carrick-ladder a_touch_waits_for_nobody_who_comes_later",
        38,
    ),
    slow("carrick-ladder a_container_ends_as_a_process_forks", 36),
    slow("carrick-ladder rows::what_is_gone_costs_nothing", 31),
    slow("carrick-ladder a_changed_kernel_is_built_again", 30),
    slow("carrick-ladder rows::a_fork_gives_back_every_frame", 29),
    slow("carrick-bare flush_waits_for_readers", 24),
    slow(
        "carrick-ladder a_child_has_a_copy_of_what_its_parent_said",
        21,
    ),
    slow("carrick-ladder a_kill_ends_a_program", 20),
    slow("carrick-soft-x86 a_panic_in_a_store_into_code", 19),
    slow("carrick-sync model::threads::many::kill", 19),
    slow("carrick link::tests::each_answer_comes_once_and_whole", 17),
    slow("carrick-ladder every_wait_may_take_a_while", 17),
    slow("carrick reactor::tests::nothing_is_left_lying", 16),
    slow("carrick-ladder a_mask_is_remembered", 15),
];
/// The others, one like the other.
const QUICK: Duration = Duration::from_secs(1);

/// The test that a mistake's place in a run hangs on.
fn first_test(mistake: &Planted) -> Option<&'static str> {
    mistake.tests.first().map(|witness| witness.test)
}
/// How long the mistakes with each first test took together, the slowest first.
pub fn by_first_test(all: &[Planted], took: &[Took]) -> Vec<(&'static str, Duration)> {
    let firsts: BTreeMap<_, _> = all.iter().map(|it| (it.name, first_test(it))).collect();
    let mut sums = BTreeMap::new();
    for took in took {
        if let Some(Some(first)) = firsts.get(took.name) {
            *sums.entry(*first).or_insert(Duration::ZERO) += took.wall;
        }
    }
    let mut sums: Vec<_> = sums.into_iter().collect();
    sums.sort_by_key(|(_, took)| Reverse(*took));
    sums
}
/// Those of `slow` that are no mistake's first test any more. A renamed one would count as quick, and nobody would notice.
pub fn slow_no_more(all: &[Planted], slow: &[Slow]) -> Vec<String> {
    let firsts: BTreeSet<_> = all.iter().filter_map(first_test).collect();
    slow.iter()
        .filter(|slow| !firsts.contains(slow.first))
        .map(|slow| {
            format!(
                "`SLOW` has {:?}, and no mistake names that test first",
                slow.first
            )
        })
        .collect()
}
/// What a part tries of this list. Mistakes with the same first test stay together: each part runs that test with nothing planted
/// before anything else, and some take most of a minute. The slowest go first, each to the part that has the least so far. So every
/// part must be given the same list.
pub fn share(all: Vec<Planted>, part: Part, slow: &[Slow]) -> Vec<Planted> {
    let (this, of) = match part {
        Part::All => return all,
        Part::OneOf { this, of } => (this, of),
        Part::Elsewhere => return Vec::new(),
    };
    let takes = |first: Option<&str>| {
        if wrong!(TheSlowOnesMeet) {
            return QUICK;
        }
        let known = slow.iter().find(|slow| Some(slow.first) == first);
        known.map_or(QUICK, |slow| slow.takes)
    };
    let firsts: BTreeSet<_> = all.iter().map(first_test).collect();
    let mut firsts: Vec<_> = firsts.into_iter().collect();
    // The others stay in the order of their names, so that neighbours, which are often of one kind, don't meet in one part.
    firsts.sort_by_key(|first| Reverse(takes(*first)));
    let last = firsts.last().copied();
    let mut has = vec![Duration::ZERO; of];
    let mut ours = BTreeSet::new();
    for first in firsts {
        let least = has.iter_mut().enumerate().min_by_key(|(_, has)| **has);
        let Some((at, has)) = least else { break };
        *has += takes(first);
        if at + 1 == this && !(wrong!(APartLosesOne) && Some(first) == last) {
            ours.insert(first);
        }
    }
    all.into_iter()
        .filter(|mistake| ours.contains(&first_test(mistake)))
        .collect()
}

/// How a job tries every mistake, in as many parts as it likes.
const ALL_OF_THEM: &str = "- run: scripts/mistakes.sh ${{ matrix.part }}";
/// How a quick run tries those that the change is about, a full one those that it can reach, and a batch all of them. `HEAD^1` is what `main` has: GitHub checks a merge out.
const IN_REACH: &str = "- run: scripts/mistakes.sh ${{ matrix.part }} --since HEAD^1 ${{ startsWith(github.head_ref, 'batch/') && '--all' || needs.what.outputs.full == 'false' && '--near' || '' }}";
/// What is wrong with the job that plants the mistakes in `checks`, which is `checks.yml`. If a pull request leaves some out there,
/// `night`, which is `night.yml`, has to try them all.
pub fn parts_missing(checks: &str, night: &str) -> Vec<String> {
    let leaves_some_out = checks.lines().any(|line| line.trim() == IN_REACH);
    if !leaves_some_out {
        return parts_of_a_job(checks, ALL_OF_THEM, &[], &OF_THE_JOB);
    }
    let mut errors = parts_of_a_job(checks, IN_REACH, &["fetch-depth: 2"], &OF_THE_JOB);
    if !wrong!(NobodyTriesThemAll) {
        let night = parts_of_a_job(night, ALL_OF_THEM, &[], &OF_THE_NIGHTS).into_iter();
        errors.extend(night.map(|error| format!("night.yml: {error}")))
    }
    errors
}
/// What the job may say of itself. None of it lets the job be green without its work. `tests/tiers.rs` knows each `if` of `checks.yml`.
const OF_THE_JOB: [&str; 7] = [
    "if:",
    "needs:",
    "runs-on:",
    "timeout-minutes:",
    "strategy:",
    "env:",
    "steps:",
];
/// The night's has no `if`, and needs no other job: if that one were red, this one would never start.
const OF_THE_NIGHTS: [&str; 5] = [
    "runs-on:",
    "timeout-minutes:",
    "strategy:",
    "env:",
    "steps:",
];
/// The lines with which a job could leave its work out, or be green all the same. The job itself has only what it `may`, its matrix has
/// only the parts, and the step that `runs` the mistakes has nothing more but variables of its own. So nobody has to know all the ways to
/// skip something, nor how else one could write them.
fn excuses<'a>(job: &[&'a str], runs: &str, may: &[&str]) -> Vec<&'a str> {
    let depth = |line: &str| line.len() - line.trim_start().len();
    let code = || {
        let all = job.iter().copied();
        all.filter(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
    };
    let of_the_job = code().filter(|line| {
        let is_known = may.iter().any(|key| line.trim().starts_with(key));
        depth(line) == 4 && !is_known
    });
    let matrix = code().skip_while(|line| line.trim() != "matrix:");
    let of_the_matrix = matrix
        .skip(1)
        .take_while(|line| depth(line) > 6)
        .filter(|line| !line.trim().starts_with("part:"));
    let mut is_env = false;
    let step = code().skip_while(|line| line.trim() != runs);
    let of_the_step = step
        .skip(1)
        .take_while(|line| depth(line) > 6)
        .filter(|line| {
            if depth(line) <= 8 {
                is_env = line.trim() == "env:"
            }
            !is_env
        });
    let all = of_the_job.chain(of_the_matrix).chain(of_the_step);
    all.filter(|_| !wrong!(WhoTriesThemMayBeExcused))
        .map(str::trim)
        .collect()
}
/// It has to start every part, however many there are, and to be red if one of them is.
fn parts_of_a_job(steps: &str, runs: &str, needs: &[&str], may: &[&str]) -> Vec<String> {
    let Some((_, job)) = steps.split_once("\n  mistakes:\n") else {
        return vec!["there is no job `mistakes`".to_owned()];
    };
    let lines = job.lines();
    let whole: Vec<_> = lines
        .take_while(|line| line.is_empty() || line.starts_with("   "))
        .collect();
    let its: Vec<_> = whole.iter().map(|line| line.trim()).collect();
    let lacks = needs
        .iter()
        .copied()
        .chain([runs])
        .filter(|line| !its.contains(line));
    let mut errors: Vec<_> = lacks
        .map(|line| format!("`mistakes` lacks `{line}`"))
        .collect();
    let excuses = excuses(&whole, runs, may).into_iter();
    errors.extend(excuses.map(|line| format!("`mistakes` has `{line}`")));
    let Some(of) = parts_of(&its) else {
        errors.push("`mistakes` doesn't have all parts".to_owned());
        return errors;
    };
    // With another number of parts, a step for one of them would run in none.
    for line in its.iter().filter(|line| line.contains("matrix.part ==")) {
        let part = line
            .trim_start_matches("- ")
            .strip_prefix("if: matrix.part == '")
            .and_then(|part| Part::named(part.strip_suffix('\'')?));
        if !matches!(part, Some(Part::OneOf { of: its, .. }) if its == of) {
            errors.push(format!("`mistakes` has {of} parts, and `{line}` is none"))
        }
    }
    errors
}

/// What `scripts/mistakes.sh` tries only when it's told to, by that name.
pub const APART: [&str; 2] = ["aarch64-linux", "miri"];

/// What shows only under Miri, or only on arm64 Linux, needs a step of its own in `steps`, which is `checks.yml`.
/// Without one, everybody leaves it out, and nobody notices.
pub fn left_to_nobody(all: &[Planted], steps: &str) -> Vec<String> {
    let steps: BTreeSet<_> = steps
        .lines()
        .map(|line| line.trim().trim_start_matches("- "))
        .collect();
    APART
        .into_iter()
        .filter(|only| all.iter().any(|mistake| mistake.only_on == Some(only)))
        .map(|only| match only {
            // `scripts/miri.list` has a part for them.
            "miri" => under_miri::STEP.to_owned(),
            _ => format!("run: scripts/mistakes.sh {only}"),
        })
        .filter(|step| !steps.contains(step.as_str()))
        .map(|step| {
            format!("checks.yml has no step `{step}`, so nobody tries what shows only there")
        })
        .collect()
}

/// A line for each test that has to notice a mistake, with all that its crate's list says about the two. The lines
/// are sorted, so two trees with the same mistakes give the same text, wherever each has its lists.
pub fn listed(all: &[Planted]) -> String {
    let mut lines = Vec::new();
    // Not the module, so that a list can move.
    for &Planted {
        name,
        list: _,
        tests,
        only_on,
        beside,
    } in all
    {
        let only = only_on.map_or(String::new(), |only| format!(" (only on {only})"));
        let waits = beside.map_or(String::new(), |why| match why {
            Beside::Waits { cores } => format!(" (only waits, {cores} busy)"),
            Beside::Builds { cores } => format!(" (only builds, {cores} busy)"),
        });
        lines.extend(tests.iter().map(
            |Witness {
                 test,
                 says,
                 only_on,
             }| {
                let w_only = only_on.map_or(String::new(), |o| format!(" (only on {o})"));
                format!("{name}{only}{waits}: {test}{w_only} says {says:?}\n")
            },
        ));
        // The runner calls that an error, and nobody shall think that it isn't there.
        if tests.is_empty() {
            lines.push(format!("{name}{only}{waits}: no test\n"))
        }
    }
    lines.sort();
    lines.concat()
}

/// Verifies that `rustflags` enables `--cfg carrick_planted`.
/// Without it, runtime kernel builds (`build_kernel`) silently produce an unplanted kernel.
pub fn check_planted_rustflags(rustflags: Option<&str>) -> Result<(), String> {
    if wrong!(MissingPlantedFlagIgnored) {
        return Ok(());
    }
    if let Some(flags) = rustflags {
        let mut tokens = flags.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "--cfg=carrick_planted"
                || (tok == "--cfg" && tokens.next() == Some("carrick_planted"))
            {
                return Ok(());
            }
        }
    }
    Err(format!(
        "RUSTFLAGS must include `--cfg carrick_planted` when running planted mistakes (got {:?}); otherwise runtime kernel builds produce an unplanted kernel",
        rustflags.unwrap_or("")
    ))
}

/// An extra executable (runner or kernel) carried alongside the test binaries in a prebuilt bundle.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExtraBinary {
    pub path: String,
    pub sha256: String,
}

/// One test binary in a prebuilt bundle, stored with a repo-relative path and SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PrebuiltEntry {
    pub package: String,
    pub target: String,
    pub exe: String,
    pub sha256: String,
    pub manifest_dir: String,
    pub manifest_path: String,
    pub tests: BTreeSet<String>,
    pub uses_vm: bool,
}

/// Manifest written by `mistakes-build` and verified by every `mistakes` shard.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PrebuiltManifest {
    pub commit: String,
    pub extras: Vec<ExtraBinary>,
    pub binaries: Vec<PrebuiltEntry>,
}

/// Lowercase hex SHA-256 digest of a file's contents.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut file =
        std::fs::File::open(path).map_err(|why| format!("open {}: {why}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|why| format!("read {}: {why}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Full 40-character SHA of `HEAD` in `root`.
pub fn git_head(root: &Path) -> Result<String, String> {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output()
        .map_err(|why| format!("git rev-parse HEAD: {why}"))?;
    if !out.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn rel_string(root: &Path, path: &Path) -> Result<String, String> {
    let canon_root = root
        .canonicalize()
        .map_err(|why| format!("canonicalize {}: {why}", root.display()))?;
    let canon_path = path
        .canonicalize()
        .map_err(|why| format!("canonicalize {}: {why}", path.display()))?;
    let rel = canon_path.strip_prefix(&canon_root).map_err(|_| {
        format!(
            "{} is not under {}",
            canon_path.display(),
            canon_root.display()
        )
    })?;
    Ok(rel.to_string_lossy().into_owned())
}

/// Saves a verified prebuilt manifest and optionally writes the deduplicated list of files to pack.
pub fn save_manifest(
    root: &Path,
    commit: &str,
    extras: &[&Path],
    binaries: &[TestBinary],
    manifest_path: &Path,
    files_list_path: Option<&Path>,
) -> Result<(), String> {
    let mut extra_entries = Vec::with_capacity(extras.len());
    let mut pack_paths = BTreeSet::new();
    for extra in extras {
        let rel = rel_string(root, extra)?;
        let sha256 = sha256_file(extra)?;
        pack_paths.insert(rel.clone());
        extra_entries.push(ExtraBinary { path: rel, sha256 });
    }
    let mut bin_entries = Vec::with_capacity(binaries.len());
    for bin in binaries {
        let exe = rel_string(root, &bin.exe)?;
        let sha256 = sha256_file(&bin.exe)?;
        let manifest_dir = rel_string(root, &bin.manifest_dir)?;
        let manifest_path_rel = rel_string(root, &bin.manifest_path)?;
        pack_paths.insert(exe.clone());
        bin_entries.push(PrebuiltEntry {
            package: bin.package.clone(),
            target: bin.target.clone(),
            exe,
            sha256,
            manifest_dir,
            manifest_path: manifest_path_rel,
            tests: bin.tests.clone(),
            uses_vm: bin.uses_vm,
        });
    }
    let manifest = PrebuiltManifest {
        commit: commit.to_owned(),
        extras: extra_entries,
        binaries: bin_entries,
    };
    if let Some(parent) = manifest_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|why| format!("mkdir {}: {why}", parent.display()))?;
    }
    let json =
        serde_json::to_string(&manifest).map_err(|why| format!("serialize manifest: {why}"))?;
    std::fs::write(manifest_path, json)
        .map_err(|why| format!("write {}: {why}", manifest_path.display()))?;
    if let Some(files_path) = files_list_path {
        pack_paths.insert(rel_string(root, manifest_path)?);
        let mut text = String::new();
        for p in pack_paths {
            text.push_str(&p);
            text.push('\n');
        }
        std::fs::write(files_path, text)
            .map_err(|why| format!("write {}: {why}", files_path.display()))?;
    }
    Ok(())
}

/// Which subset of the prebuilt pack a `mistakes-build` job produces.
///
/// `Core` and `Ladder` partition all workspace packages into two disjoint sets so two machines can
/// build the prebuilt pack in parallel while `Core` also builds and records the kernel/tool extras.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrebuiltScope {
    All,
    Core,
    Ladder,
}

impl PrebuiltScope {
    /// Parses `CARRICK_MISTAKES_PREBUILT_SCOPE`. Unset or empty means [`PrebuiltScope::All`].
    pub fn parse(value: Option<&std::ffi::OsStr>) -> Result<Self, String> {
        let Some(value) = value.filter(|s| !s.is_empty()) else {
            return Ok(Self::All);
        };
        match value.to_str() {
            Some("all") => Ok(Self::All),
            Some("core") => Ok(Self::Core),
            Some("ladder") => Ok(Self::Ladder),
            _ => Err(format!(
                "CARRICK_MISTAKES_PREBUILT_SCOPE must be `core`, `ladder`, or `all`, got {value:?}"
            )),
        }
    }

    /// Whether this scope builds and records test binaries for `package`.
    pub fn includes_package(self, package: &str) -> bool {
        match self {
            Self::All => true,
            Self::Core => package != "carrick-ladder",
            Self::Ladder => package == "carrick-ladder",
        }
    }

    /// Whether this scope builds and records the shared kernel/tool extras.
    pub fn includes_extras(self) -> bool {
        matches!(self, Self::All | Self::Core)
    }
}

/// How a `mistakes` run interacts with a prebuilt pack of planted kernels and test binaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrebuiltMode {
    None,
    Read(Vec<PathBuf>),
    Write {
        manifest: PathBuf,
        files: Option<PathBuf>,
    },
}

/// Resolves `CARRICK_MISTAKES_PREBUILT_READ` / `WRITE` / `FILES` against CLI filter arguments.
///
/// Empty strings count as unset; setting both `READ` and `WRITE` is refused; setting `WRITE`
/// alongside any part, lane, `--since`, `--near`, or `--all` filter is refused. `READ` may hold
/// one path or a comma-separated list of manifest paths.
pub fn resolve_prebuilt_mode(
    read: Option<&std::ffi::OsStr>,
    write: Option<&std::ffi::OsStr>,
    files: Option<&std::ffi::OsStr>,
    has_filter_args: bool,
) -> Result<PrebuiltMode, String> {
    fn filter_empty(v: Option<&std::ffi::OsStr>) -> Option<&std::ffi::OsStr> {
        v.filter(|s| !s.is_empty() || wrong!(EmptyPrebuiltVarCountsAsSet))
    }
    let read = filter_empty(read);
    let write = filter_empty(write);
    let files = filter_empty(files);
    if read.is_some() && write.is_some() && !wrong!(BothPrebuiltVarsAllowed) {
        return Err(
            "CARRICK_MISTAKES_PREBUILT_READ and CARRICK_MISTAKES_PREBUILT_WRITE cannot both be set"
                .to_owned(),
        );
    }
    if let Some(manifest) = write {
        if has_filter_args && !wrong!(WriteWithFilterAllowed) {
            return Err(
                "CARRICK_MISTAKES_PREBUILT_WRITE cannot be used with a part, lane, --since, --near, or --all"
                    .to_owned(),
            );
        }
        return Ok(PrebuiltMode::Write {
            manifest: PathBuf::from(manifest),
            files: files.map(PathBuf::from),
        });
    }
    if let Some(manifests) = read {
        let text = manifests
            .to_str()
            .ok_or_else(|| "CARRICK_MISTAKES_PREBUILT_READ must be valid UTF-8".to_owned())?;
        let mut paths = Vec::new();
        for piece in text.split(',') {
            if piece.is_empty() && !wrong!(EmptyPrebuiltVarCountsAsSet) {
                return Err(format!(
                    "CARRICK_MISTAKES_PREBUILT_READ has an empty path in {text:?}"
                ));
            }
            paths.push(PathBuf::from(piece));
        }
        return Ok(PrebuiltMode::Read(paths));
    }
    Ok(PrebuiltMode::None)
}

/// Verifies that every mistake assigned to this run was either noticed or left out for another CPU.
///
/// Bare: expected mistake count for this run/shard.
pub fn check_tried_count(expected: usize, report: &Report) -> Result<(), String> {
    let accounted = report.noticed.len() + report.left_out.len();
    if report.errors.is_empty() && accounted != expected && !wrong!(UntriedMistakesPass) {
        return Err(format!(
            "expected {expected} mistakes accounted for (noticed + left_out), got {accounted}"
        ));
    }
    Ok(())
}

/// Checks that every witness test scheduled for this CPU (plus any standalone healthy tests)
/// exists in the compiled test binaries' listed tests, before running any slow test.
pub fn missing_from_compiled(
    binaries: &[TestBinary],
    mistakes: &[Planted],
    alone: &[&str],
    new_tests: &[&str],
    cpu: &str,
) -> Vec<String> {
    let exists = |test: &str| {
        let Some((package, path)) = test.split_once(' ') else {
            return false;
        };
        binaries
            .iter()
            .any(|bin| bin.package == package && bin.tests.contains(path))
    };
    let mut missing = Vec::new();
    for mistake in mistakes {
        if mistake.only_on.is_some_and(|only| only != cpu) {
            continue;
        }
        for witness in mistake.tests {
            if witness.only_on.is_some_and(|only| only != cpu) {
                continue;
            }
            if !exists(witness.test) {
                missing.push(format!(
                    "{}: witness test `{}` not found in compiled test list",
                    mistake.name, witness.test
                ));
            }
        }
    }
    for &test in alone {
        if !exists(test) {
            missing.push(format!(
                "healthy test `{test}` not found in compiled test list"
            ));
        }
    }
    for &test in new_tests {
        if !exists(test) {
            missing.push(format!(
                "new-case test `{test}` not found in compiled test list"
            ));
        }
    }
    missing
}

/// Which `carrick-ladder` kernel binaries (`kernel-test`, `rows`, `memory`) the chosen tests will
/// ask `build_kernel` to produce. Building them up front keeps kernel compile time out of the
/// first test's 300 s timeout.
pub fn needed_ladder_kernels<'a>(
    binaries: &[TestBinary],
    tests: impl IntoIterator<Item = &'a str>,
) -> BTreeSet<&'static str> {
    let mut kernels = BTreeSet::new();
    for test in tests {
        let Some((package, path)) = test.split_once(' ') else {
            continue;
        };
        if package != "carrick-ladder" {
            continue;
        }
        for bin in binaries
            .iter()
            .filter(|bin| bin.package == "carrick-ladder" && bin.tests.contains(path))
        {
            match bin.target.as_str() {
                "kernel_family" | "kernel_members" => {
                    kernels.insert("rows");
                }
                "load" | "space" => {
                    kernels.insert("memory");
                }
                "frames" | "soft_x86" => {
                    kernels.insert("kernel-test");
                }
                _ if bin.uses_vm => {
                    kernels.insert("kernel-test");
                }
                _ => {}
            }
        }
    }
    kernels
}

/// Pre-builds the requested `carrick-ladder` kernel binaries for `host_target` with the `checked`
/// profile, matching `carrick_bare::build_kernel`'s invocation so tests reuse the artifact without
/// rebuilding inside their timeout.
pub fn build_ladder_kernels(
    root: &Path,
    cargo: &str,
    host_target: &str,
    kernels: &BTreeSet<&str>,
    limit: Duration,
) -> Result<Duration, String> {
    if kernels.is_empty() {
        return Ok(Duration::ZERO);
    }
    let started = Instant::now();
    let mut cmd = Command::new(cargo);
    cmd.args([
        "build",
        "--locked",
        "--profile",
        "checked",
        "--target",
        host_target,
        "-p",
        "carrick-ladder",
    ])
    // Match `carrick_bare::host::builds` so Cargo computes the same fingerprint.
    .env("RUSTC_WORKSPACE_WRAPPER", "")
    .current_dir(root);
    for kernel in kernels {
        cmd.args(["--bin", kernel]);
    }
    ask_cargo(cmd, "cargo build (kernels)", limit)?;
    Ok(started.elapsed())
}

/// Relative paths under `root` of all extras (host tools and kernels) that a prebuilt pack writes and verifies.
pub fn required_prebuilt_extras(host_target: &str) -> [String; 10] {
    [
        "target/planted/debug/mistakes".to_owned(),
        "target/planted/debug/large-frames".to_owned(),
        "target/planted/debug/on-linux".to_owned(),
        "target/planted/x86_64-unknown-none/checked/guest".to_owned(),
        "target/planted/x86_64-unknown-none/checked/peer".to_owned(),
        "target/planted/aarch64-unknown-none-softfloat/checked/guest".to_owned(),
        "target/planted/aarch64-unknown-none-softfloat/checked/peer".to_owned(),
        format!("target/planted/{host_target}/checked/kernel-test"),
        format!("target/planted/{host_target}/checked/rows"),
        format!("target/planted/{host_target}/checked/memory"),
    ]
}

/// Loads one prebuilt manifest and verifies its commit, required kernel extras, and every binary's SHA-256 digest.
pub fn load_manifest(
    root: &Path,
    expected_commit: &str,
    manifest_path: &Path,
    required_extras: &[String],
) -> Result<Vec<TestBinary>, String> {
    load_manifests(
        root,
        expected_commit,
        &[manifest_path.to_path_buf()],
        required_extras,
    )
}

/// Loads one or more prebuilt manifests, verifying each commit, all required extras across them,
/// every extra and binary SHA-256 digest, and that no `(package, target)` appears twice.
pub fn load_manifests(
    root: &Path,
    expected_commit: &str,
    manifest_paths: &[PathBuf],
    required_extras: &[String],
) -> Result<Vec<TestBinary>, String> {
    if manifest_paths.is_empty() {
        return Err("no prebuilt manifest paths given".to_owned());
    }
    let mut present_extras = BTreeSet::new();
    let mut seen_packages = BTreeSet::new();
    let mut seen_exes = BTreeSet::new();
    let mut binaries = Vec::new();
    for manifest_path in manifest_paths {
        let text = std::fs::read_to_string(manifest_path)
            .map_err(|why| format!("read {}: {why}", manifest_path.display()))?;
        let manifest: PrebuiltManifest =
            serde_json::from_str(&text).map_err(|why| format!("parse manifest: {why}"))?;
        if manifest.commit != expected_commit && !wrong!(WrongCommitIgnored) {
            return Err(format!(
                "prebuilt binaries are for commit {}, not {expected_commit}",
                manifest.commit
            ));
        }
        for extra in &manifest.extras {
            present_extras.insert(extra.path.clone());
            if !wrong!(MissingExtraIgnored) {
                let full = root.join(&extra.path);
                let got = sha256_file(&full)?;
                if got != extra.sha256 && !wrong!(WrongDigestIgnored) {
                    return Err(format!(
                        "prebuilt extra {} digest mismatch: want {}, got {got}",
                        extra.path, extra.sha256
                    ));
                }
            }
        }
        let mut this_manifest_packages = BTreeSet::new();
        for entry in manifest.binaries {
            if seen_packages.contains(&entry.package) {
                return Err(format!(
                    "prebuilt package {} appears in more than one manifest",
                    entry.package
                ));
            }
            if !seen_exes.insert(entry.exe.clone()) {
                return Err(format!(
                    "prebuilt binary ({}, {}, {}) appears in more than one manifest",
                    entry.package, entry.target, entry.exe
                ));
            }
            this_manifest_packages.insert(entry.package.clone());
            let exe = root.join(&entry.exe);
            let got = sha256_file(&exe)?;
            if got != entry.sha256 && !wrong!(WrongDigestIgnored) {
                return Err(format!(
                    "prebuilt binary {} digest mismatch: want {}, got {got}",
                    entry.exe, entry.sha256
                ));
            }
            binaries.push(TestBinary {
                package: entry.package,
                target: entry.target,
                exe,
                manifest_dir: root.join(entry.manifest_dir),
                manifest_path: root.join(entry.manifest_path),
                tests: entry.tests,
                uses_vm: entry.uses_vm,
            });
        }
        seen_packages.extend(this_manifest_packages);
    }
    if !wrong!(MissingRequiredKernelIgnored) {
        for needed in required_extras {
            if !present_extras.contains(needed.as_str()) {
                return Err(format!("prebuilt manifest lacks required extra {needed}"));
            }
        }
    }
    Ok(binaries)
}

/// Extracts the indented body of job `name:` from a GitHub Actions workflow.
fn job_section<'a>(workflow: &'a str, name: &str) -> Option<&'a str> {
    let (_, jobs) = workflow.split_once("\njobs:\n")?;
    let header = format!("  {name}:\n");
    let start = jobs.find(&header)?;
    let rest = &jobs[start + header.len()..];
    let mut offset = 0;
    for line in rest.lines() {
        if let Some(next) = line.strip_prefix("  ").and_then(|it| it.strip_suffix(':'))
            && !next.starts_with([' ', '#'])
        {
            return Some(&rest[..offset]);
        }
        offset += line.len() + 1;
    }
    Some(rest)
}

/// Checks that `mistakes-build` builds and writes the prebuilt packs (`core` and `ladder`) and
/// `mistakes` shards read both manifests.
pub fn check_pack_wiring(workflow: &str) -> Result<(), String> {
    if wrong!(MistakesPackWorkflowNotChecked) {
        return Ok(());
    }
    let build_job = job_section(workflow, "mistakes-build")
        .ok_or_else(|| "missing mistakes-build job".to_owned())?;
    let has_matrix = build_job
        .lines()
        .any(|line| line.trim() == "part: [core, ladder]");
    if !has_matrix {
        return Err("mistakes-build must set matrix `part: [core, ladder]`".to_owned());
    }
    let has_build_cmd = build_job
        .lines()
        .any(|line| line.trim() == "- run: scripts/mistakes.sh");
    if !has_build_cmd {
        return Err("mistakes-build must run `scripts/mistakes.sh` (without arguments)".to_owned());
    }
    let want_write =
        "CARRICK_MISTAKES_PREBUILT_WRITE: target/planted/manifest-${{ matrix.part }}.json";
    if !build_job.lines().any(|line| line.trim() == want_write) {
        return Err(format!("mistakes-build must set `{want_write}`"));
    }
    let want_scope = "CARRICK_MISTAKES_PREBUILT_SCOPE: ${{ matrix.part }}";
    if !build_job.lines().any(|line| line.trim() == want_scope) {
        return Err(format!("mistakes-build must set `{want_scope}`"));
    }
    let mistakes_job =
        job_section(workflow, "mistakes").ok_or_else(|| "missing mistakes job".to_owned())?;
    let has_shard_cmd = mistakes_job.lines().any(|line| {
        line.trim()
            .starts_with("- run: scripts/mistakes.sh ${{ matrix.part }} ")
    });
    if !has_shard_cmd {
        return Err(
            "mistakes shard must run `scripts/mistakes.sh ${{ matrix.part }} ...`".to_owned(),
        );
    }
    let want_read = "CARRICK_MISTAKES_PREBUILT_READ: ${{ needs.what.outputs.full == 'true' && 'target/planted/manifest-core.json,target/planted/manifest-ladder.json' || '' }}";
    if !mistakes_job.lines().any(|line| line.trim() == want_read) {
        return Err(format!("mistakes job must set `{want_read}`"));
    }
    if mistakes_job
        .lines()
        .any(|line| line.contains("CARRICK_MISTAKES_PREBUILT_WRITE"))
    {
        return Err("mistakes shard must not set CARRICK_MISTAKES_PREBUILT_WRITE".to_owned());
    }
    Ok(())
}

/// The workspace files that the mistakes runner reads before deciding what to run.
pub struct OwnFiles {
    pub have_a_list: BTreeSet<String>,
    pub steps: String,
    pub night: String,
    pub tests: Vec<crate::sources::Test>,
    pub tree: Option<crate::reach::Tree>,
}

/// Reads our own workspace files, naming the failing file and reason instead of panicking.
///
/// # Errors
/// Returns an error naming the failing file or directory and the OS reason.
pub fn read_own_files(root: &Path, need_tree: bool) -> Result<OwnFiles, String> {
    use std::fs;
    let read_text =
        |path: &Path| fs::read_to_string(path).map_err(|why| format!("{}: {why}", path.display()));
    let has_a_list =
        |src: &Path| src.join("mistakes.rs").exists() || src.join("mistakes/mod.rs").exists();
    let mut have_a_list = BTreeSet::new();
    for dir in ["crates", "third_party"] {
        let folder = root.join(dir);
        let entries =
            fs::read_dir(&folder).map_err(|why| format!("{}: {why}", folder.display()))?;
        for entry in entries {
            let entry = entry.map_err(|why| format!("{}: {why}", folder.display()))?;
            if has_a_list(&entry.path().join("src")) {
                let name = entry.file_name().into_string().map_err(|raw| {
                    format!(
                        "{}: crate name is not UTF-8 ({raw:?})",
                        entry.path().display()
                    )
                })?;
                have_a_list.insert(name);
            }
        }
    }
    let steps = read_text(&root.join(".github/workflows/checks.yml"))?;
    let night = read_text(&root.join(".github/workflows/night.yml"))?;
    let tests = crate::sources::tests_in(root).map_err(|why| why.to_string())?;
    let tree = need_tree
        .then(|| crate::reach::Tree::read(root).map_err(|why| why.to_string()))
        .transpose()?;
    Ok(OwnFiles {
        have_a_list,
        steps,
        night,
        tests,
        tree,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder::Folder;

    #[test]
    fn planted_rustflags_required() {
        assert!(check_planted_rustflags(Some("--cfg carrick_planted")).is_ok());
        assert!(check_planted_rustflags(Some("--cfg=carrick_planted")).is_ok());
        assert!(
            check_planted_rustflags(Some("-C target-feature=+lse --cfg carrick_planted")).is_ok()
        );
        for missing in [None, Some(""), Some("--cfg other"), Some("-C opt-level=2")] {
            let err = check_planted_rustflags(missing).expect_err(&format!(
                "missing carrick_planted flag must be refused for {missing:?}"
            ));
            assert!(err.contains("--cfg carrick_planted"), "{err}");
        }
    }

    #[test]
    fn prebuilt_mode_refusals() {
        use std::ffi::OsStr;
        let empty = Some(OsStr::new(""));
        let r = Some(OsStr::new("r.json"));
        let w = Some(OsStr::new("w.json"));
        assert_eq!(
            resolve_prebuilt_mode(empty, empty, empty, false)
                .expect("empty prebuilt env var must count as unset"),
            PrebuiltMode::None,
            "empty prebuilt env var must count as unset"
        );
        assert_eq!(
            resolve_prebuilt_mode(empty, empty, empty, true)
                .expect("empty prebuilt env var must count as unset"),
            PrebuiltMode::None,
            "empty prebuilt env var must count as unset"
        );
        resolve_prebuilt_mode(r, w, None, false).expect_err("both read and write must be refused");
        resolve_prebuilt_mode(None, w, None, true)
            .expect_err("write with filter args must be refused");
        assert_eq!(
            resolve_prebuilt_mode(None, w, None, false).expect("write without filter ok"),
            PrebuiltMode::Write {
                manifest: PathBuf::from("w.json"),
                files: None,
            }
        );
        assert_eq!(
            resolve_prebuilt_mode(r, None, None, true).expect("read with filter ok"),
            PrebuiltMode::Read(vec![PathBuf::from("r.json")])
        );
        assert_eq!(
            resolve_prebuilt_mode(Some(OsStr::new("a.json,b.json")), None, None, true)
                .expect("two read manifests ok"),
            PrebuiltMode::Read(vec![PathBuf::from("a.json"), PathBuf::from("b.json")])
        );
        resolve_prebuilt_mode(Some(OsStr::new("a.json,")), None, None, true)
            .expect_err("empty segment in read list must be refused");

        let empty_report = Report {
            noticed: Vec::new(),
            left_out: Vec::new(),
            errors: Vec::new(),
            not_tried: 0,
            slow_alone: Vec::new(),
            hardly_waited: Vec::new(),
            took: Vec::new(),
            phases: PhaseTiming::default(),
            new_cases: (0, 0),
        };
        assert!(check_tried_count(0, &empty_report).is_ok());
        check_tried_count(5, &empty_report).expect_err("untried mistakes must be refused");
        let mut accounted = empty_report;
        accounted.noticed.push("a");
        accounted.left_out.push(("b", "aarch64"));
        assert!(check_tried_count(2, &accounted).is_ok());
    }

    #[test]
    fn manifest_round_trip_and_verification() {
        let root = Folder::new("prebuilt-manifest").expect("temp folder");
        let extra = root.join("extra-bin");
        let exe = root.join("test-bin");
        let manifest_path = root.join("manifest.json");
        let files_path = root.join("manifest.files");
        let manifest_toml = root.join("Cargo.toml");
        std::fs::write(&extra, b"runner").expect("write extra");
        std::fs::write(&exe, b"test-exe").expect("write exe");
        std::fs::write(&manifest_toml, b"[package]").expect("write toml");

        let original = vec![TestBinary {
            package: "carrick-ladder".to_owned(),
            target: "unit".to_owned(),
            exe: exe.clone(),
            manifest_dir: root.to_path_buf(),
            manifest_path: manifest_toml,
            tests: BTreeSet::from(["a::b".to_owned()]),
            uses_vm: false,
        }];
        let commit = "0123456789abcdef0123456789abcdef01234567";
        save_manifest(
            &root,
            commit,
            &[extra.as_path()],
            &original,
            &manifest_path,
            Some(&files_path),
        )
        .expect("save manifest");

        let req = vec!["extra-bin".to_owned()];
        let loaded = load_manifest(&root, commit, &manifest_path, &req).expect("load manifest");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].package, "carrick-ladder");
        assert_eq!(loaded[0].tests, original[0].tests);
        let listed = std::fs::read_to_string(&files_path).expect("read files list");
        assert!(listed.contains("extra-bin\n"), "{listed}");
        assert!(listed.contains("test-bin\n"), "{listed}");
        assert!(listed.contains("manifest.json\n"), "{listed}");

        let missing_req = load_manifest(
            &root,
            commit,
            &manifest_path,
            &required_prebuilt_extras("x86_64-unknown-none"),
        )
        .expect_err("missing required kernel must be refused");
        assert!(missing_req.contains("required extra"), "{missing_req}");

        let wrong_commit = load_manifest(&root, "deadbeef", &manifest_path, &req)
            .expect_err("wrong commit must be refused");
        assert!(wrong_commit.contains("not deadbeef"), "{wrong_commit}");

        std::fs::write(&exe, b"tampered-exe").expect("tamper exe");
        let tampered_bin = load_manifest(&root, commit, &manifest_path, &req)
            .expect_err("digest mismatch must be refused");
        assert!(tampered_bin.contains("digest mismatch"), "{tampered_bin}");

        std::fs::write(&exe, b"test-exe").expect("restore exe");
        std::fs::remove_file(&extra).expect("remove extra");
        let missing_extra = load_manifest(&root, commit, &manifest_path, &req)
            .expect_err("missing extra must be refused");
        assert!(missing_extra.contains("extra-bin"), "{missing_extra}");

        std::fs::write(&extra, b"tampered-runner").expect("tamper extra");
        let tampered_extra = load_manifest(&root, commit, &manifest_path, &req)
            .expect_err("digest mismatch must be refused");
        assert!(
            tampered_extra.contains("digest mismatch"),
            "{tampered_extra}"
        );
    }

    /// No mistake: error-message quality when the mistakes runner cannot read our own files.
    #[test]
    fn unreadable_own_files_return_an_error_naming_the_file() {
        use std::fs;
        let root = crate::folder::Folder::new("mistakes-own-files").expect("a folder");
        let err = match read_own_files(&root, false) {
            Ok(_) => panic!("missing crates folder must fail"),
            Err(err) => err,
        };
        assert!(
            err.contains("crates"),
            "error should name the missing crates folder, got: {err}"
        );

        fs::create_dir_all(root.join("crates")).expect("mkdir crates");
        fs::create_dir_all(root.join("third_party")).expect("mkdir third_party");
        let err = match read_own_files(&root, false) {
            Ok(_) => panic!("missing checks.yml must fail"),
            Err(err) => err,
        };
        assert!(
            err.contains("checks.yml"),
            "error should name checks.yml, got: {err}"
        );

        fs::create_dir_all(root.join(".github/workflows")).expect("mkdir workflows");
        fs::write(root.join(".github/workflows/checks.yml"), "").expect("write checks.yml");
        fs::write(root.join(".github/workflows/night.yml"), "").expect("write night.yml");
        let err = match read_own_files(&root, true) {
            Ok(_) => panic!("missing scripts folder for Tree::read must fail"),
            Err(err) => err,
        };
        assert!(
            err.contains("scripts"),
            "error should name the missing scripts folder, got: {err}"
        );
    }

    #[test]
    fn missing_from_compiled_catches_missing_witness_before_running() {
        use carrick_wire::{Planted, Witness};
        let bin = TestBinary {
            package: "carrick-ladder".to_owned(),
            target: "fake_names".to_owned(),
            exe: PathBuf::from("fake_names"),
            manifest_dir: PathBuf::from("."),
            manifest_path: PathBuf::from("Cargo.toml"),
            tests: BTreeSet::from(["present_test".to_owned()]),
            uses_vm: false,
        };
        let present = Planted {
            name: "a::Present",
            tests: &[Witness {
                test: "carrick-ladder present_test",
                says: "err",
                only_on: None,
            }],
            only_on: None,
            beside: None,
            list: "",
        };
        let gone = Planted {
            name: "a::Gone",
            tests: &[Witness {
                test: "carrick-ladder nonexistent_test",
                says: "err",
                only_on: None,
            }],
            only_on: None,
            beside: None,
            list: "",
        };
        let other_cpu = Planted {
            name: "a::OtherCpu",
            tests: &[Witness {
                test: "carrick-ladder only_on_arm",
                says: "err",
                only_on: Some("aarch64"),
            }],
            only_on: None,
            beside: None,
            list: "",
        };
        let missing = missing_from_compiled(
            std::slice::from_ref(&bin),
            &[present, gone, other_cpu],
            &["carrick-ladder missing_alone"],
            &["carrick-ladder present_test"],
            "x86_64",
        );
        assert_eq!(
            missing,
            vec![
                "a::Gone: witness test `carrick-ladder nonexistent_test` not found in compiled test list",
                "healthy test `carrick-ladder missing_alone` not found in compiled test list",
            ]
        );
    }

    #[test]
    fn prebuilt_scopes_partition_every_package_once() {
        use std::ffi::OsStr;
        assert_eq!(PrebuiltScope::parse(None).unwrap(), PrebuiltScope::All);
        assert_eq!(
            PrebuiltScope::parse(Some(OsStr::new(""))).unwrap(),
            PrebuiltScope::All
        );
        assert_eq!(
            PrebuiltScope::parse(Some(OsStr::new("core"))).unwrap(),
            PrebuiltScope::Core
        );
        assert_eq!(
            PrebuiltScope::parse(Some(OsStr::new("ladder"))).unwrap(),
            PrebuiltScope::Ladder
        );
        PrebuiltScope::parse(Some(OsStr::new("other"))).expect_err("unknown scope must be refused");

        let extra: Vec<&str> = {
            #[cfg(carrick_planted)]
            {
                every_mistake()
                    .into_iter()
                    .flat_map(|m| m.tests)
                    .map(|w| w.test.split_once(' ').expect("`package test::path`").0)
                    .collect()
            }
            #[cfg(not(carrick_planted))]
            {
                Vec::new()
            }
        };
        let packages: BTreeSet<&str> = [
            "carrick",
            "carrick-bare",
            "carrick-guest-linux",
            "carrick-kernel",
            "carrick-ladder",
            "carrick-mem",
            "carrick-net",
        ]
        .into_iter()
        .chain(extra)
        .collect();
        assert!(!packages.is_empty());
        let mut core_count = 0;
        let mut ladder_count = 0;
        for pkg in &packages {
            let in_core = PrebuiltScope::Core.includes_package(pkg);
            let in_ladder = PrebuiltScope::Ladder.includes_package(pkg);
            assert!(
                in_core ^ in_ladder,
                "package {pkg} must be in exactly one of core or ladder"
            );
            core_count += usize::from(in_core);
            ladder_count += usize::from(in_ladder);
        }
        assert!(core_count > 0 && ladder_count > 0);
        assert!(PrebuiltScope::Core.includes_extras());
        assert!(!PrebuiltScope::Ladder.includes_extras());
    }

    #[test]
    fn load_manifests_merges_two_packs_and_rejects_duplicates() {
        let root = Folder::new("prebuilt-two-manifests").expect("temp folder");
        let extra = root.join("extra-bin");
        let core_exe = root.join("core-bin");
        let ladder_exe = root.join("ladder-bin");
        let ladder_same_name_bin = root.join("rebalance-bin");
        let ladder_same_name_test = root.join("rebalance-test");
        let manifest_toml = root.join("Cargo.toml");
        std::fs::write(&extra, b"runner").expect("write extra");
        std::fs::write(&core_exe, b"core-exe").expect("write core exe");
        std::fs::write(&ladder_exe, b"ladder-exe").expect("write ladder exe");
        std::fs::write(&ladder_same_name_bin, b"rebalance-bin").expect("write bin");
        std::fs::write(&ladder_same_name_test, b"rebalance-test").expect("write test");
        std::fs::write(&manifest_toml, b"[package]").expect("write toml");

        let core_bin = TestBinary {
            package: "carrick-kernel".to_owned(),
            target: "lib".to_owned(),
            exe: core_exe,
            manifest_dir: root.to_path_buf(),
            manifest_path: manifest_toml.clone(),
            tests: BTreeSet::from(["t_core".to_owned()]),
            uses_vm: false,
        };
        let ladder_bin = TestBinary {
            package: "carrick-ladder".to_owned(),
            target: "plant".to_owned(),
            exe: ladder_exe,
            manifest_dir: root.to_path_buf(),
            manifest_path: manifest_toml.clone(),
            tests: BTreeSet::from(["t_ladder".to_owned()]),
            uses_vm: false,
        };
        // A single crate can have both a `bin` target and an integration `test` target with the
        // same name (e.g. `src/bin/rebalance.rs` and `tests/rebalance.rs`): distinct executables
        // in the same manifest must load cleanly.
        let same_name_bin = TestBinary {
            package: "carrick-ladder".to_owned(),
            target: "rebalance".to_owned(),
            exe: ladder_same_name_bin,
            manifest_dir: root.to_path_buf(),
            manifest_path: manifest_toml.clone(),
            tests: BTreeSet::new(),
            uses_vm: false,
        };
        let same_name_test = TestBinary {
            package: "carrick-ladder".to_owned(),
            target: "rebalance".to_owned(),
            exe: ladder_same_name_test,
            manifest_dir: root.to_path_buf(),
            manifest_path: manifest_toml.clone(),
            tests: BTreeSet::from(["t_rebalance".to_owned()]),
            uses_vm: false,
        };
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let m_core = root.join("manifest-core.json");
        let m_ladder = root.join("manifest-ladder.json");
        save_manifest(
            &root,
            commit,
            &[extra.as_path()],
            std::slice::from_ref(&core_bin),
            &m_core,
            None,
        )
        .expect("save core manifest");
        save_manifest(
            &root,
            commit,
            &[],
            &[ladder_bin, same_name_bin, same_name_test],
            &m_ladder,
            None,
        )
        .expect("save ladder manifest");

        let req = vec!["extra-bin".to_owned()];
        let loaded = load_manifests(&root, commit, &[m_core.clone(), m_ladder.clone()], &req)
            .expect("two manifests with same-name bin+test in one manifest load together");
        assert_eq!(loaded.len(), 4);

        let missing_extra = load_manifests(&root, commit, std::slice::from_ref(&m_ladder), &req)
            .expect_err("ladder manifest alone lacks required extra");
        assert!(missing_extra.contains("extra-bin"), "{missing_extra}");

        let dup = load_manifests(&root, commit, &[m_core.clone(), m_core.clone()], &req)
            .expect_err("duplicate package across manifests must be refused");
        assert!(dup.contains("more than one manifest"), "{dup}");

        // A second manifest with another target from the same package must also be refused.
        let other_core_exe = root.join("other-core-bin");
        std::fs::write(&other_core_exe, b"other-core-exe").expect("write other core");
        let other_core_bin = TestBinary {
            package: "carrick-kernel".to_owned(),
            target: "other".to_owned(),
            exe: other_core_exe,
            manifest_dir: root.to_path_buf(),
            manifest_path: manifest_toml,
            tests: BTreeSet::from(["t_other".to_owned()]),
            uses_vm: false,
        };
        let m_split_pkg = root.join("manifest-split-pkg.json");
        save_manifest(&root, commit, &[], &[other_core_bin], &m_split_pkg, None)
            .expect("save split-pkg manifest");
        let split_err = load_manifests(&root, commit, &[m_core.clone(), m_split_pkg], &req)
            .expect_err("same package in two manifests must be refused");
        assert!(split_err.contains("more than one manifest"), "{split_err}");

        let m_wrong = root.join("manifest-wrong.json");
        save_manifest(&root, "deadbeef", &[], &[core_bin], &m_wrong, None)
            .expect("save wrong commit manifest");
        let wrong_commit = load_manifests(&root, commit, &[m_core, m_wrong], &req)
            .expect_err("mismatched commit in second manifest must be refused");
        assert!(wrong_commit.contains("deadbeef"), "{wrong_commit}");
    }

    #[test]
    fn every_workspace_package_and_binary_lands_in_exactly_one_prebuilt_half() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        let out = Command::new(cargo)
            .args(["metadata", "--no-deps", "--offline", "--format-version=1"])
            .current_dir(&root)
            .output()
            .expect("cargo metadata");
        assert!(out.status.success(), "cargo metadata failed");
        let json: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse cargo metadata");
        let packages = json["packages"].as_array().expect("packages array");
        assert!(!packages.is_empty());
        let mut core_targets = 0usize;
        let mut ladder_targets = 0usize;
        for pkg in packages {
            let name = pkg["name"].as_str().expect("package name");
            let in_core = PrebuiltScope::Core.includes_package(name);
            let in_ladder = PrebuiltScope::Ladder.includes_package(name);
            assert!(
                in_core ^ in_ladder,
                "workspace package `{name}` must be in exactly one of core or ladder"
            );
            let targets = pkg["targets"].as_array().expect("targets array");
            for t in targets {
                let tname = t["name"].as_str().expect("target name");
                assert!(
                    in_core ^ in_ladder,
                    "target ({name}, {tname}) must be in exactly one half"
                );
                if in_core {
                    core_targets += 1;
                } else {
                    ladder_targets += 1;
                }
            }
        }
        assert!(core_targets > 0 && ladder_targets > 0);
    }
}
