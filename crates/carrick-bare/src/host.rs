//! Starts the bare guest on any backend, and says how a test ended.
use crate::{CountRule, Shared, TRAP_STACK, TestRule, TestSpec};
use carrick_arch::StackUse;
use carrick_machine::{
    Backend, Bell, CpuCount, CpuId, Crash, GuestRam, HaltCode, ImageFile, KernelFile, Loaded, Next,
    Roster, Start, Stop, VmConfig, WallTime, crashes, run_cpu, said,
};
use carrick_wire::{Atomics, BootRecord, Gpa, TraceRing, bytes_of, image::BLOCK, wrong};
use std::{
    any::Any,
    cell::Cell,
    ffi::{OsStr, OsString},
    fmt,
    fs::File,
    io::{self, Write},
    ops::Mul,
    panic::resume_unwind,
    path::{Path, PathBuf},
    process::Command,
    ptr::NonNull,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering::*},
        mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    },
    thread,
    time::{Duration, Instant},
};

/// What a test machine has, beside a trace ring for each CPU. The kernel file comes first, then what the loader keeps for both sides, and
/// the rest is [free](FREE).
const RAM: u64 = 68 << 20;
/// At least so much is free, however many CPUs there are, and in a build with planted mistakes too: there the loader keeps a list of places
/// as well, so such a machine still has 49 pages less than a plain one. A row that needs much memory has enough in both
/// (`a_big_space_is_written_again` had a few pages too little in one).
const FREE: u64 = 50 << 20;
/// All of it, in whole blocks.
fn ram_of(cpus: CpuCount) -> u64 {
    let rings = u64::from(cpus.get()) * size_of::<TraceRing>() as u64;
    RAM + rings.next_multiple_of(BLOCK)
}

/// How long a test waits for something before it says that it hangs. That has nothing to do with how long anything should
/// take: a limit that a test is about is a plain [`Duration`].
///
/// It's the same work on each CPU, so our own arm64 CPU has longer for it.
#[derive(Clone, Copy)]
pub struct HangLimit(Duration);
impl HangLimit {
    /// On a real CPU.
    pub const fn secs(secs: u64) -> HangLimit {
        HangLimit(Duration::from_secs(secs))
    }
    /// On this one.
    pub fn time(self) -> Duration {
        self.0 * slower(cfg!(all(target_os = "linux", target_arch = "aarch64")))
    }
}
impl Mul<u32> for HangLimit {
    type Output = HangLimit;
    fn mul(self, times: u32) -> HangLimit {
        HangLimit(self.0 * times)
    }
}
/// How much longer our own arm64 CPU has. It's the only one on arm64 Linux.
///
/// The limits were chosen for real CPUs. On GitHub's Arm machines, the longest case of `forms.rs` takes 12 to 21.2 s there, and
/// its limit was 20 s then. The longest test of `line.rs` takes 16 to 25 s and more, and has 30 s. The same work takes up to 1.7
/// times as long on one of those machines as on another. With this, the slowest that anybody has seen needs little more than a
/// third of its time.
const SLOWER: u32 = 3;
fn slower(our_own_arm64: bool) -> u32 {
    if our_own_arm64 && !wrong!(OurOwnCpuIsAsFast) {
        SLOWER
    } else {
        1
    }
}

/// How a line begins that GitHub shows as a warning. This one makes nothing red.
pub const CLOSE: &str = "::warning title=Close to its limit::";
/// The warning about a run that has used more than 60% of its limit. On a slower machine it would soon be over that, and then somebody
/// else's change is red (owner, 2026-12-27).
pub fn close_to_its_limit(name: &str, took: Duration, limit: Duration) -> Option<String> {
    (took * 10 > limit * 6 && !wrong!(NobodyIsClose)).then(|| {
        let (took, limit) = (took.as_secs_f64(), limit.as_secs_f64());
        format!("{CLOSE}{name} took {took:.1} s, and its limit is {limit} s")
    })
}

/// How long a CPU may take for one round. Far longer than it needs, however busy the host is. A whole test
/// may take longer.
const STUCK: HangLimit = HangLimit::secs(60);
/// In that time, the runner looks at the counts so often. It counts looks and not seconds: if the host
/// doesn't let the runner run, it hasn't let the guest run either.
const LOOKS: u32 = 20;
/// How long to wait for kicked CPU threads to leave `run_cpu` before giving up and naming them.
const JOIN_WAIT: HangLimit = HangLimit::secs(10);

/// A kernel file for the runner, and the tests that it knows, in its own order.
pub struct TestKernel {
    pub file: Vec<u8>,
    pub tests: &'static [TestSpec],
    /// An image in each of its machines, of whole blocks. It's the only one, so it begins where the boot record says that images
    /// begin. Nothing else tells the guest of it.
    pub image: Option<File>,
}
/// Its place in the list is what the guest gets.
fn find<'a>(tests: &'a [TestSpec], test: &str) -> (u32, &'a TestSpec) {
    let mut all = (0..).zip(tests);
    all.find(|(_, spec)| spec.name == test)
        .unwrap_or_else(|| panic!("unknown test {test:?}"))
}
/// How the guest is built that a test boots. A planted test needs a planted guest.
pub const GUEST_PROFILE: &str = if cfg!(carrick_planted) {
    "checked"
} else {
    "release"
};
/// Where Cargo puts the guest for `target`: beside the test's own `CARGO_TARGET_TMPDIR`, so that no test
/// ever takes the guest of another build.
pub fn guest_file(tmpdir: &str, target: &str) -> PathBuf {
    let ours = Path::new(tmpdir).parent().expect("a target directory");
    ours.join(target).join(GUEST_PROFILE).join("guest")
}

/// Where Cargo built this program: it is in `<that>/<profile>`, and a test in `<that>/<profile>/deps`.
pub fn target_dir(program: &Path) -> &Path {
    let dirs = program.ancestors().skip(1);
    let mut dirs = dirs.skip_while(|dir| dir.ends_with("deps"));
    dirs.nth(1).expect("a target directory")
}
/// Which kernel the tests on real CPUs boot. With `ships` in this variable it's built as the one that ships, and nothing else is
/// different. The program `ships` of carrick-ladder sets it, and knows which tests can't pass then.
pub const KERNEL: &str = "CARRICK_KERNEL";
/// The profile of that kernel.
fn asked_profile(asked: Option<&OsStr>) -> &'static str {
    match asked {
        None => "checked",
        Some(ships) if ships == "ships" => {
            if wrong!(NobodyBootsWhatShips) {
                "checked"
            } else {
                "release"
            }
        }
        Some(other) => panic!("{KERNEL} is {other:?}, and we know only `ships`"),
    }
}
/// Builds a kernel file and reads it. `program` is one of `package`'s. It's as fast as the product and has every check on, or it's
/// built as the product: [`KERNEL`].
///
/// It goes where Cargo puts everything else that belongs to the program that asks, so none ever takes the file
/// of another build.
pub fn build_kernel(package: &str, program: &str) -> Vec<u8> {
    let asked = std::env::var_os(KERNEL);
    build_kernel_as(asked_profile(asked.as_deref()), package, program)
}
/// Filters an optional environment variable value, treating empty text as unset.
fn non_empty_os(val: Option<std::ffi::OsString>) -> Option<std::ffi::OsString> {
    val.filter(|v| !v.is_empty() || wrong!(BareEmptyEnvCountsAsSet))
}

/// Returns `Some(val)` for a non-empty environment variable, treating empty text as unset.
pub fn non_empty_env(name: &str) -> Option<std::ffi::OsString> {
    non_empty_os(std::env::var_os(name))
}

/// The profile of the kernel that ships is `release`.
///
/// Cargo takes the flags for it from the environment, and not from the program that asks. So a test with planted mistakes that is started
/// without them would get a kernel that never stumbles, and would wait for it until its time is over.
pub fn build_kernel_as(profile: &str, package: &str, program: &str) -> Vec<u8> {
    let flags = ["CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS"].map(std::env::var_os);
    if cfg!(carrick_planted) && !say_planted(&flags) {
        panic!(
            "this test was built with planted mistakes, and its kernel wouldn't be: start it with RUSTFLAGS=\"--cfg carrick_planted\""
        )
    }
    builds(profile, package, program, None)
}
/// The same kernel with everything in its file that a tool on the host wants to know of it: how to follow each function's stack, and names and
/// lines. A machine loads the same bytes from both files, because the ordinary one is compiled with the tables for stacks
/// too, and only its link leaves them out: see `.cargo/config.toml`. That's not so if the flags stand in a profile, or with all of the types: the
/// compiler makes other code then. With nothing but line tables, nobody could say in which file a function stands.
pub fn build_kernel_with_names(profile: &str, package: &str, program: &str) -> Vec<u8> {
    builds(profile, package, program, Some("names"))
}
const NAMES: [&str; 3] = [
    "-Cforce-unwind-tables=yes",
    "-Cdebuginfo=limited",
    "-Cstrip=none",
];
/// `apart` is a folder of its own, for a kernel with [`NAMES`]. Beside the ordinary one, each would throw away what the other has built.
fn builds(profile: &str, package: &str, program: &str, apart: Option<&str>) -> Vec<u8> {
    assert!(
        !IN_ALONE.get() || wrong!(BuildKernelInsideAlone),
        "build_kernel called inside alone(): build or force the kernel before starting the test's time limit"
    );
    let target = if cfg!(target_arch = "x86_64") {
        "x86_64-unknown-none"
    } else {
        "aarch64-unknown-none-softfloat"
    };
    let asks = std::env::current_exe().expect("this program");
    let all = target_dir(&asks);
    let all = &apart.map_or(all.to_owned(), |apart| all.join(apart));
    std::fs::create_dir_all(all).expect("a folder for it");
    let file = all.join(target).join(profile).join(program);
    // These came ready-made, and nobody writes them here, so they need no turn. A file with names isn't among them, and another test may be
    // building it right now.
    if apart.is_none()
        && non_empty_env("CARRICK_MISTAKES_PREBUILT_READ").is_some()
        && profile == "checked"
        && matches!(program, "kernel-test" | "rows" | "memory")
        && file.is_file()
    {
        return std::fs::read(&file)
            .unwrap_or_else(|why| panic!("no kernel at {}: {why}", file.display()));
    }
    // Cargo takes the file away for a moment, even if nothing is new (seen on a Mac), and other tests ask for theirs
    // meanwhile. So one at a time, from the build to the read.
    let turn = File::create(all.join("kernel.lock")).and_then(|file| file.lock().map(|()| file));
    let _turn = turn.expect("a turn");
    let mut cargo = Command::new(env!("CARGO"));
    if apart.is_some() || wrong!(TheTablesShipToo) {
        // Its link keeps the tables: `build/kernel-file.rs`.
        cargo.env("CARRICK_KERNEL_WITH_NAMES", "1");
    }
    if apart.is_some() {
        // What stands in the environment replaces everything else. What is given here comes behind the lines of `.cargo/config.toml`.
        if let Ok(flags) = std::env::var("RUSTFLAGS") {
            cargo.env("RUSTFLAGS", format!("{flags} {}", NAMES.join(" ")));
        } else {
            let flags = format!("target.{target}.rustflags={NAMES:?}");
            cargo.args(["--config", &flags]);
        }
    }
    let built = cargo
        .args(["build", "--locked", "--profile", profile])
        .args(["--target", target, "--package", package, "--bin", program])
        .arg("--target-dir")
        .arg(all)
        // `build.rs` of `carrick-linux` switches off a wrapper of somebody else's in this way. It says why Cargo counts even
        // that. So both make the same file, byte for byte.
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .output()
        .expect("run cargo");
    let said = String::from_utf8_lossy(&built.stderr);
    assert!(built.status.success(), "building {program} failed: {said}");
    std::fs::read(&file).unwrap_or_else(|why| panic!("no kernel at {}: {why}", file.display()))
}

/// Whether Cargo builds a kernel with planted mistakes. It goes by the first of its variables that is there.
fn say_planted(flags: &[Option<OsString>]) -> bool {
    let first = flags.iter().flatten().next();
    first.is_some_and(|flags| flags.to_string_lossy().contains("carrick_planted"))
}

/// A file of so many bytes, all of them zero, opened twice, and nobody can write to it. It has no name any more, so nothing
/// of it is left after the test.
pub fn zeros(len: u64) -> [File; 2] {
    static MADE: AtomicU64 = AtomicU64::new(0);
    let nth = MADE.fetch_add(1, Relaxed);
    let name = format!("carrick-zeros-{}-{nth}", std::process::id());
    let path = std::env::temp_dir().join(name);
    let new = File::create_new(&path).and_then(|file| file.set_len(len));
    new.expect("a file with a hole");
    let both = [(); 2].map(|()| File::open(&path).expect("the file"));
    std::fs::remove_file(path).expect("its name");
    both
}

/// Runs one test at a time, because a Mac's process has one machine at a time. If the test never ends, this
/// panics after `limit`, and says how far it got.
pub fn alone(limit: HangLimit, test: impl FnOnce() + Send + 'static) {
    TURNS.alone(limit, test)
}
/// Whom [`alone`] asks if the test never ends: what the machine does that it waits for. Only the latest one counts. `asks` tells each
/// thing that it finds out at once, because it may hang too.
pub fn if_it_hangs(asks: impl FnOnce(&mut dyn FnMut(String)) + Send + 'static) {
    TURNS.if_it_hangs(asks)
}
/// The test that runs [`alone`] has come one step further. If it never ends, that tells a slow one from one that hangs.
pub fn step() {
    TURNS.step()
}
thread_local! {
    /// Whether this thread is running inside [`alone`]'s timed turn. Building a kernel here counts cargo's build time against the test's limit (#5592).
    static IN_ALONE: Cell<bool> = const { Cell::new(false) };
}
/// This process's. A test of the turns themselves has its own: what others do in this process mustn't count there.
static TURNS: Turns = Turns::new();
/// The tests that take turns, and what is known of the one whose turn it is.
struct Turns {
    /// Whose turn it is has this.
    passed: Mutex<Passed>,
    steps: Mutex<Steps>,
    asks: Mutex<Option<Asks>>,
}
type Asks = Box<dyn FnOnce(&mut dyn FnMut(String)) + Send>;
impl Turns {
    const fn new() -> Turns {
        Turns {
            passed: Mutex::new(Passed {
                tests: 0,
                hangs: false,
                longest: Duration::ZERO,
            }),
            steps: Mutex::new(Steps {
                done: 0,
                last: None,
            }),
            asks: Mutex::new(None),
        }
    }
    fn alone(&self, limit: HangLimit, test: impl FnOnce() + Send + 'static) {
        let limit = limit.time();
        self.run(limit, |news| news.recv_timeout(limit), test)
    }
    /// `ends` waits for the test's news, and says `Timeout` once the `limit` is over.
    fn run(
        &self,
        limit: Duration,
        ends: impl FnOnce(&Receiver<()>) -> Result<(), RecvTimeoutError>,
        test: impl FnOnce() + Send + 'static,
    ) {
        let turns = if wrong!(OthersCountToo) { &TURNS } else { self };
        let mut passed = turns.passed.lock().unwrap_or_else(PoisonError::into_inner);
        *self.steps() = Steps {
            done: 0,
            last: None,
        };
        *self.whom_to_ask() = None;
        let begin = Instant::now();
        let (tell, news) = channel();
        let test = thread::spawn(move || {
            IN_ALONE.set(true);
            test();
            let _ = tell.send(());
        });
        if let Err(RecvTimeoutError::Timeout) = ends(&news) {
            let steps = *self.steps();
            let said = format!("{steps}. {passed}");
            passed.hangs = true;
            // In a line of its own, because a test that is only slow may start its next machine meanwhile.
            let asks = self.whom_to_ask().take();
            let does = match asks {
                Some(asks) if !wrong!(NobodyAsksTheMachine) => all_in_time(asks, JOIN_WAIT.time()),
                _ => "Nobody knows its machine".into(),
            };
            panic!("after {limit:?} it is still waiting for the kernel. {said}.\n{does}")
        }
        if let Err(panic) = test.join() {
            resume_unwind(panic)
        }
        let took = begin.elapsed();
        passed.tests += 1;
        passed.longest = passed.longest.max(took);
        // If the tests run one by one, all of them are on the main thread. Then the test's name stands on the line above.
        let thread = thread::current();
        let name = thread.name().filter(|name| *name != "main");
        if let Some(line) = close_to_its_limit(name.unwrap_or("a test"), took, limit) {
            // Straight to this process's own output, because nobody sees what a test prints if it passes.
            writeln!(io::stdout(), "\n{line}").expect("our own output")
        }
    }
    fn if_it_hangs(&self, asks: impl FnOnce(&mut dyn FnMut(String)) + Send + 'static) {
        *self.whom_to_ask() = Some(Box::new(asks))
    }
    fn whom_to_ask(&self) -> MutexGuard<'_, Option<Asks>> {
        self.asks.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn step(&self) {
        if !wrong!(NobodyCountsSteps) {
            let mut steps = self.steps();
            steps.done += 1;
            steps.last = Some(Instant::now());
        }
    }
    fn steps(&self) -> MutexGuard<'_, Steps> {
        self.steps.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
/// What it says until then, a line for each thing.
fn all_in_time(asks: Asks, within: Duration) -> String {
    let (tell, news) = channel();
    thread::spawn(move || {
        asks(&mut |said| {
            let _ = tell.send(said);
        })
    });
    let until = Instant::now() + within;
    let mut all = Vec::new();
    loop {
        match news.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(said) => all.push(said),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                if wrong!(WhatWasSaidIsLost) {
                    all.clear()
                }
                all.push("and nobody has said more in time".into());
                break;
            }
        }
    }
    all.join("\n")
}
/// How far a test is.
#[derive(Clone, Copy)]
struct Steps {
    done: u32,
    last: Option<Instant>,
}
impl fmt::Display for Steps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.last {
            Some(last) => {
                let (done, ago) = (self.done, last.elapsed());
                write!(f, "The last of its {done} steps was {ago:.1?} ago")
            }
            None => write!(f, "It has told of no step"),
        }
    }
}
/// The tests of this process that have passed.
struct Passed {
    tests: u32,
    /// One has never ended. Its threads still run, and may tell of steps while another test counts its own.
    hangs: bool,
    longest: Duration,
}
impl fmt::Display for Passed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.hangs {
            write!(f, "Some may be of an earlier test that hangs. ")?;
        }
        let Passed { tests, longest, .. } = self;
        write!(
            f,
            "Tests that passed before it: {tests}, in at most {longest:.1?} each"
        )
    }
}

/// How a guest stopped, and what it left behind.
#[derive(Debug)]
pub struct End {
    pub halt: HaltCode,
    /// The backend's `HostFacts::platform` words.
    pub platform: [u64; 4],
    /// How fast the guest's clock runs.
    pub counter_hz: u64,
    /// How many rounds each CPU reported completing, indexed by `CpuId`.
    pub done: Vec<u32>,
    /// What a failed test says about itself.
    pub words: String,
    /// What each CPU whose kernel gave up says about it.
    pub crashes: Vec<Crash>,
    /// What the test reports, each in its own way.
    pub out: [u64; 8],
    pub rings: u64,
    /// How many times the host refused to enter a guest and the backend entered again.
    pub entry_refusals: u64,
    /// How deep a CPU was on its trap stack when it crashed, if the test says [where that is](Shared::trap_stack).
    pub trap_stack: Option<StackUse>,
}
impl End {
    fn details(&self) -> Details<'_> {
        Details(self)
    }
}
struct Details<'a>(&'a End);
impl fmt::Display for Details<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let end = self.0;
        write!(f, "done={:?}", end.done)?;
        if !end.words.is_empty() {
            write!(f, ": {}", end.words)?;
        }
        for crash in &end.crashes {
            write!(f, "; {crash}")?;
        }
        if end.out.iter().any(|&v| v != 0) {
            write!(f, "; out={:x?}", end.out)?;
        }
        if end.entry_refusals > 0 {
            write!(f, "; entry_refusals={}", end.entry_refusals)?;
        }
        Ok(())
    }
}
impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "halt {} ({})", self.halt.0, self.details())
    }
}

/// Runs a test, and fails with the guest's own words if the guest fails, leaves a crash record or
/// message, or finishes fewer rounds than asked for.
pub fn passes<B: Backend>(
    kernel: &TestKernel,
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
) -> End {
    passes_with::<B>(kernel, own, test, cpus, rounds, |_| {})
}

/// Like [`passes`], but runs `before_bind` on each CPU's thread before it binds to the VM.
pub fn passes_with<B: Backend>(
    kernel: &TestKernel,
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
    before_bind: impl Fn(CpuId) + Send + Sync + 'static,
) -> End {
    let end = run_with::<B>(kernel, own, test, cpus, rounds, before_bind);
    assert_passed(kernel.tests, test, cpus, rounds, &end);
    end
}

/// Asserts that `end` finished cleanly with no message, no crash record, and satisfied the test's
/// rule in the kernel's list of `tests`.
pub fn assert_passed(tests: &[TestSpec], test: &str, cpus: u32, rounds: u32, end: &End) {
    let (_, spec) = find(tests, test);
    let TestRule::Done(rule) = spec.rule else {
        panic!("{test} expects FATAL; call run instead of passes");
    };
    assert_eq!(end.halt, HaltCode::DONE, "{test} on {cpus} CPUs: {end}");
    assert!(
        end.words.is_empty(),
        "{test} on {cpus} CPUs left a message despite DONE: {end}"
    );
    assert!(
        end.crashes.is_empty(),
        "{test} on {cpus} CPUs left a crash record despite DONE: {end}"
    );
    assert_eq!(
        end.done.len(),
        cpus as usize,
        "{test} on {cpus} CPUs returned {} done counts: {end}",
        end.done.len()
    );
    for (cpu, &count) in end.done.iter().enumerate() {
        assert!(
            count > 0,
            "{test} on {cpus} CPUs: cpu {cpu} never ran: {end}"
        );
    }
    for (cpu, &count) in end.done.iter().enumerate() {
        let own = rule.own(cpu, rounds);
        assert!(
            count >= own,
            "{test} on {cpus} CPUs: cpu {cpu} finished only {count} of {own} rounds: {end}"
        );
    }
    assert!(
        rule.pot_is_full(end.out[0], rounds),
        "{test} on {cpus} CPUs finished only {} of {rounds} rounds: {end}",
        end.out[0]
    );
}

impl CountRule {
    /// How many rounds `cpu` has to count for itself.
    fn own(self, cpu: usize, rounds: u32) -> u32 {
        match self {
            CountRule::EachCpu => rounds,
            CountRule::FirstCpu if cpu == 0 => rounds,
            CountRule::FirstCpu | CountRule::TotalInOut0 => 1,
        }
    }
    /// Have all together counted as much as they have to?
    fn pot_is_full(self, pot: u64, rounds: u32) -> bool {
        self != CountRule::TotalInOut0 || pot >= u64::from(rounds)
    }
}

/// How far the CPUs had come when the runner last looked.
struct Progress {
    rule: CountRule,
    rounds: u32,
    cpus: Vec<Pace>,
    /// What all count together, if the rule has a pot. A CPU may have no part in it for a long time.
    pot: Pace,
}
#[derive(Clone)]
struct Pace {
    /// What has been counted, or `None` once nothing is left to count.
    count: Option<u64>,
    /// For how many looks that hasn't changed.
    looks: u32,
}
impl Pace {
    fn look(&mut self, count: u64, over: bool) {
        let count = (!over).then_some(count);
        let looks = if count == self.count {
            self.looks + 1
        } else {
            0
        };
        *self = Pace { count, looks };
    }
    fn still(&self) -> bool {
        self.looks >= LOOKS
    }
    fn stuck(&self, who: &str) -> Option<String> {
        let count = self.count.filter(|_| self.still())?;
        Some(format!("{who} after {count} rounds"))
    }
}
impl Progress {
    fn new(rule: TestRule, cpus: CpuCount, rounds: u32) -> Progress {
        let start = Pace {
            count: Some(0),
            looks: 0,
        };
        Progress {
            rule: match rule {
                TestRule::Done(rule) => rule,
                // Nobody has to finish, but each counts for itself.
                TestRule::Fatal => CountRule::EachCpu,
            },
            rounds,
            cpus: vec![start.clone(); cpus.get() as usize],
            pot: start,
        }
    }
    /// Says who is stuck, if anybody is. Each CPU is judged by its own count, or one that is stuck could
    /// hide behind the others.
    fn look(&mut self, done: impl Iterator<Item = u32>, pot: u64) -> Option<String> {
        for ((id, cpu), count) in self.cpus.iter_mut().enumerate().zip(done) {
            cpu.look(count.into(), count >= self.rule.own(id, self.rounds));
        }
        self.pot.look(pot, self.rule.pot_is_full(pot, self.rounds));
        if wrong!(AnyCpuWillDo) && self.cpus.iter().any(|cpu| cpu.looks == 0) {
            self.cpus.iter_mut().for_each(|cpu| cpu.looks = 0);
        }
        let cpus = self.cpus.iter().enumerate();
        let cpus = cpus.filter_map(|(id, cpu)| cpu.stuck(&format!("cpu {id}")));
        let stuck: Vec<String> = cpus.chain(self.pot.stuck("the pot")).collect();
        if !stuck.is_empty() {
            return Some(format!("stuck: {}", stuck.join(", ")));
        }
        let nobody_halts = self.pot.still() && self.cpus.iter().all(Pace::still);
        nobody_halts.then(|| "stuck: every CPU has done its rounds, and nobody halts".to_owned())
    }
}

/// Runs one of the kernel's tests on a machine of its own, until the guest halts.
///
/// # Panics
/// If `rounds` is 0, the machine can't be made or breaks, a CPU thread panics or doesn't leave, or a CPU
/// takes far too long for one round.
pub fn run<B: Backend>(
    kernel: &TestKernel,
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
) -> End {
    run_with::<B>(kernel, own, test, cpus, rounds, |_| {})
}

/// Like [`run`], but runs `before_bind` on each CPU's thread before it binds to the VM.
pub fn run_with<B: Backend>(
    kernel: &TestKernel,
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
    before_bind: impl Fn(CpuId) + Send + Sync + 'static,
) -> End {
    run_inner::<B>(
        kernel,
        own,
        test,
        cpus,
        rounds,
        |_| {},
        Arc::new(before_bind),
        STUCK.time(),
        JOIN_WAIT.time(),
    )
}

/// Like [`run`], but the guest finds another boot record than the loader has made.
pub fn run_told<B: Backend>(
    kernel: &TestKernel,
    own: B::Options,
    test: &str,
    cpus: u32,
    change: fn(&mut BootRecord),
) -> End {
    let nothing = Arc::new(|_| {});
    run_inner::<B>(
        kernel,
        own,
        test,
        cpus,
        1,
        change,
        nothing,
        STUCK.time(),
        JOIN_WAIT.time(),
    )
}

#[derive(Debug)]
enum Event {
    Stopped(CpuId, Stop),
    Panicked,
}

struct FinishGuard {
    id: CpuId,
    finished: Sender<(CpuId, bool)>,
    news: Sender<Event>,
}
impl Drop for FinishGuard {
    fn drop(&mut self) {
        let panicked = thread::panicking();
        if panicked {
            let _ = self.news.send(Event::Panicked);
        }
        let _ = self.finished.send((self.id, panicked));
    }
}

struct AbortOnPanic {
    roster: Option<Arc<Roster>>,
    id: CpuId,
}
impl Drop for AbortOnPanic {
    fn drop(&mut self) {
        if thread::panicking()
            && let Some(roster) = self.roster.take()
        {
            let why = std::io::Error::other("thread panicked before binding");
            roster.abort(self.id, carrick_machine::CpuError(why));
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "each caller varies its own few")]
fn run_inner<B: Backend>(
    kernel: &TestKernel,
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
    change: fn(&mut BootRecord),
    before_bind: Arc<dyn Fn(CpuId) + Send + Sync>,
    stuck_after: Duration,
    join_wait: Duration,
) -> End {
    assert!(rounds > 0, "{test}: rounds must be at least 1");
    let (number, spec) = find(kernel.tests, test);
    let image = kernel.image.as_ref();
    let kernel = KernelFile::parse(&kernel.file, B::MACHINE).expect("the guest's own file");
    let cpus = CpuCount::new(cpus).expect("a possible number of CPUs");
    let rings = Arc::new(Rings(AtomicU64::new(0)));
    let (vm, facts) = B::create(
        &VmConfig {
            cpus,
            ram: ram_of(cpus),
        },
        own,
        rings.clone(),
    )
    .expect("a machine");
    if let Some(file) = image {
        let image = ImageFile::open(file).expect("a file of whole blocks");
        let at = vm.map_image(image).expect("room for one image");
        assert_eq!(at, facts.images_base, "the guest looks there");
    }
    let vm = Arc::new(vm);
    let ram = vm.ram();

    let start = Start {
        cpus,
        facts: &facts,
        seed: [0; 32],
        wall: WallTime(0),
        own: size_of::<Shared>() as u64,
    };
    let loaded = kernel.load(ram, &start).expect("room for the guest");
    assert_eq!(
        loaded.own,
        Shared::at(&loaded.record),
        "the guest looks there"
    );
    let Loaded { entry, record, own } = loaded;
    let free = record.ram_base + record.ram_len - record.free_base;
    assert!(
        free >= FREE,
        "a test machine has only {free:#x} bytes free, because the loader keeps more than before: give it more RAM"
    );
    let mut told = record;
    change(&mut told);
    ram.write(Gpa(entry.record), &[bytes_of(&told)])
        .expect("inside RAM");
    let shared = ram
        .bytes(own, start.own)
        .expect("inside RAM")
        .view::<Shared>(0)
        .expect("aligned");
    shared.test.store(number, Relaxed);
    shared.rounds.store(rounds, Relaxed);
    for slot in &shared.done[..cpus.get() as usize] {
        slot.store(0, Relaxed);
    }

    let (roster, seats) = Roster::new(cpus);
    let over = Arc::new(AtomicBool::new(false));
    let last: Arc<Vec<Mutex<String>>> = Arc::new(
        (0..cpus.get())
            .map(|_| Mutex::new("not bound yet".to_owned()))
            .collect(),
    );
    let (tell, news) = channel();
    let (done_tx, done_rx) = channel();
    let mut threads: Vec<Option<thread::JoinHandle<()>>> = seats
        .into_iter()
        .map(|seat| {
            let (vm, roster, entry) = (vm.clone(), roster.clone(), entry.clone());
            let (over, tell, last, done_tx, before_bind) = (
                over.clone(),
                tell.clone(),
                last.clone(),
                done_tx.clone(),
                before_bind.clone(),
            );
            Some(thread::spawn(move || {
                let id = seat.id();
                let _guard = FinishGuard {
                    id,
                    finished: done_tx,
                    news: tell.clone(),
                };
                let set_state = |state: String| {
                    *last[id.0 as usize]
                        .lock()
                        .expect("nothing panics while it holds this") = state;
                };
                let mut abort = AbortOnPanic {
                    roster: Some(roster.clone()),
                    id,
                };
                set_state("preparing".to_owned());
                before_bind(id);
                abort.roster = None;
                set_state("running".to_owned());
                run_cpu(vm, roster, seat, &entry, &|_, stop| match stop {
                    Stop::Kicked if !over.load(SeqCst) => {
                        set_state("kicked (re-entering)".to_owned());
                        Next::Again
                    }
                    Stop::Kicked => {
                        set_state("kicked (leaving)".to_owned());
                        Next::Leave
                    }
                    stop @ (Stop::Halted(_) | Stop::Broken(_)) => {
                        set_state(match &stop {
                            Stop::Halted(code) => format!("halted({})", code.0),
                            Stop::Broken(why) => format!("broken({})", why.0),
                            Stop::Kicked => unreachable!(),
                        });
                        let _ = tell.send(Event::Stopped(id, stop));
                        Next::Leave
                    }
                });
            }))
        })
        .collect();
    drop(tell);
    drop(done_tx);

    let done = &shared.done[..cpus.get() as usize];
    let mut progress = Progress::new(spec.rule, cpus, rounds);
    let first = loop {
        match news.recv_timeout(stuck_after / LOOKS) {
            Ok(event) => break Ok(event),
            Err(RecvTimeoutError::Disconnected) => {
                break Err("every CPU stopped without halting".to_owned());
            }
            Err(RecvTimeoutError::Timeout) => {
                let done = done.iter().map(|count| count.load(Relaxed));
                if let Some(who) = progress.look(done, shared.out[0].load(Relaxed)) {
                    break Err(format!("{who}, for {stuck_after:?}"));
                }
            }
        }
    };
    over.store(true, SeqCst);
    for cpu in 0..cpus.get() {
        vm.kick(CpuId(cpu));
    }

    let deadline = Instant::now() + join_wait;
    let mut exited = vec![false; cpus.get() as usize];
    let mut panicked = Vec::new();
    let mut left_count = 0usize;
    while left_count < exited.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        match done_rx.recv_timeout(left) {
            Ok((id, was_panic)) => {
                let idx = id.0 as usize;
                if !exited[idx] {
                    exited[idx] = true;
                    left_count += 1;
                }
                if was_panic {
                    *last[idx]
                        .lock()
                        .expect("nothing panics while it holds this") = "panicked".to_owned();
                    let msg = threads[idx]
                        .take()
                        .and_then(|t| t.join().err())
                        .map_or_else(|| "unknown panic".to_owned(), panic_message);
                    panicked.push(format!("cpu {}: {msg}", id.0));
                } else if let Some(handle) = threads[idx].take() {
                    let _ = handle.join();
                }
            }
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    let states = || {
        (0..cpus.get())
            .map(|cpu| {
                let state = last[cpu as usize]
                    .lock()
                    .expect("nothing panics while it holds this");
                format!("cpu {cpu}: {state}")
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let end = read_end(
        ram,
        &record,
        shared,
        rings.0.load(Relaxed),
        vm.entry_refusals(),
    );
    if end.entry_refusals > 0 {
        println!(
            "{test} on {} CPUs: host refused entry {} time(s), and threads went to another host CPU {} time(s)",
            cpus.get(),
            end.entry_refusals,
            vm.entry_moves(),
        );
    }
    let details = end.details();
    let stuck: Vec<String> = exited
        .iter()
        .enumerate()
        .filter(|(_, done)| !**done)
        .map(|(cpu, _)| format!("cpu {cpu}"))
        .collect();
    if !stuck.is_empty() {
        let failed = roster.failure();
        if roster.is_panicked() {
            panic!(
                "{test} on {} CPUs: timed out after {join_wait:?} waiting for [{}] to stop after kick; CPU panicked while running: {failed:?}; last state per CPU: [{}]; panicked={panicked:?}, {details}",
                cpus.get(),
                stuck.join(", "),
                states(),
            );
        }
        panic!(
            "{test} on {} CPUs: timed out after {join_wait:?} waiting for [{}] to stop after kick; last state per CPU: [{}]; panicked={panicked:?}, bind_failure={failed:?}, {details}",
            cpus.get(),
            stuck.join(", "),
            states(),
        );
    }
    if !panicked.is_empty() {
        panic!(
            "{test} on {} CPUs: CPU thread panicked: [{}]; last state per CPU: [{}]; {details}",
            cpus.get(),
            panicked.join("; "),
            states(),
        );
    }

    let mut stops = Vec::new();
    let first_err = match first {
        Ok(Event::Stopped(id, stop)) => {
            stops.push((id, stop));
            None
        }
        other => Some(other),
    };
    for ev in news.try_iter() {
        if let Event::Stopped(id, stop) = ev {
            stops.push((id, stop));
        }
    }
    let failed = roster.failure();
    // Every non-DONE stop wins over an earlier DONE so a late failure is never dropped.
    if let Some((id, stop)) = stops
        .iter()
        .find(|(_, s)| !matches!(s, Stop::Halted(HaltCode::DONE)))
    {
        return match stop {
            Stop::Halted(halt) => End { halt: *halt, ..end },
            other @ (Stop::Broken(_) | Stop::Kicked) => panic!(
                "{test} on {} CPUs: cpu {} stopped with {other:x?}; last state per CPU: [{}]; bind_failure={failed:?}, {details}",
                cpus.get(),
                id.0,
                states(),
            ),
        };
    }
    match first_err {
        None => End {
            halt: HaltCode::DONE,
            ..end
        },
        Some(Err(why)) => panic!(
            "{test} on {} CPUs: {why}; last state per CPU: [{}]; bind_failure={failed:?}, {details}",
            cpus.get(),
            states(),
        ),
        Some(other) => panic!(
            "{test} on {} CPUs: unexpected stop {other:x?}; last state per CPU: [{}]; bind_failure={failed:?}, {details}",
            cpus.get(),
            states(),
        ),
    }
}

fn read_end(
    ram: &GuestRam,
    record: &BootRecord,
    shared: &Shared,
    rings: u64,
    entry_refusals: u64,
) -> End {
    End {
        halt: HaltCode::FATAL,
        platform: record.platform,
        counter_hz: record.counter_hz,
        done: shared.done[..record.cpus as usize]
            .iter()
            .map(|slot| slot.load(Acquire))
            .collect(),
        words: said(&shared.words_len, &shared.words),
        crashes: crashes(ram, record),
        out: shared.out.each_ref().map(|word| word.load(Relaxed)),
        rings,
        entry_refusals,
        trap_stack: trap_stack(ram, shared),
    }
}
fn trap_stack(ram: &GuestRam, shared: &Shared) -> Option<StackUse> {
    #[repr(transparent)]
    struct TrapStack([AtomicU64; TRAP_STACK / 8]);
    // SAFETY: words, and nothing between them.
    unsafe impl Atomics for TrapStack {}

    let at = match shared.trap_stack.load(Relaxed) {
        0 => return None,
        at => Gpa(at),
    };
    let bytes = ram.bytes(at, TRAP_STACK as u64).expect("in RAM");
    let TrapStack(words) = bytes.view(0).expect("whole words");
    // SAFETY: these are they, and the CPU that filled them has stopped.
    Some(unsafe { StackUse::of(NonNull::from(words).cast(), TRAP_STACK) })
}

fn panic_message(err: Box<dyn Any + Send>) -> String {
    if let Some(s) = err.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = err.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic".to_owned()
    }
}

struct Rings(AtomicU64);
impl Bell for Rings {
    fn ring(&self, _: CpuId) {
        self.0.fetch_add(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TESTS;
    use carrick_elf::*;
    use carrick_machine::{
        Cpu, CpuError, CreateError, EntryState, Gpa, HostFacts, ImageFile, MapError, RegisterFile,
        Sealed, Seat, Seated, Ticks,
    };
    use carrick_wire::{ElfNote, KernelNote, PROTOCOL, PersonalityName, RegisterValue};
    use std::num::NonZeroU64;

    /// As the tests of several packages do. On a Mac, Cargo puts the file there anew each time.
    #[test]
    fn many_ask_for_a_kernel_at_once() {
        let kernels = thread::scope(|all| {
            let asks = || (0..5).map(|_| build_kernel("carrick-bare", "peer"));
            let each = [(); 8].map(|()| all.spawn(move || asks().collect::<Vec<_>>()));
            each.map(|one| one.join().expect("a kernel each time"))
        });
        let mut kernels = kernels.iter().flatten();
        let first = kernels.next().expect("some");
        assert!(kernels.all(|kernel| kernel == first), "not the whole file");
    }

    /// An unknown word would mean the checked kernel, and nobody would hear of it.
    #[test]
    fn one_switch_says_which_kernel_a_test_boots() {
        assert_eq!(asked_profile(None), "checked");
        let ships = asked_profile(Some(OsStr::new("ships")));
        assert_eq!(ships, "release", "it isn't the one that ships");
        let other = std::panic::catch_unwind(|| asked_profile(Some(OsStr::new("release"))));
        assert!(other.is_err(), "nobody knows this word");
    }

    /// Started by hand, such a test had a kernel without planted mistakes. It hung for 10 s, and nobody could see why.
    #[test]
    fn a_test_knows_whether_its_kernel_is_planted() {
        let planted = || Some(OsString::from("--cfg carrick_planted -C debuginfo=0"));
        let encoded = || Some(OsString::from("--cfg\u{1f}carrick_planted"));
        let other = || Some(OsString::from("-C debuginfo=0"));
        for (flags, is) in [
            ([None, None], false),
            ([None, other()], false),
            ([None, planted()], true),
            ([encoded(), None], true),
            ([encoded(), other()], true),
            // Cargo doesn't look at the second one then.
            ([other(), planted()], false),
        ] {
            assert_eq!(say_planted(&flags), is, "{flags:?}")
        }
    }

    const MACHINE: Machine = if cfg!(target_arch = "x86_64") {
        Machine::X86_64
    } else {
        Machine::AARCH64
    };

    #[test]
    fn a_kernel_goes_where_the_program_that_asks_was_built() {
        for (program, all) in [
            ("/x/target/debug/deps/line-0123", "/x/target"),
            (
                "/x/target/planted/debug/deps/line-0123",
                "/x/target/planted",
            ),
            ("/x/target/release/against-docker", "/x/target"),
        ] {
            assert_eq!(target_dir(Path::new(program)), Path::new(all));
        }
    }

    /// What a CPU does until it stops.
    type Act = Arc<dyn Fn(CpuId, &Shared, &Told) -> Stop + Send + Sync>;
    #[derive(Default)]
    struct Told {
        /// The runner wants all CPUs to leave.
        kicked: AtomicBool,
        /// The runner has given up, and nobody looks any more.
        over: AtomicBool,
        /// Where the host wrote, and how much.
        heard: Mutex<Vec<(Gpa, u64)>>,
    }
    struct ToyVm {
        ram: Arc<GuestRam>,
        act: Act,
        told: Arc<Told>,
    }
    struct ToyCpu {
        vm: Arc<ToyVm>,
        seat: Seated,
        record: Gpa,
    }
    impl Backend for ToyVm {
        type Cpu = ToyCpu;
        type Options = (Act, Arc<Told>);
        const MACHINE: Machine = MACHINE;
        fn create(
            cfg: &VmConfig,
            (act, told): Self::Options,
            _: Arc<dyn Bell>,
        ) -> Result<(Self, HostFacts), CreateError> {
            let ram = Arc::new(GuestRam::new(carrick_machine::RAM_BASE, cfg.ram)?);
            let news = told.clone();
            ram.listen(move |at, len| news.heard.lock().unwrap().push((at, len)));
            let facts = HostFacts {
                counter_hz: NonZeroU64::new(1).unwrap(),
                max_ram: cfg.ram,
                images_base: Gpa(0),
                images_len: 0,
                platform: [0; 4],
            };
            Ok((ToyVm { ram, act, told }, facts))
        }
        fn ram(&self) -> &Arc<GuestRam> {
            &self.ram
        }
        fn now(&self) -> Ticks {
            Ticks(0)
        }
        fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
            panic!("unused")
        }
        fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<ToyCpu, CpuError> {
            Ok(ToyCpu {
                vm: self.clone(),
                seat: seat.sit(),
                record: Gpa(entry.record),
            })
        }
        fn interrupt(&self, _: CpuId) {}
        fn kick(&self, _: CpuId) {
            self.told.kicked.store(true, SeqCst);
        }
        fn entry_refusals(&self) -> u64 {
            0
        }
        fn entry_moves(&self) -> u64 {
            0
        }
        fn image_misses(&self) -> u64 {
            0
        }
        fn exits(&self) -> u64 {
            0
        }
    }
    impl Cpu for ToyCpu {
        fn seat(&self) -> &Seated {
            &self.seat
        }
        fn run(&mut self, _: &Sealed) -> Stop {
            let ram = &self.vm.ram;
            let record = ram.bytes(self.record, size_of::<BootRecord>() as u64);
            let record: BootRecord = record.unwrap().read(0).unwrap();
            let shared = ram.bytes(Shared::at(&record), size_of::<Shared>() as u64);
            let shared = shared.unwrap().view(0).unwrap();
            (self.vm.act)(self.seat.id(), shared, &self.vm.told)
        }
        fn registers(&mut self) -> Result<RegisterFile, CpuError> {
            panic!("unused")
        }
    }

    /// Code that nobody runs, and our note.
    fn tiny_kernel() -> TestKernel {
        let entry = carrick_machine::RAM_BASE.0;
        let code = [0xc3u8; 16];
        let note = ElfNote::new(KernelNote {
            protocol: PROTOCOL,
            machine: MACHINE.0.into(),
            personalities: [PersonalityName::of(b"bare"); 4],
            registers: [RegisterValue {
                register: 0,
                _pad: 0,
                value: 0,
            }; 12],
        });
        let header = FileHeader {
            ident: Ident::ELF64,
            kind: FileKind::FIXED,
            machine: MACHINE,
            version: 1,
            entry: Address(entry),
            segments: FileOffset(size_of::<FileHeader>() as u64),
            sections: FileOffset(0),
            flags: 0,
            own_len: size_of::<FileHeader>() as u16,
            segment_len: size_of::<Segment>() as u16,
            segment_count: 2,
            section_len: 0,
            section_count: 0,
            section_names: 0,
        };
        let segment = |kind, offset: usize, at, len: usize| Segment {
            kind,
            flags: SegmentFlags::READ,
            offset: FileOffset(offset as u64),
            address: Address(at),
            physical: Address(at),
            file_len: len as u64,
            memory_len: len as u64,
            align: 4,
        };
        let first = size_of::<FileHeader>() + 2 * size_of::<Segment>();
        let after = first + code.len();
        let file = [
            bytes_of(&header),
            bytes_of(&segment(SegmentKind::LOAD, first, entry, code.len())),
            bytes_of(&segment(SegmentKind::NOTE, after, 0, size_of::<ElfNote>())),
            &code,
            bytes_of(&note),
        ]
        .concat();
        TestKernel {
            file,
            tests: TESTS,
            image: None,
        }
    }

    fn wait_for(what: &AtomicBool) {
        while !what.load(SeqCst) {
            thread::yield_now();
        }
    }
    /// Runs a test that can't pass on two CPUs, and returns what the runner says.
    fn fails(
        rounds: u32,
        stuck_after: Duration,
        act: impl Fn(CpuId, &Shared, &Told) -> Stop + Send + Sync + 'static,
    ) -> String {
        let end = runs(rounds, stuck_after, act);
        panic_message(end.expect_err("nobody is stuck"))
    }
    /// Runs a test on two CPUs.
    fn runs(
        rounds: u32,
        stuck_after: Duration,
        act: impl Fn(CpuId, &Shared, &Told) -> Stop + Send + Sync + 'static,
    ) -> thread::Result<End> {
        let told = Arc::new(Told::default());
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_inner::<ToyVm>(
                &tiny_kernel(),
                (Arc::new(act), told.clone()),
                "copy_stops_at_a_hole",
                2,
                rounds,
                |_| {},
                Arc::new(|_| {}),
                stuck_after,
                Duration::from_millis(150),
            )
        }));
        told.over.store(true, SeqCst);
        res
    }

    /// The loader writes the boot record. The runner changes it, and has to tell a soft CPU again.
    #[test]
    fn the_runner_tells_of_the_record_that_it_changes() {
        let (tell, news) = channel();
        let act = move |_, _: &Shared, told: &Told| {
            tell.send(told.heard.lock().unwrap().clone()).unwrap();
            Stop::Halted(HaltCode::DONE)
        };
        assert!(runs(1, Duration::from_secs(5), act).is_ok());
        let heard = news.recv().unwrap();
        let record = size_of::<BootRecord>() as u64;
        let records: Vec<_> = heard.iter().filter(|(_, len)| *len == record).collect();
        assert_eq!(records.len(), 2, "{heard:?}");
        assert_eq!(records[0], records[1]);
    }
    #[test]
    fn a_cpu_ignoring_kicks_times_out_naming_it() {
        let msg = fails(1, Duration::from_secs(5), |cpu, _, told| {
            if cpu == CpuId(0) {
                return Stop::Halted(HaltCode::DONE);
            }
            wait_for(&told.over);
            Stop::Kicked
        });
        assert!(msg.contains("cpu 1"), "{msg}");
        assert!(msg.contains("timed out"), "{msg}");
        assert!(!msg.contains("halt 1"), "{msg}");
    }

    #[test]
    fn a_panicking_cpu_with_a_stuck_peer_names_the_panicked_cpu() {
        let msg = fails(1, Duration::from_millis(100), |cpu, _, told| {
            if cpu == CpuId(1) {
                panic!("boom inside cpu 1");
            }
            wait_for(&told.over);
            Stop::Kicked
        });
        assert!(msg.contains("CPU panicked while running"), "{msg}");
        assert!(msg.contains("CpuId(1)"), "{msg}");
        assert!(msg.contains("cpu 0"), "{msg}");
        assert!(!msg.contains("bind_failure"), "{msg}");
    }

    /// The limits of a real CPU stay as they are.
    #[test]
    fn only_our_own_arm64_cpu_has_longer() {
        assert_eq!([slower(true), slower(false)], [3, 1], "how much longer");
        let ours = cfg!(all(target_os = "linux", target_arch = "aarch64"));
        let time = HangLimit::secs(20).time();
        assert_eq!(time.as_secs(), if ours { 60 } else { 20 });
    }

    /// Runs a test that never ends, and returns what is said then. Its limit is over once `test` has been through.
    fn never_ends(turns: &'static Turns, test: impl FnOnce() + Send + 'static) -> String {
        let (go, waits) = channel::<()>();
        let (tell, done) = channel();
        let limit = HangLimit::secs(60).time();
        let run = || {
            turns.run(
                limit,
                |_| done.recv_timeout(limit).and(Err(RecvTimeoutError::Timeout)),
                move || {
                    test();
                    let _ = tell.send(());
                    let _ = waits.recv();
                },
            )
        };
        let said = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
        drop(go);
        panic_message(said.expect_err("it never ends"))
    }

    #[test]
    fn whoever_never_ends_says_how_far_it_got() {
        static HERE: Turns = Turns::new();
        HERE.alone(HangLimit::secs(60), || {});
        // Another test of this process passes meanwhile, and that's no business of ours (#4974).
        alone(HangLimit::secs(60), || {});
        let said = never_ends(&HERE, || (0..3).for_each(|_| HERE.step()));
        assert!(
            said.contains("The last of its 3 steps was "),
            "nobody hears how far it got: {said}"
        );
        assert!(
            said.contains("it is still waiting for the kernel"),
            "{said}"
        );
        assert!(
            said.contains("Tests that passed before it: 1, in at most "),
            "{said}"
        );
        // Now one has hung, and it might still tell of steps.
        let next = never_ends(&HERE, || {});
        assert!(
            next.contains("Some may be of an earlier test that hangs."),
            "{next}"
        );
    }

    /// Nobody tells of the end but the clock.
    #[test]
    fn whoever_never_ends_has_a_limit() {
        static HERE: Turns = Turns::new();
        let (go, waits) = channel::<()>();
        let test = move || waits.recv().unwrap_or(());
        let said = std::panic::catch_unwind(|| HERE.alone(HangLimit(Duration::ZERO), test));
        drop(go);
        let said = panic_message(said.expect_err("it never ends"));
        assert!(said.starts_with("after 0ns it is still waiting"), "{said}");
    }

    #[test]
    #[ignore = "a stand-in, for the test below"]
    fn takes_all_of_its_time() {
        static HERE: Turns = Turns::new();
        let ends = |news: &Receiver<()>| news.recv().map_err(|_| RecvTimeoutError::Disconnected);
        HERE.run(Duration::ZERO, ends, || {})
    }
    /// It passes, whatever machine this is, and still somebody hears of it.
    #[test]
    #[cfg_attr(miri, ignore = "Miri can't start a process")]
    fn whoever_comes_close_to_its_limit_says_so() {
        let mut test = Command::new(std::env::current_exe().expect("this program"));
        let name = "host::tests::takes_all_of_its_time";
        let out = test.args(["--include-ignored", "--exact", name]).output();
        let out = out.expect("it runs");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{said}");
        let warns = said.lines().any(|line| line.starts_with(CLOSE));
        assert!(warns, "nobody hears who is close: {said:?}");
    }

    /// The first test has no machine. The second one does, and it hears nothing of the first.
    #[test]
    fn whoever_never_ends_says_what_its_machine_does() {
        static HERE: Turns = Turns::new();
        HERE.alone(HangLimit::secs(60), || {
            HERE.if_it_hangs(|says| says("the wrong one".into()))
        });
        let said = never_ends(&HERE, || {});
        assert!(said.ends_with(".\nNobody knows its machine"), "{said}");
        let said = never_ends(&HERE, || {
            HERE.if_it_hangs(|says| {
                ["one CPU sleeps", "both do"]
                    .map(String::from)
                    .into_iter()
                    .for_each(says)
            })
        });
        assert!(
            said.ends_with(".\none CPU sleeps\nboth do"),
            "nobody hears what it does: {said}"
        );
    }
    /// Whoever is asked may hang as the test does, and what they said before that counts.
    #[test]
    fn whoever_is_asked_may_hang_too() {
        let (go, waits) = channel::<()>();
        let waits = std::sync::Arc::new(Mutex::new(waits));
        let says = |within| {
            let waits = waits.clone();
            let asks = move |says: &mut dyn FnMut(String)| {
                says("one CPU sleeps".into());
                let _ = waits.lock().map(|waits| waits.recv());
            };
            all_in_time(Box::new(asks), within)
        };
        let mut all = (0..8).map(|n| says(Duration::from_millis(50 << n)));
        let said = all.find(|said| said.starts_with("one CPU"));
        let want = "one CPU sleeps\nand nobody has said more in time";
        assert_eq!(said.as_deref(), Some(want), "what was said before is lost");
        drop(go);
    }

    /// What the runner says at each look, for as long as `counts` has any.
    fn looks<const N: usize>(
        rule: TestRule,
        rounds: u32,
        counts: impl Iterator<Item = ([u32; N], u64)>,
    ) -> Vec<Option<String>> {
        let cpus = CpuCount::new(N as u32).unwrap();
        let mut progress = Progress::new(rule, cpus, rounds);
        counts
            .map(|(done, pot)| progress.look(done.into_iter(), pot))
            .collect()
    }
    const EACH: TestRule = TestRule::Done(CountRule::EachCpu);
    const FIRST: TestRule = TestRule::Done(CountRule::FirstCpu);
    const POT: TestRule = TestRule::Done(CountRule::TotalInOut0);

    #[test]
    fn a_slow_test_is_not_stuck() {
        // One round just before each limit, for a hundred times the limit.
        let slow = (0..100 * LOOKS).map(|look| ([1 + look / LOOKS; 2], 0));
        assert_eq!(looks(EACH, 1_000, slow).into_iter().flatten().next(), None);
    }

    /// It is judged by what it counts for itself.
    #[test]
    fn a_stuck_cpu_cannot_hide_behind_another() {
        for rule in [EACH, FIRST, TestRule::Fatal] {
            // The first stops after three rounds, and the second goes on.
            let said = looks(rule, 1_000, (1..=100).map(|look| ([look.min(3), look], 0)));
            let first = said.iter().position(Option::is_some);
            // It counted for the last time at the third look.
            assert_eq!(first, Some(2 + LOOKS as usize), "nobody is stuck: {rule:?}");
            let why = said[first.unwrap()].as_deref();
            assert_eq!(why, Some("stuck: cpu 0 after 3 rounds"), "{rule:?}");
        }
        // The same in a run, which would end by itself after ten limits.
        let end = Instant::now() + Duration::from_secs(10);
        let msg = fails(
            u32::MAX,
            Duration::from_secs(1),
            move |cpu, shared, told| {
                while !told.kicked.load(SeqCst) {
                    if Instant::now() > end {
                        return Stop::Halted(HaltCode::DONE);
                    }
                    if cpu == CpuId(1) || shared.done[0].load(Relaxed) < 3 {
                        shared.done[cpu.0 as usize].fetch_add(1, Relaxed);
                    }
                    thread::yield_now();
                }
                Stop::Kicked
            },
        );
        assert!(msg.contains("stuck: cpu 0 after 3 rounds"), "{msg}");
    }

    /// Whoever has done its part may wait for the others.
    #[test]
    fn a_cpu_that_is_done_is_not_stuck() {
        let slow = |look: u32| look / 2;
        let rounds = 1_000;
        let each = (0..200).map(|look| ([rounds, slow(look)], 0));
        // A helper has no rounds of its own.
        let first = (0..200).map(|look| ([slow(look), 1], 0));
        for said in [looks(EACH, rounds, each), looks(FIRST, rounds, first)] {
            assert_eq!(said.into_iter().flatten().next(), None);
        }
    }

    /// Who counts is a matter of who gets the work, so the pot itself has to rise.
    #[test]
    fn a_pot_is_judged_as_a_whole() {
        let last = |counts: &mut dyn Iterator<Item = ([u32; 2], u64)>| {
            let said = looks(POT, 1_000, counts);
            said.into_iter().flatten().next()
        };
        // The second has counted once, and there's no work for it.
        let idle = &mut (0..200).map(|look| ([1 + look, 1], u64::from(look / 2)));
        assert_eq!(last(idle), None);
        // Both are busy, and nothing comes of it.
        let busy = &mut (0..200).map(|look| ([1 + look; 2], 3));
        assert_eq!(last(busy).as_deref(), Some("stuck: the pot after 3 rounds"));
        // The second never ran.
        let alone = &mut (0..200).map(|look| ([1 + look, 0], u64::from(look)));
        assert_eq!(last(alone).as_deref(), Some("stuck: cpu 1 after 0 rounds"));
    }

    /// It takes twice the limit, and the second CPU has nothing to do.
    #[test]
    fn a_run_may_take_longer_than_the_limit() {
        let limit = Duration::from_secs(1);
        let end = Instant::now() + 2 * limit;
        let act = move |cpu: CpuId, shared: &Shared, told: &Told| {
            shared.done[cpu.0 as usize].store(1, Relaxed);
            while !told.kicked.load(SeqCst) {
                if cpu == CpuId(0) {
                    shared.out[0].fetch_add(1, Relaxed);
                    if Instant::now() > end {
                        return Stop::Halted(HaltCode::DONE);
                    }
                }
                thread::yield_now();
            }
            Stop::Kicked
        };
        let ended = run_inner::<ToyVm>(
            &tiny_kernel(),
            (Arc::new(act), Arc::default()),
            "kernel_switch_keeps_registers",
            2,
            u32::MAX,
            |_| {},
            Arc::new(|_| {}),
            limit,
            Duration::from_secs(5),
        );
        assert_eq!((ended.halt, ended.done), (HaltCode::DONE, vec![1, 1]));
    }

    #[test]
    fn somebody_has_to_halt() {
        let nobody = Some("stuck: every CPU has done its rounds, and nobody halts".to_owned());
        // A helper may go on counting for ever.
        let first = looks(FIRST, 5, (0..=LOOKS).map(|look| ([5, 1 + look], 0)));
        // In a pot, nobody is done before it's full.
        let pot = looks(POT, 5, (0..=LOOKS).map(|look| ([1 + look, 1], 5)));
        for said in [first, pot] {
            assert_eq!(said.last(), Some(&nobody));
            assert_eq!(said.into_iter().flatten().count(), 1);
        }
    }

    #[test]
    fn empty_env_counts_as_unset() {
        use std::ffi::OsString;
        assert_eq!(
            non_empty_os(Some(OsString::new())),
            None,
            "empty env var must count as unset"
        );
        assert_eq!(non_empty_os(None), None);
        assert_eq!(
            non_empty_os(Some(OsString::from("target/planted/manifest.json"))),
            Some(OsString::from("target/planted/manifest.json"))
        );
        assert_eq!(non_empty_env("CARRICK_UNSET_TEST_VAR_5438"), None);
    }

    #[test]
    fn build_kernel_inside_alone_is_refused() {
        let turns = Turns::new();
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            turns.alone(HangLimit::secs(30), || {
                let _ = build_kernel("carrick-bare", "peer");
            });
        }));
        let why = err.expect_err("build_kernel called inside alone() was not refused");
        let msg = why
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| why.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(
            msg.contains("build_kernel called inside alone()"),
            "unexpected panic: {msg}"
        );
    }
}
