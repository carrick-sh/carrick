//! Linux programs on carrick: what they write, what their calls answer, and how they end.
//!
//! `programs/asks.rs` does what its arguments say. Whatever a test asks for, it also says what real Linux does
//! then. On Linux that is checked against Linux itself, on both CPUs, and wherever there is a machine, against
//! carrick.
#![cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
use carrick_arch::PAGE;
use carrick_ladder::{
    programs::{ASKS, TargetArch, committed_bytes},
    run::parsed,
};
#[cfg(target_arch = "aarch64")]
use carrick_linux_abi::aarch64 as host;
#[cfg(target_arch = "x86_64")]
use carrick_linux_abi::x86_64 as host;
use carrick_linux_abi::{AuxKey, Program, Signal, Status};
use carrick_machine::LOOKS;
use carrick_wire::Cursor;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

/// What a program's standard output is, and what comes out there.
enum Out {
    /// `/dev/null`.
    Nowhere,
    /// A pipe that takes everything. These bytes come.
    Bytes(Vec<u8>),
    /// Or so many, and what they are is for the file and its loader to say.
    Any(usize),
}
/// What a program is started with, and what becomes of it.
struct Case {
    args: Vec<String>,
    env: Vec<String>,
    out: Out,
    err: String,
    status: Status,
}
impl Case {
    /// Asks for each of these, in this order. The first argument is the program's name.
    fn asks<T: ToString>(what: impl IntoIterator<Item = T>) -> Case {
        let what = what.into_iter().map(|one| one.to_string());
        Case {
            args: ["asks".to_owned()].into_iter().chain(what).collect(),
            env: Vec::new(),
            out: Out::Bytes(Vec::new()),
            err: String::new(),
            status: exited(0),
        }
    }
    /// It makes these calls, and each has this answer. What they write goes nowhere.
    fn into_nothing(all: &[(Call, i64)]) -> Case {
        let words = all.iter().map(|(call, _)| {
            let Call { n, fd, at, len } = call;
            format!("call:{n:x},{fd:x},{at:x},{len:x}")
        });
        Case {
            out: Out::Nowhere,
            err: all
                .iter()
                .map(|(_, answer)| format!("{answer}\n"))
                .collect(),
            ..Case::asks(words)
        }
    }
    /// As above, and all of it comes out.
    fn calls(all: impl IntoIterator<Item = (Call, i64)>) -> Case {
        let all: Vec<_> = all.into_iter().collect();
        let written = all.iter().filter(|(_, answer)| *answer > 0);
        Case {
            out: Out::Bytes(written.flat_map(|(call, n)| call.bytes(*n)).collect()),
            ..Case::into_nothing(&all)
        }
    }
}
fn exited(code: u32) -> Status {
    Status::Exited(carrick_linux_abi::ExitCode::new(code).expect("a small number"))
}

static FILE: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let host = TargetArch::host().expect("one of our two CPUs");
    committed_bytes(&ASKS, host).expect("the program")
});
const X86: bool = cfg!(target_arch = "x86_64");
const WRITE: u64 = if X86 { 1 } else { 64 };
const EXIT_GROUP: u64 = if X86 { 231 } else { 94 };
const WAIT4: u64 = if X86 { 61 } else { 260 };
const GETRANDOM: u64 = if X86 { 318 } else { 278 };
/// How long the program's own buffer is, and where it ends. Behind it there is a hole. No stream holds as much, so
/// whoever writes all of it waits for the host in between.
const LEN: u64 = 20 * PAGE as u64;
static END: LazyLock<u64> = LazyLock::new(|| {
    let (_, end) = *parts().last().expect("it has a buffer");
    end
});
fn program() -> Program<'static> {
    parsed(&FILE)
}
/// Where each part of the program begins and ends, in order.
fn parts() -> Vec<(u64, u64)> {
    let program = program();
    let parts = program.parts();
    let mut parts: Vec<_> = parts
        .map(|p| (p.pages.start.get(), p.pages.end()))
        .collect();
    parts.sort();
    parts
}

#[derive(Clone, Copy)]
struct Call {
    n: u64,
    fd: u64,
    at: u64,
    len: u64,
}
/// A `write` of `len` bytes, of which `good` are there.
fn good(good: u64, len: u64) -> Call {
    write(1, *END - good, len)
}
fn write(fd: u64, at: u64, len: u64) -> Call {
    Call {
        n: WRITE,
        fd,
        at,
        len,
    }
}
/// Asks for `len` random bytes.
fn getrandom(at: u64, len: u64, flags: u64) -> Call {
    Call {
        n: GETRANDOM,
        fd: at,
        at: len,
        len: flags,
    }
}
impl Call {
    /// What comes out if it has this answer.
    fn bytes(&self, answer: i64) -> Vec<u8> {
        let start = self.at.wrapping_sub(*END - LEN);
        let bytes = 0..answer.max(0) as u64;
        bytes
            .map(|n| b'a' + (start.wrapping_add(n) % 23) as u8)
            .collect()
    }
}
const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const EBADF: i64 = -9;
const ECHILD: i64 = -10;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EMFILE: i64 = -24;
const EPIPE: i64 = -32;
const ENOSYS: i64 = -38;
/// Behind any program's addresses.
const KERNELS: u64 = 0xffff_ffff_ffff_f000;

/// Real Linux, on both CPUs.
#[cfg(target_os = "linux")]
mod natively {
    use super::*;
    use carrick_ladder::programs::starts_here;
    use std::{
        collections::BTreeSet,
        os::unix::process::{CommandExt, ExitStatusExt},
        process::{Command, Stdio},
        sync::{Mutex, PoisonError},
    };

    /// `None` if nobody may start a program on this Linux: [`starts_here`]. What the test asks carrick is checked all the same.
    pub fn command(case: &Case) -> Option<Command> {
        let host = TargetArch::host().expect("one of our two CPUs");
        let mut command = match starts_here(&ASKS, host) {
            Ok(command) => command,
            Err(why) => {
                // Once for each test, however many cases it has.
                static SAID: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
                let test = thread::current().name().unwrap_or("a test").to_owned();
                let mut said = SAID.lock().unwrap_or_else(PoisonError::into_inner);
                if said.insert(test.clone()) {
                    why.says_so(&format!("what real Linux answers in {test}"))
                }
                return None;
            }
        };
        let env = case
            .env
            .iter()
            .map(|one| one.split_once('=').expect("a name"));
        command
            .arg0(&case.args[0])
            .args(&case.args[1..])
            .env_clear()
            .envs(env)
            .stdin(Stdio::null());
        // What a program starts with. Ours starts with the umask of whoever runs the tests, and with the signals that they ignore or
        // hold back: `nohup` ignores SIGHUP.
        // SAFETY: umask(2), signal(2) and sigprocmask(2) are safe after a fork, and the set is whole before it's used.
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o022);
                for signal in 1..=libc::SIGRTMAX() {
                    // It refuses those that nobody can ignore, and those of the C library.
                    libc::signal(signal, libc::SIG_DFL);
                }
                let mut nothing = std::mem::zeroed();
                libc::sigemptyset(&mut nothing);
                libc::sigprocmask(libc::SIG_SETMASK, &nothing, std::ptr::null_mut());
                Ok(())
            })
        };
        Some(command)
    }
    /// Whether real Linux answers here at all. If not, the log says so.
    pub fn answers() -> bool {
        command(&Case::asks([""; 0])).is_some()
    }
    pub fn check(case: &Case) {
        let Some(mut command) = command(case) else {
            return;
        };
        if let Out::Nowhere = case.out {
            command.stdout(Stdio::null());
        }
        let got = command.output().expect("Linux runs it");
        let status = match (got.status.code(), got.status.signal()) {
            (Some(code), _) => exited(code as u32),
            (None, Some(signal)) => {
                Status::Signalled(Signal::new(signal as u32).expect("a signal"))
            }
            (None, None) => panic!("{:?}", got.status),
        };
        is("Linux", case, &got.stdout, &got.stderr, status);
    }
}
/// Whoever ran it, this is what has to come out.
fn is(who: &str, case: &Case, out: &[u8], err: &[u8], status: Status) {
    let asked = &case.args[1..];
    let err = String::from_utf8_lossy(err);
    assert_eq!(err, case.err, "{who}'s answers to {asked:?}");
    assert_eq!(status, case.status, "{who}'s end of {asked:?}");
    let (first, want) = match &case.out {
        Out::Nowhere => (None, 0),
        Out::Bytes(want) => {
            let first = out.iter().zip(want).position(|(a, b)| a != b);
            (first, want.len())
        }
        Out::Any(want) => (None, *want),
    };
    let len = out.len();
    assert!(
        first.is_none() && len == want,
        "{who} wrote {len} bytes for {want}, and the first wrong one is {first:?}: {asked:?}"
    );
}

/// Checks each of these with real Linux, and then with carrick, all of them in one machine.
fn everywhere(cases: impl IntoIterator<Item = Case>) {
    let cases: Vec<Case> = cases.into_iter().collect();
    assert!(!cases.is_empty());
    #[cfg(target_os = "linux")]
    cases.iter().for_each(natively::check);
    carrick::check(cases);
}

mod carrick {
    use super::*;
    use ::carrick::{Counts, Error, LaunchSpec, Machine, Output, Stdio, System};
    use carrick_bare::{HangLimit, build_kernel, build_kernel_as};
    use carrick_ladder::run::{self, ANSWERS, InRoot, image_of, watched};
    use carrick_linux::{Features, Image};
    use carrick_linux_abi::{First, MountList, RootIs};
    use carrick_wire::End;
    use std::{ffi::CString, time::Duration};

    /// It has the toy beside Linux. As every kernel here it checks itself, unless somebody asks for tests of the one that ships.
    pub static BOTH: LazyLock<Vec<u8>> =
        LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
    /// As it ships.
    pub static SHIPS: LazyLock<Vec<u8>> = LazyLock::new(|| {
        let ships = "carrick-kernel-linux";
        build_kernel_as("release", ships, ships)
    });
    /// Far longer than any test takes.
    const LIMIT: HangLimit = HangLimit::secs(30);
    pub const ALL: Stdio = Stdio::Captured { most: 4 << 20 };

    /// What only a test or a check asks for is in the kernel that checks itself, and not in the one that ships. So this looks in
    /// both files for the names of its functions, and for what the idle check says.
    #[test]
    fn the_kernel_that_ships_has_nothing_for_tests() {
        // Whatever the other tests boot.
        let checked = build_kernel_as("checked", "carrick-ladder", "kernel-test");
        let has = |kernel: &[u8], name: &str| {
            let mut all = kernel.windows(name.len());
            all.any(|bytes| bytes == name.as_bytes())
        };
        for name in [
            "out_if_alone",
            "has_stack",
            "is_started",
            "a thread could run, and nobody has queued it",
            "lets_go_of_it",
        ] {
            assert!(has(&checked, name), "{name:?} has another name now");
            assert!(!has(&SHIPS, name), "{name:?} is in the kernel that ships");
        }
        #[cfg(not(carrick_planted))]
        assert!(
            !has(&SHIPS, "a host wait") && !has(&BOTH, "a host wait"),
            "the planted wait gate is in a build without planted mistakes"
        );
        #[cfg(carrick_planted)]
        assert!(
            has(&BOTH, "a host wait"),
            "the planted wait gate has another name now"
        );
    }
    /// It goes by this wall clock.
    pub fn machine_with(clock: impl Fn() -> SystemTime + Send + 'static) -> Machine {
        let machine = Machine::builder(System::from_kernel_file(BOTH.clone()));
        let machine = machine.memory(64 << 20).wall_clock(clock);
        watched(machine.start(LIMIT.time() / 2).expect("a machine"))
    }
    pub fn start(kernel: &[u8], seed: Option<[u8; 32]>) -> Machine {
        let machine = Machine::builder(System::from_kernel_file(kernel.to_vec()));
        let machine = match seed {
            Some(seed) => machine.seed(seed),
            None => machine,
        };
        let machine = machine.memory(64 << 20);
        watched(machine.start(LIMIT.time() / 2).expect("a machine"))
    }
    pub fn machine() -> Machine {
        start(&BOTH, None)
    }
    pub fn alone(test: impl FnOnce() + Send + 'static) {
        // A build that waits for another one isn't what the test is timed for.
        LazyLock::force(&BOTH);
        LazyLock::force(&SHIPS);
        carrick_bare::alone(LIMIT, test)
    }
    pub fn stop(machine: Machine) -> Counts {
        let stopped = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
        stopped.expect("both CPUs halt")
    }
    pub fn spec(file: &[u8], case: &Case) -> LaunchSpec {
        spec_with(Features::default(), file, case)
    }
    pub fn spec_with(features: Features, file: &[u8], case: &Case) -> LaunchSpec {
        // A machine keeps each image that it has seen.
        static ASKS: LazyLock<Image> = LazyLock::new(|| image(&FILE));
        let image = if *file == **FILE {
            ASKS.clone()
        } else {
            image(file)
        };
        let text = |all: &[String]| -> Vec<CString> {
            let all = all.iter().map(|one| CString::new(one.as_str()));
            all.collect::<Result<_, _>>().expect("no zeros")
        };
        let first = First {
            path: c"/asks",
            folder: c"/",
            features,
            root: RootIs::ReadOnly,
            mounts: MountList::default(),
        };
        LaunchSpec {
            stdout: match case.out {
                Out::Nowhere => Stdio::Null,
                Out::Bytes(_) | Out::Any(_) => ALL,
            },
            stderr: ALL,
            ..run::start(image, &first, &text(&case.args), &text(&case.env))
        }
    }
    /// It can become itself.
    fn image(file: &[u8]) -> Image {
        image_of(vec![InRoot {
            name: "asks".into(),
            runs: true,
            bytes: file.into(),
        }])
    }
    pub fn run(machine: &Machine, spec: LaunchSpec) -> Result<Output, Error> {
        machine.run(spec)?.wait_with_output()
    }
    pub fn runs(machine: &Machine, case: &Case) {
        let got = run(machine, spec(&FILE, case)).expect("it runs");
        assert!(!got.stdout.cut && !got.stderr.cut, "it wrote more");
        assert_eq!(got.end, End::from(case.status));
        let (out, err) = (got.stdout.bytes, got.stderr.bytes);
        is("carrick", case, &out, &err, case.status);
    }
    /// Each has a machine of its own.
    pub fn check_alone_on(cpus: u32, cases: Vec<Case>) {
        alone(move || {
            for case in &cases {
                let kernel = System::from_kernel_file(BOTH.clone());
                let machine = Machine::builder(kernel).cpus(cpus).memory(64 << 20);
                let machine = watched(machine.start(LIMIT.time() / 2).expect("a machine"));
                runs(&machine, case);
                stop(machine);
            }
        })
    }
    pub fn check(cases: Vec<Case>) {
        alone(move || {
            let machine = machine();
            cases.iter().for_each(|case| runs(&machine, case));
            stop(machine);
        })
    }
}

/// Where a program has put its foot. Each is a word for `asks`.
fn fault(word: impl Into<String>, signal: Signal) -> Case {
    // What it wrote before that still arrives.
    let before = good(LEN, 5);
    let mut case = Case::calls([(before, 5)]);
    case.args.push(word.into());
    case.status = Status::Signalled(signal);
    case
}
fn faults() -> Vec<Case> {
    let code = 0x40_0000;
    let data = *END - 16;
    let mut all = vec![
        fault("undefined", Signal::SIGILL),
        fault("breakpoint", Signal::SIGTRAP),
        fault("read:0", Signal::SIGSEGV),
        fault("write:0", Signal::SIGSEGV),
        fault("jump:0", Signal::SIGSEGV),
        fault("stack:0", Signal::SIGSEGV),
        fault(format!("read:{:x}", *END), Signal::SIGSEGV),
        fault(format!("write:{code:x}"), Signal::SIGSEGV),
        fault(format!("jump:{data:x}"), Signal::SIGSEGV),
        fault(format!("read:{KERNELS:x}"), Signal::SIGSEGV),
        fault(format!("jump:{KERNELS:x}"), Signal::SIGSEGV),
        fault("read:800000000000", Signal::SIGSEGV),
        fault("jump:800000000000", Signal::SIGSEGV),
    ];
    if X86 {
        all.extend([
            fault("privileged", Signal::SIGSEGV),
            fault("gate", Signal::SIGSEGV),
            fault("divide", Signal::SIGFPE),
            fault("float", Signal::SIGFPE),
            fault("step", Signal::SIGTRAP),
            // Both of these addresses are no addresses at all. Linux tells them apart by who used them.
            fault("read:8000000000000000", Signal::SIGSEGV),
            fault("stack:8000000000000000", Signal::SIGBUS),
        ])
    } else {
        all.extend([
            fault("privileged", Signal::SIGILL),
            // Neither is a multiple of what it should be.
            fault(format!("stack:{:x}", data + 8), Signal::SIGBUS),
            fault(format!("jump:{:x}", code + 2), Signal::SIGBUS),
        ])
    }
    all
}
/// It ends as real Linux would end it, and nobody else does.
#[test]
fn a_fault_ends_the_program() {
    everywhere(faults());
}

/// The program has this for `signal`, holds back those in `mask`, and then makes a mistake.
fn fault_with(signal: Signal, handler: u64, mask: u64, word: &str, ends: Signal) -> Case {
    let mut all = Steps::default();
    all.said_before(signal, handler, mask);
    let mut case = all.case();
    case.args.push(word.into());
    case.status = Status::Signalled(ends);
    case
}
/// Nobody has a handler there.
const HANDLER: u64 = 0x1111;
/// What a program has said about its signals doesn't save it, unless it has a handler for this one.
fn faults_without_a_handler() -> [Case; 3] {
    let (ours, other) = (Signal::SIGSEGV, Signal::SIGBUS);
    let held_back = 1 << (ours.get() - 1);
    [
        fault_with(ours, 1, 0, "read:0", ours),
        fault_with(ours, HANDLER, held_back, "read:0", ours),
        fault_with(other, HANDLER, 0, "read:0", ours),
    ]
}
#[test]
fn a_fault_cant_be_ignored() {
    everywhere(faults_without_a_handler());
}

/// Writes that run into a hole, and some that end before it: how many bytes are there, how many are asked for,
/// and the answer.
const HOLES: [(u64, u64, i64); 15] = {
    const P: u64 = PAGE as u64;
    [
        (0, 1, EFAULT),
        (1, 2, EFAULT),
        (8, 16, EFAULT),
        (P - 1, P + 1, EFAULT),
        (P, P + 1, 4096),
        (P, 2 * P, 4096),
        (P + 4, 5000, 4096),
        (5000, 9000, 4096),
        (2 * P, 2 * P + 1, 8192),
        (12000, 20000, 8192),
        (LEN, LEN + 1, LEN as i64),
        (8, 8, 8),
        (5000, 5000, 5000),
        (LEN, LEN, LEN as i64),
        (LEN - 1, LEN - 2, LEN as i64 - 2),
    ]
};
fn runs_into_a_hole((there, len, answer): (u64, u64, i64)) -> (Call, i64) {
    (good(there, len), answer)
}
/// A buffer goes in pieces of a page from its start, and each is taken whole or not at all.
///
/// Each has a pipe of its own. If an earlier write has left room in a pipe's last page, Linux may begin with the
/// odd bytes, so that 4097 are 1 and 4096. That depends on how far the reader is, so nobody can rely on it.
#[test]
fn a_write_stops_at_a_hole() {
    everywhere(HOLES.map(|hole| Case::calls([runs_into_a_hole(hole)])));
}
/// The program has something on both sides of a hole. What comes behind it is of no interest any more, nor is
/// what comes before it if that isn't a page.
#[test]
fn a_write_across_a_hole() {
    const P: u64 = PAGE as u64;
    let parts = parts();
    let hole = parts.windows(2).find(|two| two[0].1 < two[1].0);
    let (from, to) = hole.map(|two| (two[0].1, two[1].0)).expect("a hole");
    everywhere(
        [
            (P, 2 * P, P as i64),
            (8, P, EFAULT),
            (8, 8, EFAULT),
            (0, 8, EFAULT),
        ]
        .map(|(before, behind, answer)| Case {
            out: Out::Any(answer.max(0) as usize),
            ..Case::into_nothing(&[(
                write(1, from - before, before + (to - from) + behind),
                answer,
            )])
        }),
    );
}

/// The first mistake counts: the descriptor, then the buffer's place, then its bytes.
#[test]
fn a_call_with_two_mistakes_hears_of_the_first() {
    let bad = [
        0,
        3,
        0x3fff_ffff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        u64::MAX,
        1 << 31 | 1,
    ];
    let nowhere = [
        (*END, 1),
        (0, 1),
        (KERNELS, 1),
        (KERNELS, 0),
        (4096, u64::MAX),
        (*END - 1, 1),
    ];
    let descriptors = bad
        .into_iter()
        .flat_map(|fd| nowhere.map(|(at, len)| (write(fd, at, len), EBADF)));
    // Only the low half is a descriptor.
    let good = [1, 1 << 32 | 1, 1 << 63 | 1];
    let buffers = good.into_iter().flat_map(|fd| {
        [
            (write(fd, KERNELS, 1), EFAULT),
            (write(fd, KERNELS, 0), EFAULT),
            (write(fd, 4096, u64::MAX), EFAULT),
            (write(fd, 4096, 1 << 63), EFAULT),
            (write(fd, *END, 1), EFAULT),
            // Nothing to look at.
            (write(fd, *END, 0), 0),
            (write(fd, 0, 0), 0),
        ]
    });
    everywhere([Case::calls(descriptors), Case::calls(buffers)]);
}

/// Descriptor 1 is `/dev/null` for a program that nobody listens to.
#[test]
fn a_write_to_nowhere_looks_at_nothing() {
    everywhere([Case::into_nothing(&[
        (good(8, 8), 8),
        (good(8, 16), 16),
        (write(1, 0, 1), 1),
        (write(1, 4096, 1 << 40), 0x7fff_f000),
        (write(1, KERNELS, 1), EFAULT),
        (write(1, KERNELS, 0), EFAULT),
    ])]);
}

/// What one program does, one after the other, and what it hears each time.
#[derive(Default)]
struct Steps {
    words: Vec<String>,
    hears: Vec<i64>,
}
impl Steps {
    fn call<const N: usize>(&mut self, n: u32, args: [u64; N], answer: i64) {
        let args = args.map(|arg| format!(",{arg:x}")).concat();
        self.words.push(format!("call:{n:x}{args}"));
        self.hears.push(answer);
    }
    /// A record of the program's own.
    fn put(&mut self, at: u64, words: &[u64]) {
        let each = words.iter().zip((at..).step_by(8));
        let each = each.map(|(word, at)| format!("put:{at:x},{word:x}"));
        self.words.extend(each)
    }
    /// What is there now.
    fn finds(&mut self, at: u64, words: &[u64]) {
        for (word, at) in words.iter().zip((at..).step_by(8)) {
            self.words.push(format!("get:{at:x}"));
            self.hears.push(*word as i64);
        }
    }
    /// The program has this handler for `signal`, and holds back those in `mask` and no others.
    fn said_before(&mut self, signal: Signal, handler: u64, mask: u64) {
        const SETS: u64 = 2;
        self.put(*TAKES, &[handler, 0, 0, 0, mask]);
        let number = signal.get().into();
        self.call(host::SYS_RT_SIGACTION, [number, *TAKES, 0, 8], 0);
        self.call(host::SYS_RT_SIGPROCMASK, [SETS, *TAKES + 32, 0, 8], 0);
    }
    /// Its child does this and ends, and it hears this status. Then it goes on.
    fn child(&mut self, its: Steps, status: i64) {
        self.words.push(format!("child:{:x}", its.words.len()));
        self.words.extend(its.words);
        self.hears.extend(its.hears);
        self.hears.push(status)
    }
    /// It becomes itself, and the new program does the rest.
    fn again(&mut self) {
        self.words.push("again".to_owned())
    }
    fn case(self) -> Case {
        Case {
            err: self.hears.iter().map(|n| format!("{n}\n")).collect(),
            ..Case::asks(self.words)
        }
    }
}
/// Two places in the program's own buffer, for what a call takes and for what it gives back.
static TAKES: LazyLock<u64> = LazyLock::new(|| *END - 0x1000);
static GIVES: LazyLock<u64> = LazyLock::new(|| *END - 0x800);
/// In the kernel's half on both CPUs, so nothing can be there.
const BAD: u64 = 0xffff_8000_0000_0000;
/// Nothing that anybody would put there.
const JUNK: u64 = 0x1234_5678_9abc_def0;
/// No signal, no limit, and no way to change a mask.
const NONE: u64 = 9999;
const MINUS: u64 = u64::MAX;
const HIGH: u64 = 1 << 32;

/// sigaction(2). A program hears its own actions back, less what Linux doesn't keep of them.
#[test]
fn an_action_is_remembered() {
    let (new, old) = (*TAKES, *GIVES);
    let mut all = Steps::default();
    let act = |all: &mut Steps, signal, new, old, len, answer| {
        all.call(host::SYS_RT_SIGACTION, [signal, new, old, len], answer)
    };
    // Every bit of one that a program can set. Signals 9 and 19 can't be held back.
    let every = [MINUS; 4];
    let kept = [MINUS, 0xdc00_0807, MINUS, !(1 << 8 | 1 << 18)];
    let one = [0x1111, 0x0400_0004, 0x2222, 1 << 63 | 1];
    let ignore = [1, 0, 0, 2];
    all.put(old, &[JUNK; 5]);
    act(&mut all, 10, 0, old, 8, 0);
    all.finds(old, &[0, 0, 0, 0, JUNK]);
    // Each signal has its own, and only the low half of a number counts.
    for (signal, action, was) in [
        (10, every, [0; 4]),
        (12, one, [0; 4]),
        (64, ignore, [0; 4]),
        (1, one, [0; 4]),
        (HIGH | 10, one, kept),
        (12, [0; 4], one),
    ] {
        all.put(new, &action);
        act(&mut all, signal, new, old, 8, 0);
        all.finds(old, &was);
    }
    for (signal, now) in [(10, one), (12, [0; 4]), (64, ignore), (1, one), (2, [0; 4])] {
        act(&mut all, signal, 0, old, 8, 0);
        all.finds(old, &now);
    }
    // The old one may go where the new one came from.
    all.put(new, &ignore);
    act(&mut all, 10, new, new, 8, 0);
    all.finds(new, &one);
    act(&mut all, 10, 0, old, 8, 0);
    all.finds(old, &ignore);
    // Whoever only asks may name SIGKILL and SIGSTOP.
    for signal in [9, 19] {
        act(&mut all, signal, 0, old, 8, 0);
        all.finds(old, &[0; 4]);
        act(&mut all, signal, new, 0, 8, EINVAL);
    }
    // First the length, then the new one, then the signal.
    for len in [0, 7, 16, HIGH | 8] {
        act(&mut all, NONE, BAD, BAD, len, EINVAL);
    }
    act(&mut all, NONE, BAD, BAD, 8, EFAULT);
    act(&mut all, 9, BAD, BAD, 8, EFAULT);
    act(&mut all, 10, *END - 24, old, 8, EFAULT);
    for signal in [0, 65, NONE, MINUS, HIGH] {
        act(&mut all, signal, new, BAD, 8, EINVAL);
        act(&mut all, signal, 0, BAD, 8, EINVAL);
    }
    act(&mut all, 10, 0, old, 8, 0);
    all.finds(old, &ignore);
    // There is no place for the old one, but the new one holds.
    all.put(new, &one);
    act(&mut all, 10, new, BAD, 8, EFAULT);
    act(&mut all, 10, 0, old, 8, 0);
    all.finds(old, &one);
    everywhere([all.case()]);
}

/// Whoever runs the tests may ignore a signal, as `nohup` does with SIGHUP. No program on real Linux hears of that, or it would
/// answer something else than the record.
#[test]
#[cfg(target_os = "linux")]
fn a_program_ignores_no_signal_at_first() {
    let mut all = Steps::default();
    let asked = [libc::SIGHUP, libc::SIGUSR1, libc::SIGRTMAX()];
    for signal in asked {
        // SAFETY: nobody sends these to the tests, and each other test's program gets the default back too.
        let before = unsafe { libc::signal(signal, libc::SIG_IGN) };
        assert_ne!(before, libc::SIG_ERR, "{signal} can be ignored");
        all.call(host::SYS_RT_SIGACTION, [signal as u64, 0, *GIVES, 8], 0);
        all.finds(*GIVES, &[0; 4]);
    }
    natively::check(&all.case())
}

/// sigprocmask(2).
#[test]
fn a_mask_is_remembered() {
    let (new, old) = (*TAKES, *GIVES);
    let mut all = Steps::default();
    let mask = |all: &mut Steps, how, new, old, len, answer| {
        all.call(host::SYS_RT_SIGPROCMASK, [how, new, old, len], answer)
    };
    all.put(old, &[JUNK; 2]);
    mask(&mut all, NONE, 0, old, 8, 0);
    all.finds(old, &[0, JUNK]);
    const NEVER: u64 = 1 << 8 | 1 << 18;
    let mut now = 0;
    for (how, these, then) in [
        (0, 0b11, 0b11),
        (0, 0b110, 0b111),
        (1, 0b101, 0b010),
        (1, 0, 0b010),
        (2, 0b1100, 0b1100),
        (HIGH, 1 << 63, 1 << 63 | 0b1100),
        (0, MINUS, !NEVER),
        (1, NEVER, !NEVER),
        (2, NEVER, 0),
        (2, NEVER | 0b1000, 0b1000),
    ] {
        all.put(new, &[these]);
        mask(&mut all, how, new, old, 8, 0);
        all.finds(old, &[now]);
        now = then;
    }
    // Nothing new, so nobody looks at how.
    mask(&mut all, NONE, 0, new, 8, 0);
    all.finds(new, &[now]);
    // The old one may go where the new one came from.
    all.put(new, &[0b10]);
    mask(&mut all, 2, new, new, 8, 0);
    all.finds(new, &[now]);
    // First the length, then the new one, then how.
    for len in [0, 7, 16, HIGH | 8] {
        mask(&mut all, NONE, BAD, BAD, len, EINVAL);
        mask(&mut all, NONE, 0, 0, len, EINVAL);
    }
    mask(&mut all, NONE, BAD, BAD, 8, EFAULT);
    mask(&mut all, 0, *END - 4, 0, 8, EFAULT);
    for how in [3, NONE, MINUS] {
        mask(&mut all, how, new, BAD, 8, EINVAL);
    }
    mask(&mut all, NONE, 0, BAD, 8, EFAULT);
    mask(&mut all, NONE, 0, 0, 8, 0);
    mask(&mut all, 0, 0, old, 8, 0);
    all.finds(old, &[0b10]);
    // There is no place for the old one, but the new one holds.
    all.put(new, &[0b100]);
    mask(&mut all, 0, new, BAD, 8, EFAULT);
    mask(&mut all, 0, 0, old, 8, 0);
    all.finds(old, &[0b110]);
    everywhere([all.case()]);
}

/// Whoever holds SIGCHLD back finds it waiting after its child's end, also if by default nobody would hear of it. If the program
/// ignores the signal, nobody sends it at all. With that or with `SA_NOCLDWAIT` the child leaves nothing behind: wait(2).
#[test]
fn an_ignored_sigchld_isnt_kept() {
    const NOCLDWAIT: u64 = 2;
    const HANDLER: u64 = 0x1111;
    const IGNORED: u64 = 1;
    let its_bit = 1 << (Signal::SIGCHLD.get() - 1);
    let rows = [
        ([0, 0], 0, its_bit),
        ([HANDLER, 0], 0, its_bit),
        ([IGNORED, 0], ECHILD, 0),
        ([0, NOCLDWAIT], ECHILD, its_bit),
        ([HANDLER, NOCLDWAIT], ECHILD, its_bit),
        ([IGNORED, NOCLDWAIT], ECHILD, 0),
    ];
    let ends = |([handler, flags], status, waits): ([u64; 2], i64, u64)| {
        let (new, old) = (*TAKES, *GIVES);
        let mut all = Steps::default();
        all.put(new, &[its_bit, handler, flags, 0, 0]);
        all.call(host::SYS_RT_SIGPROCMASK, [0, new, 0, 8], 0);
        let number = Signal::SIGCHLD.get().into();
        all.call(host::SYS_RT_SIGACTION, [number, new + 8, 0, 8], 0);
        all.child(Steps::default(), status);
        all.call(host::SYS_RT_SIGPENDING, [old, 8], 0);
        all.finds(old, &[waits]);
        all.case()
    };
    everywhere(rows.map(ends))
}

/// sigaltstack(2). The three words are where the stack is, its flags, and how long it is.
#[test]
fn another_stack_is_remembered() {
    const DISABLED: [u64; 3] = [0, 2, 0];
    const DISARMS: u64 = 0x8000_0000;
    let shortest = if X86 { 2048 } else { 5120 };
    let (new, old) = (*TAKES, *GIVES);
    let ask =
        |all: &mut Steps, new, old, answer| all.call(host::SYS_SIGALTSTACK, [new, old], answer);
    let mut all = Steps::default();
    all.put(old, &[JUNK; 4]);
    ask(&mut all, 0, old, 0);
    all.finds(old, &[0, 2, 0, JUNK]);
    let mut now = DISABLED;
    // The program itself isn't on any of these.
    for (words, then) in [
        ([0x1000, 0, shortest], [0x1000, 0, shortest]),
        ([0x1000, 1, 1 << 16], [0x1000, 0, 1 << 16]),
        // Whatever is above the flags' 32 bits is a gap.
        ([0, HIGH, 1 << 16], [0, 0, 1 << 16]),
        ([BAD, DISARMS, 1 << 16], [BAD, DISARMS, 1 << 16]),
        ([1, DISARMS | 1, 1 << 40], [1, DISARMS, 1 << 40]),
        // Nothing is left of the place then, and nobody looks at the length.
        ([0x1000, 2, 1], DISABLED),
        ([0x1000, 0, 1 << 16], [0x1000, 0, 1 << 16]),
        ([0x1000, DISARMS | 2, 1 << 16], [0, DISARMS | 2, 0]),
        ([0x2000, 0, shortest], [0x2000, 0, shortest]),
    ] {
        all.put(new, &words);
        ask(&mut all, new, old, 0);
        all.finds(old, &now);
        now = then;
    }
    // The old one may go where the new one came from.
    let last = [0x3000, DISARMS, 1 << 16];
    all.put(new, &last);
    ask(&mut all, new, new, 0);
    all.finds(new, &now);
    // First the new one, then its flags, then its length, then the place for the old one.
    ask(&mut all, BAD, BAD, EFAULT);
    ask(&mut all, *END - 16, old, EFAULT);
    for flags in [3, 4, DISARMS | 3, 0x4000_0000, 0xffff_ffff] {
        all.put(new, &[0x1000, flags, 0]);
        ask(&mut all, new, BAD, EINVAL);
    }
    for len in [0, 1, shortest - 1] {
        all.put(new, &[0x1000, 0, len]);
        ask(&mut all, new, BAD, ENOMEM);
    }
    ask(&mut all, 0, old, 0);
    all.finds(old, &last);
    // There is no place for the old one, but the new one holds.
    all.put(new, &[0x4000, 0, 1 << 16]);
    ask(&mut all, new, BAD, EFAULT);
    ask(&mut all, 0, old, 0);
    all.finds(old, &[0x4000, 0, 1 << 16]);

    // All of the user half, so the program is on it, and nobody may change it then. A mistake in the new one comes later,
    // but for its place.
    let mut on_it = Steps::default();
    let whole = if X86 { 1 << 47 } else { 1 << 48 };
    on_it.put(new, &[1, 0, whole]);
    ask(&mut on_it, new, old, 0);
    on_it.finds(old, &DISABLED);
    for words in [
        [1, 0, whole],
        [0x1000, 0, 1 << 16],
        [0, 2, 0],
        [0, 99, 0],
        [0, 0, 0],
    ] {
        on_it.put(new, &words);
        ask(&mut on_it, new, old, EPERM);
        ask(&mut on_it, new, BAD, EPERM);
    }
    ask(&mut on_it, BAD, old, EFAULT);
    on_it.finds(old, &DISABLED);
    ask(&mut on_it, 0, old, 0);
    on_it.finds(old, &[1, 1, whole]);

    // Unless it's one that a handler takes away as it begins.
    let mut disarmed = Steps::default();
    let whole = [1, DISARMS, whole];
    disarmed.put(new, &whole);
    ask(&mut disarmed, new, old, 0);
    ask(&mut disarmed, new, old, 0);
    disarmed.finds(old, &whole);
    everywhere([all.case(), on_it.case(), disarmed.case()]);
}

/// get_robust_list(2) has both calls.
#[test]
fn a_robust_list_is_remembered() {
    let (head, len) = (*TAKES, *GIVES);
    let mut all = Steps::default();
    let set = |all: &mut Steps, head, len, answer| {
        all.call(host::SYS_SET_ROBUST_LIST, [head, len], answer)
    };
    let get = |all: &mut Steps, who, head, len, answer| {
        all.call(host::SYS_GET_ROBUST_LIST, [who, head, len], answer)
    };
    all.put(head, &[JUNK; 2]);
    all.put(len, &[JUNK; 2]);
    get(&mut all, 0, head, len, 0);
    all.finds(head, &[0, JUNK]);
    all.finds(len, &[24, JUNK]);
    // Nobody looks where it is. Linux 6.12.115 remembers the last 4095 numbers too, but then takes each for an error when it's
    // asked. Here they are numbers like all others.
    for at in [head, 1, BAD, MINUS - 4095, 0, 0x1234] {
        set(&mut all, at, 24, 0);
        get(&mut all, HIGH, head, len, 0);
        all.finds(head, &[at]);
    }
    for bad in [0, 23, 25, HIGH | 24, MINUS] {
        set(&mut all, head, bad, EINVAL);
    }
    // Who comes first, then the length, then the head. Whether there is a thread with a good number is for `order.rs`.
    for nobody in [MINUS, 1 << 31] {
        get(&mut all, nobody, BAD, BAD, ESRCH);
    }
    all.put(head, &[JUNK]);
    get(&mut all, 0, head, BAD, EFAULT);
    all.finds(head, &[JUNK]);
    all.put(len, &[JUNK]);
    get(&mut all, 0, BAD, len, EFAULT);
    all.finds(len, &[24]);
    get(&mut all, 0, head, len, 0);
    all.finds(head, &[0x1234]);
    everywhere([all.case()]);
}

/// prlimit(2), with limits that any program may set for itself. Each is the soft one and the hard one.
#[test]
fn a_limit_is_remembered() {
    const STACK: u64 = 3;
    const CORE: u64 = 4;
    const FILES: u64 = 7;
    let (new, old) = (*TAKES, *GIVES);
    let mut all = Steps::default();
    let ask = |all: &mut Steps, who, what, new, old, answer| {
        all.call(host::SYS_PRLIMIT64, [who, what, new, old], answer)
    };
    let holds = |all: &mut Steps, what, limit: [u64; 2]| {
        ask(all, 0, what, 0, old, 0);
        all.finds(old, &limit)
    };
    // They may be raised up to the hard one, which only goes down.
    all.put(old, &[JUNK; 3]);
    for limit in [
        [0x2000, 0x8000],
        [0x8000, 0x8000],
        [0, 0x4000],
        [0x4000, 0x4000],
    ] {
        all.put(new, &limit);
        ask(&mut all, 0, CORE, new, 0, 0);
        holds(&mut all, CORE, limit);
    }
    all.finds(old + 16, &[JUNK]);
    // Each has its own.
    for (what, limit) in [
        (FILES, [20, 100]),
        (STACK, [1 << 20, 1 << 22]),
        (HIGH | CORE, [1, 2]),
    ] {
        all.put(new, &limit);
        ask(&mut all, HIGH, what, new, 0, 0);
    }
    for (what, limit) in [
        (FILES, [20, 100]),
        (STACK, [1 << 20, 1 << 22]),
        (CORE, [1, 2]),
    ] {
        holds(&mut all, what, limit);
    }
    // The old one may go where the new one came from.
    all.put(new, &[0, 1]);
    ask(&mut all, 0, CORE, new, new, 0);
    all.finds(new, &[1, 2]);
    // First the new one, then who, then what, and only then what is in the new one. Whether there is a process with a good
    // number is for `order.rs`.
    ask(&mut all, MINUS, NONE, BAD, BAD, EFAULT);
    for who in [MINUS, 1 << 31] {
        ask(&mut all, who, NONE, new, BAD, ESRCH);
        ask(&mut all, who, CORE, 0, 0, ESRCH);
    }
    for what in [16, NONE, MINUS] {
        ask(&mut all, 0, what, new, BAD, EINVAL);
        ask(&mut all, 0, what, 0, 0, EINVAL);
    }
    for (limit, answer) in [
        ([1, 0], EINVAL),
        ([MINUS, 5], EINVAL),
        ([0, 2], EPERM),
        ([MINUS, MINUS], EPERM),
    ] {
        all.put(new, &limit);
        ask(&mut all, 0, CORE, new, BAD, answer);
    }
    holds(&mut all, CORE, [0, 1]);
    for what in 0..16 {
        ask(&mut all, 0, what, 0, 0, 0);
    }
    // There is no place for the old one, but the new one holds.
    all.put(new, &[1, 1]);
    ask(&mut all, 0, CORE, new, BAD, EFAULT);
    holds(&mut all, CORE, [1, 1]);
    // More CPU time than anybody ever has, and fewer processes than there are. The second isn't for root: getrlimit(2).
    for (what, limit) in [(0, [1 << 32, 1 << 33]), (6, [0, 9])] {
        all.put(new, &limit);
        ask(&mut all, 0, what, new, 0, 0);
        holds(&mut all, what, limit);
    }
    everywhere([all.case()]);
}
/// `RLIMIT_NOFILE` in getrlimit(2). The soft limit is one more than the highest number that a program may get, and as many
/// can be in a list for `poll`. A descriptor that is there already stays.
#[test]
fn a_limit_on_descriptors_holds() {
    const FILES: u64 = 7;
    const DUP_FROM: u64 = 0;
    const FLAGS: u64 = 1;
    let (new, list) = (*TAKES, *GIVES);
    let no_time = new + 16;
    let mut all = Steps::default();
    all.put(no_time, &[0, 0]);
    // No descriptor in any of them.
    all.put(list, &[0xffff_ffff; 8]);
    let limit = |all: &mut Steps, soft| {
        all.put(new, &[soft, 9]);
        all.call(host::SYS_PRLIMIT64, [0, FILES, new, 0], 0)
    };
    let dup = |all: &mut Steps, answer| all.call(host::SYS_DUP, [0], answer);
    let over = |all: &mut Steps, to, answer| all.call(host::SYS_DUP3, [0, to, 0], answer);
    let above =
        |all: &mut Steps, from, answer| all.call(host::SYS_FCNTL, [0, DUP_FROM, from], answer);
    let polls =
        |all: &mut Steps, n, answer| all.call(host::SYS_PPOLL, [list, n, no_time, 0, 8], answer);
    limit(&mut all, 5);
    for answer in [3, 4, EMFILE] {
        dup(&mut all, answer)
    }
    over(&mut all, 4, 4);
    over(&mut all, 5, EBADF);
    above(&mut all, 4, EMFILE);
    above(&mut all, 5, EINVAL);
    polls(&mut all, 5, 0);
    polls(&mut all, 6, EINVAL);
    // 3 and 4 are above it now. They stay, and once they are closed nobody gets them again.
    limit(&mut all, 3);
    all.call(host::SYS_FCNTL, [4, FLAGS], 0);
    over(&mut all, 4, EBADF);
    all.call(host::SYS_CLOSE, [4], 0);
    dup(&mut all, EMFILE);
    limit(&mut all, 0);
    dup(&mut all, EMFILE);
    polls(&mut all, 0, 0);
    polls(&mut all, 1, EINVAL);
    limit(&mut all, 9);
    dup(&mut all, 4);
    above(&mut all, 8, 8);
    everywhere([all.case()]);
}

/// Where Linux 6.12 and 7.0 answer `mremap` differently, carrick does as 6.12 does. And a hint that is too low is a mistake, as it is on
/// x86-64 (docs/linux.md). A record has to be right on every Linux, so `remaps` can't ask any of this. If the tests run on 6.12 and
/// x86-64, that Linux is asked too.
#[test]
fn mremap_is_as_on_linux_6_12() {
    const P: u64 = PAGE as u64;
    const EIB: u64 = 1 << 60;
    const READ: u64 = 1;
    const READ_WRITE: u64 = 3;
    const SHARED: u64 = 1;
    const PRIVATE: u64 = 2;
    const FIXED_ANONYMOUS: u64 = 0x30;
    const MAY_MOVE: u64 = 1;
    const TO: u64 = 1 | 2;
    const DONT_UNMAP: u64 = 1 | 4;
    const DATA: u64 = 2;
    const ADDRESSES: u64 = 9;
    /// Far more pages than the program has by itself.
    const MANY: u64 = 1000;
    const ENOMEM: i64 = -12;
    /// Where nobody else has anything, each far from the next.
    fn place(n: u64) -> u64 {
        (1 << 40) + (n << 32)
    }
    fn map(all: &mut Steps, at: u64, pages: u64, rights: u64, kind: u64) {
        let args = [at, pages * P, rights, kind | FIXED_ANONYMOUS, MINUS, 0];
        all.call(host::SYS_MMAP, args, at as i64)
    }
    fn unmap(all: &mut Steps, at: u64, pages: u64) {
        all.call(host::SYS_MUNMAP, [at, pages * P], 0)
    }
    fn limit(all: &mut Steps, what: u64, bytes: u64) {
        all.put(*TAKES, &[bytes, MINUS]);
        all.call(host::SYS_PRLIMIT64, [0, what, *TAKES, 0], 0)
    }
    let mut all = Steps::default();
    let remap = |all: &mut Steps, args: [u64; 5], answer: i64| {
        all.call(host::SYS_MREMAP, args, answer);
    };

    // Nothing is there, and that comes first.
    let (nothing, to) = (place(0), place(1));
    for (new, flags, to) in [
        (P, TO, nothing),
        (P, TO, to + 1),
        (P, TO, KERNELS),
        (EIB, MAY_MOVE, 0),
        (EIB, TO, to),
    ] {
        remap(&mut all, [nothing, P, new, flags, to], EFAULT)
    }
    // More than any program can have. As long as it was is always right, and more than that is more than there is memory.
    let (at, shared) = (place(2), place(3));
    map(&mut all, at, 2, READ_WRITE, PRIVATE);
    map(&mut all, shared, 1, READ_WRITE, SHARED);
    for (from, old, new, flags, answer) in [
        (at, EIB, EIB, 0, at as i64),
        (at, EIB, EIB, MAY_MOVE, at as i64),
        (at, EIB, 2 * EIB, MAY_MOVE, EFAULT),
        (at, 2 * P, EIB, 0, ENOMEM),
        (at, 2 * P, EIB, MAY_MOVE, ENOMEM),
        (at, 2 * P, 0u64.wrapping_sub(P), MAY_MOVE, ENOMEM),
        (shared, 0, EIB, MAY_MOVE, ENOMEM),
    ] {
        remap(&mut all, [from, old, new, flags, 0], answer)
    }
    // On arm64, Linux takes that for no hint.
    remap(&mut all, [at, 2 * P, 2 * P, DONT_UNMAP, P], EPERM);
    unmap(&mut all, at, 2);

    // What is at the new place makes room first, and only then come the limits. Of the data only what was some makes room.
    let (at, to) = (place(4), place(5));
    let goes = to as i64;
    for (what, most, rights, answer) in [
        (ADDRESSES, MANY + 600, READ_WRITE, goes),
        (ADDRESSES, MANY + 600, READ, goes),
        (DATA, MANY + 600, READ_WRITE, goes),
        // Room for what comes, but not for the program's own data beside that.
        (DATA, MANY, READ, ENOMEM),
    ] {
        map(&mut all, at, 3, READ_WRITE, PRIVATE);
        map(&mut all, to, MANY, rights, PRIVATE);
        limit(&mut all, what, most * P);
        remap(&mut all, [at, 3 * P, MANY * P, TO, to], answer);
        limit(&mut all, what, MINUS);
        unmap(&mut all, at, 3);
        unmap(&mut all, to, MANY);
    }
    // A second place for shared memory, over something else and over itself.
    map(&mut all, at, MANY, READ_WRITE, SHARED);
    map(&mut all, to, MANY, READ_WRITE, PRIVATE);
    limit(&mut all, ADDRESSES, (2 * MANY + 600) * P);
    remap(&mut all, [at, 0, MANY * P, TO, to], goes);
    limit(&mut all, ADDRESSES, P);
    remap(&mut all, [at, 0, P, TO, at], EFAULT);

    let case = all.case();
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease");
        let release = release.expect("Linux says which one it is");
        if release.starts_with("6.12.") {
            natively::check(&case)
        }
    }
    carrick::check(vec![case]);
}

/// umask(2). It always answers the one before.
#[test]
fn a_umask_is_remembered() {
    let mut all = Steps::default();
    let mut now = 0o22;
    for (new, then) in [
        (0o777, 0o777),
        (0, 0),
        (MINUS, 0o777),
        (0o1027, 0o027),
        (HIGH | 1, 1),
        (0o22, 0o22),
        (0, 0),
    ] {
        all.call(host::SYS_UMASK, [new], now);
        now = then;
    }
    everywhere([all.case()]);
}

/// Whatever a program has said before a fork, its child has too, but for the robust list: fork(2), umask(2), getrlimit(2),
/// sigaltstack(2). And each has a copy: what the child says then, its parent never hears.
///
/// The child has as many descriptors as its own limit allows. `a_child_has_a_copy_of_what_its_parent_said` has the same on the
/// fake CPU.
#[test]
fn a_child_begins_as_its_parent_is() {
    const TERM: u64 = 15;
    let (new, old) = (*TAKES, *GIVES);
    let its_action = [0x1111, 0x0400_0004, 0x2222, 2];
    let stack = [new, 0, 1 << 16];
    let limits = [(4, [5, 6]), (7, [4, 9]), (3, [1 << 20, 2 << 20])];
    let dup = |all: &mut Steps, answer| all.call(host::SYS_DUP, [0], answer);
    let holds = |robust| {
        let mut all = Steps::default();
        all.call(host::SYS_RT_SIGACTION, [TERM, 0, old, 8], 0);
        all.finds(old, &its_action);
        all.call(host::SYS_RT_SIGPROCMASK, [0, 0, old, 8], 0);
        all.finds(old, &[1 << 9]);
        all.call(host::SYS_SIGALTSTACK, [0, old], 0);
        all.finds(old, &stack);
        for (what, limit) in limits {
            all.call(host::SYS_PRLIMIT64, [0, what, 0, old], 0);
            all.finds(old, &limit);
        }
        all.call(host::SYS_GET_ROBUST_LIST, [0, old, old + 8], 0);
        all.finds(old, &[robust, 24]);
        all.call(host::SYS_UMASK, [0o77], 0o77);
        dup(&mut all, EMFILE);
        all
    };
    let mut all = Steps::default();
    all.put(new, &its_action);
    all.call(host::SYS_RT_SIGACTION, [TERM, new, 0, 8], 0);
    all.put(new, &[1 << 9]);
    all.call(host::SYS_RT_SIGPROCMASK, [0, new, 0, 8], 0);
    all.put(new, &stack);
    all.call(host::SYS_SIGALTSTACK, [new, 0], 0);
    for (what, limit) in limits {
        all.put(new, &limit);
        all.call(host::SYS_PRLIMIT64, [0, what, new, 0], 0);
    }
    all.call(host::SYS_SET_ROBUST_LIST, [new, 24], 0);
    all.call(host::SYS_UMASK, [0o77], 0o22);
    dup(&mut all, 3);

    let mut child = holds(0);
    child.put(new, &[0; 4]);
    child.call(host::SYS_RT_SIGACTION, [TERM, new, 0, 8], 0);
    child.put(new, &[1 << 9]);
    child.call(host::SYS_RT_SIGPROCMASK, [1, new, 0, 8], 0);
    child.put(new, &[0, 2, 0]);
    child.call(host::SYS_SIGALTSTACK, [new, 0], 0);
    for (what, _) in limits {
        child.put(new, &[5, 5]);
        child.call(host::SYS_PRLIMIT64, [0, what, new, 0], 0);
    }
    child.call(host::SYS_SET_ROBUST_LIST, [old, 24], 0);
    child.call(host::SYS_UMASK, [0], 0o77);
    dup(&mut child, 4);
    dup(&mut child, EMFILE);
    all.child(child, 0);

    let mut after = holds(new);
    all.words.append(&mut after.words);
    all.hears.append(&mut after.hears);
    everywhere([all.case()]);
}
/// execve(2), sigaltstack(2) and get_robust_list(2): what goes with the old program, and what stays. A handler goes, because it
/// was in the old one's memory. The man pages don't say that an ignored signal loses its flags and its mask, but Linux does it.
///
/// The new program has as many descriptors as its limit allows.
#[test]
fn a_new_program_keeps_what_linux_lets_it_keep() {
    const FLAGS: u64 = 0x5c00_0007;
    let (new, old) = (*TAKES, *GIVES);
    let actions = [
        (Signal::SIGTERM, HANDLER, 0),
        (Signal::SIGUSR1, 1, 1),
        (Signal::SIGUSR2, 0, 0),
    ];
    let stack = [new, 0, 1 << 16];
    let limits = [(4, [5, 6]), (7, [4, 9]), (3, [1 << 20, 2 << 20])];
    let mut all = Steps::default();
    for (signal, handler, _) in actions {
        all.put(new, &[handler, FLAGS, 0x2222, 4]);
        let number = signal.get().into();
        all.call(host::SYS_RT_SIGACTION, [number, new, 0, 8], 0);
    }
    all.put(new, &[1 << 9]);
    all.call(host::SYS_RT_SIGPROCMASK, [0, new, 0, 8], 0);
    all.put(new, &stack);
    all.call(host::SYS_SIGALTSTACK, [new, 0], 0);
    for (what, limit) in limits {
        all.put(new, &limit);
        all.call(host::SYS_PRLIMIT64, [0, what, new, 0], 0);
    }
    all.call(host::SYS_SET_ROBUST_LIST, [new, 24], 0);
    all.call(host::SYS_UMASK, [0o77], 0o22);
    all.call(host::SYS_DUP, [0], 3);

    all.again();
    for (signal, _, handler) in actions {
        let number = signal.get().into();
        all.call(host::SYS_RT_SIGACTION, [number, 0, old, 8], 0);
        all.finds(old, &[handler, 0, 0, 0]);
    }
    all.call(host::SYS_RT_SIGPROCMASK, [0, 0, old, 8], 0);
    all.finds(old, &[1 << 9]);
    all.call(host::SYS_SIGALTSTACK, [0, old], 0);
    // SS_DISABLE
    all.finds(old, &[0, 2, 0]);
    for (what, limit) in limits {
        all.call(host::SYS_PRLIMIT64, [0, what, 0, old], 0);
        all.finds(old, &limit);
    }
    all.call(host::SYS_GET_ROBUST_LIST, [0, old, old + 8], 0);
    all.finds(old, &[0, 24]);
    all.call(host::SYS_UMASK, [0], 0o77);
    all.call(host::SYS_DUP, [0], EMFILE);
    everywhere([all.case()]);
}
/// The other stack goes with the old program, and one of its flags stays: whether a handler takes the stack away as it begins.
/// sigaltstack(2) says nothing about that, but Linux does it, however often a program becomes another one.
#[test]
fn a_new_program_has_one_flag_of_the_old_stack() {
    const DISARMS: u64 = 0x8000_0000;
    const DISABLED: u64 = 2;
    let (new, old) = (*TAKES, *GIVES);
    let long = 1 << 16;
    let cases = [
        // What the old program says, one after the other, and the flags that the next one finds.
        (&[[new, 0, long]][..], DISABLED),
        (&[[new, DISARMS, long]], DISARMS | DISABLED),
        (&[[new, DISARMS | 1, long]], DISARMS | DISABLED),
        (&[[0, DISARMS | DISABLED, 0]], DISARMS | DISABLED),
        // Only the last one counts.
        (&[[new, DISARMS, long], [new, 0, long]], DISABLED),
        (&[[new, DISARMS, long], [0, DISABLED, 0]], DISABLED),
    ];
    everywhere(cases.map(|(said, flags)| {
        let mut all = Steps::default();
        for stack in said {
            all.put(new, stack);
            all.call(host::SYS_SIGALTSTACK, [new, 0], 0);
        }
        for _ in 0..2 {
            all.again();
            all.put(old, &[JUNK; 3]);
            all.call(host::SYS_SIGALTSTACK, [0, old], 0);
            all.finds(old, &[0, flags, 0]);
        }
        all.case()
    }))
}
/// A new program reads what the old one has written into a pipe: execve(2), pipe(7). The end that is there still has no
/// close-on-exec, and the other one has. So nobody can write any more, and the reader comes to the end.
#[test]
fn a_new_program_has_the_pipe_of_the_old_one() {
    const CLOSES_ON_EXEC: u64 = 0o2_000_000;
    const SET_MARK: u64 = 2;
    const GET_MARK: u64 = 1;
    let (new, old) = (*TAKES, *GIVES);
    let mut all = Steps::default();
    let pipe = |all: &mut Steps, flags, out: u64, into: u64| {
        all.call(host::SYS_PIPE2, [new, flags], 0);
        all.finds(new, &[into << 32 | out])
    };
    pipe(&mut all, 0, 3, 4);
    pipe(&mut all, CLOSES_ON_EXEC, 5, 6);
    all.put(new, &[JUNK]);
    all.call(host::SYS_WRITE, [4, new, 8], 8);
    all.call(host::SYS_FCNTL, [4, SET_MARK, 1], 0);

    all.again();
    all.call(host::SYS_FCNTL, [3, GET_MARK], 0);
    for closed in [4, 5, 6] {
        all.call(host::SYS_FCNTL, [closed, GET_MARK], EBADF);
    }
    all.call(host::SYS_READ, [3, old, 100], 8);
    all.finds(old, &[JUNK]);
    all.call(host::SYS_READ, [3, old, 100], 0);
    everywhere([all.case()]);
}
/// A child has the handlers of its parent, and what it says about its signals doesn't save it either.
#[test]
fn a_childs_fault_ends_only_the_child() {
    let mut all = Steps::default();
    let segv = Signal::SIGSEGV;
    for (handler, held_back) in [(0, 0), (1, 0), (HANDLER, 1 << (segv.get() - 1))] {
        all.said_before(segv, handler, held_back);
        let mut child = Steps::default();
        child.words.push("read:0".to_owned());
        all.child(child, segv.get().into());
    }
    everywhere([all.case()]);
}

/// What it finds there, in the order in which the test below asks.
fn has_its_first_stack(who: &str, case: &Case, [out, err]: [&[u8]; 2]) {
    let strings = case.args.iter().chain(&case.env).map(String::as_str);
    let cpu = if X86 { "x86_64" } else { "aarch64" };
    let want: Vec<_> = strings.chain([cpu]).collect();
    let out = String::from_utf8_lossy(out);
    assert_eq!(out.lines().collect::<Vec<_>>(), want, "{who}'s strings");

    let err = String::from_utf8_lossy(err);
    let mut numbers = err
        .lines()
        .map(|n| n.parse::<i64>().expect("a number") as u64);
    let mut vector = BTreeMap::new();
    while let Some(key @ 1..) = numbers.next() {
        vector.insert(key, numbers.next().expect("each key has a value"));
    }
    let program = program();
    let (headers, count) = program.headers();
    let headers = headers.expect("they are in its memory").get();
    for (key, value) in [
        (AuxKey::PHDR, headers),
        (AuxKey::PHENT, 56),
        (AuxKey::PHNUM, count.into()),
        (AuxKey::PAGESZ, PAGE as u64),
        (AuxKey::BASE, 0),
        (AuxKey::FLAGS, 0),
        (AuxKey::ENTRY, program.entry.get()),
        (AuxKey::CLKTCK, 100),
        (AuxKey::SECURE, 0),
    ] {
        let there = vector.get(&key.0).copied();
        assert_eq!(there, Some(value), "what {who} says for {key:?}");
    }
    // And then what the CPU itself says, or on arm64 whoever answers for it.
    let mut can = *vector
        .get(&AuxKey::HWCAP.0)
        .expect("each CPU can do something");
    let mut next = || numbers.next().expect("the CPU answers");
    let same = if X86 {
        next()
    } else {
        // The bits that `carrick_linux_abi` knows, and its `tests/arm64_cpu.rs` has their names.
        can &= 0x9fb;
        let [features, instructions] = [next(), next()];
        let has = |register: u64, shift: u32, level| {
            let there = register >> shift & 0xf;
            there != 0xf && there >= level
        };
        let all = [
            (0, has(features, 16, 0)),
            (1, has(features, 20, 0)),
            (3, has(instructions, 4, 1)),
            (4, has(instructions, 4, 2)),
            (5, has(instructions, 8, 1)),
            (6, has(instructions, 12, 1)),
            (7, has(instructions, 16, 1)),
            (8, has(instructions, 20, 2)),
            (11, true),
        ];
        let bits = all.iter().filter(|(_, there)| *there);
        bits.fold(0, |bits, (bit, _)| bits | 1 << bit)
    };
    assert_eq!(can, same, "what {who} says that the CPU can do");
}
/// What a program that was really started finds on its first stack, less the 16 random bytes: getauxval(3). `tests/stack.rs`
/// in `carrick-linux-abi` compares many more stacks with those of real Linux, but only as bytes.
#[test]
fn the_first_stack_is_linuxs() {
    let both = ["args", "env", "vector", "named:f"];
    let cpu: &[&str] = if X86 {
        &["features"]
    } else {
        // `ID_AA64PFR0_EL1` and `ID_AA64ISAR0_EL1`.
        &["id:c020", "id:c030"]
    };
    let words = both.iter().chain(cpu);
    let case = Case {
        env: vec!["A=1".to_owned(), "B=".to_owned()],
        ..Case::asks(words)
    };
    #[cfg(target_os = "linux")]
    if let Some(mut asks) = natively::command(&case) {
        let got = asks.output().expect("Linux runs it");
        has_its_first_stack("Linux", &case, [&got.stdout, &got.stderr]);
    }
    carrick::alone(move || {
        let machine = carrick::machine();
        let got = carrick::run(&machine, carrick::spec(&FILE, &case)).expect("it runs");
        let said = [&*got.stdout.bytes, &got.stderr.bytes];
        has_its_first_stack("carrick", &case, said);
        carrick::stop(machine);
    })
}

/// An arm64 program reads what its CPU is from registers that only a kernel may read. Linux answers in the CPU's place, for
/// some of them. Any other, and a write to any, is a mistake.
#[cfg(target_arch = "aarch64")]
mod arm64_cpu {
    use super::*;

    fn answered() -> impl Iterator<Item = u32> {
        [0xc000, 0xc005, 0xc006].into_iter().chain(0xc010..0xc040)
    }
    /// A child does this, and then its parent says how it ended.
    fn refused(word: String) -> [String; 2] {
        ["child:1".to_owned(), word]
    }
    #[test]
    fn linux_answers_for_the_cpu() {
        let all = (0xc000..0xc080).chain(0xc800..0xc880);
        let refuses = |register: &u32| !answered().any(|other| other == *register);
        // The answer to these goes nowhere, and the program goes on.
        let into_nothing = answered().map(|register| format!("id-nowhere:{register:x}"));
        let reads = all
            .filter(refuses)
            .map(|register| format!("id:{register:x}"));
        let writes = answered().map(|register| format!("id-write:{register:x}"));
        let mistakes: Vec<_> = reads.chain(writes).collect();
        let killed = format!("{}\n", Signal::SIGILL.get());
        let case = Case {
            err: "0\n".repeat(answered().count()) + &killed.repeat(mistakes.len()),
            ..Case::asks(into_nothing.chain(mistakes.into_iter().flat_map(refused)))
        };
        everywhere([case]);
    }
    /// Here it isn't as on Linux: every host says the same.
    #[test]
    fn every_host_has_the_same_cpu() {
        use carrick_arch::IdRegister;
        let says = |register| carrick_linux_abi::arm64_id(IdRegister(register));
        let says = |register| format!("{}\n", says(register).expect("an answer") as i64);
        let case = Case {
            err: answered().map(says).collect(),
            ..Case::asks(answered().map(|register| format!("id:{register:x}")))
        };
        carrick::check(vec![case]);
    }
    /// And every host does what these instructions do on real Linux.
    #[test]
    fn what_a_program_is_told_of_works() {
        /// The checksum of eight bytes, one bit at a time.
        fn checksum(polynomial: u32, start: u32, bytes: u64) -> u32 {
            (0..64).fold(start, |sum, bit| {
                let odd = (sum ^ (bytes >> bit) as u32) & 1 == 1;
                sum >> 1 ^ if odd { polynomial } else { 0 }
            })
        }
        /// A product without carries. The low half comes first.
        fn product(one: u64, other: u64) -> [u64; 2] {
            let bits = (0..64).filter(|bit| other >> bit & 1 == 1);
            let all = bits.fold(0, |all, bit| all ^ u128::from(one) << bit);
            [all as u64, (all >> 64) as u64]
        }
        // As the standard writes them, and the program reads them as numbers.
        let bytes = |one: u64, other: u64| [one, other].map(u64::swap_bytes);
        let there = [0x0123_4567_89ab_cdef_u64, 0xfedc_ba98_7654_3210];
        let given = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];
        // The two polynomials with their bits reversed: Ethernet's and Castagnoli's.
        let first = checksum(0xedb8_8320, u32::MAX, given[0]);
        let second = checksum(0x82f6_3b78, first, given[0]);
        let comes = [
            ("uses:0", [3.75f64.to_bits(), there[1]]),
            ("uses:1", [0, 1].map(|n| there[n].wrapping_add(given[n]))),
            ("uses:2", [first, second].map(u64::from)),
            ("uses:3", given),
            // FIPS 197, appendix B: what is there after the first round's MixColumns.
            (
                "uses:4",
                bytes(0x0466_81e5_e0cb_199a, 0x48f8_d37a_2806_264c),
            ),
            ("uses:5", product(there[0], given[0])),
            // FIPS 180-4's example "abc", for SHA-1 and for SHA-256.
            ("uses:6", [0xa999_3e36_4706_816a, 0xba3e_2571_7850_c26c]),
            ("uses:7", [0xba78_16bf_8f01_cfea, 0x4141_40de_5dae_2223]),
        ];
        let case = |(word, both): (&str, [u64; 2])| Case {
            err: both.map(|n| format!("{}\n", n as i64)).concat(),
            ..Case::asks([word])
        };
        everywhere(comes.map(case));
    }
}

/// What uname(2) says of the system and of its CPU. The other four texts are for each system to say.
#[test]
fn a_program_hears_that_this_is_linux() {
    let at = *TAKES;
    let ask = |at| Call {
        n: host::SYS_UNAME.into(),
        fd: at,
        at: 0,
        len: 0,
    };
    let texts = [
        (0, "Linux\0"),
        (4, if X86 { "x86_64\0" } else { "aarch64\0" }),
    ];
    let looks = texts.map(|(which, text)| {
        let len = text.len() as u64;
        (write(1, at + 65 * which, len), len as i64)
    });
    let bad = [0, BAD, *END - 389].map(|at| (ask(at), EFAULT));
    everywhere([Case {
        out: Out::Bytes(texts.map(|(_, text)| text).concat().into_bytes()),
        ..Case::into_nothing(&[&[(ask(at), 0)], &looks[..], &bad].concat())
    }]);
}
/// So many bytes are there, and then comes a hole. The program asks for one more, and for many more.
fn random_holes(there: impl IntoIterator<Item = u64>) -> Vec<(Call, i64)> {
    let more = |there| [there + 1, 2 * LEN, 1 << 40, u64::MAX].map(|len| (there, len));
    let all = there.into_iter().flat_map(more);
    all.map(|(there, len)| (getrandom(*END - there, len, 0), there as i64))
        .collect()
}
/// Holes that aren't behind a multiple of 512 bytes. There Linux has given all of them on x86-64, and up to 9 fewer on
/// arm64: of 16, all if it was asked for 17, and 8 if for more. We don't count on the 9. The test takes any loss of
/// less than 16, and refuses a call that gives nothing.
const ODD: [u64; 9] = {
    const P: u64 = PAGE as u64;
    [1, 8, 16, 33, 511, 513, P - 1, P + 1, 5000]
};
/// Up to a hole, the program gets the bytes and hears how many. `write` isn't like that.
#[test]
fn random_bytes_stop_at_a_hole() {
    const P: u64 = PAGE as u64;
    let holes = random_holes([512, 1024, P, 2 * P, LEN]);
    let others = [
        (getrandom(*END, 1, 0), EFAULT),
        (getrandom(0, 1, 0), EFAULT),
        (getrandom(KERNELS, 1, 0), EFAULT),
        // Nothing to look at, but the place has to be the program's.
        (getrandom(*END, 0, 0), 0),
        (getrandom(0, 0, 0), 0),
        (getrandom(KERNELS, 0, 0), EFAULT),
        (getrandom(*END - LEN, LEN, 0), LEN as i64),
    ];
    everywhere([Case::into_nothing(&[&holes[..], &others].concat())]);
}
/// How many it gives before an odd hole depends on how the CPU copies. It's never more than there are.
#[test]
#[cfg(target_os = "linux")]
fn linux_may_lose_a_few_random_bytes() {
    let all = random_holes(ODD);
    let Some(mut asks) = natively::command(&Case::into_nothing(&all)) else {
        return;
    };
    let got = asks.output().expect("Linux runs it").stderr;
    let got = String::from_utf8(got).expect("numbers");
    let got: Vec<i64> = got.lines().map(|n| n.parse().expect("a number")).collect();
    assert_eq!(got.len(), all.len());
    for (answer, (call, there)) in got.iter().zip(&all) {
        let fine = *answer > 0 && (there - 15..=*there).contains(answer);
        assert!(fine, "{answer} of {there}, asked for {:#x}", call.at);
    }
}
/// Any flag that Linux has, but not all of them together. The flags come before the place, and only their low half counts.
#[test]
fn random_bytes_of_any_kind() {
    let good = (0..6).chain([1 << 32, 1 << 32 | 1]).map(|flags| (flags, 8));
    let bad = [6, 7, 8, 0x10, 0x8000_0000, 1 << 32 | 8, u64::MAX].map(|flags| (flags, EINVAL));
    let all = good.chain(bad).flat_map(|(flags, answer)| {
        let nowhere = if answer == EINVAL { EINVAL } else { EFAULT };
        [
            (getrandom(*END - 8, 8, flags), answer),
            (getrandom(KERNELS, 8, flags), nowhere),
        ]
    });
    everywhere([Case::into_nothing(&all.collect::<Vec<_>>())]);
}
#[cfg(target_arch = "x86_64")]
const SET_GS: u64 = 0x1001;
#[cfg(target_arch = "x86_64")]
const SET_FS: u64 = 0x1002;
/// arch_prctl(2), which arm64 hasn't got.
#[cfg(target_arch = "x86_64")]
fn arch_prctl(code: u64, at: u64) -> Call {
    Call {
        n: 158,
        fd: code,
        at,
        len: 0,
    }
}
/// What a program has set it reads back, and writes it out. And the CPU goes by it, each segment by its own.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_program_sets_its_thread_pointers() {
    const GET_FS: u64 = 0x1003;
    const GET_GS: u64 = 0x1004;
    let here = *END - 8;
    let ask = arch_prctl;
    let top = carrick_arch::UserVa::END;
    let mut calls = Vec::new();
    let mut said = Vec::new();
    let mut now = [0u64; 2];
    let mut look = |calls: &mut Vec<_>, now: &[u64; 2]| {
        for (get, value) in [(GET_FS, now[0]), (GET_GS, now[1])] {
            calls.extend([(ask(get, here), 0), (write(1, here, 8), 8)]);
            said.extend(carrick_wire::bytes_of(&value));
        }
    };
    look(&mut calls, &now);
    for (which, set) in [(0, SET_FS), (1, SET_GS)] {
        for to in [0x1234_5678, 1, here, top - 1, 0] {
            calls.push((ask(set, to), 0));
            now[which] = to;
            look(&mut calls, &now);
        }
        // Only the low half is the code.
        calls.push((ask(1 << 32 | set, 0x5000 + set), 0));
        now[which] = 0x5000 + set;
        // Nothing of the kernel's, and then it stays as it was.
        calls.extend([1 << 63, u64::MAX].map(|to| (ask(set, to), EPERM)));
        look(&mut calls, &now);
    }
    for code in [0, 1, 0x1000, 0x1005, 0x1_0000_0000, u64::MAX] {
        calls.extend([here, KERNELS].map(|at| (ask(code, at), EINVAL)));
    }
    for get in [GET_FS, GET_GS] {
        calls.extend([0, KERNELS, *END, *END - 4].map(|at| (ask(get, at), EFAULT)));
    }
    let [fs, gs] = [*END - LEN, *END - LEN + 5];
    let set = |code, to| format!("call:9e,{code:x},{to:x}");
    let through = [set(SET_FS, fs), set(SET_GS, gs)];
    let through = through.into_iter().chain(["fs:8".into(), "gs:8".into()]);
    everywhere([
        Case {
            out: Out::Bytes(said),
            ..Case::into_nothing(&calls)
        },
        Case {
            out: Out::Bytes([fs, gs].map(|base| write(1, base + 8, 8).bytes(8)).concat()),
            err: "0\n0\n".to_owned(),
            ..Case::asks(through)
        },
    ]);
}
/// Our user half ends a page below 2^47. Linux's ends there too, unless the CPU has five levels of page tables: then it's
/// much larger, and a thread pointer may be there. A program of ours has nothing to put one there for.
#[test]
#[cfg(target_arch = "x86_64")]
fn no_thread_pointer_is_behind_the_user_half() {
    let top = carrick_arch::UserVa::END;
    let all = |answer| {
        let places = [SET_FS, SET_GS].map(|set| [top, 1 << 47].map(|to| arch_prctl(set, to)));
        let calls = places.into_iter().flatten().map(|call| (call, answer));
        Case::into_nothing(&calls.collect::<Vec<_>>())
    };
    #[cfg(target_os = "linux")]
    if let Some(mut asks) = natively::command(&all(0)) {
        let got = asks.output().expect("Linux runs it");
        let got = String::from_utf8(got.stderr).expect("numbers");
        let either = [EPERM, 0].map(|answer| all(answer).err);
        assert!(either.contains(&got), "Linux's answers: {got:?}");
    }
    carrick::check(vec![all(EPERM)]);
}
/// It asks for so many random bytes in front of others, and then writes all of them out.
const RANDOM: usize = 5000;
fn random_and_others() -> Case {
    let (at, len) = (*END - LEN, RANDOM as u64);
    let all = [
        (getrandom(at, len, 0), len as i64),
        (write(1, at, 2 * len), 2 * len as i64),
    ];
    Case {
        out: Out::Any(2 * RANDOM),
        ..Case::into_nothing(&all)
    }
}
/// Every byte that was asked for has changed, and none behind them.
fn are_random(who: &str, out: &[u8]) {
    let before = write(1, *END - LEN, 0).bytes(out.len() as i64);
    let (random, others) = out.split_at(RANDOM);
    assert!(others == &before[RANDOM..], "{who} wrote behind the end");
    // One in 256 is as it was, so about 20.
    let same = random.iter().zip(&before).filter(|(a, b)| a == b).count();
    assert!(same < 100, "{who} left {same} bytes as they were");
    let mut parts: Vec<_> = random.chunks_exact(16).collect();
    let all = parts.len();
    parts.sort();
    parts.dedup();
    assert_eq!(parts.len(), all, "{who} gave the same 16 bytes twice");
}
#[test]
#[cfg(target_os = "linux")]
fn linux_fills_a_buffer_with_random_bytes() {
    if let Some(mut asks) = natively::command(&random_and_others()) {
        are_random("Linux", &asks.output().expect("Linux runs it").stdout);
    }
}

/// It asks what time it is, on the wall and since the counter was 0, and writes out both.
fn looks_at_the_clocks() -> Case {
    const CLOCKS: [u64; 2] = [0, 1];
    const TIME: u64 = 16;
    let place = |clock| *TAKES + clock * TIME;
    let ask = |clock| Call {
        n: host::SYS_CLOCK_GETTIME.into(),
        fd: clock,
        at: place(clock),
        len: 0,
    };
    let len = 2 * TIME;
    let all = [
        (ask(CLOCKS[0]), 0),
        (ask(CLOCKS[1]), 0),
        (write(1, place(0), len), len as i64),
    ];
    Case {
        out: Out::Any(len as usize),
        ..Case::into_nothing(&all)
    }
}
/// What it has written, and when the host has looked at its own clocks: before that, and after it.
struct Look {
    before: (SystemTime, Instant),
    wall: SystemTime,
    since_zero: Duration,
    after: (SystemTime, Instant),
}
impl Look {
    fn new(run: impl Fn(&Case) -> Vec<u8>) -> Look {
        let now = || (SystemTime::now(), Instant::now());
        let before = now();
        let said = run(&looks_at_the_clocks());
        let after = now();
        let times: Option<[u64; 4]> = Cursor::new(&said).take();
        let [secs, nanos, later_secs, later_nanos] = times.expect("two times");
        let time = |secs, nanos: u64| Duration::new(secs, nanos.try_into().expect("nanoseconds"));
        Look {
            before,
            wall: SystemTime::UNIX_EPOCH + time(secs, nanos),
            since_zero: time(later_secs, later_nanos),
            after,
        }
    }
}
/// The program's time lies between two looks of the host. And twice, so that nobody's clock is too fast or too slow: `clocks` compares
/// a program's clocks with each other, and wouldn't notice if all of them were.
fn has_the_hosts_time(who: &str, run: impl Fn(&Case) -> Vec<u8>) {
    // The two read the wall clock once for each other, when the machine starts. A second is much more than that can be wrong.
    const ABOUT: Duration = Duration::from_secs(1);
    let first = Look::new(&run);
    #[expect(
        clippy::disallowed_methods,
        reason = "it compares two clocks over a time, so time has to pass"
    )]
    thread::sleep(Duration::from_millis(100));
    let second = Look::new(&run);
    for Look {
        before,
        wall,
        after,
        ..
    } in [&first, &second]
    {
        assert!(
            (before.0 - ABOUT..=after.0 + ABOUT).contains(wall),
            "{who} says {wall:?}, and the host's wall clock says {:?}",
            after.0
        );
    }
    let its = second.since_zero.checked_sub(first.since_zero);
    let its = its.unwrap_or_else(|| panic!("{who}'s clock has gone back"));
    let least = second.before.1 - first.after.1;
    let most = second.after.1 - first.before.1;
    assert!(
        (least.mul_f64(0.99)..=most.mul_f64(1.01)).contains(&its),
        "{who}'s clock went on by {its:?}, and the host's by {least:?} to {most:?}"
    );
}
#[test]
#[cfg(target_os = "linux")]
fn a_program_of_linux_has_the_hosts_time() {
    if !natively::answers() {
        return;
    }
    has_the_hosts_time("Linux", |case| {
        let mut asks = natively::command(case).expect("it has answered before");
        let got = asks.output().expect("Linux runs it");
        assert_eq!(String::from_utf8_lossy(&got.stderr), case.err);
        got.stdout
    })
}
#[test]
fn the_wall_clock_is_the_hosts() {
    carrick::alone(|| {
        let machine = carrick::machine();
        has_the_hosts_time("carrick", |case| {
            let got = carrick::run(&machine, carrick::spec(&FILE, case)).expect("it runs");
            assert_eq!(String::from_utf8_lossy(&got.stderr.bytes), case.err);
            got.stdout.bytes
        });
        carrick::stop(machine);
    })
}

/// Somebody sets the host's clock while a machine runs, or a laptop has slept. The machine looks at it once a second. The clock that says how
/// long the machine has been running doesn't go by it.
#[test]
fn a_program_sees_that_somebody_has_set_the_clock() {
    const HOUR: Duration = Duration::from_secs(3_600);
    carrick::alone(|| {
        let is_set = Arc::new(AtomicBool::new(false));
        let (tell, asked) = mpsc::channel();
        let its = is_set.clone();
        let machine = carrick::machine_with(move || {
            let ahead = if its.load(Relaxed) {
                HOUR
            } else {
                Duration::ZERO
            };
            // Once the test has seen enough, it hears no more.
            let _ = tell.send(());
            SystemTime::now() + ahead
        });
        let look = || {
            Look::new(|case| {
                let got = carrick::run(&machine, carrick::spec(&FILE, case)).expect("it runs");
                got.stdout.bytes
            })
        };
        let first = look();
        is_set.store(true, Relaxed);
        // The machine may be in the middle of a look, which asks so many times. After it comes one that sees the new time from its start to its
        // end. When the next one begins, the machine has set its clock.
        asked.try_iter().for_each(drop);
        (0..=2 * LOOKS).for_each(|_| asked.recv().expect("it asks once a second"));
        let second = look();
        for (what, its, ahead) in [
            ("nobody has set it yet", &first, Duration::ZERO),
            ("the clock was set an hour ahead", &second, HOUR),
        ] {
            let about = Duration::from_secs(1);
            let may = its.before.0 + ahead - about..=its.after.0 + ahead + about;
            let says = its.wall;
            assert!(
                may.contains(&says),
                "{what}: {says:?}, and not one of {may:?}"
            );
        }
        let its = second.since_zero - first.since_zero;
        let most = second.after.1 - first.before.1;
        assert!(
            its <= most.mul_f64(1.01),
            "the other clock went on by {its:?} in {most:?}"
        );
        carrick::stop(machine);
    })
}

/// End-to-end test through `Builder::wall_clock` -> `sets_the_clock` -> `wall.has_waiters()` ->
/// `board.wall_clock_changed()` -> `Verb::WallClock` -> `clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME)`.
/// Waits until the guest has printed its ready byte and armed its sleep alarm before moving the clock.
#[test]
fn a_wall_sleeper_wakes_when_the_host_moves_the_clock() {
    use std::io::Read;
    const HOUR: Duration = Duration::from_secs(3_600);
    const HALF_HOUR_SECS: u64 = 1_800;
    const CLOCK_NANOSLEEP: u64 = if X86 { 230 } else { 115 };
    carrick::alone(|| {
        let is_set = Arc::new(AtomicBool::new(false));
        let (tell, asked) = mpsc::channel();
        let its = is_set.clone();
        let machine = carrick::machine_with(move || {
            let ahead = if its.load(Relaxed) {
                HOUR
            } else {
                Duration::ZERO
            };
            let _ = tell.send(());
            SystemTime::now() + ahead
        });
        let place = *TAKES;
        let target_secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after epoch")
            .as_secs()
            + HALF_HOUR_SECS;
        let case = Case::asks([
            format!("put:{place:x},{target_secs:x}"),
            format!("put:{:x},0", place + 8),
            format!("call:{WRITE:x},1,{place:x},1"),
            format!("call:{CLOCK_NANOSLEEP:x},0,1,{place:x},0"),
        ]);
        let calls_before = machine.count_so_far(carrick_wire::Count::Call);
        let mut spec = carrick::spec(&FILE, &case);
        spec.stdout = ::carrick::Stdio::Piped;
        let mut running = machine.run(spec).expect("the sleeper starts");
        let mut stdout = running.take_stdout().expect("stdout pipe");
        let mut ready = [0u8; 1];
        stdout
            .read_exact(&mut ready)
            .expect("sleeper reached sleep");
        drop(stdout);
        // Wait until `clock_nanosleep` has entered the kernel (`WRITE` + `CLOCK_NANOSLEEP` = 2 calls).
        while machine.count_so_far(carrick_wire::Count::Call) < calls_before + 2 {
            thread::yield_now();
        }
        // Let one clock poll pass so the sleeper has definitely parked in `WallWaiters`, then jump +1h.
        asked.try_iter().for_each(drop);
        let _ = asked.recv();
        asked.try_iter().for_each(drop);
        is_set.store(true, Relaxed);

        let (done_tx, done_rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let end = running.wait();
            let _ = done_tx.send(end);
        });
        // Wait up to 3 full host clock-check cycles (~3 s) for the sleeper to wake and exit.
        let mut polls = 0usize;
        let mut ended = None;
        while polls < 3 * LOOKS {
            if let Ok(end) = done_rx.try_recv() {
                ended = Some(end);
                break;
            }
            if asked.recv_timeout(Duration::from_millis(200)).is_ok() {
                polls += 1;
            }
        }
        if ended.is_none() {
            ended = done_rx.try_recv().ok();
        }
        let Some(end) = ended else {
            let _ = machine.give_up(carrick_ladder::run::ANSWERS.time());
            let _ = waiter.join();
            panic!("a wall sleeper did not wake after the host moved the clock");
        };
        waiter.join().expect("waiter thread");
        let end = end.expect("sleeper ended cleanly");
        assert_eq!(
            Status::try_from(end).ok(),
            Some(exited(0)),
            "wall sleeper exited unexpectedly: {end:?}"
        );
        carrick::stop(machine);
    })
}

/// `CLOCK_MONOTONIC` is 0 when the machine starts, however long the host has been running. So it is for a second machine.
#[test]
fn a_machines_clock_begins_with_it() {
    carrick::alone(|| {
        for _ in 0..2 {
            let before = Instant::now();
            let machine = carrick::machine();
            let look = Look::new(|case| {
                let got = carrick::run(&machine, carrick::spec(&FILE, case)).expect("it runs");
                got.stdout.bytes
            });
            carrick::stop(machine);
            let (says, most) = (look.since_zero, look.after.1 - before);
            // The host's two clocks may differ by a little.
            assert!(
                (Duration::from_nanos(1)..=most.mul_f64(1.01)).contains(&says),
                "it began earlier: it says {says:?}, and the machine is {most:?} old at most"
            );
        }
    })
}

/// sysinfo(2) says how long the machine is up in whole seconds. That is `CLOCK_BOOTTIME`, and the second that has begun counts.
fn is_up_as_long_as_its_clock_says(who: &str, run: impl Fn(&Case) -> Vec<u8>) {
    const BOOTTIME: u64 = 7;
    const TIME: u64 = 16;
    const INFO: u64 = 112;
    let place = |at| *TAKES + at;
    let time = |at| Call {
        n: host::SYS_CLOCK_GETTIME.into(),
        fd: BOOTTIME,
        at: place(at),
        len: 0,
    };
    let info = Call {
        n: host::SYS_SYSINFO.into(),
        fd: place(TIME),
        at: 0,
        len: 0,
    };
    let len = 2 * TIME + INFO;
    let said = run(&Case {
        out: Out::Any(len as usize),
        ..Case::into_nothing(&[
            (time(0), 0),
            (info, 0),
            (time(TIME + INFO), 0),
            (write(1, place(0), len), len as i64),
        ])
    });
    let words: Option<[u64; 18]> = Cursor::new(&said).take();
    let [secs, nanos, up, .., later_secs, later_nanos] = words.expect("all of it");
    let begun = |secs, nanos| secs + u64::from(nanos > 0);
    let (before, after) = (begun(secs, nanos), begun(later_secs, later_nanos));
    assert!(
        (before..=after).contains(&up),
        "{who} is up for {up} s, and its clock said {before} to {after}"
    );
}
#[test]
#[cfg(target_os = "linux")]
fn linuxs_uptime_is_a_clock_too() {
    if !natively::answers() {
        return;
    }
    is_up_as_long_as_its_clock_says("Linux", |case| {
        let mut asks = natively::command(case).expect("it has answered before");
        let got = asks.output().expect("Linux runs it");
        assert_eq!(String::from_utf8_lossy(&got.stderr), case.err);
        got.stdout
    })
}
#[test]
fn a_machines_uptime_is_a_clock_too() {
    carrick::alone(|| {
        let machine = carrick::machine();
        is_up_as_long_as_its_clock_says("carrick", |case| {
            let got = carrick::run(&machine, carrick::spec(&FILE, case)).expect("it runs");
            assert_eq!(String::from_utf8_lossy(&got.stderr.bytes), case.err);
            got.stdout.bytes
        });
        carrick::stop(machine);
    })
}

/// Three that aren't there, and one that is, because Linux takes only the low half of a number.
fn unknown() -> Case {
    let numbered = |n| Call { n, ..good(5, 5) };
    Case::calls([
        (numbered(0x7fff), ENOSYS),
        (numbered(u64::MAX), ENOSYS),
        (numbered(WRITE | 1 << 31), ENOSYS),
        (numbered(WRITE | 1 << 32), 5),
    ])
}
#[test]
fn a_call_that_nobody_knows_is_refused() {
    everywhere([unknown()]);
}
#[test]
fn a_program_ends_with_the_low_byte() {
    everywhere([0, 1, 7, 255, 256, 0x1_0000_0107].map(|code: u64| Case {
        status: exited(code as u32 & 0xff),
        ..Case::asks([format!("call:{EXIT_GROUP:x},{code:x}")])
    }));
}
/// Linux doesn't look at the number in the instruction.
#[test]
#[cfg(target_arch = "aarch64")]
fn a_call_with_any_number_in_it() {
    let mut case = Case::calls([(good(5, 5), 5)]);
    case.args[1] = case.args[1].replace("call", "svc1");
    everywhere([case]);
}

#[test]
fn a_program_gets_its_arguments_and_its_environment() {
    let long = "x".repeat(5000);
    let args = ["asks", "args", "env", "args"].map(str::to_owned);
    // In this order, because `Command` sorts them.
    let env = [
        "A=1".to_owned(),
        format!("LONG={long}"),
        "NOTHING=".to_owned(),
    ];
    let lines = |all: &[String]| all.iter().map(|one| format!("{one}\n")).collect::<String>();
    let out = [lines(&args), lines(&env), lines(&args)].concat();
    everywhere([Case {
        out: Out::Bytes(out.into_bytes()),
        env: env.to_vec(),
        ..Case::asks(&args[1..])
    }]);
}

/// The reader has gone. That comes before the bytes, but after the descriptor and the buffer's place.
fn no_reader() -> [(Call, i64); 6] {
    [
        (good(5, 5), EPIPE),
        (write(1, *END, 1), EPIPE),
        (good(8, 16), EPIPE),
        (write(1, KERNELS, 1), EFAULT),
        (good(5, 0), 0),
        (write(3, *END, 1), EBADF),
    ]
}
#[test]
#[cfg(target_os = "linux")]
fn linux_looks_for_a_reader_before_the_bytes() {
    use std::{
        io::{Error, Read},
        os::unix::process::CommandExt,
        process::Stdio,
    };
    let case = Case::calls(no_reader());
    let Some(mut command) = natively::command(&case) else {
        return;
    };
    command.stderr(Stdio::piped());
    // The program makes its pipe itself. If we made it, a test beside this one could start a program just then, and
    // that would have the reader too until it calls `exec` (#4613).
    let writes_to_nobody = || {
        let mut ends = [0; 2];
        // SAFETY: all of these are safe after a fork, and `ends` has room for two.
        unsafe {
            // Else SIGPIPE would end the program with the first call.
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            let done = if libc::pipe(ends.as_mut_ptr()) == 0 && libc::dup2(ends[1], 1) == 1 {
                Ok(())
            } else {
                Err(Error::last_os_error())
            };
            for end in ends {
                libc::close(end);
            }
            done
        }
    };
    // SAFETY: it calls nothing that isn't safe there.
    unsafe { command.pre_exec(writes_to_nobody) };
    let mut child = command.spawn().expect("Linux runs it");
    let mut err = String::new();
    let stderr = child.stderr.as_mut().expect("its answers");
    stderr.read_to_string(&mut err).expect("its answers");
    assert_eq!(err, case.err);
    assert_eq!(child.wait().expect("it ends").code(), Some(0));
}

mod on_carrick {
    use super::{carrick::*, *};
    use ::carrick::{Error, LaunchSpec, StartError, Stdio};
    use carrick_elf::*;
    use carrick_ladder::{
        programs::{LINUX as PROGRAMS, TOY, WRITTEN},
        run::{self as runs_from, InRoot, image_of, loaded_by},
    };
    use carrick_linux::{Container, Feature, Features, Memory};
    #[cfg(target_arch = "aarch64")]
    use carrick_linux_abi::aarch64::CALLS;
    #[cfg(target_arch = "x86_64")]
    use carrick_linux_abi::x86_64::CALLS;
    use carrick_linux_abi::{First, LINUX, MountList, RootIs};
    use carrick_wire::{Count, How, Writer, bytes_of};
    use std::{
        env,
        ffi::CString,
        io::{self, Read},
        process::Command,
    };

    fn program(name: &str) -> Vec<u8> {
        let spec = PROGRAMS.iter().chain(TOY).find(|spec| spec.name == name);
        let host = TargetArch::host().expect("one of our two CPUs");
        committed_bytes(spec.expect("one of ours"), host).expect("the program")
    }
    /// With the kernel as it ships, and with the one that has the toy beside Linux.
    #[test]
    fn hello_prints_both_its_lines() {
        alone(|| {
            for (which, kernel) in [("as it ships", &SHIPS), ("with a toy", &BOTH)] {
                let machine = start(kernel, None);
                for _ in 0..3 {
                    let got = run(&machine, spec(&program("hello"), &Case::asks([""; 0])));
                    let got = got.expect("it runs");
                    let says = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
                    assert_eq!(says(&got.stdout.bytes), "hello from carrick\n", "{which}");
                    assert_eq!(says(&got.stderr.bytes), "hello stderr\n", "{which}");
                    assert_eq!((got.end.how, got.end.code), (How::Exited, 7), "{which}");
                }
                let counts = stop(machine).kernel;
                assert_eq!(counts[Count::UnknownCall as usize], 0);
                for (out, back) in [
                    (Count::FrameOut, Count::FrameBack),
                    (Count::PieceOut, Count::PieceBack),
                    (Count::StackOut, Count::StackBack),
                ] {
                    assert_eq!(counts[out as usize], counts[back as usize], "{out:?}");
                }
            }
        })
    }
    /// A container with a tree in memory over the folder of its program doesn't find that, and over another one it runs. Nobody can make a folder in an image for
    /// the last one, and that is said as what it is. What a program sees in such a tree: `carrick-guest-linux`, `mounting/tests.rs`.
    #[test]
    fn a_container_gets_its_mounts() {
        alone(|| {
            let machine = machine();
            let image = image_of(vec![InRoot {
                name: "bin/hello".into(),
                runs: true,
                bytes: program("hello"),
            }]);
            // A folder that isn't there is made, as in Docker, unless nobody can change the root.
            for (path, root, ends) in [
                ("/tmp", RootIs::Writable, None),
                ("/bin", RootIs::Writable, Some(StartError::NotFound)),
                ("/nowhere", RootIs::Writable, None),
                ("/nowhere", RootIs::ReadOnly, Some(StartError::BadMount)),
            ] {
                let container = Container {
                    root,
                    ..Container::new(image.clone()).command(["/bin/hello"])
                };
                let container = container.mount(path, Memory::without_limit());
                let spec = LaunchSpec {
                    stdout: ALL,
                    ..container.launch().expect("good mounts")
                };
                match (run(&machine, spec), ends) {
                    (Ok(got), None) => assert_eq!(got.stdout.bytes, b"hello from carrick\n"),
                    (Err(Error::NotStarted(why)), Some(want)) => assert_eq!(why, want, "on {path}"),
                    (got, _) => panic!("a mount on {path}, {root:?}: {got:?}"),
                }
            }
            stop(machine);
        })
    }
    /// Whoever sends both to one place, such as a terminal or `2>&1`, reads them in the order of the calls. The program
    /// writes to one and then its answer to the other, 300 times.
    ///
    /// Two streams instead of one show here only by luck: in 100 runs, between none and 288 of the 300 answers came too
    /// early. To make that certain, somebody would have to hold the first write until the second has gone. But with one
    /// stream the second waits for the first, and nobody outside can see that it does. So the witness of
    /// `OnePlaceTwoStreams` is `two_names_of_one_place_are_one_offer` in `carrick`, which counts the streams.
    #[test]
    fn stdout_and_stderr_keep_their_order() {
        const INSIDE: &str = "CARRICK_INSIDE";
        let lengths = (1..=300).map(|n| 100 * n);
        let all: Vec<_> = lengths.map(|n| (good(n, n), n as i64)).collect();
        let case = Case::calls(all.clone());
        if env::var_os(INSIDE).is_some() {
            return alone(move || {
                let machine = machine();
                let both = LaunchSpec {
                    stdout: Stdio::Inherit,
                    stderr: Stdio::Inherit,
                    ..spec(&FILE, &case)
                };
                let end = machine.run(both).expect("it runs").wait();
                assert_eq!(end.expect("it ends"), case.status.into());
                stop(machine);
            });
        }
        let into_one = |mut command: Command| {
            let (mut reader, writer) = io::pipe().expect("a pipe");
            let other = writer.try_clone().expect("another");
            let child = command.stdout(other).stderr(writer).spawn();
            // It has the other end too.
            drop(command);
            let mut said = Vec::new();
            reader.read_to_end(&mut said).expect("all of it");
            let end = child.expect("it runs").wait().expect("it ends");
            assert!(end.success(), "{}", String::from_utf8_lossy(&said));
            said
        };
        let wanted = all.iter().flat_map(|(call, n)| {
            let answer = format!("{n}\n").into_bytes();
            [call.bytes(*n), answer].concat()
        });
        let wanted: Vec<u8> = wanted.collect();
        #[cfg(target_os = "linux")]
        if let Some(asks) = natively::command(&case) {
            assert!(into_one(asks) == wanted, "real Linux");
        }

        let mut again = Command::new(env::current_exe().expect("this file"));
        let name = "on_carrick::stdout_and_stderr_keep_their_order";
        again.args(["--exact", name, "--nocapture"]);
        let said = into_one({
            again.env(INSIDE, "1");
            again
        });
        // The harness says something before and after that.
        let there = said.windows(wanted.len()).any(|part| part == wanted);
        // Indented, or whoever counts tests would take the one in there for another.
        let said = String::from_utf8_lossy(&said).replace('\n', "\n    ");
        assert!(there, "it came in another order: {said}");
    }
    /// It would end with 1 if a write failed. The host hears that it has loaded and that it has ended, after a
    /// command. And there is one more command.
    #[test]
    fn hello_when_nobody_listens() {
        alone(|| {
            let machine = machine();
            let hello = LaunchSpec {
                stderr: Stdio::Null,
                stdout: Stdio::Null,
                ..spec(&program("hello"), &Case::asks([""; 0]))
            };
            let got = run(&machine, hello).expect("it runs");
            assert_eq!((got.end.how, got.end.code), (How::Exited, 7));
            assert_eq!((got.stdout, got.stderr), Default::default());
            assert_eq!(stop(machine).kernel[Count::Request as usize], 3 + 1);
        })
    }
    #[test]
    fn an_unknown_call_is_counted() {
        alone(|| {
            for times in [0, 1, 3] {
                let machine = machine();
                (0..times).for_each(|_| runs(&machine, &unknown()));
                let counts = stop(machine).kernel;
                let counted = counts[Count::UnknownCall as usize];
                assert_eq!(counted, 3 * times, "unknown calls were counted");
            }
            // The calls that have a number, and that nobody has written yet.
            let unwritten = CALLS.iter().filter(|(_, call)| !WRITTEN.contains(call));
            let asked = unwritten.map(|(number, _)| Call {
                n: (*number).into(),
                fd: 0,
                at: 0,
                len: 0,
            });
            let all: Vec<_> = asked.map(|call| (call, ENOSYS)).collect();
            let there = |call| CALLS.iter().any(|(_, one)| *one == call);
            let written = WRITTEN.iter().filter(|call| there(**call)).count();
            assert_eq!(all.len(), CALLS.len() - written);
            for (which, kernel) in [("as it ships", &SHIPS), ("with a toy", &BOTH)] {
                let machine = start(kernel, None);
                runs(&machine, &Case::into_nothing(&all));
                let counted = stop(machine).kernel[Count::UnknownCall as usize];
                let want = all.len() as u64;
                assert_eq!(counted, want, "{which}: unknown calls were counted");
            }
            // CPU time is a limit that nobody would hold. Setting what is there already is no change, and a mistake is a mistake.
            let mut limits = Steps::default();
            for (limit, answer) in [
                ([MINUS, MINUS], 0),
                ([5, MINUS], ENOSYS),
                ([5, 5], ENOSYS),
                ([6, 5], EINVAL),
                ([MINUS, MINUS], 0),
            ] {
                limits.put(*TAKES, &limit);
                limits.call(host::SYS_PRLIMIT64, [0, 0, *TAKES, *GIVES], answer);
            }
            limits.finds(*GIVES, &[MINUS, MINUS]);
            // Data and address space hold, so they are taken, and nothing is counted.
            for what in [2, 9] {
                for (limit, answer) in [([MINUS - 1, MINUS], 0), ([6, 5], EINVAL)] {
                    limits.put(*TAKES, &limit);
                    limits.call(host::SYS_PRLIMIT64, [0, what, *TAKES, 0], answer);
                }
                limits.call(host::SYS_PRLIMIT64, [0, what, 0, *GIVES], 0);
                limits.finds(*GIVES, &[MINUS - 1, MINUS]);
            }
            let hears = machine();
            runs(&hears, &limits.case());
            let counted = stop(hears).kernel[Count::UnknownCall as usize];
            assert_eq!(counted, 2, "limits were counted");
            // The first process is number 1, and it may say so.
            let (mut own, old) = (Steps::default(), *GIVES);
            own.call(host::SYS_PRLIMIT64, [1, 4, 0, old], 0);
            own.finds(old, &[0, MINUS]);
            own.call(host::SYS_GET_ROBUST_LIST, [1, old, old + 8], 0);
            own.finds(old, &[0, 24]);
            let hears = machine();
            runs(&hears, &own.case());
            let counted = stop(hears).kernel[Count::UnknownCall as usize];
            assert_eq!(
                counted, 0,
                "a call about its own number is one about itself"
            );
            // What a call can be asked for, and nobody has written it yet.
            #[cfg(target_arch = "x86_64")]
            {
                let codes = [0x1011, 0x1012, 0x1021, 0x1022, 0x1024, 0x5005];
                let (n, at, len) = (158, 0, 0);
                let asked = codes.map(|fd| (Call { n, fd, at, len }, ENOSYS));
                let machine = machine();
                runs(&machine, &Case::into_nothing(&asked));
                let counted = stop(machine).kernel[Count::UnknownCall as usize];
                assert_eq!(counted, 6, "codes of arch_prctl were counted");
            }
        })
    }
    /// What a program has before it has asked for anything, as the records in `native` say of real Linux: see
    /// `surroundings` in `tests/native.rs`.
    #[test]
    fn a_program_starts_with_these_limits() {
        const ALL: u64 = MINUS;
        let limits = [
            [ALL, ALL],
            [ALL, ALL],
            [ALL, ALL],
            [8 << 20, ALL],
            [0, ALL],
            [ALL, ALL],
            [ALL, ALL],
            [1024, 524_288],
            [8 << 20, 8 << 20],
            [ALL, ALL],
            [ALL, ALL],
            [65_536, 65_536],
            [819_200, 819_200],
            [0, 0],
            [0, 0],
            [ALL, ALL],
        ];
        let mut all = Steps::default();
        for (what, limit) in (0..).zip(limits) {
            all.call(host::SYS_PRLIMIT64, [0, what, 0, *GIVES], 0);
            all.finds(*GIVES, &limit);
        }
        carrick::check(vec![all.case()]);
    }
    /// Which Linux it says that it is. That's one of the few things that are different on purpose.
    #[test]
    fn uname_says_which_linux_this_is() {
        let ask = Call {
            n: host::SYS_UNAME.into(),
            fd: *TAKES,
            at: 0,
            len: 0,
        };
        let cpu = if X86 { "x86_64" } else { "aarch64" };
        let texts = [
            "Linux",
            "carrick",
            "6.12.0-carrick",
            "#1 SMP",
            cpu,
            "(none)",
        ];
        let texts = texts.map(|text| {
            let mut all = text.as_bytes().to_vec();
            all.resize(65, 0);
            all
        });
        carrick::check(vec![Case {
            out: Out::Bytes(texts.concat()),
            ..Case::into_nothing(&[(ask, 0), (write(1, *TAKES, 390), 390)])
        }]);
    }
    /// Every call that belongs to a feature, by its number here.
    fn calls_of(feature: Feature) -> impl Iterator<Item = (Call, i64)> {
        let calls = feature.entry().calls.iter();
        let numbers = calls.filter_map(|call| if X86 { Some(call.x86_64) } else { call.aarch64 });
        numbers.map(|n| {
            let (fd, at, len) = (0, 0, 0);
            let n = n.into();
            (Call { n, fd, at, len }, ENOSYS)
        })
    }
    /// Has somebody written the call that has this number here?
    fn is_written(n: u64) -> bool {
        CALLS
            .iter()
            .any(|(one, call)| u64::from(*one) == n && WRITTEN.contains(call))
    }
    /// While its feature is on, a call that nobody has written is a gap in carrick, and none if it's off. The program hears the same, writes
    /// between them, and ends well. One that somebody has written is asked for only while its feature is off, and then it's gone too.
    ///
    /// `tests/features.rs` has it on the fake CPU.
    #[test]
    fn a_program_without_a_feature() {
        alone(|| {
            let gaps = |kernel: &[u8], off: &[Feature], asks: &[(Call, i64)]| {
                let words = asks.iter().flat_map(|call| [*call, (good(5, 5), 5)]);
                let case = Case::calls(words);
                let features = Features::without(off.iter().copied()).expect("a good set");
                let machine = start(kernel, None);
                let got = run(&machine, spec_with(features, &FILE, &case)).expect("it runs");
                let (out, err) = (&got.stdout.bytes, &got.stderr.bytes);
                is(
                    "carrick",
                    &case,
                    out,
                    err,
                    Status::try_from(got.end).expect("one of Linux's"),
                );
                stop(machine).kernel[Count::UnknownCall as usize]
            };
            let all = || Feature::ALL.iter();
            let every = || all().flat_map(|one| calls_of(*one));
            let open: Vec<_> = every().filter(|(call, _)| !is_written(call.n)).collect();
            for kernel in [&SHIPS, &BOTH] {
                let on = gaps(kernel, &[], &open);
                assert_eq!(on, open.len() as u64, "gaps with everything");
                let none = gaps(kernel, Feature::ALL, &open);
                assert_eq!(none, 0, "gaps without everything");
            }
            for &feature in Feature::ALL {
                // Whatever needs it goes with it.
                let needs_it = |one: &&Feature| one.entry().needs.contains(&feature);
                let mut off = vec![feature];
                off.extend(all().filter(needs_it));
                let (gone, on): (Vec<&Feature>, Vec<&Feature>) =
                    all().partition(|one| off.contains(one));
                let left = on.into_iter().flat_map(|one| calls_of(*one));
                let left = left.filter(|(call, _)| !is_written(call.n)).count();
                let written = gone.into_iter().flat_map(|one| calls_of(*one));
                let written = written.filter(|(call, _)| is_written(call.n));
                let asks: Vec<_> = open.iter().copied().chain(written).collect();
                let has = gaps(&BOTH, &off, &asks);
                assert_eq!(has, left as u64, "gaps without {feature:?}");
            }
        })
    }
    /// Wherever the last write has left off in the stream's own buffer.
    #[test]
    fn a_hole_after_another_write() {
        check(
            HOLES
                .map(|first| {
                    let two = HOLES.iter().flat_map(|second| [first, *second]);
                    Case::calls(two.map(runs_into_a_hole))
                })
                .into(),
        );
    }
    /// The host has taken all that it wants of the first call's bytes. So from then on nobody reads.
    #[test]
    fn a_reader_that_has_gone_comes_before_the_bytes() {
        alone(|| {
            let calls = [(good(LEN, LEN), 0)].into_iter().chain(no_reader());
            let case = Case::calls(calls);
            let machine = machine();
            let spec = LaunchSpec {
                stdout: Stdio::Captured { most: 0 },
                ..spec(&FILE, &case)
            };
            let got = run(&machine, spec).expect("it runs");
            assert!(got.stdout.cut);
            let answers = String::from_utf8(got.stderr.bytes).expect("numbers");
            let (first, answers) = answers.split_once('\n').expect("a line for each");
            assert_eq!(
                answers,
                case.err.split_once('\n').expect("a line for each").1
            );
            assert!(
                (1..LEN).contains(&first.parse().expect("a number")),
                "{first}"
            );
            stop(machine);
        })
    }
    /// A fixed program that starts at 0x40_0000.
    fn file_header(segments: u16) -> FileHeader {
        FileHeader {
            ident: Ident::ELF64,
            kind: FileKind::FIXED,
            machine: if X86 {
                Machine::X86_64
            } else {
                Machine::AARCH64
            },
            version: 1,
            entry: Address(0x40_0000),
            segments: FileOffset(size_of::<FileHeader>() as u64),
            sections: FileOffset(0),
            flags: 0,
            own_len: size_of::<FileHeader>() as u16,
            segment_len: size_of::<Segment>() as u16,
            segment_count: segments,
            section_len: 0,
            section_count: 0,
            section_names: 0,
        }
    }
    /// 16 bytes that a program can run.
    fn segment_at(at: u64) -> Segment {
        Segment {
            kind: SegmentKind::LOAD,
            flags: SegmentFlags(5),
            offset: FileOffset(at % PAGE as u64),
            address: Address(at),
            physical: Address(at),
            file_len: 16,
            memory_len: 16,
            align: PAGE as u64,
        }
    }
    /// The embedder can tell this from a bad program: Linux may run it, so we want to hear of the first one.
    #[test]
    fn a_shared_page_has_its_own_error() {
        let two = |second: u64| {
            let mut file = vec![0; PAGE];
            let mut to = Writer::new(&mut file);
            to.put(&file_header(2)).expect("room");
            to.put(&[segment_at(0x40_0000), segment_at(second)])
                .expect("room");
            file
        };
        let why = |machine: &::carrick::Machine, file: &[u8]| match run(
            machine,
            spec(file, &Case::asks([""; 0])),
        ) {
            Err(Error::NotStarted(why)) => why,
            other => panic!("it should not have started: {other:?}"),
        };
        let hello = program("hello");
        let toy = program("toy_hello");
        alone(move || {
            let machine = machine();
            assert_eq!(why(&machine, &two(0x40_0800)), StartError::SharedPage);
            // The next page is another matter. The program runs zeros, but it runs.
            let apart = run(&machine, spec(&two(0x40_1000), &Case::asks([""; 0])));
            assert_eq!(apart.expect("it runs").end.how, How::Faulted);
            for bad in [&hello[..64], &toy, &[]] {
                assert_eq!(why(&machine, bad), StartError::BadProgram);
            }
            let nothing = machine.run(LaunchSpec::new(LINUX, Vec::new()));
            match nothing.expect("the kernel takes it").wait() {
                Err(Error::NotStarted(StartError::BadProgram)) => {}
                other => panic!("nothing is no payload: {other:?}"),
            }
            stop(machine);
        })
    }
    const HERE_AS_THERE: &[u8; 14] = b"here as there\n";
    /// Its file says that it begins at 0, where nothing may be. Its code finds its text from where it is itself.
    fn goes_anywhere() -> Vec<u8> {
        #[cfg(target_arch = "x86_64")]
        // lea rsi, [rip + 29]; mov edi, 1; mov edx, 14; mov eax, 1; syscall; mov edi, 7; mov eax, 231; syscall
        const CODE: &[u8] = b"\x48\x8d\x35\x1d\x00\x00\x00\xbf\x01\x00\x00\x00\xba\x0e\x00\x00\x00\
            \xb8\x01\x00\x00\x00\x0f\x05\xbf\x07\x00\x00\x00\xb8\xe7\x00\x00\x00\x0f\x05";
        #[cfg(target_arch = "aarch64")]
        // adr x1, .+32; mov x0, 1; mov x2, 14; mov x8, 64; svc 0; mov x0, 7; mov x8, 94; svc 0
        const CODE: &[u8] = b"\x01\x01\x00\x10\x20\x00\x80\xd2\xc2\x01\x80\xd2\x08\x08\x80\xd2\
            \x01\x00\x00\xd4\xe0\x00\x80\xd2\xc8\x0b\x80\xd2\x01\x00\x00\xd4";
        let code = [CODE, HERE_AS_THERE].concat();
        let front = size_of::<FileHeader>() + size_of::<Segment>();
        let len = (front + code.len()) as u64;
        let header = FileHeader {
            kind: FileKind::MOVABLE,
            entry: Address(front as u64),
            ..file_header(1)
        };
        let whole = Segment {
            file_len: len,
            memory_len: len,
            ..segment_at(0)
        };
        let mut file = vec![0; front];
        let mut to = Writer::new(&mut file);
        to.put(&header).expect("room");
        to.put(&whole).expect("room");
        file.extend(code);
        file
    }
    #[test]
    fn a_program_goes_anywhere() {
        let file = goes_anywhere();
        alone(move || {
            let machine = machine();
            let case = Case {
                out: Out::Any(0),
                ..Case::asks([""; 0])
            };
            let got = run(&machine, spec(&file, &case)).expect("it runs");
            assert_eq!((got.end.how, got.end.code), (How::Exited, 7));
            assert_eq!(got.stdout.bytes, HERE_AS_THERE);
            stop(machine);
        })
    }
    /// A script that is found by its name alone, and a program that another one loads: one that has its own place, and one that
    /// goes anywhere. `carrick-linux-abi/tests/stack.rs` asks real Linux what each of them is told.
    #[test]
    fn a_file_of_an_image_runs_another_one() {
        let files = [
            ("real", FILE.to_vec()),
            ("anywhere", goes_anywhere()),
            ("bin/script", b"#! /real args\n".to_vec()),
            ("bin/wants_real", loaded_by(c"/real")),
            ("bin/wants_another", loaded_by(c"/anywhere")),
        ];
        let image = image_of(
            files
                .map(|(name, bytes)| runs_from::runs(name, bytes))
                .into(),
        );
        alone(move || {
            let machine = machine();
            for (path, args, says) in [
                (
                    c"script",
                    &[c"zero", c"one"][..],
                    // Then it ends, because it doesn't know what a `/bin/script` is.
                    &b"/real\nargs\n/bin/script\none\n"[..],
                ),
                (
                    c"/bin/wants_real",
                    // It becomes itself first, and that is an `execve`.
                    &[c"zero", c"again", c"args", c"named:1f"],
                    b"again\nargs\nnamed:1f\n/bin/wants_real\n",
                ),
                (c"/bin/wants_another", &[c"zero"], HERE_AS_THERE),
            ] {
                let first = First {
                    path,
                    folder: c"/",
                    features: Features::default(),
                    root: RootIs::ReadOnly,
                    mounts: MountList::default(),
                };
                let args: Vec<_> = args.iter().map(|one| CString::from(*one)).collect();
                let env = [c"PATH=/nowhere:/bin".to_owned()];
                let spec = LaunchSpec {
                    stdout: ALL,
                    ..runs_from::start(image.clone(), &first, &args, &env)
                };
                let got = run(&machine, spec).expect("it runs");
                let said = String::from_utf8_lossy(&got.stdout.bytes);
                assert_eq!(said, String::from_utf8_lossy(says), "{path:?}");
            }
            stop(machine);
        })
    }
    /// Linux takes a 32-bit call from any program. Here that is a fault.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn a_32_bit_call_is_a_fault() {
        check(vec![fault("int80:7fff", Signal::SIGSEGV)]);
    }

    fn random(machine: &::carrick::Machine) -> [u8; 16] {
        let got = run(machine, spec(&FILE, &Case::asks(["random"]))).expect("it runs");
        got.stdout.bytes.try_into().expect("16 bytes")
    }
    /// Where in memory something of this key is. Two neighbouring words are enough, because with a part of a key the
    /// rest is soon found.
    fn traces(memory: &[u8], key: &[u32; 8]) -> Vec<usize> {
        const PAGE: usize = 4096;
        let parts: Vec<&[u8]> = bytes_of(key).windows(8).step_by(4).collect();
        let pages = memory.chunks(PAGE).zip(0..);
        // Most of them were never used.
        let pages = pages.filter(|(page, _)| *page != [0; PAGE]);
        let all = pages.flat_map(|(page, n)| {
            let words = page.windows(8).step_by(4).zip(0..);
            words.map(move |(at, word)| (at, n * PAGE + 4 * word))
        });
        let found = all.filter(|(at, _)| parts.contains(at));
        found.map(|(_, at)| at).collect()
    }
    /// With the seed or an old key, whoever reads the kernel's memory can work out what programs got long before.
    #[test]
    fn no_old_key_is_left() {
        // Whoever asks gets half of a block, and the other half is the next key. The first block of ChaCha20 with a key of zeros: RFC 8439,
        // A.1, test vector 1. Its second half goes to the table of futexes, before any program.
        #[rustfmt::skip]
        const FIRST: [[u32; 8]; 2] = [
            [0xade0b876, 0x903df1a0, 0xe56a5d40, 0x28bd8653, 0xb819d2bd, 0x1aed8da0, 0xccef36a8, 0xc70d778b],
            [0x7c5941da, 0x8d485751, 0x3fe02477, 0x374ad8b8, 0xf4b8436a, 0x1ca11815, 0x69b687c3, 0x8665eeb2],
        ];
        // The block with the key that this leaves, and then the one after that. A few lines of Python say so, written from section 2.3, and `FIRST`
        // too. The second half of `SECOND` goes to the names of trees in memory, also before any program.
        #[rustfmt::skip]
        const SECOND: [[u32; 8]; 2] = [
            [0xff14fdb0, 0xa1bda096, 0x0829c354, 0x33659c2c, 0x73944cbb, 0x13de5dbf, 0xacc9828f, 0x58d95355],
            [0x28adbdaf, 0xdb3cb945, 0x6364feb2, 0x2a16fed2, 0xe6f6e0da, 0x4249f076, 0x05cef518, 0x5c9fe796],
        ];
        #[rustfmt::skip]
        const THIRD: [[u32; 8]; 2] = [
            [0xb64fb4e8, 0xc33f4281, 0x7357dc10, 0xb31403ae, 0x017143d1, 0xd9426701, 0xf5625a20, 0xa2da500f],
            [0x77965c83, 0x1a6158f5, 0x6e9b3869, 0x30043be9, 0xd257b629, 0x75c74431, 0x4b45d0f0, 0x671260ce],
        ];
        alone(|| {
            for kernel in [&BOTH, &SHIPS] {
                let after = |seed: &[u32; 8], programs| {
                    let seed = bytes_of(seed).try_into().expect("32 bytes");
                    let machine = start(kernel, Some(seed));
                    (0..programs).for_each(|_| _ = random(&machine));
                    let memory = machine.memory().expect("it has started");
                    stop(machine);
                    memory
                };
                let gone = |memory: &[u8], key, what| {
                    let left = traces(memory, key);
                    assert!(left.is_empty(), "{what} is still at {left:x?}");
                };
                let seed = std::array::from_fn(|n| 0x9e37_79b9_u32.wrapping_mul(n as u32 + 1));
                gone(&after(&seed, 1), &seed, "the seed");

                let one = after(&[0; 8], 1);
                let [first, tables] = &FIRST;
                gone(&one, first, "the first key of all");
                gone(&one, tables, "the futexes' own key");
                let [second, names] = &SECOND;
                gone(&one, second, "the second key");
                gone(&one, names, "the key of the trees' names");
                let [next, own] = &THIRD;
                // The kernel needs this one, so it shows that a key is found where there is one.
                let there = traces(&one, next);
                assert_eq!(there.len(), 7, "seven pairs of the next key: {there:x?}");
                gone(&one, own, "the first program's key");
                let two = after(&[0; 8], 2);
                gone(&two, own, "the first program's key");
                gone(&two, next, "the key before this one");
            }
        })
    }
    /// Wherever the hole is, the program gets all that are before it.
    #[test]
    fn a_hole_costs_no_random_byte() {
        check(vec![Case::into_nothing(&random_holes(ODD))]);
    }
    /// The most that the kernel takes, and one byte more.
    #[test]
    fn a_launch_as_long_as_a_request() {
        let mut case = Case {
            env: vec!["LONG=".into()],
            ..random_and_others()
        };
        let short = spec(&FILE, &case).payload.len();
        let most = carrick_wire::MOST_BYTES as usize - size_of::<carrick_wire::Command>();
        case.env[0].push_str(&"x".repeat(most - short));
        alone(move || {
            let machine = machine();
            let got = run(&machine, spec(&FILE, &case)).expect("it runs");
            are_random("carrick", &got.stdout.bytes);
            case.env[0].push('x');
            match run(&machine, spec(&FILE, &case)) {
                Err(Error::TooBig { most: says }) => assert_eq!(says, most),
                other => panic!("a byte too many: {other:?}"),
            }
            stop(machine);
        })
    }
    #[test]
    fn a_buffer_full_of_random_bytes() {
        alone(|| {
            let machine = machine();
            let got = run(&machine, spec(&FILE, &random_and_others())).expect("it runs");
            stop(machine);
            are_random("carrick", &got.stdout.bytes);
        })
    }
    /// All of a machine's chance comes from its seed, and a program never sees the seed.
    #[test]
    fn every_program_gets_random_bytes_of_its_own() {
        alone(|| {
            let programs = |seed| {
                let machine = start(&BOTH, seed);
                let all: Vec<_> = (0..3).map(|_| random(&machine)).collect();
                stop(machine);
                all
            };
            let [one, other] = [[7; 32], [8; 32]];
            // All 32 bytes count.
            let mut last = one;
            last[31] = 8;
            let same = programs(Some(one));
            assert_eq!(programs(Some(one)), same, "the same seed");
            let seeds = [Some(other), Some(last), None, None];
            let mut all = [vec![same], seeds.map(programs).into()].concat().concat();
            for place in 0..16 {
                let changes = all.iter().any(|one| one[place] != all[0][place]);
                assert!(
                    changes,
                    "byte {place} is the same in every program: {all:x?}"
                );
            }
            all.extend([[7; 16], [8; 16], [0; 16]]);
            let how_many = all.len();
            all.sort();
            all.dedup();
            assert_eq!(
                all.len(),
                how_many,
                "two are the same, or one is the seed: {all:x?}"
            );
        })
    }
}

/// A container's first process is number 1, and its parent is outside, so that has no number: pid_namespaces(7). Its first
/// child is number 2. Real Linux isn't asked, because a program's numbers there are anybody's guess.
///
/// Both processes make the same calls, and each says what it hears.
#[test]
fn a_process_knows_who_it_is() {
    const CLONE: u64 = if X86 { 56 } else { 220 };
    /// All that `fork` asks of `clone`: a signal when the child ends.
    const SIGCHLD: u64 = 17;
    let numbers = if X86 {
        [39, 186, 110, 218]
    } else {
        [172, 178, 173, 96]
    };
    let [getpid, gettid, getppid, set_tid_address] = numbers;
    let call = |n, fd| format!("call:{n:x},{fd:x}");
    let who = [getpid, gettid, set_tid_address, getppid].map(|n| call(n, 0));
    let wait = call(WAIT4, u32::MAX.into());
    let asks = [&[call(CLONE, SIGCHLD)], &who[..], &[wait]].concat();
    carrick::alone(move || {
        let machine = carrick::machine();
        for _ in 0..50 {
            let spec = carrick::spec(&FILE, &Case::asks(&asks));
            let output = carrick::run(&machine, spec).expect("it runs");
            let said = String::from_utf8(output.stderr.bytes).expect("numbers");
            let mut said: Vec<i64> = said.lines().map(|n| n.parse().unwrap()).collect();
            said.sort();
            // Of the clone, then who it is, three times, then its parent, and in the end the wait.
            let (parent, child) = ([2, 1, 1, 1, 0, 2], [0, 2, 2, 2, 1, ECHILD]);
            let mut want = [parent, child].concat();
            want.sort();
            assert_eq!(said, want, "what two processes hear, in no order");
        }
        carrick::stop(machine);
    })
}
/// Whoever has no child, or not that one, hears so at once. Before that come the options, and then whom.
#[test]
fn a_wait_without_children() {
    let wait = |whom: i32, options| Call {
        n: WAIT4,
        fd: i64::from(whom) as u64,
        at: 0,
        len: options,
    };
    everywhere([Case::calls([
        (wait(-1, 0), ECHILD),
        (wait(1, 0), ECHILD),
        (wait(i32::MAX, 0), ECHILD),
        (wait(i32::MIN, 0), ESRCH),
        (wait(-1, 4), EINVAL),
        (wait(i32::MIN, 4), EINVAL),
    ])])
}

/// Two children end at once with these codes, and their parent waits for the first of them, or for the `second`. Then for the
/// other one. It hears the low byte of each.
fn two_children(codes: [u32; 2], second: bool) {
    let [mut one, mut other] = codes.map(|code| code & 0xff);
    if second {
        (one, other) = (other, one)
    }
    let [first, last] = codes;
    let case = || Case {
        err: format!("{}\n{}\n", one << 8, other << 8),
        ..Case::asks([format!("children:{first:x},{last:x},{}", u8::from(second))])
    };
    #[cfg(target_os = "linux")]
    natively::check(&case());
    for cpus in [1, 2] {
        carrick::check_alone_on(cpus, (0..50).map(|_| case()).collect())
    }
}
/// On one CPU the parent sleeps before either child has taken a step: a fork doesn't give the CPU away.
#[test]
fn a_wait_that_comes_first() {
    two_children([7, 9], false)
}
/// Both have ended before the parent waits for the second one, on any number of CPUs: `asks` sees to that.
#[test]
fn a_child_that_ends_first() {
    two_children([7, 9], true)
}
/// The codes 0x1234 and -1.
#[test]
fn a_parent_hears_the_low_byte() {
    two_children([0x1234, u32::MAX], false)
}
/// In a real guest (and on native Linux), a glibc-like thread that masks all signals and exits does not block its sibling:
/// the process still dies of SIGTERM and of SIGPIPE, and a sibling's mask stays its own.
#[test]
fn a_thread_that_masks_all_and_exits_leaves_siblings_open() {
    const CLOSE: u64 = if X86 { 3 } else { 57 };
    const RT_SIGPROCMASK: u64 = if X86 { 14 } else { 135 };
    const KILL: u64 = if X86 { 62 } else { 129 };
    const SETPGID: u64 = if X86 { 109 } else { 154 };
    const PIPE2: u64 = if X86 { 293 } else { 59 };
    const SIGPIPE: u64 = 13;
    const SIGTERM: u64 = 15;
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = bit(Signal::SIGUSR1);
    let usr2 = bit(Signal::SIGUSR2);
    let all_blockable = !(bit(Signal::SIGKILL) | bit(Signal::SIGSTOP)) as i64;
    let buf = *END - LEN;

    // 1. After a thread masks all signals and exits, SIGTERM still kills the process.
    let dies_of_sigterm = Case {
        err: format!("0\n0\n{all_blockable}\n{SIGTERM}\n"),
        ..Case::asks([
            "child:3".to_owned(),
            format!("call:{SETPGID:x},0,0"),
            "thread-mask:ffffffffffffffff".to_owned(),
            format!("call:{KILL:x},0,{SIGTERM:x}"),
        ])
    };
    // 2. After a thread masks all signals and exits, writing to a broken pipe still kills the process with SIGPIPE.
    let dies_of_sigpipe = Case {
        err: format!("0\n{all_blockable}\n0\n0\n{SIGPIPE}\n"),
        ..Case::asks([
            "child:4".to_owned(),
            "thread-mask:ffffffffffffffff".to_owned(),
            format!("call:{PIPE2:x},{buf:x},0"),
            format!("call:{CLOSE:x},3"),
            format!("call:{WRITE:x},4,{buf:x},1"),
        ])
    };
    // 3. A sibling inherits its maker's mask and changes only its own.
    let sibling_mask_isolated = Case {
        err: format!("0\n{usr1}\n{}\n0\n{usr1}\n0\n", usr1 | usr2),
        ..Case::asks([
            "child:5".to_owned(),
            format!("put:{buf:x},{usr1:x}"),
            format!("call:{RT_SIGPROCMASK:x},0,{buf:x},0,8"),
            format!("thread-mask:{usr2:x}"),
            format!("call:{RT_SIGPROCMASK:x},0,0,{buf:x},8"),
            format!("get:{buf:x}"),
        ])
    };
    let cases = [dies_of_sigterm, dies_of_sigpipe, sibling_mask_isolated];
    #[cfg(target_os = "linux")]
    for case in &cases {
        natively::check(case);
    }
    for cpus in [1, 2] {
        carrick::check_alone_on(
            cpus,
            cases
                .iter()
                .map(|c| Case {
                    args: c.args.clone(),
                    env: c.env.clone(),
                    out: Out::Bytes(Vec::new()),
                    err: c.err.clone(),
                    status: c.status,
                })
                .collect(),
        );
    }
}
