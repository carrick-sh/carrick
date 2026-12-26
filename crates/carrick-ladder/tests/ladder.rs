//! The ladder: every program of the list runs on carrick, and does what it does on real Linux. And what each
//! costs, as counts that must be exact.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, Machine, Output, Running, System};
use carrick_bare::{HangLimit, build_kernel};
use carrick_elf::{Elf, Segment, SegmentKind};
use carrick_ladder::{
    native::{NativeRecord, RecordStatus, compare_run, sha256_hex},
    programs::{self, CHILDREN, LINUX, Spec},
    run::{launch, launch_file, on_carrick, on_linux, watched},
    times::not_timed_yet,
};
use carrick_linux::{Feature, Features};
use carrick_linux_abi::{
    Call, CloneFlags, Control, FileCommand, FromAnyArg, FromArg, aarch64, x86_64,
};
use carrick_wire::{Count, How, Out};
use std::{
    env,
    ops::Range,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// It checks its own laws, and has the toy beside Linux.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

const OURS: carrick_elf::Machine = if cfg!(target_arch = "x86_64") {
    carrick_elf::Machine::X86_64
} else {
    carrick_elf::Machine::AARCH64
};

/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(120);
fn alone(test: impl FnOnce() + Send + 'static) {
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32) -> Machine {
    with_memory(cpus, 64 << 20)
}
fn with_memory(cpus: u32, bytes: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(bytes);
    watched(machine.start(LIMIT.time() / 2).expect("a machine"))
}
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
fn stop(machine: Machine) -> Counts {
    let stopped = machine.shutdown_counted(Duration::ZERO);
    stopped.expect("every CPU halts")
}
/// The smallest machine that has room for a program. With 2 MiB less, which is one step, the kernel's own 3 MiB don't
/// fit. One of them is for commands, so less than 4 MiB is free.
const SMALL: u64 = 20 << 20;
fn listed(name: &str) -> &'static Spec {
    let spec = LINUX.iter().find(|spec| spec.name == name);
    spec.expect("it is on the list")
}

/// Why a program of the list doesn't run here. Each is a promise to someone.
const NOT_HERE: [(&str, &str); 2] = [
    ("limits", "it makes a pipe of its own: slice 2"),
    (
        "lines",
        "each of its 4 million lines is a trip to the host. `against-docker` runs it",
    ),
];

/// Of slice 2, those that need no feature. `tests/forms.rs` has all of that slice, with every feature.
const SLICE_2: [&str; 8] = [
    "null",
    "descriptors",
    "manyfiles",
    "maps",
    "mappings",
    "moves",
    "remaps",
    "orders",
];

#[test]
fn every_listed_program_ran() {
    all_run(Features::default())
}
/// None of them needs a feature that can be switched off. One that does comes with a list of those that it needs.
#[test]
fn every_listed_program_ran_without_features() {
    let all = Feature::ALL.iter().copied();
    all_run(Features::without(all).expect("nothing is left that needs one"))
}
/// Each has a machine of its own, so that one that breaks it takes nobody else along.
fn all_run(features: Features) {
    alone(move || {
        let mut wrong = Vec::new();
        let mut ran = 0;
        let early = CHILDREN.iter().filter(|spec| SLICE_2.contains(&spec.name));
        for spec in LINUX.iter().chain(early) {
            if NOT_HERE.iter().any(|(name, _)| *name == spec.name) {
                continue;
            }
            let linux = on_linux(spec);
            // `touches` has 100 MiB of its own.
            let machine = with_memory(2, 256 << 20);
            let counts = match on_carrick(&machine, features, spec) {
                Ok(carrick) => {
                    if let Err(why) = compare_run(&linux, &linux.kernel, &carrick) {
                        wrong.push(format!("{}: {why:?}", spec.name))
                    }
                    stop(machine)
                }
                Err(why) => {
                    wrong.push(format!("{}: {why:?}", spec.name));
                    continue;
                }
            };
            eprintln!("{}: {counts:?}", spec.name);
            leaves_only_for_that(&counts, 2);
            if SLICE_2.contains(&spec.name) {
                assert_eq!(gaps(&counts), 0, "{}", spec.name)
            }
            ran += 1;
        }
        assert!(wrong.is_empty(), "not as on Linux: {wrong:#?}");
        let all = LINUX.len() + SLICE_2.len();
        assert_eq!(ran + NOT_HERE.len(), all, "programs of the list");
        NOT_HERE.iter().for_each(|(name, _)| _ = listed(name));
    })
}
/// `against-docker` names each program of the slice that it can't time yet. Once one has all that it asks for, it has to be timed,
/// or the slice closes without it.
#[test]
fn whatever_isnt_timed_yet_lacks_something() {
    alone(|| {
        for (name, why) in not_timed_yet() {
            let machine = with_memory(2, 256 << 20);
            let running = machine.run(launch(programs::named(name), &["1"]));
            let output = running.expect("a launch").wait_with_output();
            output.expect("it runs");
            let lacks = gaps(&stop(machine));
            assert!(
                lacks > 0,
                "{name} lacks nothing, so it's no longer true that {why}. Move it from `NOT_TIMED_YET` to `TIMED`"
            )
        }
    })
}
/// So that a comparison that sees nothing doesn't pass.
#[test]
fn a_program_that_must_fail_fails() {
    alone(|| {
        let machine = machine(2);
        let hello = on_carrick(&machine, Features::default(), listed("hello")).expect("it runs");
        let right = on_linux(listed("hello"));
        let agrees = |record: &_| compare_run(record, &right.kernel, &hello).is_ok();
        assert!(agrees(&right));
        let out = "hello from linux\n".to_owned();
        let sha = sha256_hex(out.as_bytes());
        for wrong in [
            NativeRecord {
                status: RecordStatus::Exited(0),
                ..right.clone()
            },
            NativeRecord {
                status: RecordStatus::Signalled(7),
                ..right.clone()
            },
            NativeRecord {
                stdout: Some(out),
                stdout_sha256: sha,
                ..right.clone()
            },
            NativeRecord {
                stderr_bytes: 0,
                stderr_sha256: sha256_hex(b""),
                stderr: None,
                ..right.clone()
            },
            on_linux(listed("edges")),
        ] {
            assert!(!agrees(&wrong), "that isn't what it did: {wrong:?}");
        }
        stop(machine);
    })
}

/// A CPU leaves the guest for each doorbell, and each of them once more, to halt. Nothing else takes it out.
fn leaves_only_for_that(counts: &Counts, cpus: u64) {
    assert_eq!(counts.exits, counts.doorbells + cpus, "{counts:?}");
}
fn count(counts: &Counts, what: Count) -> u64 {
    counts.kernel[what as usize]
}
/// Calls that aren't written, and handlers that should have run.
fn gaps(counts: &Counts) -> u64 {
    count(counts, Count::UnknownCall) + count(counts, Count::HandlerMissed)
}
/// What is still out in the end.
fn left(counts: &Counts) -> Out {
    Out::of(|what| count(counts, what)).expect("more came back than was out")
}
fn start(machine: &Machine, program: &str, args: &[&str]) -> Running {
    let spec = programs::all().find(|spec| spec.name == program);
    let running = machine.run(launch(spec.expect("one of ours"), args));
    running.expect("a launch")
}
fn ends_well(running: Running) -> Output {
    let output = running.wait_with_output().expect("it runs");
    assert_eq!(output.end.how, How::Exited, "{output:?}");
    output
}
fn says_hello(machine: &Machine) {
    let output = ends_well(start(machine, "hello", &[]));
    assert_eq!(output.stdout.bytes, b"hello from carrick\n");
    assert_eq!(output.stderr.bytes, b"hello stderr\n");
    assert_eq!(output.end.code, 7);
}
/// A machine's whole life with this one program in it, which ends well.
fn life(cpus: u32, program: &str, args: &[&str]) -> Counts {
    let machine = machine(cpus);
    ends_well(start(&machine, program, args));
    stop(machine)
}

/// Two for a command. For each output: `Open`, `Send` and `Close`. And `Loaded` and `Ended`.
#[test]
fn hello_makes_exactly_these_requests() {
    alone(|| {
        for _ in 0..50 {
            let counts = life(2, "hello", &[]);
            assert_eq!(count(&counts, Count::Request), 10, "requests");
            assert_eq!(count(&counts, Count::Reply), 10, "replies");
            assert_eq!(count(&counts, Count::Doorbell), counts.doorbells);
            assert!(counts.doorbells <= 10, "it rings when there is nothing");
            leaves_only_for_that(&counts, 2);
        }
        // On one CPU nothing depends on who is faster, and some of the ten go together.
        for _ in 0..10 {
            let counts = life(1, "hello", &[]);
            let trips = (count(&counts, Count::Request), counts.doorbells);
            assert_eq!(trips, (10, 6), "requests, and trips to the host");
        }
    })
}
/// 25 million calls, and the machine has done nothing that it doesn't do for the same program without them.
#[test]
fn a_call_that_does_nothing_costs_nothing() {
    alone(|| {
        let life = |file| {
            let machine = machine(1);
            let running = machine.run(launch_file(file, "calls", &[]));
            assert_eq!(ends_well(running.expect("a launch")).end.code, 0);
            stop(machine)
        };
        let host = programs::TargetArch::host().expect("one of our two CPUs");
        let mut file = programs::committed_bytes(listed("calls"), host).expect("its file");
        let mut calls = life(file.clone());
        only_exit(&mut file);
        let nothing = life(file);
        let all = 25_000_000;
        for what in [Count::Call, Count::UnknownCall] {
            let more = count(&calls, what) - count(&nothing, what);
            assert_eq!(more, all, "{what:?}");
            calls.kernel[what as usize] -= all;
        }
        assert_eq!(calls, nothing);
    })
}
/// The program ends with 0 as soon as it begins. All else in its file stays, so it needs as much of the kernel.
fn only_exit(file: &mut [u8]) {
    // `exit_group(0)`, for x86-64: xor edi, edi; mov eax, 231; syscall. For arm64: mov x0, #0; mov x8, #94; svc #0.
    let code: &[u8] = if cfg!(target_arch = "x86_64") {
        b"\x31\xff\xb8\xe7\0\0\0\x0f\x05"
    } else {
        b"\0\0\x80\xd2\xc8\x0b\x80\xd2\x01\0\0\xd4"
    };
    let elf = Elf::parse(file, OURS).expect("a program");
    let entry = elf.header().entry.0;
    let begins = |part: &Segment| {
        let its = part.address.0..part.address.0 + part.file_len;
        part.kind == SegmentKind::LOAD && its.contains(&entry)
    };
    let part = elf.segments().find(begins).expect("it begins somewhere");
    let at = (part.offset.0 + entry - part.address.0) as usize;
    file[at..][..code.len()].copy_from_slice(code);
}
/// Each has given back all that is counted. The heap's own pages aren't, so the machine is a small one: a page of it for
/// each program would be twice as much as there is. Half a page would be all of it, so 2,000 come first.
#[test]
fn nothing_is_left_after_two_thousand_programs() {
    alone(|| {
        let after = |programs| {
            let machine = with_memory(2, SMALL);
            for n in 0..programs {
                let ran = on_carrick(&machine, Features::default(), listed("hello"));
                assert!(ran.is_ok(), "number {n}: {ran:?}");
            }
            left(&stop(machine))
        };
        assert_eq!(after(2_000), Out::NOTHING);
        assert_eq!(after(1_000), Out::NOTHING);
    })
}
/// A short `write` while nothing is on its way costs one request and one trip, and not once more.
#[test]
fn a_write_to_an_idle_stream_is_one_trip() {
    alone(|| {
        let life = |writes| {
            // `args` writes twice for each argument.
            let args = vec!["args"; writes];
            let counts = life(1, "asks", &args);
            [count(&counts, Count::Request), counts.doorbells]
        };
        let one = life(1);
        for writes in [2, 5] {
            // Each `args` writes them all, and the name.
            let more = (2 * writes * (writes + 1) - 4) as u64;
            let each = "a write costs more than one request and one trip";
            assert_eq!(life(writes), one.map(|n| n + more), "{each}: {writes}");
        }
    })
}

/// Two kinds of program in one kernel. The toy waits for a token that nobody hands it, all the time.
#[test]
fn the_toy_beside_hello() {
    alone(|| {
        let machine = machine(2);
        let toy = start(&machine, "toy_token", &[]);
        toy.loaded().expect("it is there");
        (0..100).for_each(|_| says_hello(&machine));
        // And now somebody does.
        let other = start(&machine, "toy_token", &[]);
        for toy in [toy, other] {
            assert_eq!(ends_well(toy).end.code, 0)
        }
        assert_eq!(left(&stop(machine)), Out::NOTHING);
    })
}
/// Two programs hand the token on, and each has to wait for the other. `meanwhile` gets the machine once they pass it,
/// and returns once they have ended. Says with what each exited.
fn token(program: &str, meanwhile: impl FnOnce(&Machine, &AtomicBool) + Send) -> [u32; 2] {
    let machine = machine(2);
    let toys = [(); 2].map(|()| start(&machine, program, &[]));
    toys.iter()
        .for_each(|toy| toy.loaded().expect("it is there"));
    let over = &AtomicBool::new(false);
    let codes = thread::scope(|all| {
        all.spawn(|| meanwhile(&machine, over));
        let ends = toys.map(|toy| toy.wait_with_output().expect("it runs").end);
        over.store(true, Relaxed);
        assert!(ends.iter().all(|end| end.how == How::Exited), "{ends:?}");
        ends.map(|end| end.code)
    });
    assert_eq!(left(&stop(machine)), Out::NOTHING);
    codes
}
/// One CPU asks for the token and has to wait, while the other one is just about to hand it on. Whatever a gate does
/// wrong between its look and its queue shows only there. Mostly both programs share a CPU, or take turns on two that
/// never come that close, so a number of passes says nothing, and nor does how often a CPU was woken. Here the toy
/// arranges it: whoever has to wait keeps the lock until the other one stands in line at it, and so goes first. It counts
/// those moments, and the programs go on until there were enough of them.
#[test]
fn a_token_between_two_cpus() {
    /// `toy_meets` knows it too. A gate with the gap survived one meeting in 100 on KVM.
    const ENOUGH: u32 = 20;
    alone(|| {
        let met = token("toy_meets", |_, _| ());
        let counts = |met: &u32| (ENOUGH..1_000).contains(met);
        assert!(met.iter().all(counts), "they met too seldom: {met:?}");
        eprintln!("two CPUs met at the token {} times", met[0])
    })
}
/// And Linux's programs come and go, so the host's answers come in between.
#[test]
fn a_token_beside_hello() {
    alone(|| {
        let mut hellos = 0;
        while hellos < 100 {
            let codes = token("toy_token", |machine, over| {
                while !over.load(Relaxed) {
                    says_hello(machine);
                    hellos += 1
                }
            });
            assert_eq!(codes, [0; 2]);
        }
        eprintln!("{hellos} programs beside the token")
    })
}
/// They share this process, and nothing else. A Mac lets each process have only one.
#[test]
#[cfg(target_os = "linux")]
fn two_machines_at_once() {
    alone(|| {
        let machines = [2, 1].map(machine);
        let both = &std::sync::Barrier::new(2);
        let counts = thread::scope(|all| {
            let one = |(machine, times): (Machine, u64)| {
                all.spawn(move || {
                    for n in 0..times {
                        // While both still have some to run, they start each at the same time.
                        if n < 100 {
                            both.wait();
                        }
                        says_hello(&machine)
                    }
                    stop(machine)
                })
            };
            let [a, b] = machines;
            [(a, 100), (b, 150)]
                .map(one)
                .map(|one| one.join().expect("its programs run"))
        });
        // Eight for each program and one to ask for it, and the last asks for another.
        let requests = counts.map(|counts| count(&counts, Count::Request));
        assert_eq!(requests, [100, 150].map(|programs| 9 * programs + 1));
    })
}

/// Whatever a program puts into its registers, it hears an answer, and only it. The kernel checks its own laws
/// here, and would stop.
#[test]
fn nothing_a_program_passes_stops_the_kernel() {
    /// Set it to the seed that a failed run has printed.
    const AGAIN: &str = "CARRICK_SEED";
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).expect("later");
    let again = env::var(AGAIN).map(|seed| seed.parse().expect("a number"));
    let seed = again.unwrap_or_else(|_| now().as_nanos() as u64);
    eprintln!("{AGAIN}={seed}");
    alone(move || {
        let mut chance = Chance(seed);
        let machine = machine(2);
        for _ in 0..100 {
            let calls: Vec<String> = (0..100).map(|_| chance.call(Cpu::OURS)).collect();
            let calls: Vec<&str> = calls.iter().map(String::as_str).collect();
            let output = ends_well(start(&machine, "asks", &calls));
            assert_eq!(output.end.code, 0, "{calls:?}");
        }
        says_hello(&machine);
        assert_eq!(left(&stop(machine)), Out::NOTHING);
    })
}
/// SplitMix64, by Sebastiano Vigna, who gave it to everybody (CC0).
struct Chance(u64);
impl Chance {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }
    fn one<const N: usize>(&mut self, of: [u64; N]) -> u64 {
        of[(self.next() % N as u64) as usize]
    }
    /// Mostly close to where something begins or ends, because that is where mistakes are.
    fn number(&mut self) -> u64 {
        let bit = 1 << self.one([0, 11, 12, 16, 22, 23, 31, 32, 46, 47, 48, 55, 63]);
        let near = self.one([0, 0x40_0000, 0x40_2000, bit, bit, bit.wrapping_neg()]);
        let off = self.next() % 0x3000;
        let any = self.next();
        self.one([near, near.wrapping_add(off), near.wrapping_sub(off), any])
    }
    /// Any call but those that end the program or [silence](silences) it, and `write` more often than all others.
    fn call(&mut self, cpu: Cpu) -> String {
        loop {
            let (call, args) = self.any_call(cpu);
            if !silences(cpu.name(call), args) {
                let [first, second, third] = args;
                return format!("call:{call:x},{first:x},{second:x},{third:x}");
            }
        }
    }
    fn any_call(&mut self, cpu: Cpu) -> (u64, [u64; 3]) {
        let write = match cpu {
            OnX86 => 1,
            OnArm => 64,
        };
        let (high, small, any) = (self.next() << 32, self.next() % 500, self.next());
        let call = self.one([write, write, write, write | high, small, any]);
        let (odd, small) = (self.number(), self.next() % 4);
        let fd = self.one([1, 2, small, 1 | high, odd]);
        (call, [fd, self.number(), self.number()])
    }
}
/// Whose numbers the calls have.
#[derive(Clone, Copy, Debug)]
enum Cpu {
    OnX86,
    OnArm,
}
use Cpu::{OnArm, OnX86};
impl Cpu {
    const OURS: Cpu = if cfg!(target_arch = "x86_64") {
        OnX86
    } else {
        OnArm
    };
    fn name(self, call: u64) -> Call {
        let (name, _) = match self {
            OnX86 => x86_64::call(call, [(); 6]),
            OnArm => aarch64::call(call, [(); 6]),
        };
        name
    }
}
/// `asks` writes each answer to its standard error, and if it can't, it ends with 1, on Linux too. So it doesn't get the
/// calls that take descriptor 2 away, put something else there, or have it no longer wait for room. It still makes the
/// same calls for other descriptors.
///
/// Nor does it get those that would write into its own image or stack. It needs both, and may crash without them. With
/// other addresses it makes these calls too.
///
/// Whoever writes one of the calls at the end looks whether it does any of that.
fn silences(call: Call, args: [u64; 3]) -> bool {
    const ERROR: u32 = 2;
    // The longest list for `poll` that isn't refused has 8 KiB, and may begin before the image.
    const IMAGE: Range<u64> = 0x40_0000 - 0x2000..0x44_0000;
    const STACK: Range<u64> = (1 << 47) - (1 << 40)..1 << 47;
    let [first, second, _] = args;
    let (first, second) = (first as u32, second as u32);
    match call {
        Call::Exit | Call::ExitGroup => true,
        Call::Close => first == ERROR,
        Call::Dup2 | Call::Dup3 => second == ERROR,
        Call::CloseRange => (first..=second).contains(&ERROR),
        // Another descriptor may be a duplicate of 2, and then both have the same flags.
        Call::Fcntl => FileCommand::from_arg(second.into()) == Some(FileCommand::SetFlags),
        // They write to memory. So there is never a pipe that it could wait for: nothing else of it can take the two numbers.
        // `prctl` writes a name, and `mincore` a byte for each page up to the first hole, which is fewer than `poll`'s.
        Call::Fstat
        | Call::Poll
        | Call::Ppoll
        | Call::Wait4
        | Call::Waitid
        | Call::Pipe
        | Call::Pipe2
        | Call::Prctl
        | Call::ArchPrctl
        | Call::GetRobustList
        | Call::Getrandom
        | Call::Uname
        | Call::ClockGettime
        | Call::ClockGetres
        | Call::Gettimeofday
        | Call::Time
        | Call::SchedGetaffinity
        | Call::Fstatfs
        | Call::Getgroups
        | Call::Mincore
        | Call::Sysinfo => {
            let needed = |at: &u64| IMAGE.contains(at) || STACK.contains(at);
            args.iter().any(needed)
        }
        // All pages of a stretch, on arm64 also if its address is marked.
        Call::Munmap | Call::Mprotect => {
            let from = args[0] & !(0xff << 56);
            let to = from.saturating_add(args[1]);
            [IMAGE, STACK]
                .iter()
                .any(|needed| from < needed.end && needed.start < to)
        }
        // It has no heap to lose. And without flags, which are never passed here, nothing is mapped.
        Call::Brk | Call::Mmap => false,
        // They change nothing that the program needs: 0 is the null device, so `read` brings no bytes.
        Call::Read | Call::Readv | Call::Write | Call::Writev | Call::Dup => false,
        // It came without a path, so it can't become anything.
        Call::Execve => false,
        // And without an image, so carrick has nothing at any path. Linux has, and could even make a file there.
        Call::Open
        | Call::Openat
        | Call::Chdir
        | Call::Getcwd
        | Call::Readlink
        | Call::Readlinkat
        | Call::Stat
        | Call::Lstat
        | Call::Newfstatat
        | Call::Statx
        | Call::Access
        | Call::Faccessat
        | Call::Faccessat2
        | Call::Statfs => true,
        // Whether it has a terminal changes nothing, and whether 2 can wait does.
        Call::Ioctl => Control::from_arg(second.into()).is_some(),
        // None of its descriptors is a folder.
        Call::Getdents64 | Call::Fadvise64 => false,
        // They change nothing either. None of its descriptors has places, but for the null device, and that is always at 0.
        Call::Lseek | Call::Pread64 => false,
        // None of them is a folder.
        Call::Fchdir => false,
        Call::Getpid | Call::Getppid | Call::Gettid | Call::SetTidAddress => false,
        // Its own children are in its group too, and it waits for each of them by its number or for all.
        Call::Setpgid | Call::Getpgid | Call::Getpgrp | Call::Setsid | Call::Getsid => false,
        Call::SchedYield => false,
        // Nobody becomes somebody else.
        Call::Getuid
        | Call::Geteuid
        | Call::Getgid
        | Call::Getegid
        | Call::Setuid
        | Call::Setgid => false,
        // The child makes the rest of the calls beside its parent, and each still writes its own answers. It ends by itself, so
        // no wait is for ever. With a stack of its own it soon faults, and its parent goes on.
        // But a child of `vfork` is in this memory and on this stack. It makes all calls that are left, and then its parent finds none.
        Call::Vfork => true,
        Call::Clone => CloneFlags::from_any_arg(args[0]).is_a_vfork(),
        Call::Fork => false,
        // It's process 1, and to that one no signal from inside its container does anything. So it can send any to anybody.
        Call::Kill | Call::Tkill | Call::Tgkill => false,
        // The mask and the actions are its own, and it never asks for them.
        Call::RtSigaction | Call::RtSigprocmask | Call::Sigaltstack => false,
        Call::RtSigpending => IMAGE.contains(&args[0]) || STACK.contains(&args[0]),
        // It has no handler, so nothing would ever wake it.
        Call::Pause => true,
        Call::RtSigsuspend => args[1] == 8,
        // There are no sockets.
        Call::Socket | Call::Getpeername => false,
        // It can only wake somebody so far, and nobody waits.
        Call::Futex => false,
        // It makes no files and has one thread. Nor does it open anything, and only the fourth argument of `prlimit64` is a place to write
        // to. It passes three.
        Call::Umask | Call::SetRobustList | Call::Prlimit64 => false,
        // Without a signal frame on the stack, `rt_sigreturn` ends the program with SIGSEGV.
        Call::RtSigreturn => true,
        // Nobody has written these.
        Call::Rseq | Call::Mremap | Call::Madvise | Call::Unknown(_) => false,
    }
}
/// The seeds of 500 runs, and one that has met `close(2)`, with the numbers of both CPUs. Such calls are common before
/// they are left out, and the same calls for other descriptors stay.
#[test]
fn no_random_call_silences_its_program() {
    const MET: u64 = 1798069317185645538;
    const KINDS: [&[Call]; 7] = [
        &[Call::Close],
        &[Call::CloseRange],
        &[Call::Dup, Call::Dup2, Call::Dup3],
        &[Call::Fcntl],
        &[Call::Fstat, Call::Poll, Call::Ppoll],
        &[Call::Clone, Call::Fork, Call::Wait4],
        &[Call::Munmap, Call::Mprotect],
    ];
    for cpu in [OnX86, OnArm] {
        let (mut left_out, mut others) = (0, [0; 7]);
        for seed in (0..500).chain([MET]) {
            let mut chance = Chance(seed);
            let mut met = false;
            for _ in 0..10_000 {
                let (call, args) = loop {
                    let (call, args) = chance.any_call(cpu);
                    if !silences(cpu.name(call), args) {
                        break (call, args);
                    }
                    met |= matches!(cpu.name(call), Call::Close | Call::CloseRange);
                };
                let [first, second, _] = args.map(|arg| arg as u32);
                let name = cpu.name(call);
                let took = name == Call::Close && first == 2
                    || name == Call::CloseRange && first <= 2 && 2 <= second;
                assert!(!took, "{name:?} of {args:x?} takes 2 away");
                for (n, kind) in others.iter_mut().zip(KINDS) {
                    *n += u32::from(kind.contains(&name))
                }
            }
            assert!(met || seed != MET, "this seed has such a call");
            left_out += u32::from(met);
        }
        assert!(left_out > 250, "only {left_out} seeds had such a call");
        assert!(others.iter().all(|n| *n > 500), "{others:?}");
        eprintln!("{cpu:?}: left out of {left_out} runs of 501, and {others:?} others stay");
    }
}

/// Memory that nobody has used before comes when a program writes to it. That's a fault, which our kernel answers by itself: no
/// CPU leaves the guest for it. A program that goes through it in order takes few of them. In each 2 MiB they bring 1, 1, 2, 4, 8,
/// 16 and 32 pages, and then 64 each.
#[test]
fn first_touch_makes_no_exit() {
    alone(|| {
        let life = |args: &[&str], says: &[u8]| {
            let machine = with_memory(1, 256 << 20);
            let output = ends_well(start(&machine, "touches", args));
            assert_eq!((output.end.code, &output.stdout.bytes[..]), (0, says));
            stop(machine)
        };
        // A word as long as the other, or the first stack is made of fewer pieces, and each is a copy.
        let all = life(&["each"], b"25600 pages\n");
        let mut want = life(&["none"], b"00000 pages\n");
        const PAGES: u64 = 25_600;
        // 14 for each whole 2 MiB. It begins a few pages after such a border, and elsewhere on each kind of CPU.
        const FAULTS: u64 = if cfg!(target_arch = "x86_64") {
            707
        } else {
            711
        };
        // Each 2 MiB needs a page table and a block of the set, and the heap has two pieces for those.
        const AROUND: u64 = 2 * PAGES.div_ceil(512);
        for (what, more) in [
            (Count::Fault, FAULTS),
            (Count::FrameOut, PAGES + AROUND),
            (Count::FrameBack, PAGES + AROUND),
            (Count::PieceOut, AROUND),
            (Count::PieceBack, AROUND),
        ] {
            want.kernel[what as usize] += more
        }
        assert_eq!(
            all, want,
            "what the 100 MiB cost, beside what the program does without"
        );
        leaves_only_for_that(&all, 1);
    })
}

/// Once all CPUs of a fresh machine have come to rest, the host gauge in `TraceRing` reports the
/// pre-touched zero-frame stock that the idle CPUs filled.
#[test]
fn a_resting_machine_reports_its_stock_pages() {
    use carrick_mem::STOCK_FLOOR;
    use carrick_wire::Event;

    alone(|| {
        let machine = with_memory(2, 256 << 20);
        // Both CPUs only emit `Event::Idle` after `claim_stock() == None` and `wants_stock() == false`,
        // so once every CPU's latest event is `Idle` all stock batches are committed.
        let both_idle = || {
            let traces = machine.trace();
            traces.len() == 2
                && traces
                    .iter()
                    .all(|cpu| cpu.last().map(|noted| noted.event) == Some(Event::Idle))
        };
        while !both_idle() {
            std::thread::yield_now();
        }
        let stocked = machine.stock_pages();
        assert!(
            stocked > 0,
            "resting machine reported no stock (stock_pages = {stocked})"
        );
        assert!(
            stocked <= STOCK_FLOOR.0 as u64,
            "resting machine exceeded STOCK_FLOOR ({stocked} > {})",
            STOCK_FLOOR.0
        );
        stop(machine);
    })
}

/// Idle memory and stock pages under `Builder::ready_memory`: default keeps up to `STOCK_FLOOR`
/// ready, zero turns pre-touching off completely (leaving only the kernel's own resident pages),
/// and an explicit cap keeps ready memory at or below the cap.
#[test]
fn idle_machine_respects_ready_memory() {
    use carrick_mem::STOCK_FLOOR;
    use carrick_wire::Event;

    const RAM: u64 = 1 << 30;
    const CAP: u64 = 8 << 20;
    const PAGE: u64 = 4096;
    const STEP_BYTES: u64 = if cfg!(target_arch = "x86_64") {
        2 << 20
    } else {
        16 << 10
    };
    const STEP_PAGES: u64 = STEP_BYTES / PAGE;
    // Returned boot frames already count toward `ready_frames`, and stock rounds down to one batch.
    const SLACK_PAGES: u64 = (2 << 20) / PAGE + STEP_PAGES;
    let def_target = (STOCK_FLOOR.0 as u64).min((RAM / PAGE) / 4);
    let stock_window = (RAM - def_target * PAGE)..RAM;

    let idle_snapshot = move |ready: Option<u64>, run_program: bool| -> (u64, u64, u64) {
        let kernel = System::from_kernel_file(KERNEL.clone());
        let mut builder = Machine::builder(kernel).cpus(2).memory(RAM);
        if let Some(bytes) = ready {
            builder = builder.ready_memory(bytes);
        }
        let machine = watched(builder.start(LIMIT.time() / 2).expect("a machine"));
        let both_idle = || {
            let traces = machine.trace();
            traces.len() == 2
                && traces
                    .iter()
                    .all(|cpu| cpu.last().map(|noted| noted.event) == Some(Event::Idle))
        };
        while !both_idle() {
            thread::yield_now();
        }
        if run_program {
            let output = ends_well(start(&machine, "touches", &["none"]));
            assert_eq!(
                (output.end.code, &output.stdout.bytes[..]),
                (0, b"00000 pages\n".as_slice())
            );
            while !both_idle() {
                thread::yield_now();
            }
        }
        let stocked = machine.stock_pages();
        let resident = machine
            .resident_bytes()
            .expect("mincore on guest RAM")
            .expect("machine is connected");
        let top_res = machine
            .resident_bytes_in(stock_window.clone())
            .expect("mincore on stock window")
            .expect("machine is connected");
        stop(machine);
        (stocked, resident, top_res)
    };

    alone(move || {
        let (zero_stock, zero_res, zero_top) = idle_snapshot(Some(0), false);
        let (zero_after_stock, _zero_after_res, zero_after_top) = idle_snapshot(Some(0), true);
        let (cap_stock, cap_res, cap_top) = idle_snapshot(Some(CAP), false);
        let (def_stock, def_res, def_top) = idle_snapshot(None, false);
        println!(
            "idle 1 GiB resident MiB (stock pages, top-window MiB): zero={:.2} ({zero_stock}, top={:.2}, after run={zero_after_stock}/{:.2}), 8MiB={:.2} ({cap_stock}, top={:.2}), default={:.2} ({def_stock}, top={:.2})",
            zero_res as f64 / (1u64 << 20) as f64,
            zero_top as f64 / (1u64 << 20) as f64,
            zero_after_top as f64 / (1u64 << 20) as f64,
            cap_res as f64 / (1u64 << 20) as f64,
            cap_top as f64 / (1u64 << 20) as f64,
            def_res as f64 / (1u64 << 20) as f64,
            def_top as f64 / (1u64 << 20) as f64,
        );
        assert_eq!(
            zero_stock, 0,
            "ready_memory(0) kept stock pages: {zero_stock}"
        );
        assert_eq!(
            zero_after_stock, 0,
            "ready_memory(0) kept stock pages after running a program: {zero_after_stock}"
        );
        assert_eq!(
            zero_top, 0,
            "ready_memory(0) backed host memory in stock window: {zero_top} bytes"
        );
        assert_eq!(
            zero_after_top, 0,
            "ready_memory(0) backed host memory in stock window after run: {zero_after_top} bytes"
        );
        let zero_limit = if cfg!(carrick_planted) {
            20 << 20
        } else {
            14 << 20
        };
        assert!(
            zero_res <= zero_limit,
            "ready_memory(0) kept too much resident memory: {} MiB (limit {} MiB)",
            zero_res >> 20,
            zero_limit >> 20
        );
        let min_cap = (CAP / PAGE).saturating_sub(SLACK_PAGES);
        assert!(
            cap_stock >= min_cap && cap_stock <= CAP / PAGE,
            "ready_memory(8 MiB) out of range: {cap_stock} pages (want {min_cap}..={})",
            CAP / PAGE
        );
        assert!(
            cap_top <= CAP,
            "ready_memory(8 MiB) backed more than cap in stock window: {cap_top} > {CAP}"
        );
        assert!(
            cap_res <= zero_limit + CAP + (4 << 20),
            "ready_memory(8 MiB) resident memory exceeded cap: {} MiB vs limit {} MiB",
            cap_res >> 20,
            (zero_limit + CAP + (4 << 20)) >> 20
        );
        let min_def = def_target.saturating_sub(SLACK_PAGES);
        assert!(
            def_stock > cap_stock && def_stock >= min_def && def_stock <= def_target,
            "default stock pages out of range: {def_stock} (cap={cap_stock}, want {min_def}..={def_target})"
        );
        assert!(
            def_res <= zero_limit + def_target * PAGE + (4 << 20),
            "default idle resident memory exceeded kernel + STOCK_FLOOR: default={} MiB, limit={} MiB",
            def_res >> 20,
            (zero_limit + def_target * PAGE + (4 << 20)) >> 20
        );
        // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
        let host_page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
            .ok()
            .filter(|&n| n > 0)
            .expect("host page size must be positive");
        // Each stocked batch writes at least one word, backing at least one host page even when
        // Linux has no free 2 MiB huge pages; on macOS HVF (16 KiB host page == 16 KiB step) this
        // checks the full stocked footprint deterministically.
        let unit = STEP_BYTES.max(host_page);
        let min_cap_top = (cap_stock * PAGE / unit) * host_page;
        assert!(
            cap_top >= min_cap_top,
            "ready_memory(8 MiB) backed too little host memory in stock window: {cap_top} < {min_cap_top} bytes (stock={cap_stock} pages)"
        );
        let min_def_top = (def_stock * PAGE / unit) * host_page;
        assert!(
            def_top >= min_def_top,
            "default idle stock backed too little host memory in stock window: {def_top} < {min_def_top} bytes (stock={def_stock} pages)"
        );
    })
}
