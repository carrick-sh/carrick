//! The ladder: every program of the list runs on carrick, and does what it does on real Linux. And what each
//! costs, as counts that must be exact.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, Machine, Output, Running, System};
use carrick_arch::PAGE;
use carrick_bare::build_kernel;
use carrick_elf::{Elf, FileHeader, Segment, SegmentKind};
use carrick_ladder::{
    native::{NativeRecord, RecordStatus, compare_run, sha256_hex},
    programs::{self, LINUX, Spec},
    run::{launch, launch_file, on_carrick, on_linux},
};
use carrick_wire::{Count, Cursor, End, How, bytes_of};
use std::{
    env,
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
const LIMIT: Duration = Duration::from_secs(120);
fn alone(test: impl FnOnce() + Send + 'static) {
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32) -> Machine {
    with_memory(cpus, 64 << 20)
}
fn with_memory(cpus: u32, bytes: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(bytes);
    machine.start(LIMIT).expect("a machine")
}
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
fn stop(machine: Machine) -> Counts {
    let stopped = machine.shutdown_counted(Duration::ZERO);
    stopped.expect("every CPU halts")
}
/// The smallest machine that has room for a program. With 2 MiB less, which is one step, it has none. So less than
/// that is free.
const SMALL: u64 = 18 << 20;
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

/// Each has a machine of its own, so that one that breaks it takes nobody else along.
#[test]
fn every_listed_program_ran() {
    alone(|| {
        let mut wrong = Vec::new();
        let mut ran = 0;
        for spec in LINUX {
            if NOT_HERE.iter().any(|(name, _)| *name == spec.name) {
                continue;
            }
            let linux = on_linux(spec);
            let machine = machine(2);
            let counts = match on_carrick(&machine, spec) {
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
            assert_eq!(counts.stops, 2, "each CPU leaves the guest once, to halt");
            ran += 1;
        }
        assert!(wrong.is_empty(), "not as on Linux: {wrong:#?}");
        assert_eq!(ran + NOT_HERE.len(), LINUX.len(), "programs of the list");
        NOT_HERE.iter().for_each(|(name, _)| _ = listed(name));
    })
}
/// So that a comparison that sees nothing doesn't pass.
#[test]
fn a_program_that_must_fail_fails() {
    alone(|| {
        let machine = machine(2);
        let hello = on_carrick(&machine, listed("hello")).expect("it runs");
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

fn count(counts: &Counts, what: Count) -> u64 {
    counts.kernel[what as usize]
}
/// How many frames, pieces of the heap and kernel stacks are still out in the end.
fn left(counts: &Counts) -> [u64; 3] {
    [
        (Count::FrameOut, Count::FrameBack),
        (Count::PieceOut, Count::PieceBack),
        (Count::StackOut, Count::StackBack),
    ]
    .map(|(out, back)| count(counts, out) - count(counts, back))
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
            assert_eq!(counts.stops, 2, "each CPU leaves the guest once, to halt");
        }
        // On one CPU nothing depends on who is faster, and some of the ten go together.
        for _ in 0..10 {
            let counts = life(1, "hello", &[]);
            let trips = (count(&counts, Count::Request), counts.doorbells);
            assert_eq!(trips, (10, 6), "requests, and trips to the host");
        }
    })
}
/// Ten million calls, and the machine has done nothing that it doesn't do for the same program without them.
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
        let all = 10_000_000;
        for what in [Count::Call, Count::UnknownCall] {
            let more = count(&calls, what) - count(&nothing, what);
            assert_eq!(more, all, "{what:?}");
            calls.kernel[what as usize] -= all;
        }
        assert_eq!(calls.kernel, nothing.kernel);
        let trips = |counts: &Counts| (counts.doorbells, counts.stops);
        assert_eq!(trips(&calls), trips(&nothing));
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
/// each program would be four times as much as there is.
#[test]
fn nothing_is_left_after_two_thousand_programs() {
    alone(|| {
        let after = |programs| {
            let machine = with_memory(2, SMALL);
            for n in 0..programs {
                let ran = on_carrick(&machine, listed("hello"));
                assert!(ran.is_ok(), "number {n}: {ran:?}");
            }
            left(&stop(machine))
        };
        assert_eq!(after(1_000), [0; 3], "frames, pieces and stacks");
        assert_eq!(after(2_000), [0; 3], "frames, pieces and stacks");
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
            assert_eq!(life(writes), one.map(|n| n + more), "{writes}");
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
        assert_eq!(left(&stop(machine)), [0; 3]);
    })
}
/// Two programs hand the token on a million times in a machine's life, and each has to wait for the other. `meanwhile`
/// gets the machine once they pass it, and returns once they have ended.
fn token(meanwhile: impl FnOnce(&Machine, &AtomicBool) + Send) -> Counts {
    let machine = machine(2);
    let toys = [(); 2].map(|()| start(&machine, "toy_token", &[]));
    toys.iter()
        .for_each(|toy| toy.loaded().expect("it is there"));
    let over = &AtomicBool::new(false);
    thread::scope(|all| {
        all.spawn(|| meanwhile(&machine, over));
        let ends = toys.map(|toy| toy.wait_with_output().expect("it runs").end);
        over.store(true, Relaxed);
        let exited = |end: End| (end.how, end.code) == (How::Exited, 0);
        assert!(ends.into_iter().all(exited), "{ends:?}");
    });
    let counts = stop(machine);
    assert_eq!(left(&counts), [0; 3]);
    counts
}
/// Mostly both share a CPU, because whoever has just let go of the token takes up the other one himself. But first he
/// wakes the CPU that has nothing to do, and that one comes for the other one too. This is about the two of them. How
/// often it happens depends on how busy the host is, so here it goes on until that has been often enough.
#[test]
fn a_token_between_two_cpus() {
    /// To start the two wakes a CPU as well, but less often than this.
    const BY_LAUNCHES: u64 = 10;
    alone(|| {
        let (mut woken, mut lives) = (0, 0);
        while woken < 100 {
            let counts = token(|_, _| ());
            woken += count(&counts, Count::Wake).saturating_sub(BY_LAUNCHES);
            lives += 1
        }
        eprintln!("a CPU was woken for the token {woken} times, in the lives of {lives} machines")
    })
}
/// And Linux's programs come and go, so the host's answers come in between.
#[test]
fn a_token_beside_hello() {
    alone(|| {
        let mut hellos = 0;
        while hellos < 100 {
            token(|machine, over| {
                while !over.load(Relaxed) {
                    says_hello(machine);
                    hellos += 1
                }
            });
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
            let calls: Vec<String> = (0..100).map(|_| chance.call()).collect();
            let calls: Vec<&str> = calls.iter().map(String::as_str).collect();
            let output = ends_well(start(&machine, "asks", &calls));
            assert_eq!(output.end.code, 0, "{calls:?}");
        }
        says_hello(&machine);
        assert_eq!(left(&stop(machine)), [0; 3]);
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
    /// Any call but the one that ends the program, and `write` more often than all others.
    fn call(&mut self) -> String {
        const WRITE: u64 = if cfg!(target_arch = "x86_64") { 1 } else { 64 };
        const EXIT_GROUP: u64 = if cfg!(target_arch = "x86_64") {
            231
        } else {
            94
        };
        let (high, small, any) = (self.next() << 32, self.next() % 500, self.next());
        let call = self.one([WRITE, WRITE, WRITE, WRITE | high, small, any]);
        if call as u32 as u64 == EXIT_GROUP {
            return self.call();
        }
        let (odd, small) = (self.number(), self.next() % 4);
        let fd = self.one([1, 2, small, 1 | high, odd]);
        format!(
            "call:{call:x},{fd:x},{:x},{:x}",
            self.number(),
            self.number()
        )
    }
}

/// Memory that nobody has used before is there as soon as somebody touches it, and no CPU leaves the guest for that.
#[test]
fn first_touch_makes_no_exit() {
    alone(|| {
        let program = programs::ASKS;
        let host = programs::TargetArch::host().expect("one of our two CPUs");
        let mut large = programs::committed_bytes(&program, host).expect("its file");
        let more = 100 << 20;
        grow(&mut large, more);
        let life = |launch| {
            let machine = with_memory(1, 256 << 20);
            let running = machine.run(launch).expect("a launch");
            assert_eq!(ends_well(running).end.code, 0);
            stop(machine)
        };
        let small = life(launch(&program, &[]));
        let large = life(launch_file(large, "asks", &[]));
        let frames = [&large, &small].map(|counts| count(counts, Count::FrameOut));
        // The memory. And for each 2 MiB of it a page table, and a page for what the kernel knows of its pages.
        let more = more / PAGE as u64;
        assert_eq!(frames[0] - frames[1], more + 2 * (more / 512));
        assert_eq!(
            (large.doorbells, large.stops),
            (small.doorbells, small.stops)
        );
    })
}
/// The program's last part gets so much more memory than its file has for it.
fn grow(file: &mut [u8], more: u64) {
    let header: FileHeader = Cursor::new(file).take().expect("a header");
    let parts = 0..usize::from(header.segment_count);
    let mut parts = parts.map(|n| header.segments.0 as usize + n * size_of::<Segment>());
    let read = |at: usize| Cursor::new(&file[at..]).take::<Segment>().expect("a part");
    let last = parts.rfind(|at| read(*at).kind == SegmentKind::LOAD);
    let last = last.expect("a program has a part to load");
    let mut part = read(last);
    part.memory_len += more;
    file[last..][..size_of::<Segment>()].copy_from_slice(bytes_of(&part));
}
