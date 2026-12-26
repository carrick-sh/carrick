//! What has to hold before slice 3 closes: `docs/design/SLICE3.md`, 3.13. Ordinary programs of Debian's and Alpine's official images run
//! on a real CPU, with the kernel that checks its own laws.
//!
//! What each line prints, and how it ends, is what Docker says of the same line in the same image, on Linux 6.12.
use carrick::{Counts, LaunchSpec, Machine, Output, Running, Stdin, Stdio, System};
use carrick_bare::{HangLimit, build_kernel, step};
use carrick_ladder::{
    gets_on::{GetsOn, Limits, Work},
    images::Official,
    native::RecordStatus,
    programs::{self, HANDLERS_RUN, TargetArch},
    run::{last_words, launch, status, watched},
    toy::InUse,
};
use carrick_linux::{Container, Image};
use carrick_wire::{Count, Cursor, How, Out};
use std::{
    io::{self, PipeWriter, Read, Write},
    os::fd::AsRawFd,
    panic::resume_unwind,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc::{RecvTimeoutError, channel},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Nobody waits so long: [`ends`] hears much earlier of a machine that is stuck.
const LIMIT: HangLimit = HangLimit::secs(3_600);
/// Of one launch.
const STUCK: HangLimit = HangLimit::secs(30);
const FOR_EVER: HangLimit = HangLimit::secs(120);
/// More than any line here prints.
const ALL: Stdio = Stdio::Captured { most: 4 << 20 };

const DEMONSTRATION: &str = "seq 1000 | sort -rn | head -3";
const RIGHT: Said<'static> = Said {
    end: RecordStatus::Exited(0),
    out: "1000\n999\n998\n",
    err: "",
};

fn alone(test: impl FnOnce() + Send + 'static) {
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(256 << 20);
    watched(machine.start(FOR_EVER.time()).expect("a machine"))
}
/// Nothing is left of its programs, and none of them has asked for anything that nobody has written.
#[track_caller]
fn stop(machine: Machine) -> Counts {
    let stopped = machine.shutdown_counted(Duration::ZERO);
    let counts = stopped.expect("every CPU halts");
    let count = |what: Count| counts.kernel[what as usize];
    assert_eq!(
        count(Count::UnknownCall),
        0,
        "calls that nobody has written"
    );
    if HANDLERS_RUN {
        assert_eq!(count(Count::HandlerMissed), 0, "handlers that never ran")
    }
    assert_eq!(Out::of(count), Some(Out::NOTHING), "what is left");
    counts
}
fn packed(image: Official) -> Image {
    let arch = TargetArch::host().expect("one of our two CPUs");
    image.packed(arch).unwrap_or_else(|why| panic!("{why}"))
}
/// This line in the image's own shell.
fn sh(image: &Image, line: &str) -> LaunchSpec {
    run(image, &["sh", "-c", line])
}
fn run(image: &Image, words: &[&str]) -> LaunchSpec {
    let container = Container::new(image.clone()).command(words.iter().copied());
    LaunchSpec {
        stdout: ALL,
        stderr: ALL,
        ..container.launch().expect("a command")
    }
}
/// How a program ended, and what it wrote.
#[derive(Debug, PartialEq, Eq)]
struct Said<'a> {
    end: RecordStatus,
    out: &'a str,
    err: &'a str,
}
#[track_caller]
fn says(output: &Output, want: &Said<'_>, what: &str) {
    let [out, err] = [&output.stdout, &output.stderr].map(|its| {
        assert!(!its.cut, "{what}: it wrote more than {ALL:?}");
        String::from_utf8_lossy(&its.bytes)
    });
    let said = Said {
        end: status(output.end),
        out: &out,
        err: &err,
    };
    assert_eq!(said, *want, "{what}")
}
/// Waits for its end, for as long as the machine gets on. A slow machine is no mistake, however busy its host is.
#[track_caller]
fn ends(machine: &Machine, running: Running) -> Output {
    let work = || {
        let all = [Count::Call, Count::Fault].map(|what| machine.count_so_far(what));
        Work(all.iter().sum())
    };
    let limits = Limits {
        silent: STUCK.time(),
        at_all: FOR_EVER.time(),
    };
    let mut gets_on = GetsOn::new(limits, Instant::now(), work());
    let (tell, over) = channel::<()>();
    let waits = thread::spawn(move || {
        let _tell = tell;
        running.wait_with_output()
    });
    while over.recv_timeout(Duration::from_millis(100)) == Err(RecvTimeoutError::Timeout) {
        if let Some(stuck) = gets_on.looks(Instant::now(), work()) {
            let why = last_words(machine.give_up());
            panic!("the machine still ran {stuck}. {why}")
        }
    }
    let output = waits.join().unwrap_or_else(|panic| resume_unwind(panic));
    step();
    output.expect("it runs")
}
#[track_caller]
fn does(machine: &Machine, launch: LaunchSpec) -> Output {
    ends(machine, machine.run(launch).expect("a launch"))
}

/// Threads of this process that do nothing but take the host's CPUs away, twice as many as GitHub's machines have, and more.
struct Busy {
    over: Arc<AtomicBool>,
    all: Vec<JoinHandle<()>>,
}
impl Busy {
    fn new() -> Busy {
        let over = Arc::new(AtomicBool::new(false));
        let one = |_| {
            let over = over.clone();
            thread::spawn(move || {
                while !over.load(Relaxed) {
                    std::hint::spin_loop()
                }
            })
        };
        let all = (0..16).map(one).collect();
        Busy { over, all }
    }
}
impl Drop for Busy {
    fn drop(&mut self) {
        self.over.store(true, Relaxed);
        for one in self.all.drain(..) {
            one.join().expect("it only computes")
        }
    }
}

/// The goal of the slice. Each time in a container of its own, and in one machine with two CPUs.
fn a_thousand_times(image: Official, beside: fn() -> Option<Busy>) {
    alone(move || {
        let image = packed(image);
        let machine = machine(2);
        let busy = beside();
        for n in 1..=1_000 {
            let output = does(&machine, sh(&image, DEMONSTRATION));
            says(&output, &RIGHT, &format!("number {n}"))
        }
        drop(busy);
        stop(machine);
    })
}
#[test]
fn debians_line_a_thousand_times() {
    a_thousand_times(Official::Debian, || None)
}
#[test]
fn alpines_line_a_thousand_times() {
    a_thousand_times(Official::Alpine, || None)
}
#[test]
fn debians_line_on_a_busy_host() {
    a_thousand_times(Official::Debian, || Some(Busy::new()))
}
#[test]
fn alpines_line_on_a_busy_host() {
    a_thousand_times(Official::Alpine, || Some(Busy::new()))
}

/// What both shells do without any handler. Row 25 of the plan has these lines, but for those that need a file to write to.
const LINES: [(&str, u8, &str); 11] = [
    ("seq 3 | tail -1", 0, "3\n"),
    ("echo $(seq 3)", 0, "1 2 3\n"),
    ("for i in 1 2 3; do seq $i | tail -1; done", 0, "1\n2\n3\n"),
    ("(exit 3); echo $?", 0, "3\n"),
    ("(exit 3)", 3, ""),
    ("false | true; echo $?", 0, "0\n"),
    ("true | false; echo $?", 0, "1\n"),
    (
        "while read a; do echo \"<$a>\"; done <<E\n1\n2\nE\n",
        0,
        "<1>\n<2>\n",
    ),
    ("cd /etc && head -1 passwd", 0, ROOT),
    ("head -1 < /etc/passwd", 0, ROOT),
    ("trap 'echo bye' EXIT; (exit 3)", 3, "bye\n"),
];
/// The first line of Debian's `/etc/passwd`.
const ROOT: &str = "root:x:0:0:root:/root:/bin/bash\n";
/// And what both do with one. Without it, dash and Alpine's shell never hear of a child that ends while they wait in the
/// background's way.
const WITH_A_HANDLER: [(&str, u8, &str); 3] = [
    ("true & wait $!; echo $?", 0, "0\n"),
    ("seq 3 & wait", 0, "1\n2\n3\n"),
    (A_TRAP, 0, "hi\nafter\n"),
];
const A_TRAP: &str = "trap 'echo hi' INT; kill -INT $$; echo after";

/// Alpine's root has another shell in its `/etc/passwd`.
fn in_this(image: Official, out: &str) -> String {
    match image {
        Official::Debian => out.to_owned(),
        Official::Alpine => out.replace("/bin/bash", "/bin/sh"),
    }
}
fn all_say(lines: &'static [(&str, u8, &str)]) {
    alone(move || {
        for official in Official::ALL {
            let image = packed(official);
            for cpus in [1, 2] {
                let machine = machine(cpus);
                for &(line, code, out) in lines {
                    let output = does(&machine, sh(&image, line));
                    let want = Said {
                        end: RecordStatus::Exited(code),
                        out: &in_this(official, out),
                        err: "",
                    };
                    let what = format!("`{line}` in {official:?} on {cpus} CPUs");
                    says(&output, &want, &what)
                }
                stop(machine);
            }
        }
    })
}
#[test]
fn a_shells_lines() {
    all_say(&LINES)
}
/// `HANDLERS_RUN` says whether these have to be right already. If it says no, the last one shows that it's still true: whoever
/// makes handlers run turns it over in the same pull request, or this fails.
#[test]
fn lines_that_need_a_handler() {
    if HANDLERS_RUN {
        return all_say(&WITH_A_HANDLER);
    }
    all_say(&[(A_TRAP, 0, "after\n")])
}

/// A bit more than a megabyte: numbers in no order, a line each. The same ones every time.
fn a_megabyte() -> Vec<u8> {
    let mut number = 1u32;
    let mut all = Vec::new();
    while all.len() < 1 << 20 {
        // Any generator will do. This one is Lehmer's, with the numbers of Park and Miller.
        number = (u64::from(number) * 48_271 % 0x7fff_ffff) as u32;
        writeln!(all, "{number}").expect("memory")
    }
    all
}
/// As `sort` orders it where nobody has set a language: by its bytes.
fn sorted(all: &[u8]) -> Vec<u8> {
    let mut lines: Vec<&[u8]> = all.split_inclusive(|&byte| byte == b'\n').collect();
    lines.sort_unstable();
    lines.concat()
}
/// How the embedder hands it in.
#[derive(Clone, Copy, Debug)]
enum Way {
    Bytes,
    Piped,
    Inherit,
}
/// From now on, this is our own standard input. No other test here uses that, and there is only one at a time.
fn is_our_input(file: &impl AsRawFd) {
    // SAFETY: both are open, and nobody here has the old one.
    let done = unsafe { libc::dup2(file.as_raw_fd(), 0) };
    assert_eq!(done, 0, "{}", io::Error::last_os_error());
}
fn writes(all: Arc<Vec<u8>>, mut into: PipeWriter) -> JoinHandle<io::Result<()>> {
    thread::spawn(move || into.write_all(&all))
}
/// In each of the three ways that `Stdin` has.
#[test]
fn a_megabyte_is_sorted() {
    alone(|| {
        let all = Arc::new(a_megabyte());
        let want = sorted(&all);
        for official in Official::ALL {
            let image = packed(official);
            let machine = machine(2);
            for way in [Way::Bytes, Way::Piped, Way::Inherit] {
                let launch = |stdin| {
                    let sort = LaunchSpec {
                        stdin,
                        ..run(&image, &["sort"])
                    };
                    machine.run(sort).expect("a launch")
                };
                let (running, writer) = match way {
                    Way::Bytes => (launch(Stdin::Bytes(all.to_vec())), None),
                    Way::Piped => {
                        let mut running = launch(Stdin::Piped);
                        let into = running.take_stdin().expect("nobody has it yet");
                        (running, Some(writes(all.clone(), into)))
                    }
                    Way::Inherit => {
                        let (ours, into) = io::pipe().expect("a pipe");
                        is_our_input(&ours);
                        (launch(Stdin::Inherit), Some(writes(all.clone(), into)))
                    }
                };
                let output = ends(&machine, running);
                if let Some(writer) = writer {
                    let done = writer.join().expect("it only writes");
                    done.expect("`sort` reads all of it")
                }
                let what = format!("{way:?} in {official:?}");
                assert_eq!(status(output.end), RecordStatus::Exited(0), "{what}");
                assert_eq!(output.stderr.bytes, b"", "{what}");
                // Nobody wants to see a megabyte.
                let got = &output.stdout.bytes;
                let differs = got.iter().zip(&want).position(|(got, want)| got != want);
                let is = (got.len(), differs);
                assert_eq!(
                    is,
                    (want.len(), None),
                    "{what}: its length, and where it's wrong"
                )
            }
            stop(machine);
        }
    })
}

/// What the ones do that are killed: they wait, they compute, and their children come and go.
const KILLED: [&str; 3] = [
    "echo here; cat",
    "echo here; while :; do :; done",
    "echo here; while :; do seq 1000 | sort -rn | head -3; done",
];
/// Two containers have the same image. One is killed, wherever it is, and the other one says what it would have said anyway. So does
/// one that comes later, and the image is still the same.
#[test]
fn a_neighbour_is_killed() {
    alone(|| {
        for official in Official::ALL {
            let image = packed(official);
            let bytes = || {
                let mut all = Vec::new();
                let mut file = image.file().try_clone().expect("another number");
                io::Seek::rewind(&mut file).expect("a file");
                file.read_to_end(&mut all).expect("a file");
                all
            };
            let before = bytes();
            let machine = machine(2);
            for (n, line) in KILLED.into_iter().cycle().take(30).enumerate() {
                let what = format!("number {n}, beside `{line}` in {official:?}");
                let open = |line| LaunchSpec {
                    stdin: Stdin::Piped,
                    ..sh(&image, line)
                };
                let mut stays = machine.run(open("sort -rn | head -3")).expect("a launch");
                let mut into = stays.take_stdin().expect("nobody has it yet");
                (1..=500).for_each(|n| writeln!(into, "{n}").expect("it reads"));
                let mut goes = machine
                    .run(LaunchSpec {
                        stdout: Stdio::Piped,
                        ..open(line)
                    })
                    .expect("a launch");
                let mut said = [0; 5];
                let mut out = goes.take_stdout().expect("nobody has it yet");
                out.read_exact(&mut said).expect("it runs");
                assert_eq!(&said, b"here\n", "{what}");
                goes.kill().expect("the kernel answers");
                assert_eq!(goes.wait().expect("it ran").how, How::Killed, "{what}");
                (501..=1_000).for_each(|n| writeln!(into, "{n}").expect("it still reads"));
                drop(into);
                says(&ends(&machine, stays), &RIGHT, &what)
            }
            says(&does(&machine, sh(&image, DEMONSTRATION)), &RIGHT, "later");
            stop(machine);
            assert!(before == bytes(), "{official:?} is another image now")
        }
    })
}

/// What the whole kernel has in use, once nobody does anything any more but the one that asks. Its own is in it too.
fn in_use(machine: &Machine) -> Out {
    let output = does(machine, launch(programs::named("toy_counts"), &[]));
    assert_eq!((output.end.how, output.end.code), (How::Exited, 0));
    let mut said = Cursor::new(&output.stdout.bytes);
    said.take::<InUse>().expect("four numbers").out
}
/// 2,000 containers have started a program of the image, and ended. The kernel has as much in use as before them, and as after 1,000.
#[test]
fn nothing_is_left_of_two_thousand_starts() {
    alone(|| {
        for official in Official::ALL {
            let image = packed(official);
            let machine = machine(2);
            let starts = |times: u32| {
                for n in 1..=times {
                    let output = does(&machine, run(&image, &["true"]));
                    let end = status(output.end);
                    assert_eq!(end, RecordStatus::Exited(0), "number {n} of {times}")
                }
                in_use(&machine)
            };
            let [some, more, twice] = [1, 999, 1_000].map(starts);
            assert_eq!(
                some, more,
                "after the first, and after 1,000, in {official:?}"
            );
            assert_eq!(more, twice, "after 1,000, and after 2,000, in {official:?}");
            stop(machine);
        }
    })
}

/// So many rounds, in the shell, on one CPU, where nothing depends on who is faster. What twice as many cost more is what so many
/// cost.
fn each_round(image: &Image, does_it: &str) -> impl Fn(Count) -> f64 {
    const ROUNDS: u64 = 100;
    let [some, twice] = [ROUNDS, 2 * ROUNDS].map(|rounds| {
        let machine = machine(1);
        let line = format!("i=0; while [ $i -lt {rounds} ]; do {does_it}; i=$((i+1)); done");
        let output = does(&machine, sh(image, &line));
        assert_eq!(status(output.end), RecordStatus::Exited(0), "{line}");
        stop(machine)
    });
    move |what| {
        let [some, twice] = [&some, &twice].map(|all| all.kernel[what as usize] as f64);
        (twice - some) / ROUNDS as f64
    }
}
const COUNTS: [Count; 18] = [
    Count::Call,
    Count::HandlerMissed,
    Count::Fault,
    Count::Switch,
    Count::Wake,
    Count::Request,
    Count::Doorbell,
    Count::Reply,
    Count::Flush,
    Count::PageCopied,
    Count::FrameOut,
    Count::FrameBack,
    Count::PieceOut,
    Count::StackOut,
    Count::StackBack,
    Count::Copy,
    Count::FrameUnused,
    Count::ListCopied,
];
#[test]
fn what_a_start_costs() {
    alone(|| {
        let debian = packed(Official::Debian);
        for line in [
            "read x < /etc/passwd",
            "(:)",
            "/bin/true",
            "/bin/true 1 2 3",
            "seq 1000 > /dev/null",
            "/usr/bin/perl -e 1",
        ] {
            let each = each_round(&debian, line);
            eprintln!("{line}");
            for what in COUNTS {
                eprintln!("    {what:?} {}", each(what))
            }
        }
    })
}
