//! What has to hold before slice 3 closes: `docs/design/SLICE3.md`, 3.13. Ordinary programs of Debian's and Alpine's official images run
//! on a real CPU, with the kernel that checks its own laws.
//!
//! What a line prints, and how it ends, is what its record says: `src/images/theirs.rs` has the cases, and Docker ran them in the same
//! image. `tests/slice3.rs` runs each of them once, in a machine of its own, `debian-lines` and `alpine-lines` too.
use carrick::{Counts, LaunchSpec, Machine, Output, Running, Stdin, Stdio, System};
use carrick_bare::{HangLimit, build_kernel, step};
use carrick_ladder::{
    early::{self, SLICES},
    gets_on::{GetsOn, Limits, Work},
    images::Official,
    lines,
    native::{Linux, NativeRecord, RecordStatus, early_record_of, record_of},
    packed::with_the_lines,
    programs::{self, Case, Finds, Rounds, Runs, TargetArch, Timed},
    rounds::{self, Cut, Did},
    run::{ANSWERS, if_it_brings, last_words, launch, launch_case, launch_timed, status, watched},
    toy::InUse,
};
use carrick_linux::{Container, Features, Image};
use carrick_linux_abi::{aarch64, x86_64};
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

fn alone(test: impl FnOnce() + Send + 'static) {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32) -> Machine {
    machine_with(cpus, 256 << 20)
}
fn machine_with(cpus: u32, memory: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(memory);
    watched(machine.start(FOR_EVER.time()).expect("a machine"))
}
/// Nothing is left of its programs, and none of them has asked for anything that nobody has written.
#[track_caller]
fn stop(machine: Machine) -> Counts {
    let stopped = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
    let counts = stopped.expect("every CPU halts");
    let count = |what: Count| counts.kernel[what as usize];
    assert_eq!(
        count(Count::UnknownCall),
        0,
        "calls that nobody has written"
    );
    assert_eq!(Out::of(count), Some(Out::NOTHING), "what is left");
    counts
}
fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}
fn packed(image: Official) -> Image {
    image.packed(host()).unwrap_or_else(|why| panic!("{why}"))
}
/// This line in the image's own shell.
fn sh(image: &Image, line: &str) -> LaunchSpec {
    run(image, &["sh", "-c", line])
}
fn run(image: &Image, words: &[&str]) -> LaunchSpec {
    run_with(image, words, &[])
}
/// And with these variables.
fn run_with(image: &Image, words: &[&str], env: &[&str]) -> LaunchSpec {
    let mut container = Container::new(image.clone()).command(words.iter().copied());
    let env = env.iter().map(|one| one.as_bytes().to_vec());
    container.env.extend(env);
    LaunchSpec {
        stdout: ALL,
        stderr: ALL,
        ..container.launch().expect("a command")
    }
}
/// How a program ended, and what it wrote.
#[derive(Debug, PartialEq, Eq)]
struct Said {
    end: RecordStatus,
    out: String,
    err: String,
}
impl Said {
    fn of(record: NativeRecord) -> Said {
        Said {
            end: record.status,
            out: record.stdout.expect("a short one is in its record"),
            err: record.stderr.expect("a short one is in its record"),
        }
    }
}
/// A case of an official image, and what real Linux says to it.
fn on_linux(image: Official, name: &str) -> (&'static Case, Said) {
    let image = early::Image::Official(image);
    let its = SLICES.iter().filter(|early| early.image == image);
    let mut its = its.flat_map(|early| early.cases(host()));
    let case = its.find(|case| case.name == name).expect("it is a case");
    let now = Linux::taken(host(), image).expect("the runner's files are committed");
    let record = early_record_of(case, host(), &now).expect("its record");
    (case, Said::of(record))
}
/// Each shell has its own case of a line.
fn case_of(image: Official, line: &str) -> String {
    let its = match image {
        Official::Debian => "debian",
        Official::Alpine => "alpine",
    };
    format!("{its}-{line}")
}
/// The goal of the slice in this image: the line, and what it says.
fn demonstration(image: Official) -> (&'static str, Said) {
    let (case, said) = on_linux(image, &case_of(image, "demonstration"));
    let [_, line] = case.args else {
        panic!("a shell has a line: {case:?}")
    };
    (line, said)
}
#[track_caller]
fn says(output: &Output, want: &Said, what: &str) {
    let [out, err] = [&output.stdout, &output.stderr].map(|its| {
        assert!(!its.cut, "{what}: it wrote more than {ALL:?}");
        String::from_utf8_lossy(&its.bytes).into_owned()
    });
    let end = status(output.end);
    assert_eq!(Said { end, out, err }, *want, "{what}")
}
/// Waits until it is `over`, for as long as the machine gets on. A slow machine is no mistake, however busy its host is. But a program
/// that asks for something that nobody has written may ask for it again and again, so that one is over at once.
#[track_caller]
fn waits(machine: &Machine, mut over: impl FnMut() -> bool) {
    let work = || {
        let all = [Count::Call, Count::Fault].map(|what| machine.count_so_far(what));
        Work(all.iter().sum())
    };
    let limits = Limits {
        silent: STUCK.time(),
        at_all: FOR_EVER.time(),
    };
    let mut gets_on = GetsOn::new(limits, Instant::now(), work());
    while !over() {
        if let Some(stuck) = gets_on.looks(Instant::now(), work()) {
            let why = last_words(machine.give_up(ANSWERS.time()));
            panic!("the machine still ran {stuck}. {why}")
        }
        if machine.count_so_far(Count::UnknownCall) > 0 {
            let why = last_words(machine.give_up(ANSWERS.time()));
            panic!("a program makes a call that nobody has written. {why}")
        }
    }
}
/// Waits for its end.
#[track_caller]
fn ends(machine: &Machine, running: Running) -> Output {
    let (tell, over) = channel::<()>();
    let its = thread::spawn(move || {
        let _tell = tell;
        running.wait_with_output()
    });
    waits(machine, || {
        over.recv_timeout(Duration::from_millis(100)) != Err(RecvTimeoutError::Timeout)
    });
    let output = its.join().unwrap_or_else(|panic| resume_unwind(panic));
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
        let (line, right) = demonstration(image);
        let image = packed(image);
        let machine = machine(2);
        let busy = beside();
        for n in 1..=1_000 {
            let output = does(&machine, sh(&image, line));
            says(&output, &right, &format!("number {n}"))
        }
        drop(busy);
        stop(machine);
    })
}
#[test]
#[ignore = "it may ask a registry on the internet"]
fn debians_line_a_thousand_times() {
    a_thousand_times(Official::Debian, || None)
}
#[test]
#[ignore = "it may ask a registry on the internet"]
fn alpines_line_a_thousand_times() {
    a_thousand_times(Official::Alpine, || None)
}
#[test]
#[ignore = "it may ask a registry on the internet"]
fn debians_line_on_a_busy_host() {
    a_thousand_times(Official::Debian, || Some(Busy::new()))
}
#[test]
#[ignore = "it may ask a registry on the internet"]
fn alpines_line_on_a_busy_host() {
    a_thousand_times(Official::Alpine, || Some(Busy::new()))
}

/// `command & wait`, `command & wait $!`, and `trap '…' INT` with a signal. The shell sleeps in `rt_sigsuspend` until its child has ended,
/// and its handler says so. `tests/slice3.rs` runs each of them in a machine of its own. Here they come one after the other in the same
/// one, with one CPU and with two.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn lines_that_need_a_handler() {
    alone(|| {
        for image in Official::ALL {
            let packed = packed(image);
            for cpus in [1, 2] {
                let machine = machine(cpus);
                for line in ["waits_behind", "waits_for_it", "traps"] {
                    let (case, right) = on_linux(image, &case_of(image, line));
                    let what = format!("{} on {cpus} CPUs", case.name);
                    // A test that fails shows how far it came.
                    eprintln!("{what}");
                    let words = [&["sh"], case.args].concat();
                    says(&does(&machine, run(&packed, &words)), &right, &what)
                }
                stop(machine);
            }
        }
    })
}

/// The loop at the end of a pipeline reads all that the others write, each time, whoever is faster. `seq` and `tail` are slow, `sort`
/// says nothing before it has all, and `find` has thousands of lines. Alpine's shell asks `ppoll` before each byte, and takes an error
/// for the end. It once read nothing in half of these loops, and said so to nobody (#5169).
#[test]
#[ignore = "it may ask a registry on the internet"]
fn a_loop_reads_all_of_a_pipeline() {
    const LOOP: &str = "while read x; do echo $x; done";
    alone(|| {
        for image in Official::ALL {
            let packed = packed(image);
            // Thousands of lines, without `/proc` whose entries change with the processes in the pipeline.
            // Alpine has only ~500 static files, so there it walks them seven times.
            let find = match image {
                Official::Debian => "find /usr",
                Official::Alpine => {
                    "find /bin /etc /lib /sbin /usr /var /bin /etc /lib /sbin /usr /var /bin /etc /lib /sbin /usr /var /bin /etc /lib /sbin /usr /var /bin /etc /lib /sbin /usr /var /bin /etc /lib /sbin /usr /var /bin /etc /lib /sbin /usr /var"
                }
            };
            for cpus in [1, 2] {
                let machine = machine(cpus);
                let says_well = |line: &str| {
                    let output = does(&machine, sh(&packed, line));
                    let what = format!("{line} in {image:?} on {cpus} CPUs: {output:?}");
                    assert_eq!(status(output.end), RecordStatus::Exited(0), "{what}");
                    assert!(output.stderr.bytes.is_empty(), "{what}");
                    assert!(!output.stdout.cut, "{line} wrote more than {ALL:?}");
                    output.stdout.bytes
                };
                // A folder's names have an order of their own in each image, and `find` says it.
                let names = says_well(find);
                assert!(names.iter().filter(|&&byte| byte == b'\n').count() > 3_000);
                for (line, times, want) in [
                    ("seq 300000 | tail -3", 10, &b"299998\n299999\n300000\n"[..]),
                    ("seq 3 | sort", 200, b"1\n2\n3\n"),
                    (find, 5, &names),
                ] {
                    for n in 1..=times {
                        let got = says_well(&format!("{line} | {LOOP}"));
                        // Nobody wants to see thousands of lines.
                        let differs = got.iter().zip(want).position(|(got, want)| got != want);
                        assert_eq!(
                            (got.len(), differs),
                            (want.len(), None),
                            "`{line} | {LOOP}`, number {n} in {image:?} on {cpus} CPUs: its length, and where it's wrong"
                        )
                    }
                }
                stop(machine);
            }
        }
    })
}
/// An embedder hands in one line after another, and each only once the shell has asked for it. Nobody tells the host what a request is
/// for, but their number is exact. [`BEFORE_IT_RUNS`] of them have nothing to do with the shell. Then there are two for each line: what the
/// shell has said last, and that it wants more. While it waits for that, there is no other.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn a_loop_waits_for_the_embedder() {
    const LOOP: &str = "echo ready; while read x; do echo \"<$x>\"; done; echo over";
    /// Two ask what there is to do, three open the shell's streams, and one says that it's loaded. `hello_makes_exactly_these_requests`
    /// has them too.
    const BEFORE_IT_RUNS: u64 = 6;
    /// The last word, the shell's end, and its three streams close.
    const AT_THE_END: u64 = 5;
    alone(|| {
        for image in Official::ALL {
            let packed = packed(image);
            for cpus in [1, 2] {
                let machine = machine(cpus);
                let mut running = machine
                    .run(LaunchSpec {
                        stdin: Stdin::Piped,
                        ..sh(&packed, LOOP)
                    })
                    .expect("a launch");
                let mut into = running.take_stdin().expect("nobody has it yet");
                let has_asked = |times: u64| {
                    waits(&machine, || {
                        thread::yield_now();
                        machine.count_so_far(Count::Request) >= BEFORE_IT_RUNS + 2 * times
                    })
                };
                // Each with one write. If its end came later, the shell would ask once more for that.
                for (n, line) in (1..).zip([b"one\n".as_slice(), b"two\n", b"three\n"]) {
                    has_asked(n);
                    into.write_all(line).expect("the shell still reads")
                }
                has_asked(4);
                drop(into);
                let want = Said {
                    end: RecordStatus::Exited(0),
                    out: "ready\n<one>\n<two>\n<three>\nover\n".to_owned(),
                    err: String::new(),
                };
                let what = format!("{image:?} on {cpus} CPUs");
                says(&ends(&machine, running), &want, &what);
                // One more somewhere, and a line could go in before the shell has asked.
                let requests = stop(machine).kernel[Count::Request as usize];
                assert_eq!(requests, BEFORE_IT_RUNS + 2 * 4 + AT_THE_END, "{what}");
            }
        }
    })
}

/// What `against-docker` times of a shell does its work here too, in fewer rounds: it says what the line says, once for each.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn each_timed_line_runs() {
    alone(|| {
        let mut all = Vec::new();
        for timed in programs::TIMED {
            let Runs::Line(image, line) = timed.runs else {
                continue;
            };
            let few = Timed {
                rounds: Some(Rounds(3)),
                ..*timed
            };
            if timed.finds == Finds::TheLines {
                // It says nothing but how often. `four_million_lines_are_sorted` looks at what it writes.
                let machine = machine_with(2, SORTS_IN);
                let running = machine.run(launch_timed(&few).expect("its image"));
                let output = ends(&machine, running.expect("a launch"));
                let right = Said {
                    end: RecordStatus::Exited(0),
                    out: "3 rounds\n".into(),
                    err: String::new(),
                };
                says(&output, &right, few.name);
                stop(machine);
                all.push(few.name);
                continue;
            }
            let (demonstration, says_once) = demonstration(image);
            let once = match line {
                "/bin/true" => String::new(),
                _ => {
                    assert_eq!(line, demonstration, "the slice's own line");
                    says_once.out
                }
            };
            let right = Said {
                out: format!("{}3 rounds\n", once.repeat(3)),
                ..says_once
            };
            let machine = machine(2);
            let output = does(&machine, launch_timed(&few).expect("its image"));
            says(&output, &right, few.name);
            stop(machine);
            all.push(few.name)
        }
        let lines = [
            "debian-true",
            "debian-pipeline",
            "alpine-pipeline",
            "debian-sort",
        ];
        assert_eq!(all, lines)
    })
}

/// Debian's `tar` unpacks an archive into a tree in memory, and what is there then is what Debian's image has: every name, size, right and link.
/// The line says so itself, and fails otherwise.
#[test]
fn an_archive_is_unpacked_in_memory() {
    alone(|| {
        let mut ran = 0;
        for timed in programs::TIMED_FILES {
            let Runs::Line(..) = timed.runs else {
                continue;
            };
            let few = Timed {
                rounds: Some(Rounds(3)),
                ..*timed
            };
            let machine = machine_with(2, SORTS_IN);
            let running = machine.run(launch_timed(&few).expect("its image"));
            let output = ends(&machine, running.expect("a launch"));
            let right = Said {
                end: RecordStatus::Exited(0),
                out: "3 rounds\n".into(),
                err: String::new(),
            };
            says(&output, &right, few.name);
            stop(machine);
            ran += 1
        }
        assert_eq!(ran, 1, "lines with files")
    })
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
#[ignore = "it may ask a registry on the internet"]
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
    "echo here; sort",
    "echo here; while :; do :; done",
    "echo here; while :; do seq 1000 | sort -rn | head -3; done",
];
/// Two containers have the same image. One is killed, wherever it is, and the other one says what it would have said anyway. So does
/// one that comes later, and the image is still the same.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn a_neighbour_is_killed() {
    alone(|| {
        for official in Official::ALL {
            let (line, right) = demonstration(official);
            let (_, fed) = line.split_once(" | ").expect("a pipeline");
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
            for (n, killed) in KILLED.into_iter().cycle().take(30).enumerate() {
                let what = format!("number {n}, beside `{killed}` in {official:?}");
                let open = |line| LaunchSpec {
                    stdin: Stdin::Piped,
                    ..sh(&image, line)
                };
                let mut stays = machine.run(open(fed)).expect("a launch");
                let mut into = stays.take_stdin().expect("nobody has it yet");
                (1..=500).for_each(|n| writeln!(into, "{n}").expect("it reads"));
                let mut goes = machine
                    .run(LaunchSpec {
                        stdout: Stdio::Piped,
                        ..open(killed)
                    })
                    .expect("a launch");
                let mut said = [0; 5];
                let mut out = goes.take_stdout().expect("nobody has it yet");
                out.read_exact(&mut said).expect("it runs");
                assert_eq!(&said, b"here\n", "{what}");
                goes.kill(ANSWERS.time()).expect("the kernel answers");
                assert_eq!(goes.wait().expect("it ran").how, How::Killed, "{what}");
                (501..=1_000).for_each(|n| writeln!(into, "{n}").expect("it still reads"));
                drop(into);
                says(&ends(&machine, stays), &right, &what)
            }
            says(&does(&machine, sh(&image, line)), &right, "later");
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
#[ignore = "it may ask a registry on the internet"]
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

/// Two programs have different code at the same address, from other pages of one image. They take turns 100,000 times, and each runs
/// its own. On one CPU they follow each other there, and on two they change CPUs too.
#[test]
fn two_programs_with_other_code_take_turns() {
    const TURNS: &str = "100000";
    alone(|| {
        let mut listed = programs::slice_2(host());
        let listed = listed.find(|case| case.name == "by_turns");
        let listed = listed.expect("it is on the list");
        // Real Linux was asked about fewer turns. Each of them has two right answers.
        let [fewer] = listed.args else {
            panic!("how many turns? {listed:?}")
        };
        let record = record_of(listed, host()).expect("its record");
        let fewer_right = Said::of(record);
        let right = Said {
            out: fewer_right.out.replace(fewer, TURNS),
            ..fewer_right
        };
        assert_eq!(right.out.matches(TURNS).count(), 2, "{right:?}");
        for cpus in [1, 2] {
            let machine = machine(cpus);
            let case = Case {
                args: &[TURNS],
                ..*listed
            };
            let output = does(&machine, launch_case(&case));
            says(&output, &right, &format!("on {cpus} CPUs"));
            stop(machine);
        }
    })
}
/// What one round of a shell's loop costs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cost {
    calls: u64,
    faults: u64,
    flushes: u64,
    /// Pages that one may write to again, and nobody is told. On arm64 everybody is, and `flushes` has them too. `None` if nobody has
    /// asked that CPU yet.
    rights: Option<u64>,
    copied: u64,
    frames: u64,
}
/// A line of Debian's shell, and what it costs on each of our CPUs. `None` if nobody has asked that CPU yet.
struct Line {
    does: &'static str,
    x86_64: Option<Cost>,
    aarch64: Option<Cost>,
}
/// glibc has its `memcpy` and the like several times, for older and newer CPUs, each in another page. So how many pages a program
/// touches would depend on the CPU that it runs on: with AVX hidden, perl had 5 faults more. With this each CPU takes the
/// plainest. The manual of glibc has it under "Hardware Capability Tunables".
fn the_plainest() -> &'static str {
    match host() {
        TargetArch::X86_64 => {
            "GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX512F,-AVX512VL,-AVX512BW,-AVX2,-AVX,-ERMS,-FSRM,-BMI2,-SSSE3,-SSE4_1,-SSE4_2"
        }
        TargetArch::Aarch64 => "GLIBC_TUNABLES=glibc.cpu.name=generic",
    }
}
/// The one line whose child and parent have the same pages and go on at once. For a program dash lends its memory and sleeps until its child has
/// another one. So there a cut changes nothing.
const A_FORK: &str = "(:)";
/// The image has a digest, there is one CPU, and the C library takes [`the_plainest`]. So each number is the same each time. They are
/// what `DESIGN.md`, section 7, "Speed", and `SLICE3.md`, 3.6, ask for:
///
/// - Whoever opens a file of the image and reads it pays for the calls, and for nothing else. A megabyte takes no page fault and no
///   frame more than 10 bytes.
/// - An `execve` has the same flushes whatever the program's size. Each `mprotect` of what the program has written is one more, and so
///   is each page that it reads first and writes later. perl has two more of each than the others here.
/// - A program's own arguments cost nothing here.
/// - Frames are for what a program writes, and for its tables, its lists and its stack. perl writes more, and it has more libraries.
///   It also goes through new memory in order. So a touch brings several pages there, and four of them it never uses.
///
/// - One of the calls is `rt_sigreturn`: dash has a handler for SIGCHLD, and each child's end runs it.
///
/// A `fork` is in all of them but the first, and `(:)` has nothing else.
const COSTS: [Line; 8] = [
    Line {
        does: "read x < /etc/passwd",
        x86_64: Some(Cost {
            calls: 40,
            faults: 0,
            flushes: 0,
            rights: Some(0),
            copied: 0,
            frames: 0,
        }),
        aarch64: Some(Cost {
            calls: 40,
            faults: 0,
            flushes: 0,
            rights: None,
            copied: 0,
            frames: 0,
        }),
    },
    Line {
        does: A_FORK,
        x86_64: Some(Cost {
            calls: 9,
            faults: 27,
            flushes: 8,
            rights: Some(3),
            copied: 10,
            frames: 23,
        }),
        aarch64: Some(Cost {
            calls: 9,
            faults: 29,
            flushes: 14,
            rights: None,
            copied: 11,
            frames: 24,
        }),
    },
    Line {
        does: "/bin/true",
        x86_64: Some(Cost {
            calls: 37,
            faults: 135,
            flushes: 6,
            rights: Some(0),
            copied: 11,
            frames: 35,
        }),
        aarch64: Some(Cost {
            calls: 35,
            faults: 117,
            flushes: 11,
            rights: None,
            copied: 10,
            frames: 32,
        }),
    },
    Line {
        does: "/bin/true 1 2 3",
        x86_64: Some(Cost {
            calls: 37,
            faults: 135,
            flushes: 6,
            rights: Some(0),
            copied: 11,
            frames: 35,
        }),
        aarch64: Some(Cost {
            calls: 35,
            faults: 117,
            flushes: 11,
            rights: None,
            copied: 10,
            frames: 32,
        }),
    },
    Line {
        does: "seq 1000 > /dev/null",
        x86_64: Some(Cost {
            calls: 51,
            faults: 168,
            flushes: 6,
            rights: Some(0),
            copied: 11,
            frames: 37,
        }),
        aarch64: Some(Cost {
            calls: 49,
            faults: 155,
            flushes: 11,
            rights: None,
            copied: 10,
            frames: 34,
        }),
    },
    Line {
        does: "head -c 10 /usr/bin/perl > /dev/null",
        x86_64: Some(Cost {
            calls: 56,
            faults: 181,
            flushes: 6,
            rights: Some(0),
            copied: 11,
            frames: 38,
        }),
        aarch64: Some(Cost {
            calls: 54,
            faults: 165,
            flushes: 11,
            rights: None,
            copied: 10,
            frames: 35,
        }),
    },
    Line {
        does: "head -c 1000000 /usr/bin/perl > /dev/null",
        x86_64: Some(Cost {
            calls: 421,
            faults: 181,
            flushes: 6,
            rights: Some(0),
            copied: 11,
            frames: 38,
        }),
        aarch64: Some(Cost {
            calls: 419,
            faults: 165,
            flushes: 11,
            rights: None,
            copied: 10,
            frames: 35,
        }),
    },
    Line {
        // Three of them are its read of `/dev/urandom`, as on Linux. Without that file it would ask for the time and its number instead.
        does: "PERL_HASH_SEED=0 perl -e 1",
        x86_64: Some(Cost {
            calls: 174,
            faults: 513,
            flushes: 10,
            rights: Some(0),
            copied: 32,
            frames: 124,
        }),
        aarch64: Some(Cost {
            calls: 177,
            faults: 463,
            flushes: 15,
            rights: None,
            copied: 31,
            frames: 130,
        }),
    },
];
/// An entry of a page that was there is another one after each of these.
const CHANGED: &[Count] = if rounds::TELLS_OF_A_RIGHT {
    &[Count::Flush]
} else {
    &[Count::Flush, Count::RightBack]
};
/// So often is each line done, and then twice as often.
const LINES: u64 = 100;
/// So many rounds, in the shell, on one CPU, and twice as many. Nothing depends on who is faster there. What the clock may change is what
/// `cut` says, and nothing if nobody was cut: [`carrick_ladder::rounds`].
struct TwoRuns {
    does_it: &'static str,
    some: Counts,
    twice: Counts,
}
fn each_round(image: &Image, does_it: &'static str) -> TwoRuns {
    let [some, twice] = [LINES, 2 * LINES].map(|rounds| {
        let machine = machine(1);
        // Both numbers have as many digits, and so have all that the shell counts with.
        let (from, to) = (1_000, 1_000 + rounds);
        let line = format!("i={from}; while [ $i -lt {to} ]; do {does_it}; i=$((i+1)); done");
        let shell = run_with(image, &["sh", "-c", &line], &[the_plainest()]);
        let output = does(&machine, shell);
        let end = status(output.end);
        assert_eq!(end, RecordStatus::Exited(0), "{line}: {output:?}");
        let mut counts = stop(machine);
        counts.kernel = rounds::without_old_entries(&counts.kernel);
        counts
    });
    TwoRuns {
        does_it,
        some,
        twice,
    }
}
impl TwoRuns {
    /// How often both runs did one of these.
    fn did(&self, what: &[Count]) -> [Did; 2] {
        [&self.some, &self.twice].map(|all| {
            let each = what.iter().map(|&what| Did::of(&all.kernel, what));
            each.reduce(|one, other| Did {
                times: one.times + other.times,
                ..one
            })
            .expect("something to count")
        })
    }
    /// What each round costs, and that's what is `listed` if it can be.
    fn each(&self, what: &[Count], listed: Option<u64>, cut: Cut) -> u64 {
        let (runs, does_it) = (self.did(what), self.does_it);
        let is_right = |each: &u64| cut.each_did(LINES as i64, runs, *each as i64).is_ok();
        if let Some(listed) = listed.filter(is_right) {
            return listed;
        }
        let more = (runs[1].times - runs[0].times) as u64;
        let cuts = runs.map(|run| run.cuts);
        assert_eq!(
            more % LINES,
            0,
            "{does_it}: not each round costs the same {what:?}, and {cuts:?} cuts can't explain that"
        );
        more / LINES
    }
}
#[test]
#[ignore = "it may ask a registry on the internet"]
fn what_a_start_costs() {
    alone(|| {
        let debian = packed(Official::Debian);
        let mut wrong = Vec::new();
        for line in COSTS {
            let rounds = each_round(&debian, line.does);
            let each = |what: &[Count], listed, cut| rounds.each(what, listed, cut);
            for nothing in [
                Count::Request,
                Count::Doorbell,
                Count::Reply,
                Count::FrameUnused,
                Count::WantedSoon,
            ] {
                let each = each(&[nothing], Some(0), Cut::CHANGES_NOTHING);
                assert_eq!(each, 0, "{nothing:?} for {}", line.does)
            }
            let listed = match host() {
                TargetArch::X86_64 => line.x86_64,
                TargetArch::Aarch64 => line.aarch64,
            };
            let of = |one: fn(&Cost) -> u64| listed.as_ref().map(one);
            let exact = |what, listed| each(&[what], listed, Cut::CHANGES_NOTHING);
            let rights = |cost: &Cost| cost.rights.unwrap_or(0);
            let [copied, back] =
                [of(|cost| cost.copied), of(rights)].map(|n| n.unwrap_or(0) as i64);
            let [reads_first, whose_right] = match line.does {
                A_FORK => [
                    rounds::of_a_shells_fork(copied),
                    rounds::of_a_shells_rights(copied, back),
                ],
                _ => [Cut::CHANGES_NOTHING; 2],
            };
            // Where nobody is told of a right, it stands for a flush: `rounds::as_if_the_parent_was_first`. So both together are what a cut
            // can't make fewer.
            let untold: fn(&Cost) -> u64 = |cost| match host() {
                TargetArch::X86_64 => cost.rights.unwrap_or(0),
                TargetArch::Aarch64 => 0,
            };
            let frames = of(|cost| cost.frames);
            assert_eq!(
                exact(Count::FrameBack, frames),
                exact(Count::FrameOut, frames),
                "{}",
                line.does
            );
            let asked = listed.is_none_or(|listed| listed.rights.is_some());
            let rights = asked.then(|| each(&[Count::RightBack], of(rights), whose_right));
            let cuts = rounds.did(CHANGED).map(|run| run.cuts);
            println!("`{}`: {cuts:?} cuts", line.does);
            let wants = [
                of(|cost| cost.faults),
                listed.as_ref().map(|cost| cost.flushes + untold(cost)),
            ];
            let does = [&[Count::Fault][..], CHANGED];
            let [faults, changed] = match (line.does, wants) {
                (A_FORK, [Some(faults), Some(entries)]) => {
                    if reads_first.allows(cuts[0] + cuts[1]) >= LINES as i64 {
                        println!("  with so many, one page more in each round wouldn't show here")
                    }
                    let runs = does.map(|what| rounds.did(what));
                    let listed = [faults, entries].map(|n| n as i64);
                    let costs = rounds::faults_and_entries(LINES as i64, runs, listed, reads_first);
                    costs.map_or_else(
                        |more| {
                            wrong.push(format!(
                                "`{}`: faults and entries, more by {more:?} in {LINES} rounds, and {cuts:?} cuts can't explain that",
                                line.does
                            ));
                            // Of each round to the nearest whole number, for the comparison below.
                            [0, 1].map(|n| {
                                let further = (more[n] as f64 / LINES as f64).round();
                                (listed[n] + further as i64) as u64
                            })
                        },
                        |costs| costs.map(|n| n as u64),
                    )
                }
                _ => [0, 1].map(|n| each(does[n], wants[n], reads_first)),
            };
            let mut costs = Cost {
                calls: exact(Count::Call, of(|cost| cost.calls)),
                faults,
                flushes: changed,
                rights,
                copied: exact(Count::PageCopied, of(|cost| cost.copied)),
                frames: exact(Count::FrameOut, frames),
            };
            costs.flushes -= untold(&costs);
            if listed != Some(costs) {
                wrong.push(format!(
                    "`{}` costs {costs:?}, and the list says {listed:?}",
                    line.does
                ))
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"))
    })
}
/// How many parts of an image a new machine asks for, on one CPU. The last two read the same file, once and twice: whoever comes
/// again finds that somebody has asked.
const FIRST_USES: [(&str, u64); 3] = [
    ("/bin/true", 13),
    ("cat /usr/bin/perl > /dev/null", 29),
    (
        "cat /usr/bin/perl > /dev/null; cat /usr/bin/perl > /dev/null; (:)",
        29,
    ),
];
/// A trip to the host for each 256 KiB of an image that anybody uses, and none for what has come already.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn what_a_first_use_asks_of_the_host() {
    alone(|| {
        let debian = packed(Official::Debian);
        let mut wrong = Vec::new();
        for (line, listed) in FIRST_USES {
            let machine = machine(1);
            let shell = run_with(&debian, &["sh", "-c", line], &[the_plainest()]);
            let output = does(&machine, shell);
            assert_eq!(status(output.end), RecordStatus::Exited(0), "{line}");
            let counts = stop(machine);
            let wanted = counts.kernel[Count::WantedSoon as usize];
            // Beside them, there is a trip for each doorbell, and one to stop.
            assert_eq!(counts.exits, counts.doorbells + wanted + 1, "{line}");
            if wanted != if_it_brings(listed) {
                wrong.push(format!(
                    "`{line}` asks {wanted} times, and the list says {listed}"
                ))
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"))
    })
}
/// Debian's `sort` spawns threads once its file inputs exceed 131,072 lines on 2+ CPUs, and glibc's `pthread_join` and condition
/// variables then ask for `FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME`. Compare the threaded sort against `--parallel=1` on the same files,
/// and check that at least one extra thread was actually created.
/// No mistake: exercises Debian's threaded `sort` on 2 and 4 CPUs from the official image; `FUTEX_WAIT_BITSET` and thread creation are covered by `WaitBitsetIsUnwritten`, `RealtimeBitsetIsUnwritten`, and `AThreadCloneSaysAgain`.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn debians_sort_with_threads() {
    alone(|| {
        let debian = packed(Official::Debian);
        // `/usr/share/common-licenses/GPL-3` is 674 lines in Debian, so 250 copies is ~168,500 lines (>131,072).
        let single =
            "sort --parallel=1 $(yes /usr/share/common-licenses/GPL-3 | head -n 250) | cksum";
        let parallel = "sort $(yes /usr/share/common-licenses/GPL-3 | head -n 250) | cksum";
        for cpus in [2, 4] {
            let m1 = machine(cpus);
            let one = does(&m1, sh(&debian, single));
            assert_eq!(
                status(one.end),
                RecordStatus::Exited(0),
                "{cpus} CPUs single: {one:?}"
            );
            let counts1 = stop(m1);

            let m2 = machine(cpus);
            let running = m2.run(sh(&debian, parallel)).expect("a launch");
            let two = ends(&m2, running);
            assert_eq!(
                status(two.end),
                RecordStatus::Exited(0),
                "{cpus} CPUs parallel: {two:?}"
            );
            assert_eq!(
                two.stdout.bytes, one.stdout.bytes,
                "{cpus} CPUs: threaded sort output matches --parallel=1"
            );
            assert!(
                two.stderr.bytes.is_empty(),
                "{cpus} CPUs parallel stderr: {:?}",
                two.stderr.bytes
            );
            let counts2 = stop(m2);
            let count = |counts: &Counts, what: Count| counts.kernel[what as usize];
            let single_stacks = count(&counts1, Count::StackOut);
            let parallel_stacks = count(&counts2, Count::StackOut);
            assert!(
                parallel_stacks > single_stacks,
                "{cpus} CPUs: threaded sort made no extra thread (stacks: parallel {parallel_stacks}, single {single_stacks})"
            );
        }
    })
}

/// glibc asks for `rseq` at the start of each program and of each thread. Whoever starts a container may switch it off, and then a program
/// goes on without it: `docs/linux.md`. The same `sort` with threads says the same both ways. All other tests here have it on.
///
/// Perl says that each of the two is what it's called. With nothing registered, `rseq` for a place at 0 is EINVAL, and without the feature it's ENOSYS.
/// No mistake: `TheSetGetsLost` gives a program what is off, and is noticed without an image.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn debians_sort_goes_on_without_rseq() {
    alone(|| {
        let debian = packed(Official::Debian);
        let number = match host() {
            TargetArch::X86_64 => x86_64::SYS_RSEQ,
            TargetArch::Aarch64 => aarch64::SYS_RSEQ,
        };
        let asks = format!("perl -e 'syscall({number}, 0, 0, 0, 0); print $! + 0'");
        let sorts = "sort $(yes /usr/share/common-licenses/GPL-3 | head -n 250) | cksum";
        let without = carrick_linux::without(["rseq"]).expect("nothing needs it");
        let [on, off] = [Features::default(), without].map(|features| {
            let machine = machine(2);
            let says = |line: &str| {
                let words = ["sh", "-c", line];
                let mut container = Container::new(debian.clone()).command(words);
                container.features = features;
                let launch = LaunchSpec {
                    stdout: ALL,
                    stderr: ALL,
                    ..container.launch().expect("a command")
                };
                let said = does(&machine, launch);
                assert_eq!(
                    status(said.end),
                    RecordStatus::Exited(0),
                    "{line}: {said:?}"
                );
                assert!(said.stderr.bytes.is_empty(), "{line}: {said:?}");
                String::from_utf8(said.stdout.bytes).expect("text")
            };
            let said = [says(&asks), says(sorts)];
            stop(machine);
            said
        });
        assert_eq!(
            [&*on[0], &*off[0]],
            ["22", "38"],
            "EINVAL with it, and ENOSYS without"
        );
        assert_eq!(on[1], off[1], "`sort` with it, and without");
    })
}

/// Of the machine that sorts [`lines`]. `sort` has up to 461 MB in use.
const SORTS_IN: u64 = 1 << 30;
/// Four threads, on two CPUs too. The buffer is named, because `sort` writes files if it doesn't believe that all fits.
const SORTS: &str = "sort --parallel=4 -S 600M";
/// The shell, `sort`, `sha256sum`, and three more threads of `sort`. If it got none, it would sort alone and say nothing.
const A_SORT: u64 = 6;
/// The kernel's own threads: the control thread (`Begin::Kernel`), the out-of-memory picker
/// (`Begin::Picks`), and the cleanup thread for what is left over (`Begin::Rests`).
const KERNELS: u64 = 3;
/// Where `sort` gets its lines from.
#[derive(Clone, Copy, Debug)]
enum From {
    /// A file of its image.
    TheImage,
    /// Its standard input, and the embedder writes there.
    TheEmbedder,
}
/// The goal of slice 4: `docs/design/SLICE4.md`, 4.16. So many times in each way, one after the other in one machine for each way and number
/// of CPUs. Nothing is left of any of them.
fn four_million_lines(times: u64, beside: fn() -> Option<Busy>) {
    for (cpus, from) in [
        (2, From::TheImage),
        (2, From::TheEmbedder),
        (4, From::TheImage),
        (4, From::TheEmbedder),
    ] {
        // Each way has a turn of its own, or 500 of them on a busy host would come near its limit.
        alone(move || {
            let image = with_the_lines(Official::Debian, host()).expect("its image");
            let machine = machine_with(cpus, SORTS_IN);
            let busy = beside();
            for n in 1..=times {
                sorts_them(
                    &machine,
                    &image,
                    from,
                    &format!("number {n} on {cpus} CPUs"),
                )
            }
            drop(busy);
            let counts = stop(machine);
            let threads = counts.kernel[Count::StackOut as usize];
            // The kernel's own ones, for the whole machine, and then a stack for each thread of a program.
            assert_eq!(
                threads,
                KERNELS + times * A_SORT,
                "the threads there have been"
            );
            // A test that runs for hours shows how far it is.
            eprintln!("{times} times on {cpus} CPUs, from {from:?}")
        })
    }
}
#[track_caller]
fn sorts_them(machine: &Machine, image: &Image, from: From, what: &str) {
    let (line, stdin) = match from {
        From::TheImage => {
            let line = format!("{SORTS} /{} | sha256sum", lines::PATH);
            (line, Stdin::Null)
        }
        From::TheEmbedder => {
            let all = Stdin::Bytes(lines::in_no_order().to_vec());
            (format!("{SORTS} | sha256sum"), all)
        }
    };
    let launch = LaunchSpec {
        stdin,
        ..sh(image, &line)
    };
    let running = machine.run(launch).expect("a launch");
    let output = ends(machine, running);
    let right = Said {
        end: RecordStatus::Exited(0),
        out: lines::said_in_order(),
        err: String::new(),
    };
    says(&output, &right, &format!("{what}, from {from:?}"))
}
/// So often in each of the four ways, each night. Together that takes some minutes.
const EACH_NIGHT: u64 = 5;
/// No mistake: it is the whole of slice 4 at once, and `mistakes.sh` runs no test that is ignored. Tried by hand, `AThreadCloneSaysAgain`
/// turns it red: "the threads there have been". `ALineIsForgotten` is about the file.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn four_million_lines_are_sorted() {
    four_million_lines(EACH_NIGHT, || None)
}
/// No mistake: as above.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn four_million_lines_are_sorted_on_a_busy_host() {
    four_million_lines(EACH_NIGHT, || Some(Busy::new()))
}
/// What slice 4 closes with, on KVM and on a Mac. It may take hours, so no night does it.
///
/// No mistake: as above.
#[test]
#[ignore = "it takes hours, and it may ask a registry on the internet"]
fn four_million_lines_are_sorted_a_thousand_times() {
    const HALF: u64 = 500;
    four_million_lines(HALF / 4, || None);
    four_million_lines(HALF / 4, || Some(Busy::new()))
}
