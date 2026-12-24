//! Linux programs that have children, on carrick. What each says and how it ends is what real Linux has said and done.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    meetings::{Meetings, Met, Place},
    native::{RunDigest, compare_run, record_of},
    programs::{self, Case, TargetArch},
    run::{launch, status},
};
use carrick_wire::{Count, Cursor, How, Out};
use std::{
    io::{PipeReader, Read},
    str,
    sync::{
        LazyLock,
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant},
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes.
const LIMIT: Duration = Duration::from_secs(120);
/// Far longer than one program takes.
const HANGS: Duration = Duration::from_secs(60);

fn alone(test: impl FnOnce() + Send + 'static) {
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32, memory: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(memory);
    machine.start(LIMIT / 2).expect("a machine")
}
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
fn stop(machine: Machine) -> Counts {
    let stopped = machine.shutdown_counted(Duration::ZERO);
    stopped.expect("every CPU halts")
}
fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}
fn case(name: &str) -> &'static Case {
    let case = programs::slice_2(host()).find(|case| case.name == name);
    case.expect("it is on the list")
}
/// A machine's whole life with this one program in it, which does what it does on Linux.
fn as_on_linux(cpus: u32, case: &Case) -> Counts {
    as_on_linux_with(cpus, 64 << 20, case)
}
fn as_on_linux_with(cpus: u32, memory: u64, case: &Case) -> Counts {
    let machine = machine(cpus, memory);
    does_as_on_linux(&machine, case, &[], || ());
    stop(machine)
}
/// It does on this machine what it does on Linux. Until it has ended, this calls `meanwhile` some thousand times a second. If it
/// never ends, this says what everybody did last. Nothing here is random, so there is no seed to say.
fn does_as_on_linux(machine: &Machine, case: &Case, places: &[Place], mut meanwhile: impl FnMut()) {
    let running = machine
        .run(launch(case.spec(), case.args))
        .expect("a launch");
    let (tell, ended) = channel();
    let waits = thread::spawn(move || tell.send(running.wait_with_output()));
    let since = Instant::now();
    let output = loop {
        match ended.recv_timeout(Duration::from_micros(200)) {
            Ok(output) => break output.expect("it runs"),
            Err(RecvTimeoutError::Timeout) if since.elapsed() < HANGS => meanwhile(),
            Err(RecvTimeoutError::Timeout) => {
                let mut latest = Meetings::default();
                latest.look(machine);
                let (last, cpus) = (latest.last_words(places), machine.give_up());
                panic!("{} hasn't ended after {HANGS:?}\n{last}{cpus}", case.name)
            }
            Err(RecvTimeoutError::Disconnected) => panic!("nobody waits for it any more"),
        }
    };
    waits.join().expect("it has told us").expect("we listen");
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    let linux = record_of(case, host()).expect("its record");
    let here = RunDigest::of(status(output.end), out, err);
    if let Err(why) = compare_run(&linux, &linux.kernel, &here) {
        panic!(
            "{}: not as on Linux: {why:?}\n{}{}",
            case.name,
            String::from_utf8_lossy(out),
            String::from_utf8_lossy(err)
        )
    }
}

/// What a machine has done in its life, from its start to its end.
///
/// With one CPU all of it is exact. With two, a page that two processes have together and that both write to can cost a frame
/// more, and there are two ways to that. Each has found that the page is shared, lets its lock go, and takes a frame for a copy:
///
/// - The other one is done with its copy before this one looks again. This one is the last who has the page, and keeps it. Its
///   frame goes back, and is counted as [`Count::FrameUnused`].
/// - Both look again before either is done. Then there are two copies and not one, and nobody has the old page.
///
/// Both are right, because each process has a lock of its own. So whoever writes down numbers for two CPUs also says in
/// [`both_write`](Work::both_write) for how many pages that can happen, and [`Work::of`] takes out exactly what those two have
/// cost, and no more than that. `whoever_writes_first_copies` makes each order happen, and wants its exact cost.
#[derive(Debug, PartialEq, Eq)]
struct Work {
    calls: u64,
    /// Because one of two processes writes to a page that both have.
    pages_copied: u64,
    frames: u64,
    /// So many times, two processes that run at the same time both write to a page that they have together. A page that only one
    /// of them writes to isn't one, nor is one that the other writes to after it has waited.
    both_write: u64,
    /// The rest depends on who is faster, so it's only there with one CPU. On two, parent and child may have a fault for one
    /// page at the same moment, and two lines may go to the host together.
    alone: Option<Alone>,
}
#[derive(Debug, PartialEq, Eq)]
struct Alone {
    faults: u64,
    flushes: u64,
    requests: u64,
    doorbells: u64,
}
impl Work {
    /// Compared with what it should be, `want`.
    fn of(counts: &Counts, cpus: u32, want: &Work) -> Work {
        let count = |what: Count| counts.kernel[what as usize];
        let unused = count(Count::FrameUnused);
        let twice = count(Count::PageCopied).saturating_sub(want.pages_copied);
        let most = if cpus == 1 { 0 } else { want.both_write };
        assert!(
            unused + twice <= most,
            "{unused} frames for nothing and {twice} copies too many, where {most} pages can cost one: {counts:?}"
        );
        Work {
            calls: count(Count::Call),
            pages_copied: count(Count::PageCopied) - twice,
            frames: count(Count::FrameOut) - unused - twice,
            both_write: want.both_write,
            alone: (cpus == 1).then(|| Alone {
                faults: count(Count::Fault),
                flushes: count(Count::Flush),
                requests: count(Count::Request),
                doorbells: counts.doorbells,
            }),
        }
    }
}
/// It forks, and both write to a page that they had together. As the first process of its container, and in a child of that.
/// There nobody has touched the page before the first fork, so the child gets a new one, and nothing is copied for it.
///
/// Each time that costs exactly the same. If a change makes it cost something else, the numbers here change with it, and
/// whoever reads that change sees it.
///
/// A parent and its child both write to their stack at the same time, and nothing else: the parent touches `PAGE` again only
/// after its wait. That is one page for each fork.
///
/// Both CPUs do the same work, but each has a file of its own, and that changes the frames. The one for x86-64 has a part
/// more, its `.got`: a page and a list of pages, and a list more in each child. The one for arm64 has a second page of code,
/// and is longer than two pages, so its launch is copied into four frames and not into two. With one fork that is three
/// frames each, and with two it's four and three.
#[test]
fn the_first_child() {
    let first = |alone| Work {
        calls: 7,
        pages_copied: 2,
        frames: 65,
        both_write: 1,
        alone,
    };
    let second = |alone| Work {
        calls: 10,
        pages_copied: 3,
        frames: if cfg!(target_arch = "x86_64") { 77 } else { 76 },
        both_write: 2,
        alone,
    };
    let hosts = |faults, flushes| Alone {
        faults,
        flushes,
        requests: 11,
        doorbells: 7,
    };
    alone(move || {
        for round in 0..100 {
            let cpus = 1 + round % 2;
            let alone = |faults, flushes| (cpus == 1).then(|| hosts(faults, flushes));
            for (name, work) in [
                ("first_child", first(alone(6, 4))),
                ("first_child-child", second(alone(10, 6))),
            ] {
                let counts = as_on_linux(cpus, case(name));
                let did = Work::of(&counts, cpus, &work);
                assert_eq!(did, work, "{name} on {cpus} CPUs: {counts:?}")
            }
        }
    })
}
/// Whole programs that need nothing but children. `forks` has one after the other, `kills-fault` is a first process that ends
/// with a fault, and in `subshell` a child ends while its own child still forks, 1,000 times. That one goes to process 1, which
/// waits for all of them. In `inherits` process 1 sleeps meanwhile, and hears of the parent before it hears of any orphan.
#[test]
fn programs_that_only_need_children() {
    alone(|| {
        for name in ["forks", "kills-fault", "subshell", "inherits"] {
            for cpus in [1, 2] {
                as_on_linux(cpus, case(name));
            }
        }
    })
}
/// The first one that talks to its child: a byte goes there and back 120,000 times, and the child ends when its parent closes the
/// pipe. On KVM (x86-64) it needs 20 MiB, with one CPU or two.
#[test]
fn programs_that_talk_through_pipes() {
    alone(|| {
        for cpus in [1, 2] {
            has_all_its_calls(&as_on_linux(cpus, case("pingpong")))
        }
    })
}
/// As many children sleep in a `read` at once, until their parent lets them go. It counts them first.
///
/// On KVM (x86-64) that needs 84 MiB, with one CPU or two. With less, some children are killed, and on one CPU their parent
/// then waits for their byte for ever: it has a writing end of that pipe too.
#[test]
fn thousand() {
    alone(|| {
        for cpus in [1, 2, 4] {
            has_all_its_calls(&as_on_linux_with(cpus, 128 << 20, case("thousand")))
        }
    })
}
fn has_all_its_calls(counts: &Counts) {
    let unknown = counts.kernel[Count::UnknownCall as usize];
    assert_eq!(unknown, 0, "it makes a call that nobody has written")
}

/// Where the program has its calls. It says so itself.
fn places(machine: &Machine, program: &str) -> Vec<Place> {
    let running = machine.run(launch(programs::named(program), &["places"]));
    let output = running.expect("a launch").wait_with_output();
    let said = output.expect("it runs").stdout.bytes;
    let lines = str::from_utf8(&said).expect("text").lines();
    lines
        .map(|line| {
            let (name, address) = line.split_once(' ').expect("a name and a number");
            Place {
                name: name.to_owned(),
                address: address.parse().expect("an address"),
            }
        })
        .collect()
}
/// These have to meet, and so often. Only the first process waits, so two waits never can.
const HAVE_TO_MEET: [[&str; 2]; 5] = [
    ["exit", "exit"],
    ["exit", "fork"],
    ["exit", "wait"],
    ["fork", "fork"],
    ["fork", "wait"],
];
const SO_OFTEN: u64 = 1_000;
/// Far more storms than that takes.
const MOST_STORMS: u32 = 200;
/// 2,000 children, and half of them leave one of their own to process 1. Each says something, and every end is heard, as on Linux.
///
/// A storm that is too small for two CPUs to do anything at the same moment shows nothing. So this counts the calls of which one
/// had what the other one wanted at that moment, and begins again until each of these pairs has met so often.
#[test]
fn storm() {
    let cpus = thread::available_parallelism().expect("the host says so");
    assert!(
        cpus.get() > 1,
        "this host has one CPU for us, and on that no two calls can meet"
    );
    alone(|| {
        let case = case("storm-exit-orphan");
        let begin = |cpus| {
            let machine = machine(cpus, 128 << 20);
            let places = places(&machine, "storm");
            (machine, places)
        };
        let (single, its) = begin(1);
        does_as_on_linux(&single, case, &its, || ());
        has_all_its_calls(&stop(single));
        let (machine, places) = begin(4);
        let mut met = Met::default();
        let short = |met: &Met| HAVE_TO_MEET.iter().any(|pair| met.times(*pair) < SO_OFTEN);
        for storm in 1.. {
            let mut meetings = Meetings::from_now_on(&machine);
            does_as_on_linux(&machine, case, &places, || meetings.look(&machine));
            met.add(meetings.met(&places));
            let lost = meetings.lost();
            eprintln!("after {storm} storms: {met:?}. {lost} notes of the last one are lost");
            if !short(&met) {
                break;
            }
            assert!(
                storm < MOST_STORMS,
                "too few have met after {storm} storms: {met:?}"
            )
        }
        assert_eq!(met.times(["wait", "wait"]), 0, "only one process waits");
        has_all_its_calls(&stop(machine))
    })
}

/// What the whole kernel has in use, once nobody does anything any more but the program that asks. Its own is in it too.
fn in_use(machine: &Machine) -> Out {
    let toy = machine.run(launch(programs::named("toy_counts"), &[]));
    let output = toy.expect("a launch").wait_with_output().expect("it runs");
    assert_eq!((output.end.how, output.end.code), (How::Exited, 0));
    let mut said = Cursor::new(&output.stdout.bytes);
    let out = said.take().expect("three numbers");
    assert!(said.is_empty());
    out
}
/// A program whose children have come and gone. It has said so, and now it writes to its other output, which nobody reads. So it
/// lives, and has nothing left to do.
struct Parent {
    running: Running,
    fills: PipeReader,
}
impl Parent {
    /// So many children, and each ends in this way.
    fn of(machine: &Machine, how: &str, children: u32) -> Parent {
        let children = children.to_string();
        let launch = LaunchSpec {
            stdout: Stdio::Piped,
            stderr: Stdio::Piped,
            ..launch(programs::named("ends"), &[how, &children])
        };
        let mut running = machine.run(launch).expect("a launch");
        let says = format!("children that ended as they should: {children}\n");
        let mut said = vec![0; says.len()];
        let mut out = running.take_stdout().expect("a pipe");
        out.read_exact(&mut said).expect("it says so");
        assert_eq!(String::from_utf8_lossy(&said), says);
        let fills = running.take_stderr().expect("a pipe");
        Parent { running, fills }
    }
    fn ends(mut self) {
        let rest = self.fills.read_to_end(&mut Vec::new()).expect("a pipe");
        let end = self.running.wait().expect("it ends");
        assert_eq!((end.how, end.code, rest), (How::Exited, 0, 256 << 10))
    }
}
/// Not a frame, not a stack, and no piece of the heap: neither a number that is taken, nor a place in a row, nor an open file. A
/// process that has had 2,000 children has as much as one that has never had any.
///
/// All of that is counted while the parents live. Once one has ended, whatever a child had left with it would have gone too,
/// and nobody would see it.
#[test]
fn nothing_is_left_after_two_thousand_children() {
    alone(|| {
        for cpus in [1, 4] {
            let machine = machine(cpus, 64 << 20);
            let mut before = in_use(&machine);
            let mut parents = Vec::new();
            let mut childless = None;
            for children in [0, 1_000, 2_000] {
                parents.push(Parent::of(&machine, "exit", children));
                let now = in_use(&machine);
                // Less than before would be a process that has taken away what isn't its own.
                let more = |now: u64, before: u64| {
                    let more = now.checked_sub(before);
                    more.expect("a process more, and less is in use")
                };
                let its = Out {
                    frames: more(now.frames, before.frames),
                    pieces: more(now.pieces, before.pieces),
                    stacks: more(now.stacks, before.stacks),
                };
                eprintln!("{children} children on {cpus} CPUs: {its:?}");
                assert_eq!(its.stacks, 1, "a process has one stack");
                assert_eq!(
                    its,
                    *childless.get_or_insert(its),
                    "what a process has after {children} children, on {cpus} CPUs, and what one has without any"
                );
                before = now
            }
            parents.into_iter().for_each(Parent::ends);
            stop(machine);
        }
    })
}
