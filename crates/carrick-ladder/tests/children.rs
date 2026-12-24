//! Linux programs that have children, on carrick. What each says and how it ends is what real Linux has said and done.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    native::{RunDigest, compare_run, record_of},
    programs::{self, Case, TargetArch},
    run::{launch, status},
};
use carrick_wire::{Count, Cursor, End, How, Out};
use std::{
    io::{PipeReader, Read},
    sync::LazyLock,
    time::Duration,
};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes.
const LIMIT: Duration = Duration::from_secs(120);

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
    let running = machine
        .run(launch(case.spec(), case.args))
        .expect("a launch");
    let output = running.wait_with_output().expect("it runs");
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
    stop(machine)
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
/// 400 children do random things to their signals, and then process 1 does: which of them wait, and which one ends it.
#[test]
fn random_signals_do_what_linux_says() {
    alone(|| {
        as_on_linux(2, case("signals"));
    })
}
/// `kill`, `tkill` and `tgkill` find one process, a group or everybody, whether they compute, sleep, have ended or are process 1.
/// They answer as on real Linux, and whoever they have reached ends so too.
#[test]
fn a_signal_reaches_whom_it_means() {
    alone(|| {
        let counts = as_on_linux(2, case("targets"));
        let unknown = counts.kernel[Count::UnknownCall as usize];
        assert_eq!(unknown, 1, "only `prctl` isn't written")
    })
}
/// Signals come at any moment: as the one that they mean ends, forks, waits or lets them through. Nobody misses one, and nobody
/// is left. The program itself sees to it that the two meet.
#[test]
fn a_signal_at_any_moment() {
    alone(|| {
        for cpus in [2, 4] {
            as_on_linux(cpus, case("strikes"));
        }
    })
}
/// Programs that end each other, and themselves, with signals and pipes together. In `kills` a child computes, reads, waits or has
/// ended. In `pipes` a writer's reader goes, and in `sleepers` somebody is killed at a pipe where others sleep too.
///
/// With one CPU nobody takes that from a child that computes, or that asks again and again with `sched_yield` in between: there are no
/// time slices before slice 4, and nobody has written that call. So `kills` and `pipes` need two.
#[test]
fn programs_that_end_each_other() {
    let rows: [(_, &[u32]); 5] = [
        ("kills", &[2, 4]),
        ("kills-sigpipe", &[1, 2, 4]),
        ("kills-abort", &[1, 2, 4]),
        ("pipes", &[2, 4]),
        ("sleepers", &[1, 2, 4]),
    ];
    alone(move || {
        for (name, all) in rows {
            for &cpus in all {
                as_on_linux(cpus, case(name));
            }
        }
    })
}
/// What `wait4` and `waitid` say when something is wrong with them, and what they have done by then: `waits` says so for 40 cases.
/// Here is what isn't as on Linux yet. Whoever writes the missing piece takes it out.
#[test]
fn waits_say_what_linux_says() {
    let [usage_of_waitid, usage_of_wait4] = [
        "waitid, nowhere for its use -14\n  it's still there -10\n",
        "wait4, nowhere for its use -14\n  status 768\n  it's still there -10\n",
    ];
    alone(move || {
        let case = case("waits");
        let linux = record_of(case, host()).expect("its record");
        let linux = linux.stdout.expect("it's short");
        // Slice 4: how much CPU time a child has used. Until then nothing happens to the child.
        let linux = linux.replace(
            usage_of_waitid,
            "waitid, nowhere for its use -38\n  it's still there 1\n",
        );
        let linux = linux.replace(
            usage_of_wait4,
            "wait4, nowhere for its use -38\n  status 0\n  it's still there 1\n",
        );
        for cpus in [1, 2] {
            let machine = machine(cpus, 64 << 20);
            let running = machine.run(launch(case.spec(), case.args));
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it runs");
            let here = String::from_utf8_lossy(&output.stdout.bytes);
            assert_eq!(here, linux, "what the waits say, on {cpus} CPUs");
            let (how, code) = (How::Exited, 0);
            assert_eq!(output.end, End { how, code }, "how the waits end");
            stop(machine);
        }
    })
}
/// The first ones that talk to their children. In `pingpong` a byte goes to a child and back 120,000 times, and the child ends when
/// its parent closes the pipe. In `thousand` as many children sleep in a `read` at once, until their parent lets them go.
///
/// On KVM (x86-64) `thousand` needs 84 MiB, with one CPU or two, and `pingpong` 20. With less, some children are killed, and on
/// one CPU the parent of a thousand then waits for their byte for ever: it has a writing
/// end of that pipe too.
#[test]
fn programs_that_talk_through_pipes() {
    alone(|| {
        for name in ["pingpong", "thousand"] {
            for cpus in [1, 2] {
                let counts = as_on_linux_with(cpus, 128 << 20, case(name));
                let unknown = counts.kernel[Count::UnknownCall as usize];
                assert_eq!(unknown, 0, "{name} makes a call that nobody has written");
            }
        }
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
