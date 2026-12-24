//! Linux programs that have children, on carrick. What each says and how it ends is what real Linux has said and done.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Counts, Machine, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    native::{RunDigest, compare_run, record_of},
    programs::{self, Case, TargetArch},
    run::{launch, status},
};
use carrick_wire::{Count, End, How};
use std::{sync::LazyLock, time::Duration};

/// It checks its own laws.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes.
const LIMIT: Duration = Duration::from_secs(120);

fn alone(test: impl FnOnce() + Send + 'static) {
    carrick_bare::alone(LIMIT, test)
}
fn machine(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(64 << 20);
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
    let machine = machine(cpus);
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
#[derive(Debug, PartialEq, Eq)]
struct Work {
    calls: u64,
    /// Because one of two processes writes to a page that both have.
    pages_copied: u64,
    frames: u64,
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
    fn of(counts: &Counts, cpus: u32) -> Work {
        let count = |what: Count| counts.kernel[what as usize];
        Work {
            calls: count(Count::Call),
            pages_copied: count(Count::PageCopied),
            frames: count(Count::FrameOut),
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
        alone,
    };
    let second = |alone| Work {
        calls: 10,
        pages_copied: 3,
        frames: if cfg!(target_arch = "x86_64") { 77 } else { 76 },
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
                let did = Work::of(&counts, cpus);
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
        assert_eq!(unknown, 0, "somebody has written all of this")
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
        // 2.5: the rest needs a pipe, and without one the program ends with 1.
        let (before_the_pipe, _) = linux.split_once("waitid, not yet 0\n").expect("it's there");
        for cpus in [1, 2] {
            let machine = machine(cpus);
            let running = machine.run(launch(case.spec(), case.args));
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it runs");
            assert_eq!(
                output.end,
                End {
                    how: How::Exited,
                    code: 1
                },
                "no pipe"
            );
            let here = String::from_utf8_lossy(&output.stdout.bytes);
            assert_eq!(here, before_the_pipe, "what the waits say, on {cpus} CPUs");
            stop(machine);
        }
    })
}
